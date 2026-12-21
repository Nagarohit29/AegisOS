use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RECORD_BYTES: usize = 16 * 1024;
const MAX_ID_BYTES: usize = 128;
const MAX_PATH_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuarantineState {
    Prepared,
    Quarantined,
    Restored,
    Purged,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub operation_id: String,
    pub original_path: PathBuf,
    pub volume_serial: u32,
    pub file_identity: String,
    pub metadata_digest: String,
    pub byte_length: u64,
    pub content_hash: String,
    pub approval_id: String,
    pub owner_sid: String,
    pub expires_at_unix_ms: u128,
    pub state: QuarantineState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineError {
    InvalidPath,
    InvalidIdentifier,
    InvalidSid,
    SourceNotFound,
    SourceNotRegular,
    CrossVolume,
    SourceChanged,
    PayloadChanged,
    OwnerMismatch,
    DestinationConflict,
    Expired,
    NotFound,
    InvalidState,
    Storage,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredQuarantine {
    record: QuarantineRecord,
    payload_path: PathBuf,
}

pub struct QuarantineStore {
    metadata_root: PathBuf,
    max_payload_bytes: u64,
    ttl_ms: u128,
}

impl QuarantineStore {
    pub fn new(
        metadata_root: impl Into<PathBuf>,
        max_payload_bytes: u64,
        ttl_ms: u128,
    ) -> io::Result<Self> {
        if max_payload_bytes == 0 || ttl_ms == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quarantine limits must be non-zero",
            ));
        }
        let metadata_root = metadata_root.into();
        fs::create_dir_all(metadata_root.join("records"))?;
        Ok(Self {
            metadata_root,
            max_payload_bytes,
            ttl_ms,
        })
    }

    pub fn default_directory() -> io::Result<PathBuf> {
        let agents = crate::agent_store::AgentStore::default_directory()?;
        let base = agents.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "agent store has no parent")
        })?;
        Ok(base.join("quarantine"))
    }

    pub fn prepare(
        &self,
        source_path: &Path,
        operation_id: &str,
        approval_id: &str,
        approving_sid: &str,
    ) -> Result<QuarantineRecord, QuarantineError> {
        validate_path(source_path)?;
        validate_identifier(operation_id)?;
        validate_identifier(approval_id)?;
        validate_sid(approving_sid)?;

        let metadata =
            fs::symlink_metadata(source_path).map_err(|_| QuarantineError::SourceNotFound)?;
        ensure_regular(&metadata)?;
        if metadata.len() > self.max_payload_bytes {
            return Err(QuarantineError::Storage);
        }
        let parent = source_path.parent().ok_or(QuarantineError::InvalidPath)?;
        let parent_metadata =
            fs::symlink_metadata(parent).map_err(|_| QuarantineError::SourceNotFound)?;
        if !parent_metadata.is_dir() || crate::staging::is_reparse(&parent_metadata) {
            return Err(QuarantineError::SourceNotRegular);
        }
        let volume_serial =
            crate::staging::volume_serial(source_path).map_err(|_| QuarantineError::Storage)?;
        let (byte_length, content_hash) =
            crate::staging::hash_file(source_path).map_err(|_| QuarantineError::Storage)?;
        if byte_length != metadata.len() || byte_length > self.max_payload_bytes {
            return Err(QuarantineError::SourceChanged);
        }
        let file_identity = crate::staging::source_identity(&metadata, volume_serial);
        let metadata_digest = digest_metadata(&file_identity, byte_length, &content_hash);
        let quarantine_root = parent.join(".aegisos-quarantine");
        fs::create_dir_all(&quarantine_root).map_err(|_| QuarantineError::Storage)?;
        crate::staging::secure_path(&self.metadata_root, approving_sid, true)
            .map_err(|_| QuarantineError::Storage)?;
        crate::staging::secure_path(&self.metadata_root.join("records"), approving_sid, true)
            .map_err(|_| QuarantineError::Storage)?;
        crate::staging::secure_path(&quarantine_root, approving_sid, true)
            .map_err(|_| QuarantineError::Storage)?;

        let payload_path = quarantine_root.join(format!("{operation_id}.payload"));
        if payload_path.exists() || self.record_path(operation_id).exists() {
            return Err(QuarantineError::Storage);
        }
        let record = QuarantineRecord {
            operation_id: operation_id.to_owned(),
            original_path: source_path.to_owned(),
            volume_serial,
            file_identity,
            metadata_digest,
            byte_length,
            content_hash,
            approval_id: approval_id.to_owned(),
            owner_sid: approving_sid.to_owned(),
            expires_at_unix_ms: now_unix_ms().saturating_add(self.ttl_ms),
            state: QuarantineState::Prepared,
        };
        let stored = StoredQuarantine {
            record: record.clone(),
            payload_path,
        };
        self.persist(&stored)?;
        Ok(record)
    }

    pub fn quarantine(
        &self,
        operation_id: &str,
        approving_sid: &str,
    ) -> Result<QuarantineRecord, QuarantineError> {
        let mut stored = self.load(operation_id)?;
        check_owner(&stored.record, approving_sid)?;
        if now_unix_ms() >= stored.record.expires_at_unix_ms {
            return Err(QuarantineError::Expired);
        }
        if stored.record.state != QuarantineState::Prepared {
            return Err(QuarantineError::InvalidState);
        }
        let metadata = fs::symlink_metadata(&stored.record.original_path)
            .map_err(|_| QuarantineError::SourceNotFound)?;
        ensure_regular(&metadata)?;
        let current_volume = crate::staging::volume_serial(&stored.record.original_path)
            .map_err(|_| QuarantineError::Storage)?;
        if current_volume != stored.record.volume_serial {
            return Err(QuarantineError::CrossVolume);
        }
        ensure_matches(&stored.record, &metadata)?;
        rename_payload(&stored.record.original_path, &stored.payload_path)?;
        crate::staging::secure_path(&stored.payload_path, approving_sid, false)
            .map_err(|_| QuarantineError::Storage)?;
        stored.record.state = QuarantineState::Quarantined;
        self.persist(&stored)?;
        Ok(stored.record)
    }

    pub fn restore(
        &self,
        operation_id: &str,
        approving_sid: &str,
    ) -> Result<QuarantineRecord, QuarantineError> {
        let mut stored = self.load(operation_id)?;
        check_owner(&stored.record, approving_sid)?;
        if now_unix_ms() >= stored.record.expires_at_unix_ms {
            return Err(QuarantineError::Expired);
        }
        let _ = self.reconcile_prepared(&mut stored)?;
        if stored.record.state != QuarantineState::Quarantined {
            return Err(QuarantineError::InvalidState);
        }
        let parent = stored
            .record
            .original_path
            .parent()
            .ok_or(QuarantineError::InvalidPath)?;
        let parent_metadata =
            fs::symlink_metadata(parent).map_err(|_| QuarantineError::SourceNotFound)?;
        if !parent_metadata.is_dir() || crate::staging::is_reparse(&parent_metadata) {
            return Err(QuarantineError::SourceNotRegular);
        }
        if stored.record.original_path.exists() {
            return Err(QuarantineError::DestinationConflict);
        }
        let payload_metadata =
            fs::symlink_metadata(&stored.payload_path).map_err(|_| QuarantineError::NotFound)?;
        ensure_regular(&payload_metadata)?;
        ensure_matches_payload(&stored.record, &stored.payload_path, &payload_metadata)?;
        rename_payload(&stored.payload_path, &stored.record.original_path)?;
        stored.record.state = QuarantineState::Restored;
        self.persist(&stored)?;
        Ok(stored.record)
    }

    pub fn get(
        &self,
        operation_id: &str,
        approving_sid: &str,
    ) -> Result<QuarantineRecord, QuarantineError> {
        let mut stored = self.load(operation_id)?;
        check_owner(&stored.record, approving_sid)?;
        if now_unix_ms() >= stored.record.expires_at_unix_ms {
            return Err(QuarantineError::Expired);
        }
        let _ = self.reconcile_prepared(&mut stored)?;
        Ok(stored.record)
    }

    /// Reconcile records left in Prepared after a successful source rename but
    /// before metadata finalization. The payload hash and length must still
    /// match; otherwise recovery fails closed.
    pub fn reconcile_prepared_records(&self) -> Result<usize, QuarantineError> {
        let mut reconciled = 0;
        for entry in fs::read_dir(self.metadata_root.join("records"))
            .map_err(|_| QuarantineError::Storage)?
        {
            let entry = entry.map_err(|_| QuarantineError::Storage)?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
                continue;
            }
            let operation_id = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or(QuarantineError::Storage)?;
            let mut stored = self.load(operation_id)?;
            if stored.record.state == QuarantineState::Prepared
                && self.reconcile_prepared(&mut stored)?
            {
                reconciled += 1;
            }
        }
        Ok(reconciled)
    }

    /// Startup boundary used by the mutation runtime and isolated broker.
    /// Prepared records are reconciled only when their payload still matches;
    /// ambiguous or tampered records remain fail-closed.
    pub fn recover_on_startup(&self) -> Result<usize, QuarantineError> {
        self.reconcile_prepared_records()
    }

    pub(crate) fn payload_path_for_runtime(
        &self,
        operation_id: &str,
        approving_sid: &str,
    ) -> Result<PathBuf, QuarantineError> {
        let stored = self.load(operation_id)?;
        check_owner(&stored.record, approving_sid)?;
        if stored.record.state != QuarantineState::Prepared {
            return Err(QuarantineError::InvalidState);
        }
        if now_unix_ms() >= stored.record.expires_at_unix_ms {
            return Err(QuarantineError::Expired);
        }
        Ok(stored.payload_path)
    }

    pub(crate) fn complete_for_runtime(
        &self,
        operation_id: &str,
        approving_sid: &str,
    ) -> Result<QuarantineRecord, QuarantineError> {
        let mut stored = self.load(operation_id)?;
        check_owner(&stored.record, approving_sid)?;
        if stored.record.state != QuarantineState::Prepared {
            return Err(QuarantineError::InvalidState);
        }
        let payload_metadata =
            fs::symlink_metadata(&stored.payload_path).map_err(|_| QuarantineError::NotFound)?;
        ensure_regular(&payload_metadata)?;
        ensure_matches_payload(&stored.record, &stored.payload_path, &payload_metadata)?;
        stored.record.state = QuarantineState::Quarantined;
        self.persist(&stored)?;
        Ok(stored.record)
    }

    pub fn expire(&self, now: u128) -> Result<usize, QuarantineError> {
        let mut removed = 0;
        for entry in fs::read_dir(self.metadata_root.join("records"))
            .map_err(|_| QuarantineError::Storage)?
        {
            let entry = entry.map_err(|_| QuarantineError::Storage)?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
                continue;
            }
            let operation_id = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or(QuarantineError::Storage)?;
            let stored = self.load(operation_id)?;
            if stored.record.expires_at_unix_ms <= now {
                if stored.record.state == QuarantineState::Quarantined {
                    let _ = fs::remove_file(&stored.payload_path);
                }
                fs::remove_file(path).map_err(|_| QuarantineError::Storage)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn load(&self, operation_id: &str) -> Result<StoredQuarantine, QuarantineError> {
        validate_identifier(operation_id)?;
        let path = self.record_path(operation_id);
        let mut bytes = Vec::with_capacity(MAX_RECORD_BYTES);
        File::open(path)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    QuarantineError::NotFound
                } else {
                    QuarantineError::Storage
                }
            })?
            .take((MAX_RECORD_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| QuarantineError::Storage)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(QuarantineError::Storage);
        }
        let stored: StoredQuarantine =
            serde_json::from_slice(&bytes).map_err(|_| QuarantineError::Storage)?;
        if stored.record.operation_id != operation_id
            || !stored.record.original_path.is_absolute()
            || !stored.payload_path.is_absolute()
        {
            return Err(QuarantineError::Storage);
        }
        Ok(stored)
    }

    fn persist(&self, stored: &StoredQuarantine) -> Result<(), QuarantineError> {
        let bytes = serde_json::to_vec(stored).map_err(|_| QuarantineError::Storage)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(QuarantineError::Storage);
        }
        let record_path = self.record_path(&stored.record.operation_id);
        let temp_path = self
            .metadata_root
            .join("records")
            .join(format!(".{}.tmp", stored.record.operation_id));
        #[cfg(windows)]
        let mut file = crate::staging::create_private_record(&temp_path, &stored.record.owner_sid)
            .map_err(|_| QuarantineError::Storage)?;
        #[cfg(not(windows))]
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|_| QuarantineError::Storage)?;
        file.write_all(&bytes)
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|_| QuarantineError::Storage)?;
        #[cfg(not(windows))]
        crate::staging::secure_path(&temp_path, &stored.record.owner_sid, false)
            .map_err(|_| QuarantineError::Storage)?;
        fs::rename(temp_path, record_path).map_err(|_| QuarantineError::Storage)
    }

    fn reconcile_prepared(&self, stored: &mut StoredQuarantine) -> Result<bool, QuarantineError> {
        if stored.record.state != QuarantineState::Prepared {
            return Ok(false);
        }
        let payload_metadata = match fs::symlink_metadata(&stored.payload_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(QuarantineError::Storage),
        };
        if stored.record.original_path.exists() {
            return Ok(false);
        }
        ensure_regular(&payload_metadata)?;
        ensure_matches_payload(&stored.record, &stored.payload_path, &payload_metadata)?;
        stored.record.state = QuarantineState::Quarantined;
        self.persist(stored)?;
        Ok(true)
    }

    fn record_path(&self, operation_id: &str) -> PathBuf {
        self.metadata_root
            .join("records")
            .join(format!("{operation_id}.json"))
    }

    #[cfg(test)]
    fn payload_path_for_test(&self, operation_id: &str) -> PathBuf {
        self.load(operation_id).unwrap().payload_path
    }
}

fn rename_payload(source: &Path, destination: &Path) -> Result<(), QuarantineError> {
    #[cfg(windows)]
    let parent = destination.parent().ok_or(QuarantineError::InvalidPath)?;
    #[cfg(windows)]
    let name = destination
        .file_name()
        .ok_or(QuarantineError::InvalidPath)?;

    #[cfg(windows)]
    {
        let adapter = aegis_windows::WindowsMutationAdapter::new();
        let source_identity = adapter
            .inspect_path(source)
            .map_err(|_| QuarantineError::Storage)?
            .ok_or(QuarantineError::SourceNotFound)?;
        let parent_identity = adapter
            .inspect_path(parent)
            .map_err(|_| QuarantineError::Storage)?
            .ok_or(QuarantineError::SourceNotFound)?;
        aegis_windows::rename_handle_pinned(
            source,
            parent,
            name,
            Some(&source_identity),
            Some(&parent_identity),
        )
        .map_err(|error| match error.code {
            "destination_conflict" => QuarantineError::DestinationConflict,
            "cross_volume" => QuarantineError::CrossVolume,
            "regular_file_required" => QuarantineError::SourceNotRegular,
            _ => QuarantineError::Storage,
        })
    }

    #[cfg(not(windows))]
    {
        fs::rename(source, destination).map_err(|_| QuarantineError::Storage)
    }
}

fn ensure_matches(
    record: &QuarantineRecord,
    metadata: &fs::Metadata,
) -> Result<(), QuarantineError> {
    if crate::staging::source_identity(metadata, record.volume_serial) != record.file_identity {
        return Err(QuarantineError::SourceChanged);
    }
    let (length, hash) = crate::staging::hash_file(&record.original_path)
        .map_err(|_| QuarantineError::SourceChanged)?;
    if length != record.byte_length || hash != record.content_hash {
        return Err(QuarantineError::SourceChanged);
    }
    Ok(())
}

fn ensure_matches_payload(
    record: &QuarantineRecord,
    payload_path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), QuarantineError> {
    if metadata.len() != record.byte_length {
        return Err(QuarantineError::PayloadChanged);
    }
    let (length, hash) =
        crate::staging::hash_file(payload_path).map_err(|_| QuarantineError::PayloadChanged)?;
    if length != record.byte_length || hash != record.content_hash {
        return Err(QuarantineError::PayloadChanged);
    }
    Ok(())
}

fn check_owner(record: &QuarantineRecord, approving_sid: &str) -> Result<(), QuarantineError> {
    if record.owner_sid != approving_sid {
        return Err(QuarantineError::OwnerMismatch);
    }
    Ok(())
}

fn ensure_regular(metadata: &fs::Metadata) -> Result<(), QuarantineError> {
    if !metadata.is_file() || crate::staging::is_reparse(metadata) {
        return Err(QuarantineError::SourceNotRegular);
    }
    Ok(())
}

fn validate_path(path: &Path) -> Result<(), QuarantineError> {
    if !path.is_absolute()
        || path.as_os_str().to_string_lossy().len() > MAX_PATH_BYTES
        || path.to_string_lossy().chars().any(char::is_control)
    {
        return Err(QuarantineError::InvalidPath);
    }
    Ok(())
}

fn validate_identifier(value: &str) -> Result<(), QuarantineError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(QuarantineError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_sid(value: &str) -> Result<(), QuarantineError> {
    let Some(rest) = value.strip_prefix("S-1-") else {
        return Err(QuarantineError::InvalidSid);
    };
    if value.len() > 184
        || rest.is_empty()
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
    {
        return Err(QuarantineError::InvalidSid);
    }
    Ok(())
}

fn digest_metadata(identity: &str, byte_length: u64, content_hash: &str) -> String {
    let material = format!("{identity}:{byte_length}:{content_hash}");
    Sha256::digest(material.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-quarantine-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn write_source(directory: &Path, name: &str, contents: &[u8]) -> PathBuf {
        let path = directory.join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    fn test_sid() -> String {
        #[cfg(windows)]
        {
            crate::local_control::current_process_sid().unwrap()
        }
        #[cfg(not(windows))]
        {
            "S-1-5-21-100".to_owned()
        }
    }

    #[cfg(windows)]
    #[test]
    fn long_quarantine_records_are_private_and_reopen_after_publication() {
        use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, GetSecurityDescriptorControl,
            SE_DACL_PROTECTED,
        };
        let root = temp_dir("long-record");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "file.txt", b"keep");
        let sid = test_sid();
        // Keep the parent short. Only the generated metadata file crosses MAX_PATH.
        let padding = 198_usize
            .saturating_sub(root.as_os_str().encode_wide().count())
            .max(1);
        let metadata = root.join("q".repeat(padding));
        let store = QuarantineStore::new(&metadata, 4096, 60_000).unwrap();
        let operation = "x".repeat(72);
        let path = store.record_path(&operation);
        assert!(path.as_os_str().encode_wide().count() >= 260);
        let record = store
            .prepare(&source, &operation, "approval", &sid)
            .unwrap();
        let reopened = QuarantineStore::new(&metadata, 4096, 60_000).unwrap();
        assert_eq!(reopened.get(&operation, &sid).unwrap(), record);
        assert_eq!(fs::read(&source).unwrap(), b"keep");
        assert_eq!(fs::read_dir(metadata.join("records")).unwrap().count(), 1);

        let file = File::open(&path).unwrap();
        let mut descriptor = [0u32; 1024];
        let (mut written, mut control, mut revision) = (0, 0, 0);
        // SAFETY: The file and aligned security descriptor stay live for both calls.
        unsafe {
            assert_ne!(
                GetKernelObjectSecurity(
                    file.as_raw_handle(),
                    DACL_SECURITY_INFORMATION,
                    descriptor.as_mut_ptr().cast(),
                    size_of_val(&descriptor) as u32,
                    &mut written,
                ),
                0
            );
            assert_ne!(
                GetSecurityDescriptorControl(
                    descriptor.as_mut_ptr().cast(),
                    &mut control,
                    &mut revision,
                ),
                0
            );
        }
        assert_ne!(control & SE_DACL_PROTECTED, 0);
        drop(file);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn quarantine_restore_round_trip_is_same_volume_and_bound_to_operation() {
        let root = temp_dir("roundtrip");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "important.txt", b"recoverable bytes");
        let sid = test_sid();
        let store = QuarantineStore::new(root.join("metadata"), 4096, 60_000).unwrap();

        let prepared = store
            .prepare(&source, "operation-1", "approval-1", &sid)
            .unwrap();
        assert_eq!(prepared.state, QuarantineState::Prepared);
        assert!(prepared.volume_serial > 0);
        assert!(!prepared.original_path.as_os_str().is_empty());

        let quarantined = store.quarantine("operation-1", &sid).unwrap();
        assert_eq!(quarantined.state, QuarantineState::Quarantined);
        assert!(!source.exists());
        assert_eq!(
            store.get("operation-1", &sid).unwrap().state,
            QuarantineState::Quarantined
        );

        let restored = store.restore("operation-1", &sid).unwrap();
        assert_eq!(restored.state, QuarantineState::Restored);
        assert_eq!(fs::read(&source).unwrap(), b"recoverable bytes");
        assert_eq!(
            store.get("operation-1", &sid).unwrap().state,
            QuarantineState::Restored
        );
        assert_eq!(
            store.restore("operation-1", &sid),
            Err(QuarantineError::InvalidState)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_reconciles_prepared_record_after_quarantine_move() {
        let root = temp_dir("prepared-recovery");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "recover.txt", b"recover after restart");
        let sid = test_sid();
        let store = QuarantineStore::new(root.join("metadata"), 4096, 60_000).unwrap();

        store
            .prepare(&source, "operation-recovery", "approval-1", &sid)
            .unwrap();
        let payload = store.payload_path_for_test("operation-recovery");
        fs::rename(&source, &payload).unwrap();

        let restored = store.restore("operation-recovery", &sid).unwrap();
        assert_eq!(restored.state, QuarantineState::Restored);
        assert_eq!(fs::read(&source).unwrap(), b"recover after restart");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn prepared_recovery_rejects_tampered_payload() {
        let root = temp_dir("prepared-tamper");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "recover-tamper.txt", b"expected bytes");
        let sid = test_sid();
        let store = QuarantineStore::new(root.join("metadata"), 4096, 60_000).unwrap();

        store
            .prepare(&source, "operation-recovery-tamper", "approval-1", &sid)
            .unwrap();
        let payload = store.payload_path_for_test("operation-recovery-tamper");
        fs::rename(&source, &payload).unwrap();
        fs::write(&payload, b"tampered bytes").unwrap();

        assert_eq!(
            store.restore("operation-recovery-tamper", &sid),
            Err(QuarantineError::PayloadChanged)
        );
        assert!(!source.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn quarantine_rejects_changed_source_wrong_sid_and_restore_conflict() {
        let root = temp_dir("guards");
        fs::create_dir_all(&root).unwrap();
        let sid = test_sid();
        let source = write_source(&root, "changed.txt", b"before");
        let store = QuarantineStore::new(root.join("metadata"), 4096, 60_000).unwrap();

        store
            .prepare(&source, "operation-changed", "approval-1", &sid)
            .unwrap();
        fs::write(&source, b"after").unwrap();
        assert_eq!(
            store.quarantine("operation-changed", &sid),
            Err(QuarantineError::SourceChanged)
        );
        assert!(source.exists());

        let source = write_source(&root, "conflict.txt", b"original");
        store
            .prepare(&source, "operation-conflict", "approval-1", &sid)
            .unwrap();
        assert_eq!(
            store.quarantine("operation-conflict", "S-1-5-21-200"),
            Err(QuarantineError::OwnerMismatch)
        );
        store.quarantine("operation-conflict", &sid).unwrap();
        fs::write(&source, b"replacement").unwrap();
        assert_eq!(
            store.restore("operation-conflict", &sid),
            Err(QuarantineError::DestinationConflict)
        );
        assert_eq!(fs::read(&source).unwrap(), b"replacement");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tampered_quarantine_payload_is_not_restored() {
        let root = temp_dir("tamper");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "tamper.txt", b"original");
        let sid = test_sid();
        let store = QuarantineStore::new(root.join("metadata"), 4096, 60_000).unwrap();

        store
            .prepare(&source, "operation-tamper", "approval-1", &sid)
            .unwrap();
        store.quarantine("operation-tamper", &sid).unwrap();
        let payload = store.payload_path_for_test("operation-tamper");
        fs::write(payload, b"tampered").unwrap();

        assert_eq!(
            store.restore("operation-tamper", &sid),
            Err(QuarantineError::PayloadChanged)
        );
        assert!(!source.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn expired_quarantine_is_removed_without_touching_an_existing_destination() {
        let root = temp_dir("expiry");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "expired.txt", b"expired");
        let sid = test_sid();
        let store = QuarantineStore::new(root.join("metadata"), 4096, 60_000).unwrap();

        let prepared = store
            .prepare(&source, "operation-expired", "approval-1", &sid)
            .unwrap();
        store.quarantine("operation-expired", &sid).unwrap();
        fs::write(&source, b"new user file").unwrap();

        assert_eq!(store.expire(prepared.expires_at_unix_ms + 1).unwrap(), 1);
        assert_eq!(fs::read(&source).unwrap(), b"new user file");
        assert_eq!(
            store.get("operation-expired", &sid),
            Err(QuarantineError::NotFound)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
