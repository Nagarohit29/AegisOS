use crate::agent_store::AgentStore;
use getrandom::fill;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_TTL_MS: u128 = 15 * 60 * 1_000;
const MAX_PATH_BYTES: usize = 32 * 1024;
const MAX_SID_BYTES: usize = 184;
const MAX_SESSION_BYTES: usize = 128;
const MAX_RECORD_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedArtifact {
    pub artifact_id: String,
    pub destination_volume_serial: u32,
    /// The file created by staging, not just the name later used to find it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_file_index: Option<u64>,
    pub byte_length: u64,
    pub content_hash: String,
    pub source_metadata_identity: String,
    pub owner_sid: String,
    pub session_id: String,
    pub expires_at_unix_ms: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageError {
    InvalidPath,
    InvalidSid,
    InvalidSession,
    SourceNotFound,
    SourceNotRegular,
    DestinationParentInvalid,
    CrossVolume,
    ProtectedPath,
    ArtifactTooLarge,
    QuotaExceeded,
    OwnerMismatch,
    SessionMismatch,
    ArtifactChanged,
    Expired,
    NotFound,
    Storage,
}

#[derive(Debug, Serialize, Deserialize)]
struct StageRecord {
    artifact: StagedArtifact,
    payload_path: PathBuf,
}

pub struct StageStore {
    metadata_root: PathBuf,
    max_artifact_bytes: u64,
    max_total_bytes: u64,
    ttl_ms: u128,
}

impl StageStore {
    pub fn new(
        metadata_root: impl Into<PathBuf>,
        max_artifact_bytes: u64,
        max_total_bytes: u64,
    ) -> io::Result<Self> {
        Self::with_ttl(
            metadata_root,
            max_artifact_bytes,
            max_total_bytes,
            DEFAULT_TTL_MS,
        )
    }

    pub fn with_ttl(
        metadata_root: impl Into<PathBuf>,
        max_artifact_bytes: u64,
        max_total_bytes: u64,
        ttl_ms: u128,
    ) -> io::Result<Self> {
        if max_artifact_bytes == 0 || max_total_bytes == 0 || ttl_ms == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "staging limits must be non-zero",
            ));
        }
        let metadata_root = metadata_root.into();
        fs::create_dir_all(metadata_root.join("records"))?;
        Ok(Self {
            metadata_root,
            max_artifact_bytes,
            max_total_bytes,
            ttl_ms,
        })
    }

    pub fn default_directory() -> io::Result<PathBuf> {
        let agents = AgentStore::default_directory()?;
        let base = agents.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "agent store has no parent")
        })?;
        Ok(base.join("staging"))
    }

    pub fn stage_from_path(
        &self,
        source_path: &Path,
        exact_destination_path: &Path,
        approving_sid: &str,
        session_id: &str,
    ) -> Result<StagedArtifact, StageError> {
        validate_path(source_path)?;
        validate_path(exact_destination_path)?;
        validate_sid(approving_sid)?;
        validate_session(session_id)?;

        let source_metadata =
            fs::symlink_metadata(source_path).map_err(|error| map_source_error(error.kind()))?;
        ensure_regular_file(&source_metadata)?;
        let destination_parent = exact_destination_path
            .parent()
            .ok_or(StageError::DestinationParentInvalid)?;
        let parent_metadata = fs::symlink_metadata(destination_parent)
            .map_err(|_| StageError::DestinationParentInvalid)?;
        if !parent_metadata.is_dir() || is_reparse(&parent_metadata) {
            return Err(StageError::DestinationParentInvalid);
        }

        let source_volume = volume_serial(source_path)?;
        let destination_volume = volume_serial(destination_parent)?;
        if source_volume != destination_volume {
            return Err(StageError::CrossVolume);
        }

        let now = now_unix_ms();
        self.cleanup_expired(now).map_err(|_| StageError::Storage)?;
        let active_bytes = self.active_bytes(now)?;
        let source_len = source_metadata.len();
        if source_len > self.max_artifact_bytes {
            return Err(StageError::ArtifactTooLarge);
        }
        if active_bytes.saturating_add(source_len) > self.max_total_bytes {
            return Err(StageError::QuotaExceeded);
        }

        secure_path(&self.metadata_root, approving_sid, true).map_err(|_| StageError::Storage)?;
        let staging_directory = destination_parent.join(".aegisos-staging");
        fs::create_dir_all(&staging_directory).map_err(|_| StageError::Storage)?;
        let info = fs::symlink_metadata(&staging_directory).map_err(|_| StageError::Storage)?;
        if !info.is_dir() || is_reparse(&info) {
            return Err(StageError::DestinationParentInvalid);
        }
        secure_path(&staging_directory, approving_sid, true).map_err(|_| StageError::Storage)?;

        let artifact_id = random_hex(16).map_err(|_| StageError::Storage)?;
        let payload_path = staging_directory.join(format!("{artifact_id}.payload"));
        let source_identity_before = source_identity(&source_metadata, source_volume);
        let mut payload = PendingPayload::create(&payload_path, approving_sid)?;
        let (byte_length, content_hash) =
            copy_and_hash(source_path, &mut payload.file, self.max_artifact_bytes)?;
        let source_after =
            fs::symlink_metadata(source_path).map_err(|_| StageError::SourceNotFound)?;
        if source_identity_before != source_identity(&source_after, source_volume) {
            return Err(StageError::ArtifactChanged);
        }

        let artifact = StagedArtifact {
            artifact_id: artifact_id.clone(),
            destination_volume_serial: destination_volume,
            payload_file_index: payload_index(&payload.file, destination_volume)?,
            byte_length,
            content_hash,
            source_metadata_identity: source_identity_before,
            owner_sid: approving_sid.to_owned(),
            session_id: session_id.to_owned(),
            expires_at_unix_ms: now.saturating_add(self.ttl_ms),
        };
        let record = StageRecord {
            artifact: artifact.clone(),
            payload_path,
        };
        self.persist_record(&record)
            .map_err(|_| StageError::Storage)?;
        payload.committed = true;
        Ok(artifact)
    }

    pub fn get(
        &self,
        artifact_id: &str,
        approving_sid: &str,
        session_id: &str,
    ) -> Result<StagedArtifact, StageError> {
        let record = self.load_record(artifact_id)?;
        check_owner(&record.artifact, approving_sid, session_id)?;
        if now_unix_ms() >= record.artifact.expires_at_unix_ms {
            return Err(StageError::Expired);
        }
        Ok(record.artifact)
    }

    pub fn verify_artifact(
        &self,
        artifact_id: &str,
        approving_sid: &str,
        session_id: &str,
    ) -> Result<StagedArtifact, StageError> {
        let record = self.load_record(artifact_id)?;
        check_owner(&record.artifact, approving_sid, session_id)?;
        if now_unix_ms() >= record.artifact.expires_at_unix_ms {
            return Err(StageError::Expired);
        }
        verify_payload(&record)?;
        Ok(record.artifact)
    }

    pub fn cancel(
        &self,
        artifact_id: &str,
        approving_sid: &str,
        session_id: &str,
    ) -> Result<(), StageError> {
        let record = self.load_record(artifact_id)?;
        check_owner(&record.artifact, approving_sid, session_id)?;
        discard_payload(&record)?;
        fs::remove_file(self.record_path(artifact_id)).map_err(|_| StageError::Storage)?;
        Ok(())
    }

    pub(crate) fn payload_path_for_runtime(
        &self,
        artifact_id: &str,
        approving_sid: &str,
        session_id: &str,
    ) -> Result<PathBuf, StageError> {
        let record = self.load_record(artifact_id)?;
        check_owner(&record.artifact, approving_sid, session_id)?;
        if now_unix_ms() >= record.artifact.expires_at_unix_ms {
            return Err(StageError::Expired);
        }
        verify_payload(&record)?;
        Ok(record.payload_path)
    }

    pub(crate) fn complete_for_runtime(
        &self,
        artifact_id: &str,
        approving_sid: &str,
        session_id: &str,
    ) -> Result<(), StageError> {
        let record = self.load_record(artifact_id)?;
        check_owner(&record.artifact, approving_sid, session_id)?;
        // The committed operation consumed the payload. Its old name may now
        // belong to a different file, so only retire the staging record.
        fs::remove_file(self.record_path(artifact_id)).map_err(|_| StageError::Storage)?;
        Ok(())
    }

    pub fn cleanup_expired(&self, now: u128) -> Result<usize, StageError> {
        let mut removed = 0;
        for entry in
            fs::read_dir(self.metadata_root.join("records")).map_err(|_| StageError::Storage)?
        {
            let entry = entry.map_err(|_| StageError::Storage)?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
                continue;
            }
            let artifact_id = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or(StageError::Storage)?;
            let record = self.load_record(artifact_id)?;
            if record.artifact.expires_at_unix_ms <= now {
                // The transaction may have committed just before a crash.
                // A reused name or an absent file only needs metadata retirement.
                match discard_payload(&record) {
                    Ok(()) | Err(StageError::ArtifactChanged | StageError::NotFound) => {}
                    Err(error) => return Err(error),
                }
                fs::remove_file(path).map_err(|_| StageError::Storage)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn active_bytes(&self, now: u128) -> Result<u64, StageError> {
        let mut total = 0_u64;
        for entry in
            fs::read_dir(self.metadata_root.join("records")).map_err(|_| StageError::Storage)?
        {
            let entry = entry.map_err(|_| StageError::Storage)?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
                continue;
            }
            let id = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or(StageError::Storage)?;
            let record = self.load_record(id)?;
            if record.artifact.expires_at_unix_ms > now {
                total = total.saturating_add(record.artifact.byte_length);
            }
        }
        Ok(total)
    }

    fn load_record(&self, artifact_id: &str) -> Result<StageRecord, StageError> {
        if !valid_identifier(artifact_id) {
            return Err(StageError::InvalidPath);
        }
        let path = self.record_path(artifact_id);
        let mut bytes = Vec::with_capacity(MAX_RECORD_BYTES);
        File::open(path)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    StageError::NotFound
                } else {
                    StageError::Storage
                }
            })?
            .take((MAX_RECORD_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| StageError::Storage)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(StageError::Storage);
        }
        let record: StageRecord =
            serde_json::from_slice(&bytes).map_err(|_| StageError::Storage)?;
        if record.artifact.artifact_id != artifact_id {
            return Err(StageError::Storage);
        }
        Ok(record)
    }

    fn persist_record(&self, record: &StageRecord) -> io::Result<()> {
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staging record exceeds size limit",
            ));
        }
        let path = self.record_path(&record.artifact.artifact_id);
        let temp_path = self
            .metadata_root
            .join("records")
            .join(format!(".{}.tmp", record.artifact.artifact_id));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        if let Err(error) = fs::rename(&temp_path, &path) {
            let _ = fs::remove_file(&temp_path);
            return Err(error);
        }
        Ok(())
    }

    fn record_path(&self, artifact_id: &str) -> PathBuf {
        self.metadata_root
            .join("records")
            .join(format!("{artifact_id}.json"))
    }

    #[cfg(test)]
    fn payload_path_for_test(&self, artifact_id: &str) -> PathBuf {
        self.load_record(artifact_id).unwrap().payload_path
    }
}

fn check_owner(
    artifact: &StagedArtifact,
    approving_sid: &str,
    session_id: &str,
) -> Result<(), StageError> {
    if artifact.owner_sid != approving_sid {
        return Err(StageError::OwnerMismatch);
    }
    if artifact.session_id != session_id {
        return Err(StageError::SessionMismatch);
    }
    Ok(())
}

struct PendingPayload {
    file: File,
    committed: bool,
    #[cfg(not(windows))]
    path: PathBuf,
}

impl PendingPayload {
    fn create(path: &Path, sid: &str) -> Result<Self, StageError> {
        #[cfg(windows)]
        let file = create_private_payload(path, sid).map_err(|_| StageError::Storage)?;
        #[cfg(not(windows))]
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|_| StageError::Storage)?;
        let pending = Self {
            file,
            committed: false,
            #[cfg(not(windows))]
            path: path.to_owned(),
        };
        #[cfg(not(windows))]
        secure_path(path, sid, false).map_err(|_| StageError::Storage)?;
        Ok(pending)
    }
}

impl Drop for PendingPayload {
    fn drop(&mut self) {
        if !self.committed {
            #[cfg(windows)]
            let _ = delete_open_payload(&self.file);
            #[cfg(not(windows))]
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
fn payload_index(file: &File, volume: u32) -> Result<Option<u64>, StageError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        GetFileInformationByHandle,
    };
    let mut attrs = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The file owns a live handle and attrs is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut attrs) } == 0 {
        return Err(StageError::Storage);
    }
    if attrs.dwVolumeSerialNumber != volume
        || attrs.nNumberOfLinks != 1
        || attrs.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(StageError::ArtifactChanged);
    }
    Ok(Some(
        (u64::from(attrs.nFileIndexHigh) << 32) | u64::from(attrs.nFileIndexLow),
    ))
}

#[cfg(not(windows))]
fn payload_index(_file: &File, _volume: u32) -> Result<Option<u64>, StageError> {
    Ok(None)
}

#[cfg(windows)]
fn delete_open_payload(file: &File) -> Result<(), StageError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: The descriptor and type agree. The handle is the same one
    // used to check file identity and does not permit concurrent renames.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    };
    if ok == 0 {
        return Err(StageError::Storage);
    }
    Ok(())
}

#[cfg(windows)]
fn discard_payload(record: &StageRecord) -> Result<(), StageError> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    };
    let path = &record.payload_path;
    let item = &record.artifact;
    if item.payload_file_index.is_none()
        || path.file_name()
            != Some(std::ffi::OsStr::new(&format!(
                "{}.payload",
                item.artifact_id
            )))
        || path.parent().and_then(Path::file_name) != Some(std::ffi::OsStr::new(".aegisos-staging"))
    {
        return Err(StageError::ArtifactChanged);
    }
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|err| match err.kind() {
            io::ErrorKind::NotFound => StageError::NotFound,
            _ => StageError::Storage,
        })?;
    if payload_index(&file, item.destination_volume_serial)? != item.payload_file_index {
        return Err(StageError::ArtifactChanged);
    }
    delete_open_payload(&file)
}

#[cfg(not(windows))]
fn discard_payload(record: &StageRecord) -> Result<(), StageError> {
    fs::remove_file(&record.payload_path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => StageError::NotFound,
        _ => StageError::Storage,
    })
}

fn copy_and_hash(
    source_path: &Path,
    payload: &mut File,
    max_bytes: u64,
) -> Result<(u64, String), StageError> {
    let mut source = File::open(source_path).map_err(|_| StageError::SourceNotFound)?;
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = source.read(&mut buffer).map_err(|_| StageError::Storage)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(StageError::ArtifactTooLarge);
        }
        payload
            .write_all(&buffer[..read])
            .map_err(|_| StageError::Storage)?;
        hasher.update(&buffer[..read]);
    }
    payload.sync_all().map_err(|_| StageError::Storage)?;
    Ok((
        total,
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    ))
}

fn verify_payload(record: &StageRecord) -> Result<(), StageError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        options
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options
        .open(&record.payload_path)
        .map_err(|_| StageError::Storage)?;
    let item = &record.artifact;
    if payload_index(&file, item.destination_volume_serial)? != item.payload_file_index {
        return Err(StageError::ArtifactChanged);
    }
    let (length, hash) = hash_reader(file.take(item.byte_length.saturating_add(1)))
        .map_err(|_| StageError::Storage)?;
    if length != item.byte_length || hash != item.content_hash {
        return Err(StageError::ArtifactChanged);
    }
    Ok(())
}

pub(crate) fn hash_file(path: &Path) -> io::Result<(u64, String)> {
    hash_reader(File::open(path)?)
}

fn hash_reader(mut file: impl Read) -> io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let length = io::copy(&mut file, &mut hasher)?;
    Ok((
        length,
        crate::approval_store::encode_hex(&hasher.finalize()),
    ))
}

pub(crate) fn source_identity(metadata: &fs::Metadata, volume_serial: u32) -> String {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|value| value.duration_since(UNIX_EPOCH).ok())
        .map(|value| (value.as_secs(), value.subsec_nanos()))
        .unwrap_or((0, 0));
    let material = format!(
        "{}:{}:{}:{}",
        volume_serial,
        metadata.len(),
        modified.0,
        modified.1
    );
    Sha256::digest(material.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn validate_path(path: &Path) -> Result<(), StageError> {
    if !path.is_absolute()
        || path.as_os_str().to_string_lossy().len() > MAX_PATH_BYTES
        || path.to_string_lossy().chars().any(char::is_control)
    {
        return Err(StageError::InvalidPath);
    }
    Ok(())
}

fn validate_sid(sid: &str) -> Result<(), StageError> {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return Err(StageError::InvalidSid);
    };
    if sid.len() > MAX_SID_BYTES
        || rest.is_empty()
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
    {
        return Err(StageError::InvalidSid);
    }
    Ok(())
}

fn validate_session(session: &str) -> Result<(), StageError> {
    if !valid_text(session, MAX_SESSION_BYTES) {
        return Err(StageError::InvalidSession);
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn ensure_regular_file(metadata: &fs::Metadata) -> Result<(), StageError> {
    if !metadata.is_file() || is_reparse(metadata) {
        return Err(StageError::SourceNotRegular);
    }
    Ok(())
}

pub(crate) fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

pub(crate) fn volume_serial(path: &Path) -> Result<u32, StageError> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
        let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut volume_path = vec![0_u16; 512];
        if unsafe {
            GetVolumePathNameW(
                path_wide.as_ptr(),
                volume_path.as_mut_ptr(),
                volume_path.len() as u32,
            )
        } == 0
        {
            return Err(StageError::Storage);
        }
        let mut serial = 0_u32;
        if unsafe {
            GetVolumeInformationW(
                volume_path.as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        } == 0
        {
            return Err(StageError::Storage);
        }
        Ok(serial)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(1)
    }
}

fn map_source_error(kind: io::ErrorKind) -> StageError {
    match kind {
        io::ErrorKind::NotFound => StageError::SourceNotFound,
        _ => StageError::Storage,
    }
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis())
        .unwrap_or(0)
}

fn random_hex(byte_count: usize) -> io::Result<String> {
    let mut bytes = vec![0_u8; byte_count];
    fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>())
}

#[cfg(windows)]
fn with_private_descriptor<T>(
    sid: &str,
    use_descriptor: impl FnOnce(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR) -> io::Result<T>,
) -> io::Result<T> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    let descriptor_text = format!("D:P(A;;FA;;;{sid})");
    let descriptor_wide: Vec<u16> = descriptor_text.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: The input is terminated and the descriptor slot is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor_wide.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let result = use_descriptor(descriptor);
    // SAFETY: The allocation is owned here and no longer borrowed by the callback.
    unsafe { LocalFree(descriptor) };
    result
}

#[cfg(windows)]
fn create_private_payload(path: &Path, sid: &str) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    };
    create_private_file(
        path,
        sid,
        FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE,
        0,
    )
}

#[cfg(windows)]
pub(crate) fn create_private_record(path: &Path, sid: &str) -> io::Result<File> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, FILE_SHARE_DELETE};
    // Only the generated record needs a rename while open. Keep staged
    // payloads exclusive. Normalize local paths before opting into extended
    // syntax, which otherwise treats separators and dot components literally.
    let mut path = std::path::absolute(path)?;
    if path.as_os_str().encode_wide().count() >= 260
        && matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
    {
        let mut extended = OsString::from(r"\\?\");
        extended.push(path);
        path = extended.into();
    }
    create_private_file(&path, sid, FILE_GENERIC_WRITE, FILE_SHARE_DELETE)
}

#[cfg(windows)]
fn create_private_file(path: &Path, sid: &str, access: u32, sharing: u32) -> io::Result<File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW};
    let path: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    if path[..path.len() - 1].contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "embedded NUL"));
    }
    // Apply the private descriptor at creation, before writing the first byte.
    with_private_descriptor(sid, |descriptor| {
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            ..Default::default()
        };
        // SAFETY: Both inputs are live until CreateFileW returns. A successful
        // handle is exclusively owned by File.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                access,
                sharing,
                &attrs,
                CREATE_NEW,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    })
}

pub(crate) fn secure_path(path: &Path, sid: &str, directory: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, SetFileSecurityW};
        let _ = directory;
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        with_private_descriptor(sid, |descriptor| {
            // SAFETY: A terminated path and descriptor remain live for the call.
            if unsafe { SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION, descriptor) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = sid;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if directory { 0o700 } else { 0o600 }),
        )
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, sid, directory);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-staging-{label}-{}-{nonce}",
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

    #[test]
    fn stages_regular_file_and_binds_hash_length_owner_and_destination_volume() {
        let root = temp_dir("success");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "source.txt", b"approved bytes");
        let destination = root.join("destination.txt");
        let store = StageStore::new(root.join("metadata"), 1024, 4096).unwrap();
        let sid = test_sid();

        let artifact = store
            .stage_from_path(&source, &destination, &sid, "session-1")
            .unwrap();
        let expected_hash = Sha256::digest(b"approved bytes");
        assert_eq!(artifact.byte_length, 14);
        assert_eq!(
            artifact.content_hash,
            expected_hash
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        assert_eq!(artifact.owner_sid, sid);
        assert_eq!(artifact.session_id, "session-1");
        assert!(artifact.destination_volume_serial > 0);
        assert_eq!(
            store.get(&artifact.artifact_id, &sid, "session-1"),
            Ok(artifact.clone())
        );
        assert!(
            store
                .verify_artifact(&artifact.artifact_id, &sid, "session-1")
                .is_ok()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn staging_rejects_size_quota_owner_and_session_mismatches() {
        let root = temp_dir("limits");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "source.txt", b"0123456789");
        let destination = root.join("destination.txt");
        let sid = test_sid();
        let store = StageStore::new(root.join("metadata"), 5, 20).unwrap();

        assert_eq!(
            store.stage_from_path(&source, &destination, &sid, "session-1"),
            Err(StageError::ArtifactTooLarge)
        );

        let store = StageStore::new(root.join("metadata-2"), 20, 20).unwrap();
        let artifact = store
            .stage_from_path(&source, &destination, &sid, "session-1")
            .unwrap();
        let quota_source = write_source(&root, "quota.txt", b"12345678901");
        assert_eq!(
            store.stage_from_path(
                &quota_source,
                &root.join("quota-destination.txt"),
                &sid,
                "session-1"
            ),
            Err(StageError::QuotaExceeded)
        );
        assert_eq!(
            store.get(&artifact.artifact_id, "S-1-5-21-200", "session-1"),
            Err(StageError::OwnerMismatch)
        );
        assert_eq!(
            store.get(&artifact.artifact_id, &sid, "session-2"),
            Err(StageError::SessionMismatch)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn changed_staged_payload_is_detected_and_cancel_removes_it() {
        let root = temp_dir("integrity");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "source.txt", b"original");
        let destination = root.join("destination.txt");
        let store = StageStore::new(root.join("metadata"), 1024, 4096).unwrap();
        let sid = test_sid();
        let artifact = store
            .stage_from_path(&source, &destination, &sid, "session-1")
            .unwrap();

        let payload_path = store.payload_path_for_test(&artifact.artifact_id);
        fs::write(payload_path, b"tampered").unwrap();
        assert_eq!(
            store.verify_artifact(&artifact.artifact_id, &sid, "session-1"),
            Err(StageError::ArtifactChanged)
        );
        store
            .cancel(&artifact.artifact_id, &sid, "session-1")
            .unwrap();
        assert_eq!(
            store.get(&artifact.artifact_id, &sid, "session-1"),
            Err(StageError::NotFound)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn completion_preserves_a_new_file_at_the_consumed_payload_path() {
        let root = temp_dir("completed-stage");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "source.txt", b"new data");
        let destination = root.join("destination.txt");
        let store = StageStore::new(root.join("metadata"), 1024, 4096).unwrap();
        let sid = test_sid();
        let artifact = store
            .stage_from_path(&source, &destination, &sid, "session-1")
            .unwrap();
        let id = &artifact.artifact_id;
        let payload = store.payload_path_for_test(id);
        fs::rename(&payload, &destination).unwrap();
        fs::write(&payload, b"unrelated").unwrap();
        assert_eq!(
            store.complete_for_runtime(id, &sid, "other-session"),
            Err(StageError::SessionMismatch)
        );
        store.complete_for_runtime(id, &sid, "session-1").unwrap();
        assert_eq!(store.get(id, &sid, "session-1"), Err(StageError::NotFound));
        assert_eq!(fs::read(destination).unwrap(), b"new data");
        assert_eq!(fs::read(&payload).unwrap(), b"unrelated");
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn cancellation_and_expiry_never_delete_a_reused_name_even_with_the_same_bytes() {
        let root = temp_dir("reused-stage");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "source.txt", b"same");
        let destination = root.join("destination.txt");
        let store = StageStore::new(root.join("metadata"), 1024, 4096).unwrap();
        let sid = test_sid();
        let artifact = store
            .stage_from_path(&source, &destination, &sid, "session-1")
            .unwrap();
        let id = &artifact.artifact_id;
        let payload = store.payload_path_for_test(id);
        fs::rename(&payload, &destination).unwrap();
        fs::write(&payload, b"same").unwrap();
        assert_eq!(
            store.verify_artifact(id, &sid, "session-1"),
            Err(StageError::ArtifactChanged)
        );
        assert_eq!(
            store.payload_path_for_runtime(id, &sid, "session-1"),
            Err(StageError::ArtifactChanged)
        );
        assert_eq!(
            store.cancel(id, &sid, "session-1"),
            Err(StageError::ArtifactChanged)
        );
        assert_eq!(
            store.cleanup_expired(artifact.expires_at_unix_ms).unwrap(),
            1
        );
        assert_eq!(fs::read(&payload).unwrap(), b"same");
        assert_eq!(fs::read(&destination).unwrap(), b"same");
        assert_eq!(store.get(id, &sid, "session-1"), Err(StageError::NotFound));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn expired_artifacts_are_removed_without_touching_destination() {
        let root = temp_dir("expiry");
        fs::create_dir_all(&root).unwrap();
        let source = write_source(&root, "source.txt", b"expiry");
        let destination = root.join("destination.txt");
        let store = StageStore::with_ttl(root.join("metadata"), 1024, 4096, 1).unwrap();
        let sid = test_sid();
        let artifact = store
            .stage_from_path(&source, &destination, &sid, "session-1")
            .unwrap();

        let removed = store
            .cleanup_expired(artifact.expires_at_unix_ms + 1)
            .unwrap();
        assert_eq!(removed, 1);
        assert!(!destination.exists());
        assert_eq!(
            store.get(&artifact.artifact_id, &sid, "session-1"),
            Err(StageError::NotFound)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
