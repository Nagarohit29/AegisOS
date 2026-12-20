use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

const MAX_APPROVAL_RECORD_BYTES: usize = 16 * 1024;
const MAX_APPROVAL_RECORDS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    ApprovedRoots,
    BroaderUserFiles,
    #[cfg(feature = "managed-approvals")]
    ManagedDocument,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    pub agent_id: String,
    pub user_sid: String,
    pub plan_hash: String,
    pub action: String,
    pub source_path: Option<String>,
    pub destination_path: Option<String>,
    pub source_identity: Option<String>,
    pub destination_identity: Option<String>,
    #[serde(default)]
    pub staged_artifact_id: Option<String>,
    #[serde(default)]
    pub staged_artifact_hash: Option<String>,
    #[serde(default)]
    pub staged_artifact_len: Option<u64>,
    pub conflict: Option<String>,
    pub approval_level: String,
    pub scope: ApprovalScope,
    pub protected_os: bool,
}

/// Reserve a staging owner before the artifact ID and digest exist. This
/// grants no access. Only issuance persists a grant and returns its secret.
pub struct PendingApproval(String);

impl PendingApproval {
    pub fn reserve() -> io::Result<Self> {
        random_hex(16).map(Self)
    }

    pub fn id(&self) -> &str {
        &self.0
    }

    pub fn issue_persisted(
        self,
        store: &mut ApprovalStore,
        binding: ApprovalBinding,
        now_unix_ms: u128,
        ttl_ms: u128,
    ) -> io::Result<IssuedApproval> {
        let issued = store
            .issue_with_id(self.0, binding, now_unix_ms, ttl_ms)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid approval binding"))?;
        let record = store.records.get(&issued.id).expect("issued record exists");
        if let Err(error) = store.persist_record(&issued.id, record) {
            store.records.remove(&issued.id);
            return Err(error);
        }
        Ok(issued)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedApproval {
    pub id: String,
    pub secret: String,
    pub expires_at_unix_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRecordView {
    pub id: String,
    pub binding: ApprovalBinding,
    pub expires_at_unix_ms: u128,
    pub consumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewReceipt {
    pub agent_id: String,
    pub plan_hash: String,
    pub action: String,
    pub source_path: Option<String>,
    pub destination_path: Option<String>,
    pub source_identity: Option<String>,
    pub destination_identity: Option<String>,
    pub eligible: bool,
    pub approval_required: String,
    pub protected_os: bool,
    pub conflict: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalError {
    InvalidBinding,
    NotFound,
    InvalidSecret,
    Expired,
    BindingMismatch,
    AlreadyConsumed,
    Persistence,
}

#[derive(Debug)]
struct StoredApproval {
    secret_hash: [u8; 32],
    binding: ApprovalBinding,
    expires_at_unix_ms: u128,
    consumed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedApproval {
    id: String,
    secret_hash_hex: String,
    binding: ApprovalBinding,
    expires_at_unix_ms: u128,
}

#[derive(Debug, Default)]
pub struct ApprovalStore {
    directory: Option<PathBuf>,
    records: HashMap<String, StoredApproval>,
}

impl ApprovalStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load approvals from the local trusted administration directory. Records
    /// are immutable after issuance; consumption and revocation are represented
    /// by marker files so a crash cannot turn a consumed approval back into an
    /// unused one.
    pub fn load(directory: impl Into<PathBuf>) -> io::Result<Self> {
        let directory = directory.into();
        fs::create_dir_all(&directory)?;
        set_private_directory_permissions(&directory)?;
        let mut records = HashMap::new();

        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
                continue;
            }
            if file_type.is_symlink() || !file_type.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "approval record is not a regular file",
                ));
            }
            let id = path
                .file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid approval id"))?;
            if !is_hex(id, 32) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid approval record name",
                ));
            }
            let mut bytes = Vec::with_capacity(MAX_APPROVAL_RECORD_BYTES);
            OpenOptions::new()
                .read(true)
                .open(&path)?
                .take((MAX_APPROVAL_RECORD_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_APPROVAL_RECORD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "approval record exceeds the maximum size",
                ));
            }
            let persisted: PersistedApproval =
                serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if persisted.id != id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "approval record id/path mismatch",
                ));
            }
            validate_binding(&persisted.binding).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid approval binding")
            })?;
            let secret_hash = decode_hex_32(&persisted.secret_hash_hex).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid approval secret hash")
            })?;
            if persisted.expires_at_unix_ms == 0 || records.len() >= MAX_APPROVAL_RECORDS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "approval record limit exceeded or expiry is invalid",
                ));
            }
            let consumed = marker_exists(&directory, id, "consumed")?;
            if marker_exists(&directory, id, "revoked")? {
                continue;
            }
            if records
                .insert(
                    id.to_owned(),
                    StoredApproval {
                        secret_hash,
                        binding: persisted.binding,
                        expires_at_unix_ms: persisted.expires_at_unix_ms,
                        consumed,
                    },
                )
                .is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate approval record",
                ));
            }
        }

        Ok(Self {
            directory: Some(directory),
            records,
        })
    }

    pub fn default_directory() -> io::Result<PathBuf> {
        let agents = crate::agent_store::AgentStore::default_directory()?;
        let base = agents.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "agent store has no parent")
        })?;
        Ok(base.join("approvals"))
    }

    pub fn load_default() -> io::Result<Self> {
        Self::load(Self::default_directory()?)
    }

    pub fn list(&self) -> Vec<ApprovalRecordView> {
        let mut records = self
            .records
            .iter()
            .map(|(id, record)| ApprovalRecordView {
                id: id.clone(),
                binding: record.binding.clone(),
                expires_at_unix_ms: record.expires_at_unix_ms,
                consumed: record.consumed,
            })
            .collect::<Vec<_>>();
        records.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        records
    }

    pub fn issue(
        &mut self,
        binding: ApprovalBinding,
        now_unix_ms: u128,
        ttl_ms: u128,
    ) -> Result<IssuedApproval, ApprovalError> {
        let id = random_hex(16).map_err(|_| ApprovalError::InvalidBinding)?;
        self.issue_with_id(id, binding, now_unix_ms, ttl_ms)
    }

    fn issue_with_id(
        &mut self,
        id: String,
        binding: ApprovalBinding,
        now_unix_ms: u128,
        ttl_ms: u128,
    ) -> Result<IssuedApproval, ApprovalError> {
        validate_binding(&binding)?;
        if ttl_ms == 0 || self.records.contains_key(&id) {
            return Err(ApprovalError::InvalidBinding);
        }
        let secret = random_hex(32).map_err(|_| ApprovalError::InvalidBinding)?;
        let secret_hash: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        let expires_at_unix_ms = now_unix_ms.saturating_add(ttl_ms);
        self.records.insert(
            id.clone(),
            StoredApproval {
                secret_hash,
                binding,
                expires_at_unix_ms,
                consumed: false,
            },
        );
        Ok(IssuedApproval {
            id,
            secret,
            expires_at_unix_ms,
        })
    }

    /// Issue and durably write a local approval. The secret is returned once
    /// and is never written to disk.
    pub fn issue_persisted(
        &mut self,
        binding: ApprovalBinding,
        now_unix_ms: u128,
        ttl_ms: u128,
    ) -> io::Result<IssuedApproval> {
        PendingApproval::reserve()?.issue_persisted(self, binding, now_unix_ms, ttl_ms)
    }

    fn verify_unused(
        &self,
        id: &str,
        secret: &str,
        expected: &ApprovalBinding,
        now_unix_ms: u128,
    ) -> Result<u128, ApprovalError> {
        let record = self.records.get(id).ok_or(ApprovalError::NotFound)?;
        let provided_hash: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        if !bool::from(record.secret_hash.ct_eq(&provided_hash)) {
            return Err(ApprovalError::InvalidSecret);
        }
        if record.consumed {
            return Err(ApprovalError::AlreadyConsumed);
        }
        if now_unix_ms >= record.expires_at_unix_ms {
            return Err(ApprovalError::Expired);
        }
        if &record.binding != expected {
            return Err(ApprovalError::BindingMismatch);
        }
        Ok(record.expires_at_unix_ms)
    }

    /// Check an exact managed approval without consuming it. The workspace
    /// receipt is the atomic one-use record. The administrative marker follows
    /// a successful commit and can be restored from an undelivered receipt.
    #[cfg(feature = "managed-approvals")]
    pub fn verify_managed(
        &self,
        id: &str,
        secret: &str,
        expected: &ApprovalBinding,
        now_ms: u128,
    ) -> Result<u128, ApprovalError> {
        if expected.scope != ApprovalScope::ManagedDocument || self.directory.is_none() {
            return Err(ApprovalError::InvalidBinding);
        }
        self.verify_unused(id, secret, expected, now_ms)
    }

    /// Called by the trusted receipt reconciler. Do not expose to a peer.
    #[cfg(feature = "managed-approvals")]
    pub fn mark_managed_committed(&mut self, id: &str, plan_hash: &str) -> io::Result<()> {
        let directory = self
            .directory
            .as_deref()
            .ok_or_else(|| io::Error::other("persistent store required"))?;
        if !is_hex(id, 32) || !is_hex(plan_hash, 64) {
            return Err(io::Error::other("invalid managed receipt"));
        }
        // A revocation after commit is terminal too. Never reactivate it.
        if marker_exists(directory, id, "revoked")? {
            return Ok(());
        }
        let record = self
            .records
            .get_mut(id)
            .ok_or_else(|| io::Error::other("missing managed approval"))?;
        if record.binding.scope != ApprovalScope::ManagedDocument
            || record.binding.plan_hash != plan_hash
        {
            return Err(io::Error::other("managed receipt mismatch"));
        }
        if !marker_exists(directory, id, "consumed")? {
            create_marker(directory, id, "consumed")?;
        }
        record.consumed = true;
        Ok(())
    }

    pub fn consume(
        &mut self,
        id: &str,
        secret: &str,
        expected: &ApprovalBinding,
        now_unix_ms: u128,
    ) -> Result<(), ApprovalError> {
        #[cfg(feature = "managed-approvals")]
        if expected.scope == ApprovalScope::ManagedDocument {
            return Err(ApprovalError::InvalidBinding);
        }
        self.verify_unused(id, secret, expected, now_unix_ms)?;
        self.records
            .get_mut(id)
            .ok_or(ApprovalError::NotFound)?
            .consumed = true;
        Ok(())
    }

    pub fn consume_persisted_checked(
        &mut self,
        id: &str,
        secret: &str,
        expected: &ApprovalBinding,
        now_unix_ms: u128,
    ) -> Result<(), ApprovalError> {
        self.consume(id, secret, expected, now_unix_ms)?;
        let Some(directory) = &self.directory else {
            return Err(ApprovalError::Persistence);
        };
        if create_marker(directory, id, "consumed").is_err() {
            if let Some(record) = self.records.get_mut(id) {
                record.consumed = false;
            }
            return Err(ApprovalError::Persistence);
        }
        Ok(())
    }

    pub fn consume_persisted(
        &mut self,
        id: &str,
        secret: &str,
        expected: &ApprovalBinding,
        now_unix_ms: u128,
    ) -> io::Result<()> {
        self.consume_persisted_checked(id, secret, expected, now_unix_ms)
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("approval rejected: {error:?}"),
                )
            })
    }

    pub fn revoke(&mut self, id: &str) -> bool {
        self.records.remove(id).is_some()
    }

    pub fn revoke_persisted(&mut self, id: &str) -> io::Result<bool> {
        if !self.records.contains_key(id) {
            return Ok(false);
        }
        let Some(directory) = &self.directory else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "approval store is not persistent",
            ));
        };
        create_marker(directory, id, "revoked")?;
        self.records.remove(id);
        Ok(true)
    }

    pub fn purge_expired(&mut self, now_unix_ms: u128) {
        self.records
            .retain(|_, record| record.expires_at_unix_ms > now_unix_ms && !record.consumed);
    }

    fn persist_record(&self, id: &str, record: &StoredApproval) -> io::Result<()> {
        let Some(directory) = &self.directory else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "approval store is not persistent",
            ));
        };
        let persisted = PersistedApproval {
            id: id.to_owned(),
            secret_hash_hex: encode_hex(&record.secret_hash),
            binding: record.binding.clone(),
            expires_at_unix_ms: record.expires_at_unix_ms,
        };
        let bytes = serde_json::to_vec(&persisted).map_err(io::Error::other)?;
        let temp_path = directory.join(format!(".{id}.tmp"));
        let final_path = directory.join(format!("{id}.json"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        let write_result = (|| {
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            set_private_file_permissions(&temp_path)?;
            fs::rename(&temp_path, &final_path)
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        write_result
    }
}

fn validate_binding(binding: &ApprovalBinding) -> Result<(), ApprovalError> {
    #[cfg(feature = "managed-approvals")]
    if binding.scope == ApprovalScope::ManagedDocument {
        let valid = valid_text(&binding.agent_id, 128)
            && binding.user_sid.starts_with("S-1-")
            && valid_text(&binding.user_sid, 128)
            && is_hex(&binding.plan_hash, 64)
            && matches!(
                binding.action.as_str(),
                "managed_import"
                    | "managed_edit"
                    | "managed_restore"
                    | "managed_file_import"
                    | "managed_export"
            )
            && binding.source_path.is_none()
            && binding.destination_path.is_none()
            && binding.source_identity.is_none()
            && binding
                .destination_identity
                .as_deref()
                .is_some_and(|id| valid_text(id, 184))
            && binding
                .staged_artifact_id
                .as_deref()
                .is_some_and(|id| valid_text(id, 184))
            && binding
                .staged_artifact_hash
                .as_deref()
                .is_some_and(|hash| is_hex(hash, 64))
            && binding
                .staged_artifact_len
                .is_some_and(|n| n <= 1024 * 1024)
            && binding.approval_level == "user"
            && !binding.protected_os
            && binding.conflict.is_none();
        return valid.then_some(()).ok_or(ApprovalError::InvalidBinding);
    }
    if !valid_text(&binding.agent_id, 128)
        || !binding.user_sid.starts_with("S-1-")
        || !valid_text(&binding.user_sid, 128)
        || !is_hex(&binding.plan_hash, 64)
        || !matches!(
            binding.action.as_str(),
            "create" | "replace" | "move" | "delete"
        )
        || !matches!(binding.approval_level.as_str(), "user" | "protected_os")
        || binding.protected_os != (binding.approval_level == "protected_os")
        || binding.protected_os && matches!(binding.scope, ApprovalScope::BroaderUserFiles)
        || binding.conflict.is_some()
    {
        return Err(ApprovalError::InvalidBinding);
    }
    let source_required = matches!(binding.action.as_str(), "replace" | "move" | "delete");
    let destination_required = matches!(binding.action.as_str(), "create" | "replace" | "move");
    if binding.source_path.is_some() != source_required
        || binding.destination_path.is_some() != destination_required
    {
        return Err(ApprovalError::InvalidBinding);
    }
    for path in [&binding.source_path, &binding.destination_path]
        .into_iter()
        .flatten()
    {
        if !valid_text(path, 32 * 1024) {
            return Err(ApprovalError::InvalidBinding);
        }
    }
    for identity in [&binding.source_identity, &binding.destination_identity]
        .into_iter()
        .flatten()
    {
        if !valid_text(identity, 256) {
            return Err(ApprovalError::InvalidBinding);
        }
    }
    match binding.action.as_str() {
        "create" | "replace" => {
            let (Some(artifact_id), Some(artifact_hash), Some(_artifact_len)) = (
                binding.staged_artifact_id.as_deref(),
                binding.staged_artifact_hash.as_deref(),
                binding.staged_artifact_len,
            ) else {
                return Err(ApprovalError::InvalidBinding);
            };
            if !valid_text(artifact_id, 128) || !is_hex(artifact_hash, 64) {
                return Err(ApprovalError::InvalidBinding);
            }
        }
        "move" | "delete" => {
            if binding.staged_artifact_id.is_some()
                || binding.staged_artifact_hash.is_some()
                || binding.staged_artifact_len.is_some()
            {
                return Err(ApprovalError::InvalidBinding);
            }
        }
        _ => return Err(ApprovalError::InvalidBinding),
    }
    Ok(())
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn marker_exists(directory: &Path, id: &str, marker: &str) -> io::Result<bool> {
    let path = directory.join(format!(".{id}.{marker}"));
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.is_symlink() => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approval marker is not a regular file",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn create_marker(directory: &Path, id: &str, marker: &str) -> io::Result<()> {
    let path = directory.join(format!(".{id}.{marker}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(b"1\n")?;
    file.sync_all()?;
    set_private_file_permissions(&path)
}

fn random_hex(byte_count: usize) -> io::Result<String> {
    let mut bytes = vec![0_u8; byte_count];
    getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(encode_hex(&bytes))
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

pub(crate) fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    if !is_hex(value, 64) {
        return None;
    }
    let mut output = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(output)
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(unix)]
fn set_private_directory_permissions(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private_directory_permissions(_directory: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_file_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn binding(agent_id: &str, plan_suffix: &str) -> ApprovalBinding {
        ApprovalBinding {
            agent_id: agent_id.into(),
            user_sid: "S-1-5-21-100".into(),
            plan_hash: format!("{plan_suffix:0<64}"),
            action: "move".into(),
            source_path: Some("C:\\\\approved\\\\source.txt".into()),
            destination_path: Some("C:\\\\approved\\\\destination.txt".into()),
            source_identity: Some("source-volume-1-file-2".into()),
            destination_identity: Some("destination-volume-1-missing".into()),
            staged_artifact_id: None,
            staged_artifact_hash: None,
            staged_artifact_len: None,
            conflict: None,
            approval_level: "user".into(),
            scope: ApprovalScope::ApprovedRoots,
            protected_os: false,
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-approval-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn approval_is_single_use_and_bound_to_exact_plan() {
        let mut store = ApprovalStore::new();
        let expected = binding("agent-1", "a");
        let issued = store.issue(expected.clone(), 1_000, 60_000).unwrap();
        assert_eq!(
            store.consume(&issued.id, &issued.secret, &expected, 1_001),
            Ok(())
        );
        assert_eq!(
            store.consume(&issued.id, &issued.secret, &expected, 1_002),
            Err(ApprovalError::AlreadyConsumed)
        );
    }

    #[test]
    fn approval_rejects_wrong_agent_or_plan() {
        let mut store = ApprovalStore::new();
        let expected = binding("agent-1", "a");
        let issued = store.issue(expected.clone(), 1_000, 60_000).unwrap();
        let wrong = binding("agent-2", "a");
        assert_eq!(
            store.consume(&issued.id, &issued.secret, &wrong, 1_001),
            Err(ApprovalError::BindingMismatch)
        );
        let wrong_identity = ApprovalBinding {
            source_identity: Some("changed".into()),
            ..expected.clone()
        };
        assert_eq!(
            store.consume(&issued.id, &issued.secret, &wrong_identity, 1_001),
            Err(ApprovalError::BindingMismatch)
        );
    }

    #[test]
    fn approval_rejects_expiry_and_wrong_secret() {
        let mut store = ApprovalStore::new();
        let expected = binding("agent-1", "a");
        let issued = store.issue(expected.clone(), 1_000, 60_000).unwrap();
        assert_eq!(
            store.consume(&issued.id, "wrong", &expected, 1_001),
            Err(ApprovalError::InvalidSecret)
        );
        assert_eq!(
            store.consume(&issued.id, &issued.secret, &expected, 61_000),
            Err(ApprovalError::Expired)
        );
    }

    #[test]
    fn persisted_consumption_survives_reload_and_secret_is_not_written() {
        let directory = temp_dir("persisted");
        let expected = binding("agent-1", "b");
        let issued = {
            let mut store = ApprovalStore::load(&directory).unwrap();
            let issued = store
                .issue_persisted(expected.clone(), 1_000, 60_000)
                .unwrap();
            let record = fs::read_to_string(directory.join(format!("{}.json", issued.id))).unwrap();
            assert!(!record.contains(&issued.secret));
            issued
        };
        let mut reloaded = ApprovalStore::load(&directory).unwrap();
        reloaded
            .consume_persisted(&issued.id, &issued.secret, &expected, 1_001)
            .unwrap();
        let reloaded_again = ApprovalStore::load(&directory).unwrap();
        assert!(reloaded_again.list()[0].consumed);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn protected_os_approval_cannot_use_broader_user_scope() {
        let mut expected = binding("agent-1", "c");
        expected.scope = ApprovalScope::BroaderUserFiles;
        expected.protected_os = true;
        let mut store = ApprovalStore::new();
        assert_eq!(
            store.issue(expected, 1_000, 60_000),
            Err(ApprovalError::InvalidBinding)
        );
    }
}
