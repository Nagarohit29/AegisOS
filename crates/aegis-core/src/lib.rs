//! AegisOS policy primitives. No shell execution or privileged OS calls.

use fs2::FileExt as Fs2FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub type AgentId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    SystemInfoRead,
    ProcessListRead,
    FileMetadataRead,
    FilePreviewRead,
    FileMutation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalClass {
    Low,
    Moderate,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemPreviewAction {
    Create,
    Replace,
    Move,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemMutationAction {
    Create,
    Replace,
    Move,
    Delete,
}

impl FilesystemMutationAction {
    /// A mutation has the same path requirements as its preview.
    pub const fn preview_action(self) -> FilesystemPreviewAction {
        match self {
            Self::Create => FilesystemPreviewAction::Create,
            Self::Replace => FilesystemPreviewAction::Replace,
            Self::Move => FilesystemPreviewAction::Move,
            Self::Delete => FilesystemPreviewAction::Delete,
        }
    }
}

impl FilesystemPreviewAction {
    pub const fn requires_source(self) -> bool {
        !matches!(self, Self::Create)
    }

    pub const fn requires_destination(self) -> bool {
        !matches!(self, Self::Delete)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationPathIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
    pub byte_length: u64,
    pub is_directory: bool,
    pub is_reparse: bool,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacementBinding {
    /// Approved digest of the original bytes and access descriptor.
    pub destination_version: [u8; 32],
    pub staged_file_index: u64,
    pub staged_sha256: [u8; 32],
    pub staged_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationPlan {
    pub action: FilesystemMutationAction,
    pub approved_root: PathBuf,
    pub source_path: Option<PathBuf>,
    pub destination_path: Option<PathBuf>,
    pub expected_source: Option<MutationPathIdentity>,
    pub expected_destination: Option<MutationPathIdentity>,
    pub staged_artifact_path: Option<PathBuf>,
    pub quarantine_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<ReplacementBinding>,
}

pub trait MutationPlatform {
    type Error;

    fn create(&self, plan: &MutationPlan) -> Result<(), Self::Error>;
    fn replace(&self, plan: &MutationPlan) -> Result<(), Self::Error>;
    fn move_same_volume(&self, plan: &MutationPlan) -> Result<(), Self::Error>;
    fn quarantine_delete(&self, plan: &MutationPlan) -> Result<(), Self::Error>;
}

impl Capability {
    /// Stable wire identifier for this capability.
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::SystemInfoRead => "system_info_read",
            Self::ProcessListRead => "process_list_read",
            Self::FileMetadataRead => "file_metadata_read",
            Self::FilePreviewRead => "file_preview_read",
            Self::FileMutation => "file_mutation",
        }
    }

    /// Parse only capability identifiers known by this version of the contract.
    pub fn from_stable_id(id: &str) -> Option<Self> {
        match id {
            "system_info_read" => Some(Self::SystemInfoRead),
            "process_list_read" => Some(Self::ProcessListRead),
            "file_metadata_read" => Some(Self::FileMetadataRead),
            "file_preview_read" => Some(Self::FilePreviewRead),
            "file_mutation" => Some(Self::FileMutation),
            _ => None,
        }
    }

    pub const fn risk_level(self) -> RiskLevel {
        match self {
            Self::SystemInfoRead
            | Self::ProcessListRead
            | Self::FileMetadataRead
            | Self::FilePreviewRead => RiskLevel::ReadOnly,
            Self::FileMutation => RiskLevel::Destructive,
        }
    }

    pub const fn approval_class(self) -> ApprovalClass {
        match self {
            Self::SystemInfoRead
            | Self::ProcessListRead
            | Self::FileMetadataRead
            | Self::FilePreviewRead => ApprovalClass::Low,
            Self::FileMutation => ApprovalClass::High,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    ReadOnly,
    Reversible,
    Sensitive,
    Destructive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPolicy {
    pub enabled: bool,
    pub capabilities: BTreeSet<Capability>,
    pub filesystem_roots: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRequest {
    pub request_id: String,
    pub agent_id: AgentId,
    pub capability: Capability,
    pub target: Option<PathBuf>,
    pub destination: Option<PathBuf>,
    pub preview_action: Option<FilesystemPreviewAction>,
    pub mutation_action: Option<FilesystemMutationAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", content = "reason", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    Deny(String),
}

impl PolicyDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }
}

#[derive(Debug, Default)]
pub struct PolicyEngine {
    agents: BTreeMap<AgentId, AgentPolicy>,
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Trusted local configuration only; never expose this method to agents.
    pub fn register_agent(&mut self, id: AgentId, policy: AgentPolicy) -> Result<(), &'static str> {
        if id.trim().is_empty() {
            return Err("agent id must not be empty");
        }
        if self.agents.contains_key(&id) {
            return Err("agent already registered");
        }
        self.agents.insert(id, policy);
        Ok(())
    }

    pub fn revoke_agent(&mut self, id: &str) -> bool {
        self.agents.remove(id).is_some()
    }

    /// A registered, enabled agent may be considered for a separate grant.
    /// This check alone never authorizes a capability.
    pub fn agent_is_enabled(&self, agent_id: &str) -> bool {
        self.agents
            .get(agent_id)
            .is_some_and(|policy| policy.enabled)
    }

    pub fn filesystem_roots_for(&self, agent_id: &str) -> Option<Vec<PathBuf>> {
        self.agents
            .get(agent_id)
            .map(|agent| agent.filesystem_roots.clone())
    }

    pub fn evaluate(&self, request: &OperationRequest) -> PolicyDecision {
        if request.request_id.trim().is_empty() {
            return PolicyDecision::Deny("request_id_required".into());
        }
        let Some(agent) = self.agents.get(&request.agent_id) else {
            return PolicyDecision::Deny("agent_not_registered".into());
        };
        if !agent.enabled {
            return PolicyDecision::Deny("agent_disabled".into());
        }
        if !agent.capabilities.contains(&request.capability) {
            return PolicyDecision::Deny("capability_not_granted".into());
        }
        match request.capability {
            Capability::SystemInfoRead | Capability::ProcessListRead => {
                if request.target.is_some() {
                    return PolicyDecision::Deny("unexpected_target".into());
                }
            }
            Capability::FileMetadataRead => {
                let Some(target) = request.target.as_deref() else {
                    return PolicyDecision::Deny("target_required".into());
                };
                if request.destination.is_some() || request.preview_action.is_some() {
                    return PolicyDecision::Deny("unexpected_target".into());
                }
                if agent.filesystem_roots.is_empty() {
                    return PolicyDecision::Deny("no_filesystem_roots_granted".into());
                }
                if !path_is_within_roots(target, &agent.filesystem_roots) {
                    return PolicyDecision::Deny("target_outside_approved_roots".into());
                }
            }
            Capability::FilePreviewRead => {
                let Some(action) = request.preview_action else {
                    return PolicyDecision::Deny("preview_action_required".into());
                };
                if agent.filesystem_roots.is_empty() {
                    return PolicyDecision::Deny("no_filesystem_roots_granted".into());
                }
                return evaluate_paths(request, &agent.filesystem_roots, action, "preview");
            }
            Capability::FileMutation => {
                let Some(action) = request.mutation_action else {
                    return PolicyDecision::Deny("mutation_action_required".into());
                };
                if request.preview_action.is_some() || agent.filesystem_roots.is_empty() {
                    return PolicyDecision::Deny("unexpected_target".into());
                }
                return evaluate_paths(
                    request,
                    &agent.filesystem_roots,
                    action.preview_action(),
                    "mutation",
                );
            }
        }
        PolicyDecision::Allow
    }
}

fn evaluate_paths(
    request: &OperationRequest,
    roots: &[PathBuf],
    action: FilesystemPreviewAction,
    operation: &str,
) -> PolicyDecision {
    let source = request.target.as_deref();
    let destination = request.destination.as_deref();
    if action.requires_source() != source.is_some() {
        let reason = if source.is_some() {
            "unexpected"
        } else {
            "required"
        };
        return PolicyDecision::Deny(format!("{operation}_source_{reason}"));
    }
    if action.requires_destination() != destination.is_some() {
        let reason = if destination.is_some() {
            "unexpected"
        } else {
            "required"
        };
        return PolicyDecision::Deny(format!("{operation}_destination_{reason}"));
    }
    if [source, destination]
        .into_iter()
        .flatten()
        .all(|path| path_is_within_roots_or_parent(path, roots))
    {
        PolicyDecision::Allow
    } else {
        PolicyDecision::Deny("target_outside_approved_roots".into())
    }
}

/// Canonicalize the existing target and roots before component comparison.
/// This is a preflight check, not race-free authorization: an adapter must
/// revalidate at the point of OS access and defend against TOCTOU/reparse races.
pub fn path_is_within_roots(target: &Path, roots: &[PathBuf]) -> bool {
    let Ok(canonical_target) = fs::canonicalize(target) else {
        return false;
    };
    roots.iter().any(|root| {
        fs::canonicalize(root)
            .map(|canonical_root| canonical_target.starts_with(canonical_root))
            .unwrap_or(false)
    })
}

/// Preflight scope check for a path that may not exist yet. The parent must
/// resolve inside an approved root; the Windows adapter must still revalidate
/// the final path from handles before any future operation.
pub fn path_is_within_roots_or_parent(target: &Path, roots: &[PathBuf]) -> bool {
    if target.exists() {
        return path_is_within_roots(target, roots);
    }
    let Some(parent) = target.parent() else {
        return false;
    };
    path_is_within_roots(parent, roots)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditPhase {
    Authorization,
    Execution,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp_unix_ms: u128,
    pub request_id: String,
    pub agent_id: String,
    pub capability: Capability,
    pub phase: AuditPhase,
    pub decision: PolicyDecision,
    /// Stable, non-sensitive outcome code; never include raw secrets or payloads.
    pub outcome: Option<String>,
}

/// Maximum serialized audit event size accepted by the journal.
pub const MAX_AUDIT_RECORD_BYTES: usize = 64 * 1024;
const AUDIT_INTEGRITY_VERSION: u8 = 1;
const AUDIT_GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Serialize, Deserialize)]
struct ChainedAuditRecord {
    event: AuditEvent,
    integrity_version: u8,
    previous_hash: String,
    record_hash: String,
}

/// Append-only JSONL writer with an OS-level exclusive file lock and a
/// SHA-256 hash chain. The chain detects edits, deletion, or reordering of
/// committed records, but is not a keyed signature: an attacker able to rewrite
/// the entire journal can recompute it. Protect the file with OS ACLs and back
/// up its trusted head hash separately for stronger rollback protection.
pub trait AuditSink: Send + Sync {
    fn append(&self, event: &AuditEvent) -> io::Result<()>;
}

pub struct AuditJournal {
    path: PathBuf,
}

impl AuditSink for AuditJournal {
    fn append(&self, event: &AuditEvent) -> io::Result<()> {
        AuditJournal::append(self, event)
    }
}

struct JournalFileLock(File);

impl JournalFileLock {
    fn acquire(file: &File) -> io::Result<Self> {
        // A duplicated handle lets the guard own the lock lifetime while the
        // original handle remains available for mutable reads and writes.
        let lock_file = file.try_clone()?;
        Fs2FileExt::lock_exclusive(&lock_file)?;
        Ok(Self(lock_file))
    }
}

impl Drop for JournalFileLock {
    fn drop(&mut self) {
        let _ = Fs2FileExt::unlock(&self.0);
    }
}

impl AuditJournal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn append(&self, event: &AuditEvent) -> io::Result<()> {
        let event_bytes = serde_json::to_vec(event).map_err(io::Error::other)?;
        if event_bytes.len() > MAX_AUDIT_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "audit record exceeds maximum size",
            ));
        }

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&self.path)?;

        // Lock the journal file itself so all processes coordinate on the
        // same inode/file object. Keep the lock through recovery, validation,
        // append, and flush to prevent interleaved or stale-head writes.
        let _lock = JournalFileLock::acquire(&file)?;
        recover_trailing_record(&mut file)?;
        let previous_hash = verify_and_get_head(&mut file)?;
        let record_hash = hash_audit_event(&previous_hash, &event_bytes);
        let record = ChainedAuditRecord {
            event: event.clone(),
            integrity_version: AUDIT_INTEGRITY_VERSION,
            previous_hash,
            record_hash,
        };
        let record_bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        if record_bytes.len() > MAX_AUDIT_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized audit record exceeds maximum size",
            ));
        }

        file.seek(SeekFrom::End(0))?;
        file.write_all(&record_bytes)?;
        file.write_all(b"\n")?;
        file.sync_data()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn hash_audit_event(previous_hash: &str, event_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"AegisOS audit record v1\0");
    hasher.update(previous_hash.as_bytes());
    hasher.update(event_bytes);
    encode_hash(&hasher.finalize())
}

fn hash_legacy_record(record_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"AegisOS legacy audit anchor v1\0");
    hasher.update(record_bytes);
    encode_hash(&hasher.finalize())
}

fn encode_hash(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Verify every committed line and return the current chain head. Legacy
/// records are accepted only before the first versioned record and are
/// incorporated as an anchor when the first chained record is appended.
fn verify_and_get_head(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut reader = io::BufReader::new(file);
    let mut line = Vec::new();
    let mut head = AUDIT_GENESIS_HASH.to_owned();
    let mut saw_chained_record = false;

    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        if line.len() > MAX_AUDIT_RECORD_BYTES + 1 || line.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "audit journal contains an oversized or unterminated record",
            ));
        }
        line.pop();
        if line.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "audit journal contains an empty record",
            ));
        }

        let value: serde_json::Value = serde_json::from_slice(&line).map_err(io::Error::other)?;
        let has_integrity_fields = value.get("integrity_version").is_some()
            || value.get("previous_hash").is_some()
            || value.get("record_hash").is_some();

        if has_integrity_fields {
            let record: ChainedAuditRecord =
                serde_json::from_slice(&line).map_err(io::Error::other)?;
            if record.integrity_version != AUDIT_INTEGRITY_VERSION || record.previous_hash != head {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "audit journal integrity chain is invalid",
                ));
            }
            let event_bytes = serde_json::to_vec(&record.event).map_err(io::Error::other)?;
            let expected_hash = hash_audit_event(&record.previous_hash, &event_bytes);
            if record.record_hash != expected_hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "audit journal record hash mismatch",
                ));
            }
            head = record.record_hash;
            saw_chained_record = true;
        } else {
            if saw_chained_record {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "legacy audit record appears after integrity chain began",
                ));
            }
            let _: AuditEvent = serde_json::from_slice(&line).map_err(io::Error::other)?;
            head = hash_legacy_record(&line);
        }
    }

    Ok(head)
}

/// Repair only the final unterminated JSONL record. A valid JSON event missing
/// its newline is completed; an invalid/partial tail is discarded. Earlier
/// newline-terminated records are never rewritten. Oversized tails fail closed.
fn recover_trailing_record(file: &mut File) -> io::Result<()> {
    let length = file.metadata()?.len();
    if length == 0 {
        return Ok(());
    }

    file.seek(SeekFrom::Start(length - 1))?;
    let mut last = [0_u8; 1];
    file.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(());
    }

    let mut reversed_tail = Vec::new();
    let mut cursor = length;
    let mut record_start = 0_u64;

    while cursor > 0 {
        cursor -= 1;
        file.seek(SeekFrom::Start(cursor))?;
        let mut byte = [0_u8; 1];
        file.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            record_start = cursor + 1;
            break;
        }
        reversed_tail.push(byte[0]);
        if reversed_tail.len() > MAX_AUDIT_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated audit record exceeds maximum size",
            ));
        }
    }

    reversed_tail.reverse();
    if serde_json::from_slice::<AuditEvent>(&reversed_tail).is_ok()
        || serde_json::from_slice::<ChainedAuditRecord>(&reversed_tail).is_ok()
    {
        file.seek(SeekFrom::End(0))?;
        file.write_all(b"\n")?;
        file.sync_data()?;
    } else {
        // A malformed final fragment is treated as an interrupted append.
        file.set_len(record_start)?;
        file.sync_data()?;
    }
    Ok(())
}

pub fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("aegisos-{label}-{}-{n}", std::process::id()))
    }
    fn policy(caps: &[Capability], roots: Vec<PathBuf>) -> AgentPolicy {
        AgentPolicy {
            enabled: true,
            capabilities: caps.iter().copied().collect(),
            filesystem_roots: roots,
        }
    }
    fn request(capability: Capability) -> OperationRequest {
        OperationRequest {
            request_id: "req-test-1".into(),
            agent_id: "agent-test".into(),
            capability,
            target: None,
            destination: None,
            preview_action: None,
            mutation_action: None,
        }
    }

    #[test]
    fn capability_ids_are_stable_and_unknown_ids_are_rejected() {
        assert_eq!(Capability::SystemInfoRead.stable_id(), "system_info_read");
        assert_eq!(
            Capability::from_stable_id("process_list_read"),
            Some(Capability::ProcessListRead)
        );
        assert_eq!(Capability::from_stable_id("future_capability"), None);
    }

    #[test]
    fn capability_approval_classes_match_the_current_risk_boundary() {
        assert_eq!(
            Capability::SystemInfoRead.approval_class(),
            ApprovalClass::Low
        );
        assert_eq!(
            Capability::FileMutation.approval_class(),
            ApprovalClass::High
        );
    }

    #[test]
    fn empty_request_id_is_denied() {
        let mut e = PolicyEngine::new();
        e.register_agent(
            "agent-test".into(),
            policy(&[Capability::SystemInfoRead], vec![]),
        )
        .unwrap();
        let mut req = request(Capability::SystemInfoRead);
        req.request_id.clear();
        assert_eq!(
            e.evaluate(&req),
            PolicyDecision::Deny("request_id_required".into())
        );
    }

    #[test]
    fn unknown_agent_is_denied() {
        assert_eq!(
            PolicyEngine::new().evaluate(&request(Capability::SystemInfoRead)),
            PolicyDecision::Deny("agent_not_registered".into())
        );
    }
    #[test]
    fn disabled_agent_is_denied() {
        let mut e = PolicyEngine::new();
        let mut p = policy(&[Capability::SystemInfoRead], vec![]);
        p.enabled = false;
        e.register_agent("agent-test".into(), p).unwrap();
        assert_eq!(
            e.evaluate(&request(Capability::SystemInfoRead)),
            PolicyDecision::Deny("agent_disabled".into())
        );
    }
    #[test]
    fn ungranted_capability_is_denied() {
        let mut e = PolicyEngine::new();
        e.register_agent("agent-test".into(), policy(&[], vec![]))
            .unwrap();
        assert_eq!(
            e.evaluate(&request(Capability::ProcessListRead)),
            PolicyDecision::Deny("capability_not_granted".into())
        );
    }
    #[test]
    fn granted_readonly_capability_is_allowed() {
        let mut e = PolicyEngine::new();
        e.register_agent(
            "agent-test".into(),
            policy(&[Capability::SystemInfoRead], vec![]),
        )
        .unwrap();
        assert_eq!(
            e.evaluate(&request(Capability::SystemInfoRead)),
            PolicyDecision::Allow
        );
    }
    #[test]
    fn filesystem_target_must_be_inside_approved_root() {
        let base = temp_dir("scope");
        let allowed = base.join("allowed");
        let outside = base.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let inside_file = allowed.join("safe.txt");
        let outside_file = outside.join("secret.txt");
        fs::write(&inside_file, "safe").unwrap();
        fs::write(&outside_file, "outside").unwrap();
        let mut e = PolicyEngine::new();
        e.register_agent(
            "agent-test".into(),
            policy(&[Capability::FileMetadataRead], vec![allowed]),
        )
        .unwrap();
        let mut inside = request(Capability::FileMetadataRead);
        inside.target = Some(inside_file);
        assert_eq!(e.evaluate(&inside), PolicyDecision::Allow);
        let mut escaped = request(Capability::FileMetadataRead);
        escaped.target = Some(outside_file);
        assert_eq!(
            e.evaluate(&escaped),
            PolicyDecision::Deny("target_outside_approved_roots".into())
        );
        fs::remove_dir_all(base).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn symlink_cannot_escape_approved_root() {
        use std::os::unix::fs::symlink;
        let base = temp_dir("symlink");
        let allowed = base.join("allowed");
        let outside = base.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret.txt");
        fs::write(&secret, "not for this agent").unwrap();
        let link = allowed.join("escape.txt");
        symlink(&secret, &link).unwrap();
        assert!(!path_is_within_roots(&link, std::slice::from_ref(&allowed)));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn filesystem_preview_requires_all_targets_inside_approved_roots() {
        let base = temp_dir("preview-scope");
        let allowed = base.join("allowed");
        let outside = base.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let source = allowed.join("source.txt");
        let destination = outside.join("destination.txt");
        fs::write(&source, "source").unwrap();
        let mut e = PolicyEngine::new();
        e.register_agent(
            "agent-test".into(),
            policy(&[Capability::FilePreviewRead], vec![allowed]),
        )
        .unwrap();
        let request = OperationRequest {
            request_id: "req-preview".into(),
            agent_id: "agent-test".into(),
            capability: Capability::FilePreviewRead,
            target: Some(source),
            destination: Some(destination),
            preview_action: Some(FilesystemPreviewAction::Move),
            mutation_action: None,
        };
        assert_eq!(
            e.evaluate(&request),
            PolicyDecision::Deny("target_outside_approved_roots".into())
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn missing_filesystem_target_is_denied() {
        let mut e = PolicyEngine::new();
        e.register_agent(
            "agent-test".into(),
            policy(&[Capability::FileMetadataRead], vec![std::env::temp_dir()]),
        )
        .unwrap();
        assert_eq!(
            e.evaluate(&request(Capability::FileMetadataRead)),
            PolicyDecision::Deny("target_required".into())
        );
    }
    #[test]
    fn duplicate_and_empty_agent_ids_are_rejected() {
        let mut e = PolicyEngine::new();
        assert!(e.register_agent(" ".into(), policy(&[], vec![])).is_err());
        e.register_agent("agent-test".into(), policy(&[], vec![]))
            .unwrap();
        assert!(
            e.register_agent("agent-test".into(), policy(&[], vec![]))
                .is_err()
        );
    }
    #[test]
    fn revocation_removes_agent_access() {
        let mut e = PolicyEngine::new();
        e.register_agent(
            "agent-test".into(),
            policy(&[Capability::SystemInfoRead], vec![]),
        )
        .unwrap();
        assert!(e.revoke_agent("agent-test"));
        assert_eq!(
            e.evaluate(&request(Capability::SystemInfoRead)),
            PolicyDecision::Deny("agent_not_registered".into())
        );
    }
    #[test]
    fn preview_and_mutation_reject_the_same_path_shapes_with_distinct_reasons() {
        use FilesystemMutationAction::{Create, Delete, Move, Replace};
        let root = temp_dir("path-shape");
        fs::create_dir_all(&root).unwrap();
        let mut engine = PolicyEngine::new();
        let caps = [Capability::FileMutation, Capability::FilePreviewRead];
        engine
            .register_agent("agent-test".into(), policy(&caps, vec![root.clone()]))
            .unwrap();
        for (action, source, destination, reason) in [
            (Create, true, true, "source_unexpected"),
            (Replace, false, false, "source_required"),
            (Move, true, false, "destination_required"),
            (Delete, true, true, "destination_unexpected"),
        ] {
            let mut req = request(Capability::FileMutation);
            req.mutation_action = Some(action);
            req.target = source.then(|| root.join("source"));
            req.destination = destination.then(|| root.join("destination"));
            assert_eq!(
                engine.evaluate(&req),
                PolicyDecision::Deny(format!("mutation_{reason}"))
            );
            req.capability = Capability::FilePreviewRead;
            req.mutation_action = None;
            req.preview_action = Some(action.preview_action());
            assert_eq!(
                engine.evaluate(&req),
                PolicyDecision::Deny(format!("preview_{reason}"))
            );
        }
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn file_mutation_is_destructive_and_policy_shape_is_valid() {
        let base = temp_dir("mutation-policy");
        fs::create_dir_all(&base).unwrap();
        let source = base.join("source.txt");
        fs::write(&source, "source").unwrap();

        assert_eq!(
            Capability::FileMutation.risk_level(),
            RiskLevel::Destructive
        );

        let mut engine = PolicyEngine::new();
        engine
            .register_agent(
                "agent-test".into(),
                policy(&[Capability::FileMutation], vec![base.clone()]),
            )
            .unwrap();
        let mut req = request(Capability::FileMutation);
        req.target = Some(source);
        req.mutation_action = Some(FilesystemMutationAction::Delete);
        assert_eq!(engine.evaluate(&req), PolicyDecision::Allow);

        fs::remove_dir_all(base).unwrap();
    }

    fn parse_audit_event_line(line: &str) -> AuditEvent {
        match serde_json::from_str::<ChainedAuditRecord>(line) {
            Ok(record) => record.event,
            Err(chain_error) => {
                serde_json::from_str::<AuditEvent>(line).unwrap_or_else(|legacy_error| {
                    panic!("chain parse: {chain_error}; legacy parse: {legacy_error}")
                })
            }
        }
    }

    fn sample_audit_event() -> AuditEvent {
        AuditEvent {
            timestamp_unix_ms: now_unix_ms(),
            request_id: "req-audit".into(),
            agent_id: "agent-test".into(),
            capability: Capability::SystemInfoRead,
            phase: AuditPhase::Authorization,
            decision: PolicyDecision::Deny("test".into()),
            outcome: None,
        }
    }

    #[test]
    fn audit_journal_recovers_partial_tail_after_restart() {
        let dir = temp_dir("audit-partial-recovery");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let journal = AuditJournal::new(&path);
        let first = sample_audit_event();
        journal.append(&first).unwrap();

        let mut interrupted = fs::OpenOptions::new().append(true).open(&path).unwrap();
        interrupted.write_all(b"{\"timestamp_unix_ms\":").unwrap();
        interrupted.sync_all().unwrap();
        drop(interrupted);

        // A newly constructed journal simulates process restart.
        let restarted = AuditJournal::new(&path);
        let second = sample_audit_event();
        restarted.append(&second).unwrap();

        let contents = fs::read_to_string(&path).unwrap();
        let records = contents
            .lines()
            .map(parse_audit_event_line)
            .collect::<Vec<_>>();
        assert_eq!(records, vec![first, second]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audit_journal_completes_valid_record_missing_newline() {
        let dir = temp_dir("audit-newline-recovery");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let first = sample_audit_event();
        fs::write(&path, serde_json::to_vec(&first).unwrap()).unwrap();

        AuditJournal::new(&path)
            .append(&sample_audit_event())
            .unwrap();

        let contents = fs::read_to_string(&path).unwrap();
        let records = contents
            .lines()
            .map(parse_audit_event_line)
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0], first);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audit_journal_rejects_oversized_unterminated_tail_without_truncating() {
        let dir = temp_dir("audit-oversized-tail");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let mut bytes = serde_json::to_vec(&sample_audit_event()).unwrap();
        bytes.push(b'\n');
        bytes.extend(std::iter::repeat_n(b'x', MAX_AUDIT_RECORD_BYTES + 1));
        fs::write(&path, &bytes).unwrap();

        let result = AuditJournal::new(&path).append(&sample_audit_event());

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audit_journal_detects_committed_record_tampering() {
        let dir = temp_dir("audit-tamper");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let journal = AuditJournal::new(&path);
        journal.append(&sample_audit_event()).unwrap();
        journal.append(&sample_audit_event()).unwrap();

        let contents = fs::read_to_string(&path).unwrap();
        let tampered = contents.replacen("agent-test", "agent-evil", 1);
        assert_ne!(contents, tampered);
        fs::write(&path, tampered).unwrap();

        let error = journal.append(&sample_audit_event()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        fs::remove_dir_all(dir).unwrap();
    }

    // Invoked by the parent test as a separate OS process. The environment
    // variables are intentionally absent during the ordinary test run.
    #[test]
    fn audit_journal_child_writer_process() {
        let Ok(path) = std::env::var("AEGIS_AUDIT_CHILD_PATH") else {
            return;
        };
        let count = std::env::var("AEGIS_AUDIT_CHILD_COUNT")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        let journal = AuditJournal::new(path);
        for index in 0..count {
            let mut event = sample_audit_event();
            event.request_id = format!("child-{}-{index}", std::process::id());
            journal.append(&event).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    #[test]
    fn audit_journal_serializes_independent_process_writers() {
        use std::process::{Command, Stdio};

        let dir = temp_dir("audit-process-lock");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let executable = std::env::current_exe().unwrap();
        let mut children = Vec::new();

        for _ in 0..4 {
            let child = Command::new(&executable)
                .arg("--exact")
                .arg("tests::audit_journal_child_writer_process")
                .arg("--nocapture")
                .env("AEGIS_AUDIT_CHILD_PATH", &path)
                .env("AEGIS_AUDIT_CHILD_COUNT", "20")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            children.push(child);
        }

        for child in children {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "child writer failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let mut file = OpenOptions::new().read(true).open(&path).unwrap();
        let head = verify_and_get_head(&mut file).unwrap();
        assert_ne!(head, AUDIT_GENESIS_HASH);
        let contents = fs::read_to_string(&path).unwrap();
        let records = contents.lines().collect::<Vec<_>>();
        assert_eq!(records.len(), 80);
        for line in records {
            let _: ChainedAuditRecord = serde_json::from_str(line).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[ignore = "manual scaling benchmark; run with --release --ignored --nocapture"]
    fn audit_journal_long_history_append_scaling_benchmark() {
        use std::time::Instant;

        for count in [1_000_usize, 5_000, 10_000] {
            let dir = temp_dir(&format!("audit-bench-{count}"));
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join("audit.jsonl");
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)
                .unwrap();
            let mut head = AUDIT_GENESIS_HASH.to_owned();
            let event = sample_audit_event();
            let event_bytes = serde_json::to_vec(&event).unwrap();

            for index in 0..count {
                let record_hash = hash_audit_event(&head, &event_bytes);
                let record = ChainedAuditRecord {
                    event: event.clone(),
                    integrity_version: AUDIT_INTEGRITY_VERSION,
                    previous_hash: head,
                    record_hash: record_hash.clone(),
                };
                serde_json::to_writer(&mut file, &record).unwrap();
                file.write_all(b"\n").unwrap();
                head = record_hash;
                if index % 1_000 == 0 {
                    file.flush().unwrap();
                }
            }
            file.sync_all().unwrap();
            drop(file);

            let started = Instant::now();
            AuditJournal::new(&path)
                .append(&sample_audit_event())
                .unwrap();
            let elapsed = started.elapsed();
            println!(
                "records_before_append={count} append_ms={:.3} journal_bytes={}",
                elapsed.as_secs_f64() * 1_000.0,
                fs::metadata(&path).unwrap().len()
            );
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn audit_journal_appends_json_lines() {
        let dir = temp_dir("audit");
        let path = dir.join("audit.jsonl");
        let journal = AuditJournal::new(&path);
        let event = AuditEvent {
            timestamp_unix_ms: now_unix_ms(),
            request_id: "req-audit".into(),
            agent_id: "agent-test".into(),
            capability: Capability::SystemInfoRead,
            phase: AuditPhase::Authorization,
            decision: PolicyDecision::Deny("test".into()),
            outcome: None,
        };
        journal.append(&event).unwrap();
        journal.append(&event).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 2);
        let parsed = parse_audit_event_line(contents.lines().next().unwrap());
        assert_eq!(parsed, event);
        fs::remove_dir_all(dir).unwrap();
    }
}
