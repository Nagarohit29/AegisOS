use aegis_core::{
    AuditEvent, AuditPhase, AuditSink, Capability, FilesystemMutationAction, PolicyDecision,
    now_unix_ms,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAX_TRANSACTION_RECORD_BYTES: usize = 32 * 1024;
const MAX_TRANSACTION_ID_BYTES: usize = 128;
const MAX_APPROVAL_ID_BYTES: usize = 128;
const MAX_AGENT_ID_BYTES: usize = 128;
const MAX_SID_BYTES: usize = 184;
const MAX_DIGEST_BYTES: usize = 256;
const MAX_ERROR_CODE_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationTransactionState {
    Authorized,
    IntentPending,
    IntentCommitted,
    Prepared,
    Committing,
    Committed,
    RecoveryNeeded,
    Recovered,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationIntent {
    pub transaction_id: String,
    pub approval_id: String,
    pub agent_id: String,
    pub user_sid: String,
    pub plan_hash: String,
    pub action: FilesystemMutationAction,
    pub source_identity_digest: Option<String>,
    pub destination_identity_digest: Option<String>,
    pub created_at_unix_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationTransactionRecord {
    pub transaction_id: String,
    pub approval_id: String,
    pub agent_id: String,
    pub user_sid: String,
    pub plan_hash: String,
    pub action: FilesystemMutationAction,
    pub source_identity_digest: Option<String>,
    pub destination_identity_digest: Option<String>,
    pub state: MutationTransactionState,
    pub created_at_unix_ms: u128,
    pub updated_at_unix_ms: u128,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionHandle {
    transaction_id: String,
    path: PathBuf,
}

impl TransactionHandle {
    pub fn transaction_id(&self) -> &str {
        &self.transaction_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryResult {
    pub transaction_id: String,
    pub state: MutationTransactionState,
    pub code: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionError {
    InvalidInput,
    NotFound,
    InvalidRecord,
    InvalidTransition,
    ReplayBlocked,
    Storage,
}

pub struct MutationTransactionStore {
    directory: PathBuf,
}

impl MutationTransactionStore {
    pub fn new(directory: impl Into<PathBuf>) -> io::Result<Self> {
        let directory = directory.into();
        fs::create_dir_all(&directory)?;
        Ok(Self { directory })
    }

    pub fn begin_authorized(&self, intent: MutationIntent) -> io::Result<TransactionHandle> {
        self.create_record(intent, MutationTransactionState::Authorized)
    }

    pub fn begin_intent(&self, intent: MutationIntent) -> io::Result<TransactionHandle> {
        self.create_record(intent, MutationTransactionState::IntentPending)
    }

    pub fn state(
        &self,
        handle: &TransactionHandle,
    ) -> Result<MutationTransactionState, TransactionError> {
        Ok(self.load_record(handle)?.state)
    }

    pub fn record(
        &self,
        handle: &TransactionHandle,
    ) -> Result<MutationTransactionRecord, TransactionError> {
        self.load_record(handle)
    }

    pub fn transition(
        &self,
        handle: &TransactionHandle,
        next: MutationTransactionState,
        error_code: Option<&str>,
    ) -> Result<(), TransactionError> {
        let mut record = self.load_record(handle)?;
        if !valid_transition(record.state, next) {
            return Err(TransactionError::InvalidTransition);
        }
        if let Some(error_code) = error_code {
            if !valid_text(error_code, MAX_ERROR_CODE_BYTES) {
                return Err(TransactionError::InvalidInput);
            }
        }
        record.state = next;
        record.updated_at_unix_ms = now_unix_ms();
        record.error_code = error_code.map(str::to_owned);
        self.persist_record(&record)
            .map_err(|_| TransactionError::Storage)
    }

    pub fn commit_intent<A: AuditSink>(
        &self,
        handle: &TransactionHandle,
        audit: &A,
    ) -> io::Result<()> {
        let record = self.load_record(handle).map_err(transaction_error_to_io)?;
        if record.state != MutationTransactionState::IntentPending {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transaction is not intent-pending",
            ));
        }
        let event = AuditEvent {
            timestamp_unix_ms: now_unix_ms(),
            request_id: record.transaction_id.clone(),
            agent_id: record.agent_id.clone(),
            capability: Capability::FileMutation,
            phase: AuditPhase::Execution,
            decision: PolicyDecision::Allow,
            outcome: Some("mutation_intent".into()),
        };
        if let Err(error) = audit.append(&event) {
            let _ = self.transition(
                handle,
                MutationTransactionState::Failed,
                Some("mutation_audit_unavailable"),
            );
            return Err(error);
        }
        self.transition(handle, MutationTransactionState::IntentCommitted, None)
            .map_err(transaction_error_to_io)
    }

    pub fn commit_completion<A: AuditSink>(
        &self,
        handle: &TransactionHandle,
        audit: &A,
    ) -> io::Result<()> {
        let record = self.load_record(handle).map_err(transaction_error_to_io)?;
        if record.state != MutationTransactionState::Committing {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transaction is not committing",
            ));
        }
        let event = AuditEvent {
            timestamp_unix_ms: now_unix_ms(),
            request_id: record.transaction_id.clone(),
            agent_id: record.agent_id.clone(),
            capability: Capability::FileMutation,
            phase: AuditPhase::Execution,
            decision: PolicyDecision::Allow,
            outcome: Some("mutation_completed".into()),
        };
        if let Err(error) = audit.append(&event) {
            let _ = self.transition(
                handle,
                MutationTransactionState::RecoveryNeeded,
                Some("mutation_completion_audit_unavailable"),
            );
            return Err(error);
        }
        self.transition(handle, MutationTransactionState::Committed, None)
            .map_err(transaction_error_to_io)
    }

    pub fn recover_on_startup(&self) -> io::Result<Vec<RecoveryResult>> {
        let mut results = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
                continue;
            }
            let handle = self
                .handle_for_path(&path)
                .map_err(transaction_error_to_io)?;
            let record = self.load_record(&handle).map_err(transaction_error_to_io)?;
            if matches!(
                record.state,
                MutationTransactionState::IntentPending
                    | MutationTransactionState::IntentCommitted
                    | MutationTransactionState::Prepared
                    | MutationTransactionState::Committing
            ) {
                self.transition(
                    &handle,
                    MutationTransactionState::RecoveryNeeded,
                    Some("mutation_recovery_required"),
                )
                .map_err(transaction_error_to_io)?;
                results.push(RecoveryResult {
                    transaction_id: record.transaction_id,
                    state: MutationTransactionState::RecoveryNeeded,
                    code: "mutation_recovery_needed",
                });
            }
        }
        results.sort_unstable_by(|left, right| left.transaction_id.cmp(&right.transaction_id));
        Ok(results)
    }

    pub fn replay_allowed(&self, handle: &TransactionHandle) -> Result<bool, TransactionError> {
        Ok(matches!(
            self.state(handle)?,
            MutationTransactionState::IntentCommitted
                | MutationTransactionState::Prepared
                | MutationTransactionState::Committing
        ))
    }

    fn create_record(
        &self,
        intent: MutationIntent,
        state: MutationTransactionState,
    ) -> io::Result<TransactionHandle> {
        validate_intent(&intent)?;
        let path = self
            .directory
            .join(format!("{}.json", intent.transaction_id));
        if path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "transaction record already exists",
            ));
        }
        let record = MutationTransactionRecord {
            transaction_id: intent.transaction_id.clone(),
            approval_id: intent.approval_id,
            agent_id: intent.agent_id,
            user_sid: intent.user_sid,
            plan_hash: intent.plan_hash,
            action: intent.action,
            source_identity_digest: intent.source_identity_digest,
            destination_identity_digest: intent.destination_identity_digest,
            state,
            created_at_unix_ms: intent.created_at_unix_ms,
            updated_at_unix_ms: intent.created_at_unix_ms,
            error_code: None,
        };
        self.persist_record(&record)?;
        Ok(TransactionHandle {
            transaction_id: record.transaction_id,
            path,
        })
    }

    fn handle_for_path(&self, path: &Path) -> Result<TransactionHandle, TransactionError> {
        let transaction_id = path
            .file_stem()
            .and_then(std::ffi::OsStr::to_str)
            .ok_or(TransactionError::InvalidRecord)?
            .to_owned();
        if !valid_text(&transaction_id, MAX_TRANSACTION_ID_BYTES) {
            return Err(TransactionError::InvalidRecord);
        }
        Ok(TransactionHandle {
            transaction_id,
            path: path.to_owned(),
        })
    }

    fn load_record(
        &self,
        handle: &TransactionHandle,
    ) -> Result<MutationTransactionRecord, TransactionError> {
        let mut bytes = Vec::with_capacity(MAX_TRANSACTION_RECORD_BYTES);
        File::open(&handle.path)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    TransactionError::NotFound
                } else {
                    TransactionError::Storage
                }
            })?
            .take((MAX_TRANSACTION_RECORD_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| TransactionError::Storage)?;
        if bytes.len() > MAX_TRANSACTION_RECORD_BYTES {
            return Err(TransactionError::InvalidRecord);
        }
        let record: MutationTransactionRecord =
            serde_json::from_slice(&bytes).map_err(|_| TransactionError::InvalidRecord)?;
        if record.transaction_id != handle.transaction_id {
            return Err(TransactionError::InvalidRecord);
        }
        Ok(record)
    }

    fn persist_record(&self, record: &MutationTransactionRecord) -> io::Result<()> {
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        if bytes.len() > MAX_TRANSACTION_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transaction record exceeds size limit",
            ));
        }
        let temp_path = self
            .directory
            .join(format!(".{}.tmp", record.transaction_id));
        let final_path = self
            .directory
            .join(format!("{}.json", record.transaction_id));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp_path)?;
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        atomic_replace(&temp_path, &final_path)?;
        sync_directory(&self.directory)?;
        Ok(())
    }
}

fn validate_intent(intent: &MutationIntent) -> io::Result<()> {
    if !valid_text(&intent.transaction_id, MAX_TRANSACTION_ID_BYTES)
        || !valid_text(&intent.approval_id, MAX_APPROVAL_ID_BYTES)
        || !valid_text(&intent.agent_id, MAX_AGENT_ID_BYTES)
        || !valid_text(&intent.user_sid, MAX_SID_BYTES)
        || !valid_text(&intent.plan_hash, 64)
        || intent.plan_hash.len() != 64
        || !intent.user_sid.starts_with("S-1-")
        || intent.created_at_unix_ms == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid mutation intent",
        ));
    }
    for digest in [
        intent.source_identity_digest.as_deref(),
        intent.destination_identity_digest.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !valid_text(digest, MAX_DIGEST_BYTES) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid mutation identity digest",
            ));
        }
    }
    Ok(())
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn valid_transition(current: MutationTransactionState, next: MutationTransactionState) -> bool {
    use MutationTransactionState::*;
    matches!(
        (current, next),
        (Authorized, IntentPending)
            | (Authorized, Failed)
            | (IntentPending, IntentCommitted)
            | (IntentPending, Failed)
            | (IntentPending, RecoveryNeeded)
            | (IntentCommitted, Prepared)
            | (IntentCommitted, RecoveryNeeded)
            | (Prepared, Committing)
            | (Prepared, RecoveryNeeded)
            | (Committing, Committed)
            | (Committing, RecoveryNeeded)
            | (RecoveryNeeded, Recovered)
            | (RecoveryNeeded, Failed)
    )
}

fn transaction_error_to_io(error: TransactionError) -> io::Error {
    let kind = match error {
        TransactionError::NotFound => io::ErrorKind::NotFound,
        TransactionError::InvalidInput | TransactionError::InvalidTransition => {
            io::ErrorKind::InvalidInput
        }
        TransactionError::ReplayBlocked => io::ErrorKind::PermissionDenied,
        TransactionError::InvalidRecord => io::ErrorKind::InvalidData,
        TransactionError::Storage => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("transaction error: {error:?}"))
}

fn atomic_replace(temp_path: &Path, final_path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let source: Vec<u16> = temp_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let destination: Vec<u16> = final_path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        if unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(temp_path, final_path)
    }
}

fn sync_directory(directory: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(directory)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::{AuditEvent, AuditSink, FilesystemMutationAction};
    use std::fs;
    use std::io;
    use std::path::PathBuf;

    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-mutation-transaction-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn intent() -> MutationIntent {
        MutationIntent {
            transaction_id: "f".repeat(32),
            approval_id: "a".repeat(32),
            agent_id: "agent-1".into(),
            user_sid: "S-1-5-21-100".into(),
            plan_hash: "b".repeat(64),
            action: FilesystemMutationAction::Move,
            source_identity_digest: Some("source-digest".into()),
            destination_identity_digest: Some("destination-digest".into()),
            created_at_unix_ms: 1_000,
        }
    }

    #[derive(Clone, Default)]
    struct RecordingAudit {
        events: std::sync::Arc<std::sync::Mutex<Vec<AuditEvent>>>,
        fail: bool,
    }

    impl AuditSink for RecordingAudit {
        fn append(&self, event: &AuditEvent) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "audit unavailable",
                ));
            }
            self.events.lock().unwrap().push(event.clone());
            Ok(())
        }
    }

    #[test]
    fn transaction_state_machine_rejects_invalid_transitions_and_replay() {
        let directory = temp_dir("states");
        let store = MutationTransactionStore::new(&directory).unwrap();
        let handle = store.begin_authorized(intent()).unwrap();
        assert_eq!(
            store.state(&handle).unwrap(),
            MutationTransactionState::Authorized
        );
        store
            .transition(&handle, MutationTransactionState::IntentPending, None)
            .unwrap();
        store
            .transition(&handle, MutationTransactionState::IntentCommitted, None)
            .unwrap();
        store
            .transition(&handle, MutationTransactionState::Prepared, None)
            .unwrap();
        store
            .transition(&handle, MutationTransactionState::Committing, None)
            .unwrap();
        store
            .transition(&handle, MutationTransactionState::Committed, None)
            .unwrap();
        assert_eq!(
            store.transition(&handle, MutationTransactionState::Prepared, None),
            Err(TransactionError::InvalidTransition)
        );
        assert!(!store.replay_allowed(&handle).unwrap());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn audit_intent_failure_marks_transaction_failed_before_any_user_write() {
        let directory = temp_dir("audit-failure");
        let store = MutationTransactionStore::new(&directory).unwrap();
        let handle = store.begin_intent(intent()).unwrap();
        let audit = RecordingAudit {
            fail: true,
            ..RecordingAudit::default()
        };
        assert_eq!(
            store.commit_intent(&handle, &audit).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            store.state(&handle).unwrap(),
            MutationTransactionState::Failed
        );
        assert!(!directory.join("user-file.txt").exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn restart_marks_each_inflight_phase_recovery_needed_without_replaying() {
        let directory = temp_dir("recovery");
        let store = MutationTransactionStore::new(&directory).unwrap();
        let handle = store.begin_intent(intent()).unwrap();
        let audit = RecordingAudit::default();
        store.commit_intent(&handle, &audit).unwrap();
        store
            .transition(&handle, MutationTransactionState::Prepared, None)
            .unwrap();
        drop(store);

        let restarted = MutationTransactionStore::new(&directory).unwrap();
        let results = restarted.recover_on_startup().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, MutationTransactionState::RecoveryNeeded);
        assert_eq!(
            restarted.state(&handle).unwrap(),
            MutationTransactionState::RecoveryNeeded
        );
        assert!(!restarted.replay_allowed(&handle).unwrap());
        assert!(!directory.join("user-file.txt").exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn completion_audit_failure_leaves_recovery_needed() {
        let directory = temp_dir("completion-failure");
        let store = MutationTransactionStore::new(&directory).unwrap();
        let handle = store.begin_intent(intent()).unwrap();
        let audit = RecordingAudit::default();
        store.commit_intent(&handle, &audit).unwrap();
        store
            .transition(&handle, MutationTransactionState::Prepared, None)
            .unwrap();
        store
            .transition(&handle, MutationTransactionState::Committing, None)
            .unwrap();

        let failing = RecordingAudit {
            fail: true,
            ..RecordingAudit::default()
        };
        assert!(store.commit_completion(&handle, &failing).is_err());
        assert_eq!(
            store.state(&handle).unwrap(),
            MutationTransactionState::RecoveryNeeded
        );
        assert!(!store.replay_allowed(&handle).unwrap());
        fs::remove_dir_all(directory).unwrap();
    }
}
