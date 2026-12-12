use crate::approval_store::{ApprovalBinding, ApprovalError, ApprovalStore};
use getrandom::fill;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

const MAX_ACTIVE_SESSIONS: usize = 64;
const SESSION_ID_BYTES: usize = 16;
const MAX_APPROVAL_ID_BYTES: usize = 128;
const MAX_GATEWAY_SID_BYTES: usize = 184;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApprovalSessionId(String);

impl ApprovalSessionId {
    fn new() -> Result<Self, SessionError> {
        let mut bytes = [0_u8; SESSION_ID_BYTES];
        fill(&mut bytes).map_err(|_| SessionError::Storage)?;
        let mut value = String::with_capacity(SESSION_ID_BYTES * 2);
        for byte in bytes {
            value.push_str(&format!("{byte:02x}"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn from_string(value: &str) -> Option<Self> {
        if value.len() != SESSION_ID_BYTES * 2
            || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        Some(Self(value.to_owned()))
    }
}

impl fmt::Display for ApprovalSessionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationSessionBinding {
    pub approval_id: String,
    pub approval_binding: ApprovalBinding,
    pub gateway_sid: String,
    pub expires_at_unix_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedSession {
    pub id: ApprovalSessionId,
    pub binding: MutationSessionBinding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLookupReceipt {
    pub session_id: String,
    pub expires_at_unix_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedSession {
    pub id: ApprovalSessionId,
    pub binding: MutationSessionBinding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    InvalidApprovalId,
    InvalidSecret,
    NotFound,
    AlreadyConsumed,
    Expired,
    BindingMismatch,
    Ambiguous,
    UserSidMismatch,
    ProtectedScope,
    TooManySessions,
    Storage,
}

impl SessionError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidApprovalId => "approval_session_invalid",
            Self::InvalidSecret => "approval_secret_invalid",
            Self::NotFound => "approval_not_found",
            Self::AlreadyConsumed => "approval_session_replayed",
            Self::Expired => "approval_session_expired",
            Self::BindingMismatch => "approval_binding_mismatch",
            Self::Ambiguous => "approval_session_ambiguous",
            Self::UserSidMismatch => "approval_user_sid_mismatch",
            Self::ProtectedScope => "protected_os_mutation_disabled",
            Self::TooManySessions => "approval_session_limit",
            Self::Storage => "approval_store_unavailable",
        }
    }
}

#[derive(Debug)]
struct SessionEntry {
    binding: MutationSessionBinding,
    consumed: bool,
}

pub struct MutationSessionStore {
    approval_directory: PathBuf,
    gateway_sid: String,
    sessions: Mutex<HashMap<ApprovalSessionId, SessionEntry>>,
}

impl MutationSessionStore {
    pub fn new(
        approval_directory: impl Into<PathBuf>,
        gateway_sid: impl Into<String>,
    ) -> std::io::Result<Self> {
        let approval_directory = approval_directory.into();
        let gateway_sid = gateway_sid.into();
        if !valid_sid(&gateway_sid) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid gateway SID",
            ));
        }
        fs::create_dir_all(&approval_directory)?;
        Ok(Self {
            approval_directory,
            gateway_sid,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    pub fn gateway_sid(&self) -> &str {
        &self.gateway_sid
    }

    pub fn activate(
        &self,
        approval_id: &str,
        secret: &str,
        expected_binding: &ApprovalBinding,
        now_unix_ms: u128,
    ) -> Result<IssuedSession, SessionError> {
        if approval_id.is_empty() || approval_id.len() > MAX_APPROVAL_ID_BYTES {
            return Err(SessionError::InvalidApprovalId);
        }
        if expected_binding.user_sid != self.gateway_sid {
            return Err(SessionError::UserSidMismatch);
        }
        if expected_binding.protected_os || expected_binding.approval_level == "protected_os" {
            return Err(SessionError::ProtectedScope);
        }

        #[cfg(test)]
        tests::pause_before_activation_lock();
        // Take the approval snapshot under the same lock as pruning and insertion.
        // Otherwise a waiting caller can prune a session issued after its snapshot.
        let mut sessions = self.sessions.lock().map_err(|_| SessionError::Storage)?;
        let mut approvals =
            ApprovalStore::load(&self.approval_directory).map_err(|_| SessionError::Storage)?;
        let records = approvals.list();
        let active_approval_ids = records
            .iter()
            .map(|record| record.id.as_str())
            .collect::<std::collections::HashSet<_>>();
        sessions.retain(|_, entry| {
            entry.binding.expires_at_unix_ms > now_unix_ms
                && active_approval_ids.contains(entry.binding.approval_id.as_str())
        });
        if sessions.len() >= MAX_ACTIVE_SESSIONS {
            return Err(SessionError::TooManySessions);
        }

        let record = records
            .iter()
            .find(|record| record.id == approval_id)
            .ok_or(SessionError::NotFound)?;
        if record.binding != *expected_binding {
            return Err(SessionError::BindingMismatch);
        }
        if record.binding.protected_os
            || record.binding.approval_level == "protected_os"
            || record.binding.scope != crate::approval_store::ApprovalScope::ApprovedRoots
        {
            return Err(SessionError::ProtectedScope);
        }
        if now_unix_ms >= record.expires_at_unix_ms {
            return Err(SessionError::Expired);
        }

        approvals
            .consume_persisted_checked(approval_id, secret, expected_binding, now_unix_ms)
            .map_err(map_approval_error)?;

        let id = ApprovalSessionId::new()?;
        let binding = MutationSessionBinding {
            approval_id: approval_id.to_owned(),
            approval_binding: expected_binding.clone(),
            gateway_sid: self.gateway_sid.clone(),
            expires_at_unix_ms: record.expires_at_unix_ms,
        };
        sessions.insert(
            id.clone(),
            SessionEntry {
                binding: binding.clone(),
                consumed: false,
            },
        );
        Ok(IssuedSession { id, binding })
    }

    pub fn binding_for(
        &self,
        session_id: &ApprovalSessionId,
        now_unix_ms: u128,
    ) -> Result<MutationSessionBinding, SessionError> {
        let sessions = self.sessions.lock().map_err(|_| SessionError::Storage)?;
        let entry = sessions.get(session_id).ok_or(SessionError::NotFound)?;
        if entry.consumed {
            return Err(SessionError::AlreadyConsumed);
        }
        if now_unix_ms >= entry.binding.expires_at_unix_ms {
            return Err(SessionError::Expired);
        }
        let binding = entry.binding.clone();
        drop(sessions);
        if !self.approval_is_present(&binding.approval_id)? {
            return Err(SessionError::NotFound);
        }
        Ok(binding)
    }

    pub fn lookup_for_agent_plan(
        &self,
        agent_id: &str,
        plan_hash: &str,
        now_unix_ms: u128,
    ) -> Result<SessionLookupReceipt, SessionError> {
        let mut sessions = self.sessions.lock().map_err(|_| SessionError::Storage)?;
        sessions.retain(|_, entry| entry.binding.expires_at_unix_ms > now_unix_ms);

        let candidates = sessions
            .iter()
            .filter_map(|(session_id, entry)| {
                if entry.consumed
                    || entry.binding.approval_binding.agent_id != agent_id
                    || entry.binding.approval_binding.plan_hash != plan_hash
                {
                    return None;
                }
                Some((
                    session_id.to_string(),
                    entry.binding.approval_id.clone(),
                    entry.binding.expires_at_unix_ms,
                ))
            })
            .collect::<Vec<_>>();
        drop(sessions);
        if candidates.is_empty() {
            return Err(SessionError::NotFound);
        }

        let approvals =
            ApprovalStore::load(&self.approval_directory).map_err(|_| SessionError::Storage)?;
        let approval_records = approvals.list();
        let active = candidates
            .into_iter()
            .filter(|(_, approval_id, _)| {
                approval_records
                    .iter()
                    .any(|record| record.id == *approval_id)
            })
            .collect::<Vec<_>>();
        match active.as_slice() {
            [(session_id, _, expires_at_unix_ms)] => Ok(SessionLookupReceipt {
                session_id: session_id.clone(),
                expires_at_unix_ms: *expires_at_unix_ms,
            }),
            [] => Err(SessionError::NotFound),
            _ => Err(SessionError::Ambiguous),
        }
    }

    pub fn consume(
        &self,
        session_id: &ApprovalSessionId,
        expected_binding: &MutationSessionBinding,
        now_unix_ms: u128,
    ) -> Result<ConsumedSession, SessionError> {
        let mut sessions = self.sessions.lock().map_err(|_| SessionError::Storage)?;
        let entry = sessions.get_mut(session_id).ok_or(SessionError::NotFound)?;
        if entry.consumed {
            return Err(SessionError::AlreadyConsumed);
        }
        if now_unix_ms >= entry.binding.expires_at_unix_ms {
            return Err(SessionError::Expired);
        }
        if &entry.binding != expected_binding {
            return Err(SessionError::BindingMismatch);
        }
        if !self.approval_is_present(&entry.binding.approval_id)? {
            return Err(SessionError::NotFound);
        }
        entry.consumed = true;
        Ok(ConsumedSession {
            id: session_id.clone(),
            binding: entry.binding.clone(),
        })
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions
            .lock()
            .map(|sessions| sessions.len())
            .unwrap_or(0)
    }

    fn approval_is_present(&self, approval_id: &str) -> Result<bool, SessionError> {
        let approvals =
            ApprovalStore::load(&self.approval_directory).map_err(|_| SessionError::Storage)?;
        Ok(approvals
            .list()
            .into_iter()
            .any(|record| record.id == approval_id))
    }
}

fn map_approval_error(error: ApprovalError) -> SessionError {
    match error {
        ApprovalError::InvalidSecret => SessionError::InvalidSecret,
        ApprovalError::NotFound => SessionError::NotFound,
        ApprovalError::Expired => SessionError::Expired,
        ApprovalError::BindingMismatch => SessionError::BindingMismatch,
        ApprovalError::AlreadyConsumed => SessionError::AlreadyConsumed,
        ApprovalError::InvalidBinding | ApprovalError::Persistence => SessionError::Storage,
    }
}

fn valid_sid(value: &str) -> bool {
    value.len() <= MAX_GATEWAY_SID_BYTES
        && value.strip_prefix("S-1-").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_store::{ApprovalScope, ApprovalStore};
    use std::cell::Cell;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Barrier, mpsc};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Pause only the selected caller, once. Other activations run normally,
    // including tests running concurrently in this process.
    thread_local! {
        static BEFORE_LOCK: Cell<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = const { Cell::new(None) };
    }

    pub(super) fn pause_before_activation_lock() {
        if let Some((ready, resume)) = BEFORE_LOCK.take() {
            ready.send(()).unwrap();
            resume.recv().unwrap();
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-mutation-session-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn move_binding(user_sid: &str) -> ApprovalBinding {
        ApprovalBinding {
            agent_id: "agent-1".into(),
            user_sid: user_sid.into(),
            plan_hash: "a".repeat(64),
            action: "move".into(),
            source_path: Some(r"C:\approved\source.txt".into()),
            destination_path: Some(r"C:\approved\destination.txt".into()),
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

    fn create_binding() -> ApprovalBinding {
        ApprovalBinding {
            agent_id: "agent-1".into(),
            user_sid: "S-1-5-21-100".into(),
            plan_hash: "b".repeat(64),
            action: "create".into(),
            source_path: None,
            destination_path: Some(r"C:\approved\created.txt".into()),
            source_identity: None,
            destination_identity: Some("destination-volume-1-missing".into()),
            staged_artifact_id: Some("artifact-1".into()),
            staged_artifact_hash: Some("c".repeat(64)),
            staged_artifact_len: Some(42),
            conflict: None,
            approval_level: "user".into(),
            scope: ApprovalScope::ApprovedRoots,
            protected_os: false,
        }
    }

    #[test]
    fn activation_requires_current_sid_exact_binding_and_single_use() {
        let directory = temp_dir("success");
        let binding = move_binding("S-1-5-21-100");
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 60_000)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();

        assert_eq!(
            sessions.activate(&issued.id, "wrong", &binding, 1_001),
            Err(SessionError::InvalidSecret)
        );
        let session = sessions
            .activate(&issued.id, &issued.secret, &binding, 1_001)
            .unwrap();
        assert_eq!(session.binding.approval_id, issued.id);
        assert_eq!(session.binding.gateway_sid, "S-1-5-21-100");
        assert_eq!(
            sessions.consume(&session.id, &session.binding, 1_002),
            Ok(ConsumedSession {
                id: session.id.clone(),
                binding: session.binding.clone(),
            })
        );
        assert_eq!(
            sessions.consume(&session.id, &session.binding, 1_003),
            Err(SessionError::AlreadyConsumed)
        );
        assert!(!fs::read_dir(&directory).unwrap().any(|entry| {
            let path = entry.unwrap().path();
            fs::read_to_string(path)
                .map(|contents| contents.contains(&issued.secret))
                .unwrap_or(false)
        }));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn activation_rejects_wrong_sid_binding_expiry_and_protected_scope() {
        let directory = temp_dir("denials");
        let binding = move_binding("S-1-5-21-100");
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 10)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-200").unwrap();
        assert_eq!(
            sessions.activate(&issued.id, &issued.secret, &binding, 1_001),
            Err(SessionError::UserSidMismatch)
        );

        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();
        let changed = ApprovalBinding {
            destination_path: Some(r"C:\approved\other.txt".into()),
            ..binding.clone()
        };
        assert_eq!(
            sessions.activate(&issued.id, &issued.secret, &changed, 1_001),
            Err(SessionError::BindingMismatch)
        );
        assert_eq!(
            sessions.activate(&issued.id, &issued.secret, &binding, 1_010),
            Err(SessionError::Expired)
        );

        let protected = ApprovalBinding {
            approval_level: "protected_os".into(),
            protected_os: true,
            ..binding
        };
        assert_eq!(
            sessions.activate(&issued.id, &issued.secret, &protected, 1_001),
            Err(SessionError::ProtectedScope)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn activation_rejects_broader_user_scope_before_session_creation() {
        let directory = temp_dir("broader-scope");
        let binding = ApprovalBinding {
            scope: ApprovalScope::BroaderUserFiles,
            ..move_binding("S-1-5-21-100")
        };
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 60_000)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();

        assert_eq!(
            sessions.activate(&issued.id, &issued.secret, &binding, 1_001),
            Err(SessionError::ProtectedScope)
        );
        assert_eq!(sessions.active_session_count(), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn activation_rejects_protected_os_approval_before_session_creation() {
        let directory = temp_dir("protected-scope");
        let binding = ApprovalBinding {
            approval_level: "protected_os".into(),
            protected_os: true,
            ..move_binding("S-1-5-21-100")
        };
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 60_000)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();

        assert_eq!(
            sessions.activate(&issued.id, &issued.secret, &binding, 1_001),
            Err(SessionError::ProtectedScope)
        );
        assert_eq!(sessions.active_session_count(), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn activation_preserves_artifact_identity_fields_in_the_session_binding() {
        let directory = temp_dir("artifact");
        let binding = create_binding();
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 60_000)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();
        let session = sessions
            .activate(&issued.id, &issued.secret, &binding, 1_001)
            .unwrap();
        assert_eq!(session.binding.approval_binding, binding);
        assert_eq!(session.binding.expires_at_unix_ms, 61_000);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn lookup_returns_only_the_active_session_for_the_exact_agent_and_plan() {
        let directory = temp_dir("lookup");
        let binding = move_binding("S-1-5-21-100");
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 60_000)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();
        let activated = sessions
            .activate(&issued.id, &issued.secret, &binding, 1_001)
            .unwrap();

        let lookup = sessions
            .lookup_for_agent_plan("agent-1", &binding.plan_hash, 1_002)
            .unwrap();
        assert_eq!(lookup.session_id, activated.id.to_string());
        assert_eq!(lookup.expires_at_unix_ms, 61_000);
        assert_eq!(
            sessions.lookup_for_agent_plan("other-agent", &binding.plan_hash, 1_002),
            Err(SessionError::NotFound)
        );
        assert_eq!(
            sessions.lookup_for_agent_plan("agent-1", &"b".repeat(64), 1_002),
            Err(SessionError::NotFound)
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn lookup_hides_expired_and_consumed_sessions() {
        let directory = temp_dir("lookup-lifecycle");
        let binding = move_binding("S-1-5-21-100");
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 10)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();
        let _expired_activated = sessions
            .activate(&issued.id, &issued.secret, &binding, 1_001)
            .unwrap();
        assert_eq!(
            sessions.lookup_for_agent_plan("agent-1", &binding.plan_hash, 61_000),
            Err(SessionError::NotFound)
        );

        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 2_000, 60_000)
                .unwrap()
        };
        let activated = sessions
            .activate(&issued.id, &issued.secret, &binding, 2_001)
            .unwrap();
        sessions
            .consume(&activated.id, &activated.binding, 2_002)
            .unwrap();
        assert_eq!(
            sessions.lookup_for_agent_plan("agent-1", &binding.plan_hash, 2_003),
            Err(SessionError::NotFound)
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn durable_revocation_invalidates_an_active_session_before_commit() {
        let directory = temp_dir("revocation");
        let binding = move_binding("S-1-5-21-100");
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 60_000)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();
        let session = sessions
            .activate(&issued.id, &issued.secret, &binding, 1_001)
            .unwrap();

        let mut approvals = ApprovalStore::load(&directory).unwrap();
        assert!(approvals.revoke_persisted(&issued.id).unwrap());

        assert_eq!(
            sessions.binding_for(&session.id, 1_002),
            Err(SessionError::NotFound)
        );
        assert_eq!(
            sessions.lookup_for_agent_plan("agent-1", &binding.plan_hash, 1_002),
            Err(SessionError::NotFound)
        );
        assert_eq!(
            sessions.consume(&session.id, &session.binding, 1_002),
            Err(SessionError::NotFound)
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn lookup_refuses_ambiguous_sessions_until_one_is_revoked() {
        let directory = temp_dir("revocation-with-replacement");
        let binding = move_binding("S-1-5-21-100");
        let first = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_000, 60_000)
                .unwrap()
        };
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();
        let first_session = sessions
            .activate(&first.id, &first.secret, &binding, 1_001)
            .unwrap();
        let second = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), 1_002, 60_000)
                .unwrap()
        };
        let second_session = sessions
            .activate(&second.id, &second.secret, &binding, 1_003)
            .unwrap();
        assert!(matches!(
            sessions.lookup_for_agent_plan("agent-1", &binding.plan_hash, 1_004),
            Err(SessionError::Ambiguous)
        ));

        let mut approvals = ApprovalStore::load(&directory).unwrap();
        assert!(approvals.revoke_persisted(&first.id).unwrap());

        let lookup = sessions
            .lookup_for_agent_plan("agent-1", &binding.plan_hash, 1_005)
            .unwrap();
        assert!(lookup.session_id == second_session.id.to_string());
        assert!(lookup.session_id != first_session.id.to_string());

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn overlapping_activations_keep_both_independent_sessions() {
        let directory = temp_dir("overlapping-activations");
        let binding = move_binding("S-1-5-21-100");
        let sessions = MutationSessionStore::new(&directory, &binding.user_sid).unwrap();
        let mut approvals = ApprovalStore::load(&directory).unwrap();
        let first = approvals
            .issue_persisted(binding.clone(), 1_000, 60_000)
            .unwrap();

        let (a, b) = thread::scope(|scope| {
            let (ready, paused) = mpsc::channel();
            let (resume, wait) = mpsc::channel();
            let store = &sessions;
            let expected = &binding;
            let worker = scope.spawn(move || {
                BEFORE_LOCK.set(Some((ready, wait)));
                store
                    .activate(&first.id, &first.secret, expected, 1_001)
                    .unwrap()
            });

            // B did not even exist when A started. Complete B while A is
            // waiting for the session map, then let A run its cleanup.
            paused.recv().unwrap();
            let other = create_binding();
            let second = approvals
                .issue_persisted(other.clone(), 1_002, 60_000)
                .unwrap();
            let b = sessions
                .activate(&second.id, &second.secret, &other, 1_003)
                .unwrap();
            assert!(sessions.binding_for(&b.id, 1_004).is_ok());
            resume.send(()).unwrap();
            (worker.join().unwrap(), b)
        });

        assert_eq!(sessions.active_session_count(), 2);
        for session in [a, b] {
            let plan = &session.binding.approval_binding;
            let receipt = sessions
                .lookup_for_agent_plan(&plan.agent_id, &plan.plan_hash, 1_005)
                .unwrap();
            assert!(receipt.session_id == session.id.as_str());
            assert!(sessions.binding_for(&session.id, 1_005).unwrap() == session.binding);
            sessions
                .consume(&session.id, &session.binding, 1_006)
                .unwrap();
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn simultaneous_callers_can_activate_and_consume_an_approval_only_once() {
        let directory = temp_dir("concurrent-single-use");
        let binding = move_binding("S-1-5-21-100");
        let sessions = MutationSessionStore::new(&directory, &binding.user_sid).unwrap();
        let issued = ApprovalStore::load(&directory)
            .unwrap()
            .issue_persisted(binding.clone(), 1_000, 60_000)
            .unwrap();

        fn race<T: Send>(operation: impl Fn() -> Result<T, SessionError> + Sync) -> T {
            let start = Barrier::new(2);
            let call = || {
                start.wait();
                operation()
            };
            thread::scope(|scope| {
                let other = scope.spawn(call);
                match (call(), other.join().unwrap()) {
                    (Ok(winner), Err(SessionError::AlreadyConsumed))
                    | (Err(SessionError::AlreadyConsumed), Ok(winner)) => winner,
                    _ => panic!("expected exactly one success and one replay rejection"),
                }
            })
        }

        let session = race(|| sessions.activate(&issued.id, &issued.secret, &binding, 1_001));
        assert_eq!(sessions.active_session_count(), 1);
        race(|| sessions.consume(&session.id, &session.binding, 1_002));
        assert!(matches!(
            sessions.binding_for(&session.id, 1_003),
            Err(SessionError::AlreadyConsumed)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn activation_reclaims_revoked_sessions_before_enforcing_the_limit() {
        let directory = temp_dir("revocation-capacity");
        let binding = move_binding("S-1-5-21-100");
        let sessions = MutationSessionStore::new(&directory, "S-1-5-21-100").unwrap();
        let mut approval_ids = Vec::new();

        for index in 0..MAX_ACTIVE_SESSIONS {
            let issued = {
                let mut approvals = ApprovalStore::load(&directory).unwrap();
                approvals
                    .issue_persisted(binding.clone(), 1_000 + index as u128, 60_000)
                    .unwrap()
            };
            sessions
                .activate(&issued.id, &issued.secret, &binding, 2_000 + index as u128)
                .unwrap();
            approval_ids.push(issued.id);
        }

        let mut approvals = ApprovalStore::load(&directory).unwrap();
        let replacement = approvals
            .issue_persisted(binding.clone(), 10_000, 60_000)
            .unwrap();

        assert!(matches!(
            sessions.activate(&replacement.id, &replacement.secret, &binding, 10_000),
            Err(SessionError::TooManySessions)
        ));
        assert!(approvals.revoke_persisted(&approval_ids[0]).unwrap());
        assert!(
            sessions
                .activate(&replacement.id, &replacement.secret, &binding, 10_001)
                .is_ok()
        );
        assert_eq!(sessions.active_session_count(), MAX_ACTIVE_SESSIONS);

        fs::remove_dir_all(directory).unwrap();
    }
}
