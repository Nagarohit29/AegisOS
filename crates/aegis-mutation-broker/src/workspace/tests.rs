use super::*;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

pub(super) struct Fixture(pub(super) PathBuf);

impl Fixture {
    pub(super) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "aegis-workspace-{}-{}-{}",
            std::process::id(),
            aegis_core::now_unix_ms(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("db")).unwrap();
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.join("db")
    }
    fn create(&self) -> Workspace {
        Workspace::create(&self.path()).unwrap()
    }
    fn open(&self) -> Workspace {
        Workspace::open(&self.path()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn proposal(id: &str, base: i64, bytes: &[u8]) -> Proposal {
    Proposal {
        contract: CONTRACT,
        workspace: [1; 16],
        source: None,
        session: 1,
        user: "user".into(),
        agent: "agent".into(),
        document: "doc".into(),
        operation: id.into(),
        approval: format!("approval-{id}"),
        action: if base == 0 {
            Action::Import
        } else {
            Action::Edit
        },
        base,
        policy: 1,
        digest: Sha256::digest(bytes).into(),
    }
}

struct Auth {
    reviewed: Proposal,
    revoked: Cell<bool>,
    expires: u128,
}

impl Auth {
    fn new(p: &Proposal) -> Self {
        Self {
            reviewed: p.clone(),
            revoked: Cell::new(false),
            expires: u128::MAX,
        }
    }
}

impl Authority for Auth {
    fn current_grant(&self, _db: &Connection) -> Option<Grant> {
        let p = &self.reviewed;
        (!self.revoked.get()).then(|| Grant {
            negotiated_contract: p.contract,
            user: p.user.clone(),
            agent: p.agent.clone(),
            document: p.document.clone(),
            action: p.action.clone(),
            policy: p.policy,
            expires_ms: u128::MAX,
        })
    }
    fn lookup(&self, id: &str) -> Option<Approval> {
        (self.reviewed.approval == id).then(|| Approval {
            exact: self.reviewed.clone(),
            expires_ms: self.expires,
        })
    }
}

#[derive(Default)]
struct Log {
    events: BTreeMap<(String, bool), ([u8; 32], i64)>,
    offline: Option<Phase>,
}

impl Journal for Log {
    fn confirm(&mut self, e: Event<'_>) -> bool {
        if self.offline == Some(e.phase) {
            return false;
        }
        let key = (e.operation.to_owned(), e.phase == Phase::Completion);
        let value = (e.fingerprint, e.generation);
        *self.events.entry(key).or_insert(value) == value
    }
}

fn apply(store: &mut Workspace, log: &mut impl Journal, p: &Proposal, bytes: &[u8]) -> Result<i64> {
    store.apply(p, bytes, &Auth::new(p), log)
}

fn history(store: &Workspace) -> Vec<Vec<u8>> {
    store
        .db
        .prepare("SELECT content FROM versions ORDER BY generation")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap()
}

#[test]
fn rejects_legacy_untrusted_oversized_and_expired_proposals_before_intent() {
    let fixture = Fixture::new();
    let mut store = fixture.create();
    let mut log = Log::default();
    let p = proposal("first", 0, b"a");
    let mut auth = Auth::new(&p);
    let mut old = p.clone();
    old.contract = 1;
    assert_eq!(apply(&mut store, &mut log, &old, b"a"), Err(Error::Invalid));
    assert_eq!(
        store.apply(&p, b"a", &Auth::new(&old), &mut log),
        Err(Error::Denied)
    );
    let big = vec![0; MAX_BYTES + 1];
    assert_eq!(
        apply(&mut store, &mut log, &proposal("big", 0, &big), &big),
        Err(Error::Invalid)
    );
    assert_eq!(store.apply(&p, b"b", &auth, &mut log), Err(Error::Invalid));
    for field in 0..8 {
        let mut altered = p.clone();
        match field {
            0 => altered.agent.push('x'),
            1 => altered.user.push('x'),
            2 => altered.policy += 1,
            3 => altered.operation.push('x'),
            4 => altered.approval.push('x'),
            5 => altered.document.push('x'),
            6 => {
                altered.action = Action::Edit;
                altered.base = 1;
            }
            _ => altered.digest = Sha256::digest(b"b").into(),
        }
        let bytes = if field == 7 { b"b" } else { b"a" };
        assert_eq!(
            store.apply(&altered, bytes, &auth, &mut log),
            Err(Error::Denied)
        );
    }
    auth.expires = 1;
    assert_eq!(store.apply(&p, b"a", &auth, &mut log), Err(Error::Denied));
    assert!(log.events.is_empty());
    assert!(history(&store).is_empty());
}

#[test]
fn revoked_during_intent_and_outages_cannot_commit() {
    struct Revoke<'a>(&'a Auth);
    impl Journal for Revoke<'_> {
        fn confirm(&mut self, e: Event<'_>) -> bool {
            assert_eq!(e.phase, Phase::Intent);
            self.0.revoked.set(true);
            true
        }
    }
    let f = Fixture::new();
    let mut db = f.create();
    let p = proposal("first", 0, b"a");
    let auth = Auth::new(&p);
    let mut log = Log {
        offline: Some(Phase::Intent),
        ..Log::default()
    };
    assert_eq!(
        db.apply(&p, b"a", &auth, &mut log),
        Err(Error::AuditUnavailable)
    );
    assert_eq!(
        db.apply(&p, b"a", &auth, &mut Revoke(&auth)),
        Err(Error::Denied)
    );
    assert!(history(&f.open()).is_empty());
}

#[test]
fn exact_retries_require_status_and_reused_approvals_fail() {
    let f = Fixture::new();
    let mut db = f.create();
    let mut log = Log::default();
    let p = proposal("first", 0, b"a");
    assert_eq!(apply(&mut db, &mut log, &p, b"a"), Ok(1));
    assert_eq!(apply(&mut db, &mut log, &p, b"a"), Err(Error::CheckStatus));
    assert_eq!(
        apply(&mut db, &mut log, &proposal("first", 0, b"b"), b"b"),
        Err(Error::Conflict)
    );
    let mut other = proposal("second", 1, b"b");
    other.approval.clone_from(&p.approval);
    assert_eq!(
        apply(&mut db, &mut log, &other, b"b"),
        Err(Error::ApprovalUsed)
    );
    let mut auth = Auth::new(&p);
    auth.expires = 1;
    assert_eq!(db.status(&p, &auth, &mut log), Ok(1));
    auth.revoked.set(true);
    assert_eq!(db.status(&p, &auth, &mut log), Err(Error::Denied));
    log.offline = Some(Phase::Completion);
    assert_eq!(
        db.status(&p, &Auth::new(&p), &mut log),
        Err(Error::AuditUnavailable)
    );
    assert_eq!(history(&db), [b"a"]);
    assert_eq!(log.events.len(), 2);
}

#[test]
fn stale_generation_and_policy_rollback_are_rejected_and_restore_is_append_only() {
    let f = Fixture::new();
    let mut db = f.create();
    let mut log = Log::default();
    apply(&mut db, &mut log, &proposal("first", 0, b"a"), b"a").unwrap();
    let mut next = proposal("next", 1, b"b");
    next.policy = 2;
    apply(&mut db, &mut log, &next, b"b").unwrap();
    let stale = proposal("stale", 2, b"x");
    assert_eq!(apply(&mut db, &mut log, &stale, b"x"), Err(Error::Denied));
    let mut undo = proposal("restore", 2, b"x");
    undo.action = Action::Restore(1);
    undo.policy = 2;
    assert_eq!(apply(&mut db, &mut log, &undo, b"x"), Err(Error::Conflict));
    undo.digest = Sha256::digest(b"a").into();
    assert_eq!(apply(&mut db, &mut log, &undo, b"a"), Ok(3));
    assert!(
        db.db
            .execute("UPDATE versions SET content=x'00'", [])
            .is_err()
    );
    assert!(db.db.execute("DELETE FROM versions", []).is_err());
    assert_eq!(history(&f.open()), [b"a", b"b", b"a"]);
}

#[test]
fn exactly_one_writer_wins_for_each_generation_across_connections() {
    let f = Fixture::new();
    let mut db = f.create();
    apply(
        &mut db,
        &mut Log::default(),
        &proposal("first", 0, b"a"),
        b"a",
    )
    .unwrap();
    for generation in 1..=10 {
        let gate = Arc::new(Barrier::new(4));
        let workers: Vec<_> = (0..4)
            .map(|i| {
                let mut conn = f.open();
                let barrier = Arc::clone(&gate);
                std::thread::spawn(move || {
                    let bytes = [i];
                    let p = proposal(&format!("op-{generation}-{i}"), generation, &bytes);
                    barrier.wait();
                    let mut log = Log::default();
                    let result = apply(&mut conn, &mut log, &p, &bytes);
                    if result.is_ok() {
                        assert_eq!(log.events.len(), 2);
                    } else {
                        assert!(log.events.is_empty());
                    }
                    result
                })
            })
            .collect();
        let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        assert_eq!(
            results.iter().filter(|r| **r == Ok(generation + 1)).count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == Err(Error::Conflict))
                .count(),
            3
        );
    }
    assert_eq!(history(&f.open()).len(), 11);
}

#[test]
fn pending_completion_blocks_further_edits_and_survives_reopen() {
    let f = Fixture::new();
    let mut db = f.create();
    let mut log = Log {
        offline: Some(Phase::Completion),
        ..Log::default()
    };
    let first = proposal("first", 0, b"a");
    let second = proposal("second", 1, b"b");
    assert_eq!(apply(&mut db, &mut log, &first, b"a"), Err(Error::Pending));
    drop(db);
    let mut db = f.open();
    assert_eq!(apply(&mut db, &mut log, &second, b"b"), Err(Error::Pending));
    assert_eq!(db.reconcile(&mut log), Err(Error::Pending));
    log.offline = None;
    db.reconcile(&mut log).unwrap();
    db.reconcile(&mut log).unwrap();
    assert_eq!(db.status(&first, &Auth::new(&first), &mut log), Ok(1));
    assert_eq!(apply(&mut db, &mut log, &second, b"b"), Ok(2));
    assert_eq!(log.events.len(), 4);
    assert_eq!(history(&db), [b"a", b"b"]);
}

#[test]
fn storage_failure_rolls_back_pointer_and_approval_together() {
    let f = Fixture::new();
    let mut store = f.create();
    let mut log = Log::default();
    apply(&mut store, &mut log, &proposal("initial", 0, b"a"), b"a").unwrap();
    // A real SQLite page allocation failure without filling the system disk.
    let pages: i64 = store
        .db
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .unwrap();
    store
        .db
        .pragma_update(None, "max_page_count", pages)
        .unwrap();
    let bytes = vec![5; MAX_BYTES];
    let p = proposal("big", 1, &bytes);
    assert_eq!(apply(&mut store, &mut log, &p, &bytes), Err(Error::Storage));
    drop(store);
    let mut store = f.open();
    assert_eq!(history(&store), [b"a"]);
    assert_eq!(
        store.status(&p, &Auth::new(&p), &mut log),
        Err(Error::UnknownOperation)
    );
    assert_eq!(apply(&mut store, &mut log, &p, &bytes), Ok(2));
    assert_eq!(history(&store)[1], bytes);
    assert_eq!(log.events.len(), 4);
}

#[test]
fn refuse_newer_unknown_or_missing_stores_without_overwriting_them() {
    let f = Fixture::new();
    let path = f.path().join(DATABASE);
    assert!(Workspace::open(&f.path()).is_err());
    assert!(!path.exists());
    let mut old = f.create();
    assert!(Workspace::create(&f.path()).is_err());
    let other = f.open();
    other
        .db
        .pragma_update(None, "user_version", SCHEMA + 1)
        .unwrap();
    let snapshot = fs::read(&path).unwrap();
    assert!(matches!(
        Workspace::open(&f.path()),
        Err(Error::Incompatible)
    ));
    let mut log = Log::default();
    assert_eq!(
        apply(&mut old, &mut log, &proposal("first", 0, b"a"), b"a"),
        Err(Error::Incompatible)
    );
    assert!(log.events.is_empty());
    assert_eq!(fs::read(&path).unwrap(), snapshot);
    other
        .db
        .pragma_update(None, "user_version", SCHEMA)
        .unwrap();
    other.db.pragma_update(None, "application_id", 100).unwrap();
    let snapshot = fs::read(&path).unwrap();
    assert!(matches!(
        Workspace::open(&f.path()),
        Err(Error::Incompatible)
    ));
    assert_eq!(fs::read(&path).unwrap(), snapshot);
}

// An isolated fixture for the future append-once audit RPC. The test uses
// the actual authenticated, independently locked AuditStore. Its small single
// segment is re-authenticated before every lookup, even after child exit.
struct DurableLog {
    dir: PathBuf,
    crash_after_completion: bool,
}

impl Journal for DurableLog {
    fn confirm(&mut self, e: Event<'_>) -> bool {
        use aegis_core::{AuditEvent, AuditPhase, Capability, PolicyDecision};
        let mut store = aegis_audit::AuditStore::open(&self.dir, [4; 32]).unwrap();
        assert_eq!(store.active_segment(), 1);
        let key = format!("{}-{:?}", e.operation, e.phase);
        let binding = format!("{}-{:x}", e.generation, Sha256::digest(e.fingerprint));
        if store.sequence() > 0 {
            let records =
                fs::read_to_string(self.dir.join("segment-00000000000000000001.jsonl")).unwrap();
            for line in records.lines() {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                if value["event"]["request_id"] == key {
                    return value["event"]["outcome"] == binding;
                }
            }
        }
        store
            .append(&AuditEvent {
                timestamp_unix_ms: aegis_core::now_unix_ms(),
                request_id: key,
                agent_id: "workspace-test".into(),
                capability: Capability::FileMutation,
                phase: if e.phase == Phase::Intent {
                    AuditPhase::Authorization
                } else {
                    AuditPhase::Execution
                },
                decision: PolicyDecision::Allow,
                outcome: Some(binding),
            })
            .unwrap();
        if self.crash_after_completion && e.phase == Phase::Completion {
            // No destructors or acknowledgement. The parent verifies recovery.
            std::process::exit(73);
        }
        true
    }
}

#[test]
fn child_exit_after_durable_completion_cannot_duplicate_history() {
    const CHILD: &str = "AEGIS_WORKSPACE_CRASH_CHILD";
    let change = proposal("one", 0, b"contents");
    if let Some(dir) = std::env::var_os(CHILD) {
        let root = PathBuf::from(dir);
        assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
        assert!(
            root.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("aegis-workspace-")
        );
        let mut db = Workspace::open(&root.join("db")).unwrap();
        let mut journal = DurableLog {
            dir: root.join("audit"),
            crash_after_completion: true,
        };
        let _ = apply(&mut db, &mut journal, &change, b"contents");
        panic!("missed the crash point");
    }
    let f = Fixture::new();
    drop(f.create());
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "workspace::tests::child_exit_after_durable_completion_cannot_duplicate_history",
        ])
        .env(CHILD, &f.0)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));
    let mut db = f.open();
    let mut journal = DurableLog {
        dir: f.0.join("audit"),
        crash_after_completion: false,
    };
    let newer = proposal("two", 1, b"other");
    assert_eq!(
        apply(&mut db, &mut journal, &newer, b"other"),
        Err(Error::Pending)
    );
    db.reconcile(&mut journal).unwrap();
    assert_eq!(db.status(&change, &Auth::new(&change), &mut journal), Ok(1));
    assert_eq!(
        apply(&mut db, &mut journal, &change, b"contents"),
        Err(Error::CheckStatus)
    );
    assert_eq!(history(&db), [b"contents"]);
    assert_eq!(
        aegis_audit::AuditStore::open(&journal.dir, [4; 32])
            .unwrap()
            .sequence(),
        2
    );
}

// This is an isolated feasibility check only. No exported data path is
// available from Workspace, the installed broker, or the gateway.
#[cfg(windows)]
#[test]
fn windows_private_staging_keeps_access_rules_and_never_clobbers() {
    use aegis_core::{FilesystemMutationAction, MutationPlan, MutationPlatform};
    use aegis_windows::WindowsMutationAdapter;
    use std::fs::File;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetKernelObjectSecurity,
        OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    };

    fn access(file: &File) -> Vec<u8> {
        let fields =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut count = 0;
        // SAFETY: the file stays open and the second buffer has the reported size.
        unsafe {
            GetKernelObjectSecurity(file.as_raw_handle(), fields, null_mut(), 0, &mut count);
            assert!((1..=65536).contains(&count));
            let mut descriptor = vec![0u8; count as usize];
            assert_ne!(
                GetKernelObjectSecurity(
                    file.as_raw_handle(),
                    fields,
                    descriptor.as_mut_ptr().cast(),
                    count,
                    &mut count
                ),
                0
            );
            descriptor
        }
    }

    fn private_stage(path: &Path, data: &[u8]) -> Vec<u8> {
        let sid = aegis_audit::identity::current_process_sid().unwrap();
        let sddl: Vec<u16> = format!("D:P(A;;FA;;;SY)(A;;FA;;;{sid})")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut sd = null_mut();
        let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: both wide strings are terminated. Windows consumes the
        // descriptor during creation. Only a new file in the fixture is opened.
        let mut file = unsafe {
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut sd,
                    null_mut()
                ),
                0
            );
            let security = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let raw = CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                &security,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            );
            LocalFree(sd);
            assert_ne!(raw, INVALID_HANDLE_VALUE);
            File::from_raw_handle(raw)
        };
        let approved = access(&file);
        file.write_all(data).unwrap();
        file.sync_all().unwrap();
        assert_eq!(access(&file), approved);
        approved
    }

    let f = Fixture::new();
    let mut db = f.create();
    let mut log = Log::default();
    let data = b"approved copy";
    let approved = proposal("one", 0, data);
    assert_eq!(apply(&mut db, &mut log, &approved, data), Ok(1));
    let stored = history(&db);
    assert_eq!(stored, [data]);
    let stage = f.0.join("private.tmp");
    let destination = f.0.join("export.txt");
    let plan = MutationPlan {
        action: FilesystemMutationAction::Create,
        approved_root: f.0.clone(),
        source_path: None,
        destination_path: Some(destination.clone()),
        expected_source: None,
        expected_destination: None,
        staged_artifact_path: Some(stage.clone()),
        quarantine_path: None,
        replacement: None,
    };
    let permissions = private_stage(&stage, &stored[0]);
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(fs::read(&stage).unwrap())),
        approved.digest
    );
    let adapter = WindowsMutationAdapter::new();
    adapter.create(&plan).unwrap();
    assert_eq!(access(&File::open(&destination).unwrap()), permissions);
    private_stage(&stage, b"other");
    assert_eq!(
        adapter.create(&plan).unwrap_err().code,
        "destination_conflict"
    );
    assert_eq!(fs::read(&destination).unwrap(), data);
    assert_eq!(access(&File::open(&destination).unwrap()), permissions);
    assert_eq!(fs::read(&stage).unwrap(), b"other");
}
