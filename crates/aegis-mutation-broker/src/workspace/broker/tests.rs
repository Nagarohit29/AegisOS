use super::*;
use crate::workspace::tests::Fixture;
use aegis_audit::{AuditStore, managed::Ledger};
use aegis_core::Capability;
use aegis_runtime::agent_store::EnrolledAgent;

struct Lab {
    dir: Fixture,
    enrolled: EnrolledAgent,
    session: SessionContext,
}

impl Lab {
    fn new() -> Self {
        let dir = Fixture::new();
        let mut store = AgentStore::load(dir.0.join("agents")).unwrap();
        let enrolled = store
            .create_agent("isolated agent", &[Capability::SystemInfoRead])
            .unwrap();
        #[cfg(windows)]
        let sid = aegis_audit::identity::current_process_sid().unwrap();
        #[cfg(not(windows))]
        let sid = String::from("S-1-5-21-100");
        let session = SessionContext::for_process(enrolled.id.clone(), sid, 7, "pilot").unwrap();
        Self {
            dir,
            enrolled,
            session,
        }
    }
    fn caller(&self) -> Caller<'_> {
        Caller {
            session: &self.session,
            token: &self.enrolled.token,
            contract: CONTRACT,
        }
    }
    fn agents(&self) -> PathBuf {
        self.dir.0.join("agents")
    }
    fn connect(&self, create: bool) -> Result<ManagedBroker> {
        ManagedBroker::connect(&self.dir.0, &self.agents(), create, |dir, id| {
            let store =
                AuditStore::open_with_segment_limit(dir, [2; 32], 1).map_err(|_| Error::Storage)?;
            Ledger::open(store, id)
                .map(|l| Endpoint::Isolated(Box::new(l)))
                .map_err(|_| Error::Storage)
        })
    }
    fn grant(&self, b: &mut ManagedBroker, action: Action) -> i64 {
        b.grant(
            &self.session,
            "report",
            action,
            (now_unix_ms() + 120_000) as i64,
        )
        .unwrap()
    }
    fn approve(&self, b: &mut ManagedBroker, edit: Edit<'_>) -> (Proposal, IssuedApproval) {
        let review = b.review(&self.caller(), edit).unwrap();
        assert_eq!(review.proposal().agent, self.enrolled.id);
        b.approve(&self.caller(), review, Duration::from_secs(60))
            .unwrap()
    }
}

fn import() -> Edit<'static> {
    Edit {
        document: "report",
        operation: "first",
        action: Action::Import,
        base: 0,
        bytes: b"reviewed",
    }
}
fn update() -> Edit<'static> {
    Edit {
        document: "report",
        operation: "second",
        action: Action::Edit,
        base: 1,
        bytes: b"edited",
    }
}

#[test]
fn read_enrollment_requires_separate_grant_session_and_v2_agreement() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    assert!(matches!(
        b.review(&lab.caller(), import()),
        Err(Error::Denied)
    ));
    assert_eq!(lab.grant(&mut b, Action::Import), 1);
    let service =
        SessionContext::for_process(lab.enrolled.id.clone(), "S-1-5-18", 0, "test-service")
            .unwrap();
    for bad in [
        Caller {
            session: &service,
            ..lab.caller()
        },
        Caller {
            contract: 1,
            ..lab.caller()
        },
        Caller {
            token: "invalid",
            ..lab.caller()
        },
    ] {
        assert!(matches!(b.review(&bad, import()), Err(Error::Denied)));
    }
    assert!(matches!(
        b.review(&lab.caller(), update()),
        Err(Error::Denied)
    ));
    assert!(matches!(
        b.review(
            &lab.caller(),
            Edit {
                document: "other",
                ..import()
            }
        ),
        Err(Error::Denied)
    ));
    let (p, proof) = lab.approve(&mut b, import());
    let other = SessionContext::for_process(lab.enrolled.id.clone(), &p.user, 8, "other").unwrap();
    let bad = Caller {
        session: &other,
        ..lab.caller()
    };
    assert_eq!(
        b.apply(&bad, &p, b"reviewed", &proof.secret),
        Err(Error::Denied)
    );
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", "wrong"),
        Err(Error::Denied)
    );
    let mut changed = p.clone();
    changed.digest = Sha256::digest(b"different").into();
    assert_eq!(
        b.apply(&lab.caller(), &changed, b"different", &proof.secret),
        Err(Error::Denied)
    );
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Ok(1)
    );
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Err(Error::CheckStatus)
    );
    assert_eq!(b.status(&lab.caller(), &p), Ok(1));
    let issued = approvals(&b.host.root, &p.approval).unwrap();
    assert!(issued.list()[0].consumed);
    let record = fs::read_to_string(
        approval_dir(&b.host.root, &p.approval)
            .unwrap()
            .join(format!("{}.json", p.approval)),
    )
    .unwrap();
    assert!(!record.contains(&proof.secret) && !record.contains(&lab.enrolled.token));
    drop(b);
    let mut b = lab.connect(false).unwrap();
    assert_eq!(b.status(&lab.caller(), &p), Ok(1));
    assert_eq!(lab.grant(&mut b, Action::Edit), 2);
    let (edit, key) = lab.approve(&mut b, update());
    assert_eq!(b.apply(&lab.caller(), &edit, b"edited", &key.secret), Ok(2));
    lab.grant(&mut b, Action::Restore(1));
    let (restore, key) = lab.approve(
        &mut b,
        Edit {
            operation: "restore",
            action: Action::Restore(1),
            base: 2,
            ..import()
        },
    );
    assert_eq!(
        b.apply(&lab.caller(), &restore, b"reviewed", &key.secret),
        Ok(3)
    );
}

#[test]
fn revoking_then_regranting_does_not_reactivate_an_old_approval() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    lab.grant(&mut b, Action::Import);
    let (p, proof) = lab.approve(&mut b, import());
    b.revoke_grant(&lab.session, "report").unwrap();
    assert_eq!(lab.grant(&mut b, Action::Import), 3);
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Err(Error::Denied)
    );
    let (p, proof) = lab.approve(&mut b, import());
    b.revoke_approval(&p).unwrap();
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Err(Error::Denied)
    );
    let (p, proof) = lab.approve(&mut b, import());
    AgentStore::load(lab.agents())
        .unwrap()
        .revoke_agent(&p.agent)
        .unwrap();
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Err(Error::Denied)
    );
    assert_eq!(b.status(&lab.caller(), &p), Err(Error::Denied));
    assert!(
        receipt(&b.store.begin().unwrap(), "first")
            .unwrap()
            .is_none()
    );
}

#[test]
fn offline_intent_preserves_the_unused_approval_and_never_returns_status_data() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    lab.grant(&mut b, Action::Import);
    let (p, proof) = lab.approve(&mut b, import());
    b.journal.endpoint = Endpoint::Offline;
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Err(Error::AuditUnavailable)
    );
    assert!(!approvals(&b.host.root, &p.approval).unwrap().list()[0].consumed);
    drop(b);
    let mut b = lab.connect(false).unwrap();
    assert_eq!(b.status(&lab.caller(), &p), Err(Error::UnknownOperation));
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Ok(1)
    );
    b.journal.endpoint = Endpoint::Offline;
    assert_eq!(b.status(&lab.caller(), &p), Err(Error::AuditUnavailable));
}

// Deliberate child interruption is limited to the binary built in the
// isolated pilot target directory. The default service is never addressed.
#[cfg(windows)]
#[test]
#[ignore = "requires the dedicated managed-journal build"]
fn independent_audit_process_recovers_both_acknowledgement_windows() {
    let exe = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target/managed-pilot/debug/aegis-audit-broker.exe");
    assert!(exe.is_file(), "build the isolated audit broker first");
    let lab = Lab::new();
    let connect = |create| ManagedBroker::with_process(&lab.dir.0, &lab.agents(), create, &exe);
    let mut b = connect(true).unwrap();
    lab.grant(&mut b, Action::Import);
    let (p, proof) = lab.approve(&mut b, import());
    b.journal.stop_after = Some(Step::Intent);
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Err(Error::Pending)
    );
    assert_eq!(b.status(&lab.caller(), &p), Err(Error::Pending));
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Err(Error::CheckStatus)
    );
    assert!(approvals(&b.host.root, &p.approval).unwrap().list()[0].consumed);
    drop(b);
    let mut b = connect(false).unwrap();
    b.reconcile().unwrap();
    assert_eq!(b.status(&lab.caller(), &p), Ok(1));
    lab.grant(&mut b, Action::Edit);
    let (second, proof2) = lab.approve(&mut b, update());
    b.journal.stop_after = Some(Step::Complete);
    assert_eq!(
        b.apply(&lab.caller(), &second, b"edited", &proof2.secret),
        Err(Error::Pending)
    );
    assert!(matches!(
        b.review(
            &lab.caller(),
            Edit {
                operation: "third",
                base: 2,
                ..update()
            }
        ),
        Err(Error::Pending)
    ));
    drop(b);
    let mut b = connect(false).unwrap();
    b.reconcile().unwrap();
    b.reconcile().unwrap();
    assert_eq!(b.status(&lab.caller(), &second), Ok(2));
    let count: i64 = b
        .store
        .db
        .query_row("SELECT count(*) FROM versions WHERE pending=0", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 2);
    let audit = b.host.root.join("audit");
    drop(b);
    let key = aegis_audit::protected_key::load_or_create(&audit).unwrap();
    let verified = AuditStore::open(&audit, key).unwrap();
    assert_eq!(verified.sequence(), 4);
    let records = fs::read_to_string(audit.join("segment-00000000000000000001.jsonl")).unwrap();
    for sensitive in [
        &lab.enrolled.token,
        &proof.secret,
        &proof2.secret,
        "reviewed",
        "edited",
    ] {
        assert!(!records.contains(sensitive));
    }
    drop(verified);
    // Simulate loss of the trusted checkpoint in this disposable fixture.
    fs::rename(audit.join("head.json"), audit.join("saved.checkpoint")).unwrap();
    assert!(matches!(connect(false), Err(Error::AuditUnavailable)));
    assert!(!audit.join("head.json").exists());
    println!("managed_pilot=passed versions=2 authenticated_events=4 interrupted_auditors=2");
}

#[test]
fn refuses_mismatched_backups_in_either_direction() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    lab.grant(&mut b, Action::Import);
    let (p, proof) = lab.approve(&mut b, import());
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Ok(1)
    );
    let data = b.host.root.join("data");
    let audit = b.host.root.join("audit");
    let workspace = b.host.workspace;
    drop(b);
    // Copy only closed, test-owned files. Never modify a live database.
    let old_data = lab.dir.0.join("snapshot");
    let old_audit = lab.dir.0.join("journal-snapshot");
    fs::create_dir(&old_data).unwrap();
    fs::create_dir(&old_audit).unwrap();
    fs::copy(data.join(DATABASE), old_data.join(DATABASE)).unwrap();
    for entry in fs::read_dir(&audit).unwrap() {
        let file = entry.unwrap();
        assert!(file.file_type().unwrap().is_file());
        fs::copy(file.path(), old_audit.join(file.file_name())).unwrap();
    }
    let mut b = lab.connect(false).unwrap();
    lab.grant(&mut b, Action::Edit);
    let (change, proof) = lab.approve(&mut b, update());
    assert_eq!(
        b.apply(&lab.caller(), &change, b"edited", &proof.secret),
        Ok(2)
    );
    drop(b);

    let old = Workspace::open(&old_data).unwrap();
    let current = Workspace::open(&data).unwrap();
    let open = |path: &Path| {
        let store = AuditStore::open_with_segment_limit(path, [2; 32], 1).unwrap();
        Endpoint::Isolated(Box::new(Ledger::open(store, workspace).unwrap()))
    };
    let mut old_log = open(&old_audit);
    let mut current_log = open(&audit);
    assert_eq!(old_log.validate_history(&old.db, workspace), Ok(()));
    assert_eq!(current_log.validate_history(&current.db, workspace), Ok(()));
    assert_eq!(
        old_log.validate_history(&current.db, workspace),
        Err(Error::AuditUnavailable)
    );
    assert_eq!(
        current_log.validate_history(&old.db, workspace),
        Err(Error::AuditUnavailable)
    );

    // A structurally readable snapshot must also match the reviewed content.
    drop(old);
    let path = old_data.join(DATABASE);
    let mut bytes = fs::read(&path).unwrap();
    let offset = bytes
        .windows(8)
        .position(|bytes| bytes == b"reviewed")
        .unwrap();
    bytes[offset] = b'R';
    fs::write(path, bytes).unwrap();
    let altered = Workspace::open(&old_data).unwrap();
    assert_eq!(
        old_log.validate_history(&altered.db, workspace),
        Err(Error::Storage)
    );
}

#[test]
fn refuses_unprotected_or_preexisting_roots_without_changing_files() {
    let lab = Lab::new();
    let path = lab.dir.0.join("managed-v2");
    fs::create_dir(&path).unwrap();
    let sentinel = path.join("keep");
    fs::write(&sentinel, b"untouched").unwrap();
    assert!(lab.connect(true).is_err());
    assert!(lab.connect(false).is_err());
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
    assert_eq!(fs::read_dir(path).unwrap().count(), 1);
}

#[test]
fn backup_restores_a_verified_copy_without_grants_or_approval_secrets() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    lab.grant(&mut b, Action::Import);
    let (p, proof) = lab.approve(&mut b, import());
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &proof.secret),
        Ok(1)
    );
    lab.grant(&mut b, Action::Edit);
    let (_, unused) = lab.approve(&mut b, update());
    let target = Fixture::new();
    let snapshot = Fixture::new();
    let checkpoint = b.backup(&snapshot.0).unwrap();
    let serialized = serde_json::to_vec(&checkpoint).unwrap();
    let trusted: Checkpoint = serde_json::from_slice(&serialized).unwrap();
    assert_eq!(trusted, checkpoint);
    assert_eq!(b.backup(&snapshot.0), Err(Error::Storage));
    let path = snapshot.0.join("managed-backup").join(DATABASE);
    let copy = fs::read(&path).unwrap();
    for secret in [&proof.secret, &unused.secret, &lab.enrolled.token] {
        assert!(!copy.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }
    let peer = &mut b.journal.endpoint;
    recovery::restore_into(&snapshot.0, &target.0, &trusted, peer).unwrap();
    assert_eq!(
        recovery::restore_into(&snapshot.0, &target.0, &trusted, peer),
        Err(Error::Storage)
    );
    let root = target.0.join("managed-v2");
    assert!(
        fs::read_dir(root.join("approvals"))
            .unwrap()
            .next()
            .is_none()
    );
    let store = Workspace::open(&root.join("data")).unwrap();
    let (data,rev,expires):(Vec<u8>,i64,i64)=store.db.query_row(
        "SELECT v.content,g.revision,g.expires_ms FROM versions v JOIN grants g ON g.document=v.document",
        [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(data, b"reviewed");
    assert_eq!((rev, expires), (3, 0));
    assert!(matches!(
        b.host
            .grant(&store.db, &lab.caller(), "report", &Action::Edit),
        Err(Error::Denied)
    ));
    assert!(
        b.host
            .grant(&b.store.db, &lab.caller(), "report", &Action::Edit)
            .is_ok()
    );
}

#[test]
fn restore_rejects_modified_or_stale_archives_before_installation() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    lab.grant(&mut b, Action::Import);
    let (p, key) = lab.approve(&mut b, import());
    b.apply(&lab.caller(), &p, b"reviewed", &key.secret)
        .unwrap();
    let backup = Fixture::new();
    let tip = b.backup(&backup.0).unwrap();
    let path = backup.0.join("managed-backup").join(DATABASE);
    let original = fs::read(&path).unwrap();
    let mut bytes = original.clone();
    let offset = bytes.windows(8).position(|w| w == b"reviewed").unwrap();
    bytes[offset] = b'R';
    fs::write(&path, &bytes).unwrap();
    let target = Fixture::new();
    assert_eq!(
        recovery::restore_into(&backup.0, &target.0, &tip, &mut b.journal.endpoint),
        Err(Error::Storage)
    );
    assert!(!target.0.join("managed-v2/data").join(DATABASE).exists());
    fs::write(path, original).unwrap();
    lab.grant(&mut b, Action::Edit);
    let (p, key) = lab.approve(&mut b, update());
    b.apply(&lab.caller(), &p, b"edited", &key.secret).unwrap();
    let target = Fixture::new();
    assert_eq!(
        recovery::restore_into(&backup.0, &target.0, &tip, &mut b.journal.endpoint),
        Err(Error::AuditUnavailable)
    );
    assert!(!target.0.join("managed-v2").exists());
    assert_eq!(b.status(&lab.caller(), &p), Ok(2));
    let offline = Fixture::new();
    b.journal.endpoint = Endpoint::Offline;
    assert_eq!(b.backup(&offline.0), Err(Error::AuditUnavailable));
    assert!(!offline.0.join("managed-backup").exists());
}

fn inbound() -> Action {
    Action::ImportFile("input".into())
}
fn outbound() -> Action {
    Action::Export("copy".into())
}
fn approve_file(
    lab: &Lab,
    b: &mut ManagedBroker,
    action: Action,
    op: &str,
    base: i64,
) -> (Proposal, IssuedApproval) {
    let review = b
        .review_transfer(&lab.caller(), "report", op, action, base)
        .unwrap();
    b.approve(&lab.caller(), review, Duration::from_secs(60))
        .unwrap()
}
fn prepare_export(lab: &Lab, b: &mut ManagedBroker) -> (Proposal, IssuedApproval) {
    lab.grant(b, Action::Import);
    let (p, key) = lab.approve(b, import());
    b.apply(&lab.caller(), &p, b"reviewed", &key.secret)
        .unwrap();
    lab.grant(b, outbound());
    approve_file(lab, b, outbound(), "second", 1)
}

#[test]
fn file_approvals_bind_source_identity_destination_and_version() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    let input = b.host.root.join("inbox/in-input.bin");
    let output = b.host.root.join("outbox/out-copy.bin");
    fs::write(&input, b"reviewed").unwrap();
    lab.grant(&mut b, Action::Import);
    assert!(matches!(
        b.review_transfer(&lab.caller(), "report", "first", inbound(), 0),
        Err(Error::Denied)
    ));
    lab.grant(&mut b, inbound());
    let (p, key) = approve_file(&lab, &mut b, inbound(), "first", 0);
    assert_eq!(
        b.apply(&lab.caller(), &p, b"reviewed", &key.secret),
        Err(Error::Invalid)
    );
    let old = input.with_file_name("previous.bin");
    fs::rename(&input, &old).unwrap();
    fs::write(&input, b"reviewed").unwrap();
    assert_eq!(
        b.transfer(&lab.caller(), &p, &key.secret),
        Err(Error::Conflict)
    );
    fs::remove_file(&input).unwrap();
    fs::rename(&old, &input).unwrap();
    fs::write(&input, b"modified").unwrap();
    assert_eq!(
        b.transfer(&lab.caller(), &p, &key.secret),
        Err(Error::Invalid)
    );
    fs::write(&input, b"reviewed").unwrap();
    assert_eq!(b.transfer(&lab.caller(), &p, &key.secret), Ok(1));
    assert_eq!(
        b.transfer(&lab.caller(), &p, &key.secret),
        Err(Error::CheckStatus)
    );
    assert!(matches!(
        b.review_transfer(&lab.caller(), "report", "other", outbound(), 1),
        Err(Error::Denied)
    ));
    lab.grant(&mut b, outbound());
    assert!(matches!(
        b.review_transfer(
            &lab.caller(),
            "report",
            "other",
            Action::Export("different".into()),
            1
        ),
        Err(Error::Denied)
    ));
    let (p2, key2) = approve_file(&lab, &mut b, outbound(), "second", 1);
    assert_eq!(
        b.transfer(&lab.caller(), &p2, &key.secret),
        Err(Error::Denied)
    );
    let mut changed = p2.clone();
    changed.action = Action::Export("changed".into());
    assert_eq!(
        b.transfer(&lab.caller(), &changed, &key2.secret),
        Err(Error::Denied)
    );
    assert!(!output.exists());
    assert_eq!(b.transfer(&lab.caller(), &p2, &key2.secret), Ok(1));
    assert_eq!(
        b.transfer(&lab.caller(), &p2, &key2.secret),
        Err(Error::CheckStatus)
    );
    assert_eq!(b.status(&lab.caller(), &p2), Ok(1));
    assert_eq!(fs::read(&input).unwrap(), b"reviewed");
    assert_eq!(fs::read(&output).unwrap(), b"reviewed");
    assert_eq!(fs::read_dir(output.parent().unwrap()).unwrap().count(), 1);
    assert_eq!(
        b.store
            .db
            .query_row("SELECT count(*) FROM versions", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(b);
    let mut b = lab.connect(false).unwrap();
    assert_eq!(b.status(&lab.caller(), &p2), Ok(1));
    assert!(matches!(
        b.review_transfer(&lab.caller(), "report", "third", outbound(), 1),
        Err(Error::Conflict)
    ));
    let backup = Fixture::new();
    let checkpoint = b.backup(&backup.0).unwrap();
    let restored = Fixture::new();
    recovery::restore_into(&backup.0, &restored.0, &checkpoint, &mut b.journal.endpoint).unwrap();
    assert_eq!(
        fs::read_dir(restored.0.join("managed-v2/outbox"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn invalid_slots_and_changed_destinations_are_never_written() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    for name in [
        "",
        "..",
        "../file",
        "file:ads",
        "MixedCase",
        "a/b",
        r"c:\target",
        "name.",
    ] {
        assert_eq!(
            b.grant(
                &lab.session,
                "report",
                Action::ImportFile(name.into()),
                (now_unix_ms() + 60_000) as i64
            ),
            Err(Error::Invalid)
        );
    }
    let (p, key) = prepare_export(&lab, &mut b);
    let destination = b.host.root.join("outbox/out-copy.bin");
    fs::write(&destination, b"existing").unwrap();
    assert_eq!(
        b.transfer(&lab.caller(), &p, &key.secret),
        Err(Error::Conflict)
    );
    assert_eq!(fs::read(&destination).unwrap(), b"existing");
    assert!(!approvals(&b.host.root, &p.approval).unwrap().list()[0].consumed);
    fs::remove_file(&destination).unwrap();
    b.revoke_approval(&p).unwrap();
    assert_eq!(
        b.transfer(&lab.caller(), &p, &key.secret),
        Err(Error::Denied)
    );
    assert!(!destination.exists());
}

#[test]
fn interrupted_exports_only_reconcile_the_observed_result() {
    use transfer::Cut;
    for cut in [Cut::Reserved, Cut::Published, Cut::Acknowledged] {
        let lab = Lab::new();
        let mut b = lab.connect(true).unwrap();
        let (p, key) = prepare_export(&lab, &mut b);
        b.journal.cut = Some(cut);
        let destination = b.host.root.join("outbox/out-copy.bin");
        assert_eq!(
            b.transfer(&lab.caller(), &p, &key.secret),
            Err(Error::Pending)
        );
        assert_eq!(b.backup(&lab.dir.0), Err(Error::Pending));
        let published = cut != Cut::Reserved;
        assert_eq!(destination.exists(), published);
        if cut == Cut::Acknowledged {
            fs::remove_file(&destination).unwrap();
        }
        drop(b);
        let mut b = lab.connect(false).unwrap();
        b.reconcile().unwrap();
        b.reconcile().unwrap();
        let expected = if published {
            Ok(1)
        } else {
            Err(Error::NotPublished)
        };
        assert_eq!(b.status(&lab.caller(), &p), expected);
        assert_eq!(
            b.transfer(&lab.caller(), &p, &key.secret),
            Err(Error::CheckStatus)
        );
        assert!(approvals(&b.host.root, &p.approval).unwrap().list()[0].consumed);
        if cut == Cut::Published {
            assert_eq!(fs::read(&destination).unwrap(), b"reviewed");
            fs::remove_file(&destination).unwrap();
        }
        drop(b);
        let mut b = lab.connect(false).unwrap();
        b.reconcile().unwrap();
        assert_eq!(b.status(&lab.caller(), &p), expected);
        assert!(!destination.exists());
        let Endpoint::Isolated(log) = &b.journal.endpoint else {
            panic!()
        };
        assert_eq!(log.anchor().sequence, 4);
    }
}

#[test]
fn unknown_publication_stays_pending_without_recreating_the_file() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    let (p, key) = prepare_export(&lab, &mut b);
    b.journal.cut = Some(transfer::Cut::Published);
    assert_eq!(
        b.transfer(&lab.caller(), &p, &key.secret),
        Err(Error::Pending)
    );
    let output = b.host.root.join("outbox/out-copy.bin");
    let collected = lab.dir.0.join("collected.bin");
    fs::rename(&output, &collected).unwrap();
    drop(b);
    let mut b = lab.connect(false).unwrap();
    assert_eq!(b.reconcile(), Err(Error::Pending));
    assert_eq!(b.status(&lab.caller(), &p), Err(Error::Pending));
    assert!(!output.exists());
    fs::rename(&collected, &output).unwrap();
    b.reconcile().unwrap();
    assert_eq!(b.status(&lab.caller(), &p), Ok(1));
}

#[test]
fn oversized_or_multiply_linked_inbox_files_are_refused() {
    let lab = Lab::new();
    let mut b = lab.connect(true).unwrap();
    let path = b.host.root.join("inbox/in-input.bin");
    lab.grant(&mut b, inbound());
    fs::write(&path, vec![9; MAX_BYTES + 1]).unwrap();
    assert!(matches!(
        b.review_transfer(&lab.caller(), "report", "first", inbound(), 0),
        Err(Error::Invalid)
    ));
    fs::write(&path, b"reviewed").unwrap();
    let link = b.host.root.join("inbox/another.bin");
    fs::hard_link(&path, &link).unwrap();
    assert!(matches!(
        b.review_transfer(&lab.caller(), "report", "first", inbound(), 0),
        Err(Error::Invalid)
    ));
    assert_eq!(fs::read(&link).unwrap(), b"reviewed");
}
