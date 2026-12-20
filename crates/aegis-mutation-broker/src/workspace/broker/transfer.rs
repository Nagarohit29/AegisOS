//! File handoff through pre-provisioned private slots. No caller paths.
//! Reserve the operation before publication and never publish during recovery.
use super::*;
use std::io::{self, Write};

impl Action {
    pub(in crate::workspace) fn selector(&self) -> Result<String> {
        match self {
            Self::ImportFile(slot) | Self::Export(slot) => {
                if slot.is_empty()
                    || slot.len() > 48
                    || !slot
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    return Err(Error::Invalid);
                }
                Ok(slot.clone())
            }
            Self::Restore(from) if *from > 0 => Ok(from.to_string()),
            Self::Restore(_) => Err(Error::Invalid),
            Self::Import | Self::Edit => Ok(String::new()),
        }
    }
    pub(super) fn is_transfer(&self) -> bool {
        matches!(self, Self::ImportFile(_) | Self::Export(_))
    }
}

fn slot_path(root: &Path, action: &Action) -> Result<PathBuf> {
    let slot = action.selector()?;
    let (dir, prefix) = match action {
        Action::ImportFile(_) => ("inbox", "in"),
        Action::Export(_) => ("outbox", "out"),
        _ => return Err(Error::Invalid),
    };
    let dir = root.join(dir);
    database_path(&dir)?;
    Ok(dir.join(format!("{prefix}-{slot}.bin")))
}

fn regular(file: &File) -> io::Result<[u8; 16]> {
    let meta = file.metadata()?;
    if !meta.is_file() || redirected(&meta) || meta.len() > MAX_BYTES as u64 {
        return Err(io::Error::other("private regular file required"));
    }
    #[cfg(windows)]
    let (volume, index, links) = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the borrowed file stays open until the metadata is copied.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        (
            u64::from(info.dwVolumeSerialNumber),
            (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            u64::from(info.nNumberOfLinks),
        )
    };
    #[cfg(unix)]
    let (volume, index, links) = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.nlink())
    };
    if links != 1 || index == 0 {
        return Err(io::Error::other("single file required"));
    }
    let mut stamp = [0; 16];
    stamp[..8].copy_from_slice(&volume.to_le_bytes());
    stamp[8..].copy_from_slice(&index.to_le_bytes());
    Ok(stamp)
}

struct Snapshot {
    _file: File,
    stamp: [u8; 16],
    bytes: Vec<u8>,
}
fn snapshot(path: &Path) -> io::Result<Snapshot> {
    let m = fs::symlink_metadata(path)?;
    if redirected(&m) || !m.is_file() {
        return Err(io::Error::other("invalid handoff file"));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        opts.share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(path)?;
    let stamp = regular(&file)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES || regular(&file)? != stamp {
        return Err(io::Error::other("file changed"));
    }
    Ok(Snapshot {
        _file: file,
        stamp,
        bytes,
    })
}

fn version(db: &Connection, doc: &str, generation: i64, owner: &str) -> Result<Vec<u8>> {
    db.query_row("SELECT v.content FROM versions v JOIN documents d ON v.document=d.id
                  WHERE d.id=?1 AND d.generation=?2 AND d.owner=?3 AND v.generation=?2 AND v.pending=0",
        params![doc,generation,owner],|r|r.get(0)).optional()?.ok_or(Error::Conflict)
}

pub(super) fn exists(db: &Connection, operation: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM exports WHERE operation=?1)",
        [operation],
        |r| r.get(0),
    )?)
}

fn available(db: &Connection, root: &Path, action: &Action) -> Result<()> {
    let empty = matches!(fs::symlink_metadata(slot_path(root,action)?),Err(e) if e.kind()==io::ErrorKind::NotFound);
    if !empty
        || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM exports WHERE slot=?1)",
            [action.selector()?],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

impl ManagedBroker {
    /// An operator places inbox files before review. An export reads only
    /// the current committed version. No document bytes leave this call.
    pub fn review_transfer(
        &mut self,
        caller: &Caller<'_>,
        document: &str,
        operation: &str,
        action: Action,
        base: i64,
    ) -> Result<Review> {
        self.require_independent_transfer()?;
        if !action.is_transfer() || !valid_id(operation) {
            return Err(Error::Invalid);
        }
        let grant = self.host.grant(&self.store.db, caller, document, &action)?;
        let (source, bytes) = match action {
            Action::ImportFile(_) => {
                let input =
                    snapshot(&slot_path(&self.host.root, &action)?).map_err(|_| Error::Invalid)?;
                (Some(input.stamp), input.bytes)
            }
            Action::Export(_) => {
                available(&self.store.db, &self.host.root, &action)?;
                (None, version(&self.store.db, document, base, &grant.user)?)
            }
            _ => return Err(Error::Invalid),
        };
        self.review_bytes(
            caller,
            Edit {
                document,
                operation,
                action,
                base,
                bytes: &bytes,
            },
            source,
        )
    }

    fn require_independent_transfer(&self) -> Result<()> {
        #[cfg(windows)]
        if matches!(self.journal.endpoint, Endpoint::Process(_)) {
            return Err(Error::Incompatible);
        }
        Ok(())
    }

    pub fn transfer(&mut self, caller: &Caller<'_>, p: &Proposal, secret: &str) -> Result<i64> {
        self.require_independent_transfer()?;
        let auth = Auth {
            host: &self.host,
            caller,
            proposal: p,
            proof: None,
        };
        p.authorize(&self.store.db, &auth, false)?;
        match &p.action {
            Action::ImportFile(_) => {
                let input = snapshot(&slot_path(&self.host.root, &p.action)?)
                    .map_err(|_| Error::Conflict)?;
                if p.source != Some(input.stamp) {
                    return Err(Error::Conflict);
                }
                self.apply_bytes(caller, p, &input.bytes, secret)
            }
            Action::Export(_) => {
                let bytes = version(&self.store.db, &p.document, p.base, &p.user)?;
                p.validate(&bytes)?;
                let auth = Auth {
                    proof: Some((secret, bytes.len() as u64)),
                    ..auth
                };
                release(&mut self.store, &mut self.journal, &auth, &bytes)
            }
            _ => Err(Error::Invalid),
        }
    }
}

struct Stage {
    reserved: bool,
    path: PathBuf,
    stamp: [u8; 16],
}
impl Stage {
    fn path(root: &Path, approval: &str) -> Result<PathBuf> {
        // This path is derived from a verified approval in the private
        // directory. Never follow or truncate a file left by another call.
        approval_dir(root, approval)?;
        let dir = root.join("staging");
        database_path(&dir)?;
        Ok(dir.join(format!("stage-{approval}.tmp")))
    }
    fn create(root: &Path, approval: &str, bytes: &[u8]) -> Result<Self> {
        let path = Self::path(root, approval)?;
        let mut file = File::create_new(&path).map_err(|_| Error::Storage)?;
        let stage = Self {
            reserved: false,
            stamp: regular(&file).map_err(|_| Error::Storage)?,
            path,
        };
        let result = file.write_all(bytes).and_then(|_| file.sync_all());
        drop(file);
        result.map_err(|_| Error::Storage)?;
        let checked = snapshot(&stage.path).map_err(|_| Error::Storage)?;
        if checked.stamp != stage.stamp || checked.bytes != bytes {
            return Err(Error::Storage);
        }
        Ok(stage)
    }
    fn publish(&self, destination: &Path) -> Result<()> {
        #[cfg(windows)]
        {
            use aegis_windows::{WindowsMutationAdapter, rename_handle_pinned};
            let dir = destination.parent().ok_or(Error::Invalid)?;
            let leaf = destination.file_name().ok_or(Error::Invalid)?;
            let adapter = WindowsMutationAdapter::new();
            let info = adapter
                .inspect_path(&self.path)
                .map_err(|_| Error::Storage)?
                .ok_or(Error::Storage)?;
            let parent = adapter
                .inspect_path(dir)
                .map_err(|_| Error::Storage)?
                .ok_or(Error::Storage)?;
            if info.volume_serial.to_le_bytes() != self.stamp[..4]
                || info.file_index.to_le_bytes() != self.stamp[8..]
            {
                return Err(Error::Conflict);
            }
            rename_handle_pinned(&self.path, dir, leaf, Some(&info), Some(&parent))
                .map_err(|_| Error::Conflict)?;
        }
        #[cfg(unix)]
        {
            // Test builds only. The Windows adapter is the shipping path.
            fs::hard_link(&self.path, destination).map_err(|_| Error::Conflict)?;
            fs::remove_file(&self.path).map_err(|_| Error::Storage)?;
        }
        Ok(())
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if !self.reserved && snapshot(&self.path).is_ok_and(|s| s.stamp == self.stamp) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn audit_record(p: &Proposal, stamp: [u8; 16]) -> Result<Record> {
    let mut binding = Sha256::new();
    binding.update(b"AegisOS managed export v1");
    binding.update(p.fingerprint()?);
    binding.update(stamp);
    Ok(Record {
        operation: p.operation.clone(),
        agent: p.agent.clone(),
        generation: p.base,
        fingerprint: binding.finalize().into(),
    })
}

struct Export {
    proposal: Proposal,
    stamp: [u8; 16],
    result: Option<bool>,
}
fn lookup(db: &Connection, operation: &str) -> Result<Export> {
    let mut stmt = db.prepare(
        "SELECT e.review,e.stamp,e.result,e.approval,e.slot,e.document,e.generation,
        v.content,d.owner,d.generation FROM exports e JOIN versions v
        ON e.document=v.document AND e.generation=v.generation JOIN documents d ON e.document=d.id
        WHERE e.operation=?1",
    )?;
    let mut rows = stmt.query([operation])?;
    let row = rows.next()?.ok_or(Error::UnknownOperation)?;
    let p: Proposal =
        serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::Storage)?;
    p.validate(&row.get::<_, Vec<u8>>(7)?)
        .map_err(|_| Error::Storage)?;
    if !matches!(p.action, Action::Export(_))
        || p.operation != operation
        || p.approval != row.get::<_, String>(3)?
        || p.action.selector()? != row.get::<_, String>(4)?
        || p.document != row.get::<_, String>(5)?
        || p.base != row.get::<_, i64>(6)?
        || p.user != row.get::<_, String>(8)?
        || p.base > row.get::<_, i64>(9)?
    {
        return Err(Error::Storage);
    }
    Ok(Export {
        proposal: p,
        stamp: row.get(1)?,
        result: row.get(2)?,
    })
}

pub(super) fn verify_exports(
    peer: &mut Endpoint,
    db: &Connection,
    workspace: [u8; 16],
) -> Result<usize> {
    let mut count = 0;
    let mut stmt = db.prepare("SELECT operation FROM exports")?;
    for op in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let export = lookup(db, &op?)?;
        if export.proposal.workspace != workspace {
            return Err(Error::Storage);
        }
        let record = audit_record(&export.proposal, export.stamp)?;
        let matched = match export.result {
            Some(true) => peer.check(Step::Verify, &record),
            Some(false) => peer.check(Step::VerifyCancelled, &record),
            None => peer.check(Step::Verify, &record) || peer.check(Step::VerifyCancelled, &record),
        };
        if matched {
            count += 1
        } else if export.result.is_some() || !peer.check(Step::HasIntent, &record) {
            return Err(Error::AuditUnavailable);
        }
    }
    Ok(count)
}

fn release(
    store: &mut Workspace,
    journal: &mut IndependentJournal,
    auth: &Auth<'_>,
    bytes: &[u8],
) -> Result<i64> {
    let p = auth.proposal;
    let tx = store.begin()?;
    p.authorize(&tx, auth, false)?;
    if exists(&tx, &p.operation)? {
        return Err(if lookup(&tx, &p.operation)?.proposal == *p {
            Error::CheckStatus
        } else {
            Error::Conflict
        });
    }
    if receipt(&tx, &p.operation)?.is_some() {
        return Err(Error::Conflict);
    }
    p.authorize(&tx, auth, true)?;
    preconditions(&tx, p, bytes)?;
    if version(&tx, &p.document, p.base, &p.user)? != bytes {
        return Err(Error::Conflict);
    }
    available(&tx, &journal.root, &p.action)?;
    let mut stage = Stage::create(&journal.root, &p.approval, bytes)?;
    let record = audit_record(p, stage.stamp)?;
    if !journal.endpoint.check(Step::Intent, &record) {
        return Err(Error::AuditUnavailable);
    }
    p.authorize(&tx, auth, true)?;
    tx.execute(
        "INSERT INTO exports(operation,approval,slot,document,generation,review,stamp)
                VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            p.operation,
            p.approval,
            p.action.selector()?,
            p.document,
            p.base,
            serde_json::to_vec(p).map_err(|_| Error::Invalid)?,
            stage.stamp
        ],
    )?;
    // The durable reservation consumes the one-use approval. Only this
    // invocation may publish. Preserve the staged identity on an ambiguous
    // commit so that recovery can distinguish cancellation from lost output.
    stage.reserved = true;
    tx.commit().map_err(|_| Error::CheckStatus)?;
    #[cfg(test)]
    if journal.cut == Some(Cut::Reserved) {
        return Err(Error::Pending);
    }
    let tx = store.begin().map_err(|_| Error::CheckStatus)?;
    let reserved = lookup(&tx, &p.operation)?;
    if reserved.result.is_some() || reserved.proposal != *p || reserved.stamp != stage.stamp {
        return Err(Error::CheckStatus);
    }
    let destination = slot_path(&journal.root, &p.action)?;
    if p.authorize(&tx, auth, true).is_ok() {
        // A failed or interrupted rename is resolved only by checking
        // the committed file identity and digest, never by retrying it.
        let _ = stage.publish(&destination);
    }
    #[cfg(test)]
    if journal.cut == Some(Cut::Published) {
        return Err(Error::Pending);
    }
    let published = resolve(&tx, journal, reserved)?;
    tx.commit().map_err(|_| Error::CheckStatus)?;
    p.authorize(&store.db, auth, false)?;
    if published {
        Ok(p.base)
    } else {
        Err(Error::NotPublished)
    }
}

// Verify the receipt even on repeated status reads. A cancelled release
// cannot be reported as a successful delivery after journal replay.
fn resolve(tx: &Transaction<'_>, journal: &mut IndependentJournal, export: Export) -> Result<bool> {
    let p = &export.proposal;
    let record = audit_record(p, export.stamp)?;
    let peer = &mut journal.endpoint;
    if let Some(success) = export.result {
        let step = if success {
            Step::Verify
        } else {
            Step::VerifyCancelled
        };
        return if peer.check(step, &record) {
            Ok(success)
        } else {
            Err(Error::AuditUnavailable)
        };
    }
    // A durable acknowledgement is authoritative even if an operator
    // already collected the file before the local commit was acknowledged.
    let present = if peer.check(Step::Verify, &record) {
        true
    } else if peer.check(Step::VerifyCancelled, &record) {
        false
    } else {
        let unpublished = || -> Result<bool> {
            // Absence alone is ambiguous. A matching private stage proves
            // that the no-overwrite move did not take place.
            let stage =
                snapshot(&Stage::path(&journal.root, &p.approval)?).map_err(|_| Error::Pending)?;
            if stage.stamp != export.stamp || p.validate(&stage.bytes).is_err() {
                return Err(Error::Pending);
            }
            Ok(false)
        };
        match snapshot(&slot_path(&journal.root, &p.action)?) {
            Ok(file) if file.stamp != export.stamp => unpublished()?,
            Ok(file) => {
                if p.validate(&file.bytes).is_err() {
                    return Err(Error::Pending);
                }
                true
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => unpublished()?,
            Err(_) => return Err(Error::Pending),
        }
    };
    approvals(&journal.root, &p.approval)?
        .mark_managed_committed(&p.approval, &hex(&p.fingerprint()?))
        .map_err(|_| Error::Pending)?;
    let step = if present {
        Step::Complete
    } else {
        Step::Cancel
    };
    if !peer.check(step, &record) {
        return Err(Error::Pending);
    }
    if !present {
        // Remove only the reserved private file after a confirmed cancellation.
        drop(Stage {
            path: Stage::path(&journal.root, &p.approval)?,
            stamp: export.stamp,
            reserved: false,
        });
    }
    #[cfg(test)]
    if journal.cut == Some(Cut::Acknowledged) {
        return Err(Error::Pending);
    }
    if tx.execute(
        "UPDATE exports SET result=?1 WHERE operation=?2 AND result IS NULL",
        params![present, p.operation],
    )? != 1
    {
        return Err(Error::Storage);
    }
    Ok(present)
}

pub(super) fn status(
    store: &mut Workspace,
    journal: &mut IndependentJournal,
    auth: &Auth<'_>,
) -> Result<i64> {
    let p = auth.proposal;
    let tx = store.begin()?;
    p.authorize(&tx, auth, false)?;
    let export = lookup(&tx, &p.operation)?;
    if export.proposal != *p {
        return Err(Error::Conflict);
    }
    let published = resolve(&tx, journal, export)?;
    tx.commit().map_err(|_| Error::CheckStatus)?;
    p.authorize(&store.db, auth, false)?;
    if published {
        Ok(p.base)
    } else {
        Err(Error::NotPublished)
    }
}

pub(super) fn reconcile(store: &mut Workspace, journal: &mut IndependentJournal) -> Result<()> {
    let ops = {
        let mut stmt = store
            .db
            .prepare("SELECT operation FROM exports WHERE result IS NULL LIMIT 32")?;
        stmt.query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?
    };
    for op in ops {
        let tx = store.begin()?;
        let export = lookup(&tx, &op)?;
        if export.result.is_none() {
            resolve(&tx, journal, export)?;
        }
        tx.commit().map_err(|_| Error::CheckStatus)?;
    }
    if store.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM exports WHERE result IS NULL)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        Err(Error::Pending)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Cut {
    Reserved,
    Published,
    Acknowledged,
}
