//! Coordinator-only backup. The caller must retain the latest checkpoint
//! outside this database and the independently administered audit volume.
use super::*;
use aegis_audit::managed::Anchor;
use rusqlite::backup::{Backup, StepResult};
use std::io::{self, Write};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    workspace: [u8; 16],
    schema: i32,
    journal: Anchor,
    archive_sha256: [u8; 32],
}

impl Endpoint {
    fn checkpoint(&mut self) -> Result<Anchor> {
        match self {
            #[cfg(windows)]
            Self::Service(c) => c.anchor().map_err(|_| Error::AuditUnavailable),
            #[cfg(windows)]
            Self::Process(_) => Err(Error::Incompatible),
            #[cfg(test)]
            Self::Isolated(log) => Ok(log.anchor()),
            #[cfg(test)]
            Self::Offline => Err(Error::AuditUnavailable),
        }
    }
}

fn checked_snapshot(db: &Connection, workspace: [u8; 16], peer: &mut Endpoint) -> Result<Anchor> {
    let id: [u8; 16] = db.query_row(
        "SELECT id FROM workspace_identity WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if id != workspace {
        return Err(Error::Denied);
    }
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM versions WHERE pending=1 UNION ALL SELECT 1 FROM exports WHERE result IS NULL)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::Pending);
    }
    let anchor = peer.checkpoint()?;
    peer.validate_history(db, workspace)?;
    if anchor != peer.checkpoint()? {
        return Err(Error::Conflict);
    }
    Ok(anchor)
}

fn archive(parent: &Path, create: bool) -> Result<(File, PathBuf)> {
    database_path(parent)?;
    let dir = parent.join("managed-backup");
    let pin = access::protect(&dir, create).map_err(|_| Error::Storage)?;
    let path = database_path(&dir)?;
    Ok((pin, path))
}

// Stream to a new private file. SQLite never opens an unverified archive
// and never sees sidecars supplied alongside one.
fn digest(path: &Path, mut out: impl Write) -> Result<[u8; 32]> {
    check_header(path)?;
    let mut options = fs::OpenOptions::new();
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
    let mut input = options.open(path).map_err(|_| Error::Storage)?;
    let meta = input.metadata().map_err(|_| Error::Storage)?;
    if !meta.is_file() || redirected(&meta) {
        return Err(Error::Invalid);
    }
    let mut buf = [0; 32 * 1024];
    let mut hash = Sha256::new();
    loop {
        let n = input.read(&mut buf).map_err(|_| Error::Storage)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(|_| Error::Storage)?;
    }
    Ok(hash.finalize().into())
}

impl ManagedBroker {
    /// A single SQLite read snapshot, checked against the current journal.
    /// Only a successful return issues an external checkpoint. Never reuse
    /// a failed destination or copy live database files directly.
    pub fn backup(&mut self, parent: &Path) -> Result<Checkpoint> {
        let workspace = self.host.workspace;
        let peer = &mut self.journal.endpoint;
        let source = self.store.db.transaction()?;
        let journal = checked_snapshot(&source, workspace, peer)?;
        let (_pin, path) = archive(parent, true)?;
        File::create_new(&path).map_err(|_| Error::Storage)?;
        let mut target = connect(&path)?;
        {
            let backup = Backup::new(&source, &mut target)?;
            if !matches!(backup.step(-1)?, StepResult::Done) {
                return Err(Error::Conflict);
            }
        }
        source.commit()?;
        // Keep the revision high-water mark, but never transfer authority.
        target.execute("UPDATE grants SET expires_ms=0, revision=revision+1", [])?;
        drop(target);
        let snapshot = Workspace::open(path.parent().ok_or(Error::Invalid)?)?;
        if checked_snapshot(&snapshot.db, workspace, peer)? != journal {
            return Err(Error::Conflict);
        }
        drop(snapshot);
        let archive_sha256 = digest(&path, io::sink())?;
        Ok(Checkpoint {
            workspace,
            schema: SCHEMA,
            journal,
            archive_sha256,
        })
    }

    /// Restore to a new root only. The original stays untouched. A caller
    /// must fetch the checkpoint independently and retire the original host
    /// before activating this root. The audit service is never reset here.
    #[cfg(windows)]
    pub fn restore_isolated(
        backup_parent: &Path,
        destination: &Path,
        checkpoint: &Checkpoint,
        pair: aegis_audit::managed::isolated::Pair,
    ) -> Result<()> {
        if pair.workspace != checkpoint.workspace {
            return Err(Error::Denied);
        }
        let client =
            aegis_audit::managed::isolated::Client::connect(pair).map_err(|_| Error::Denied)?;
        restore_into(
            backup_parent,
            destination,
            checkpoint,
            &mut Endpoint::Service(client),
        )
    }
}

pub(super) fn restore_into(
    backup_parent: &Path,
    destination: &Path,
    checkpoint: &Checkpoint,
    peer: &mut Endpoint,
) -> Result<()> {
    if checkpoint.schema != SCHEMA {
        return Err(Error::Incompatible);
    }
    if checkpoint.journal != peer.checkpoint()? {
        return Err(Error::AuditUnavailable);
    }
    let (_backup_pin, path) = archive(backup_parent, false)?;
    let root = destination.join("managed-v2");
    let _pin = access::provision(&root, true)?;
    // Keep unverified or incomplete output out of the normal startup path.
    let staging = root.join("recovery");
    fs::create_dir(&staging).map_err(|_| Error::Storage)?;
    let stage = staging.join(DATABASE);
    let mut file = File::create_new(&stage).map_err(|_| Error::Storage)?;
    if digest(&path, &mut file)? != checkpoint.archive_sha256 {
        return Err(Error::Storage);
    }
    file.sync_all().map_err(|_| Error::Storage)?;
    drop(file);
    let db = Workspace::open(&staging)?;
    if db.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM grants WHERE expires_ms<>0)",
        [],
        |r| r.get::<_, bool>(0),
    )? || checked_snapshot(&db.db, checkpoint.workspace, peer)? != checkpoint.journal
    {
        return Err(Error::Denied);
    }
    drop(db);
    // Both directories are protected and on one volume. Publish exactly
    // once, after checking the database, every receipt and the journal tip.
    let destination = root.join("data").join(DATABASE);
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let wide = |p: &Path| {
            p.as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<_>>()
        };
        // SAFETY: terminated local paths. Neither replacement nor cross-volume copy is enabled.
        if unsafe {
            MoveFileExW(
                wide(&stage).as_ptr(),
                wide(&destination).as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(Error::Storage);
        }
    }
    #[cfg(unix)]
    {
        fs::hard_link(&stage, &destination).map_err(|_| Error::Storage)?;
        fs::remove_file(stage).map_err(|_| Error::Storage)?;
    }
    Ok(())
}
