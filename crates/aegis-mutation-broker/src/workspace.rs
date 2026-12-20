//! Broker-only managed copies. This feature has no pipe, CLI or gateway route.
//! The host supplies a protected local directory, live authenticated grants and
//! an independent, idempotent journal. Document IDs are never filesystem paths.

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod access;
mod broker;
pub use broker::{Caller, Checkpoint, Edit, ManagedBroker, Review};

#[cfg(test)]
mod tests;

pub const CONTRACT: u16 = 2;
pub const MAX_BYTES: usize = 1024 * 1024;
const APPLICATION: i32 = 0x41454757; // AEGW
const SCHEMA: i32 = 3;
const DATABASE: &str = "documents.sqlite3";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    Conflict,
    ApprovalUsed,
    CheckStatus,
    AuditUnavailable,
    Pending,
    UnknownOperation,
    NotPublished,
    Incompatible,
    Storage,
}

type Result<T> = std::result::Result<T, Error>;

impl From<rusqlite::Error> for Error {
    fn from(_error: rusqlite::Error) -> Self {
        #[cfg(test)]
        eprintln!("workspace_sqlite_code={:?}", _error.sqlite_error_code());
        Self::Storage
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Import,
    Edit,
    Restore(i64),
    ImportFile(String),
    Export(String),
}

/// Exact review material. A caller's proposal is never proof of approval.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub contract: u16,
    pub workspace: [u8; 16],
    pub session: u32,
    pub user: String,
    pub agent: String,
    pub document: String,
    pub operation: String,
    pub approval: String,
    pub action: Action,
    pub base: i64,
    pub policy: i64,
    pub digest: [u8; 32],
    pub source: Option<[u8; 16]>,
}

impl Proposal {
    fn validate(&self, bytes: &[u8]) -> Result<()> {
        if self.contract != CONTRACT
            || self.session == 0
            || self.policy <= 0
            || self.base < 0
            || self.base == i64::MAX
            || ![
                &self.user,
                &self.agent,
                &self.document,
                &self.operation,
                &self.approval,
            ]
            .iter()
            .all(|s| valid_id(s))
            || bytes.len() > MAX_BYTES
            || self.digest != <[u8; 32]>::from(Sha256::digest(bytes))
        {
            return Err(Error::Invalid);
        }
        if self.source.is_some() != matches!(self.action, Action::ImportFile(_)) {
            return Err(Error::Invalid);
        }
        self.action.selector()?;
        match self.action {
            Action::Import | Action::ImportFile(_) if self.base == 0 => Ok(()),
            Action::Export(_) if self.base > 0 => Ok(()),
            Action::Edit if self.base > 0 => Ok(()),
            Action::Restore(from) if from > 0 && from < self.base => Ok(()),
            _ => Err(Error::Invalid),
        }
    }

    fn fingerprint(&self) -> Result<[u8; 32]> {
        let encoded = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        Ok(Sha256::digest(encoded).into())
    }

    fn authorize(
        &self,
        db: &Connection,
        authority: &impl Authority,
        approval_required: bool,
    ) -> Result<()> {
        let grant = authority.current_grant(db).ok_or(Error::Denied)?;
        if self.contract != CONTRACT
            || grant.negotiated_contract != CONTRACT
            || grant.user != self.user
            || grant.agent != self.agent
            || grant.document != self.document
            || grant.policy != self.policy
            || grant.action != self.action
        {
            return Err(Error::Denied);
        }
        let mut expiry = grant.expires_ms;
        if approval_required {
            let approval = authority.lookup(&self.approval).ok_or(Error::Denied)?;
            if approval.exact != *self {
                return Err(Error::Denied);
            }
            expiry = expiry.min(approval.expires_ms);
        }
        let now = aegis_core::now_unix_ms();
        if now == 0 || now >= expiry {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 184
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

struct Grant {
    pub negotiated_contract: u16,
    pub user: String,
    pub agent: String,
    pub document: String,
    pub action: Action,
    pub policy: i64,
    pub expires_ms: u128,
}

struct Approval {
    pub exact: Proposal,
    pub expires_ms: u128,
}

/// Implement on the trusted broker side, scoped to the authenticated session.
/// Re-read the current grant and immutable approval on every call.
trait Authority {
    fn current_grant(&self, db: &Connection) -> Option<Grant>;
    fn lookup(&self, approval: &str) -> Option<Approval>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Intent,
    Completion,
}

#[derive(Debug, PartialEq, Eq)]
struct Event<'a> {
    pub operation: &'a str,
    pub phase: Phase,
    pub approval: &'a str,
    pub agent: &'a str,
    pub verify_only: bool,
    pub fingerprint: [u8; 32],
    pub generation: i64,
}

/// Confirm durable storage keyed by (operation, phase). A repeated key must
/// match the original event exactly. Implementations must bound their wait,
/// fail on any uncertainty and never re-enter the workspace.
trait Journal {
    fn confirm(&mut self, event: Event<'_>) -> bool;
}

struct Workspace {
    db: Connection,
}

// The service must provision and protect the parent before use. There is no
// general open-by-path operation for agents. Reject aliases even in fixtures.
fn database_path(root: &Path) -> Result<PathBuf> {
    if !root.is_absolute()
        || root
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(Error::Invalid);
    }
    #[cfg(windows)]
    if !matches!(root.components().next(), Some(std::path::Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(_)))
    {
        return Err(Error::Invalid);
    }
    for ancestor in root.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| Error::Storage)?;
        if !meta.is_dir() || redirected(&meta) {
            return Err(Error::Invalid);
        }
    }
    Ok(root.join(DATABASE))
}

fn redirected(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

// Check the on-disk format before SQLite could run recovery on a newer store.
// Both values are checked again inside each transaction under the write lock.
fn check_header(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
    if !meta.is_file() || redirected(&meta) {
        return Err(Error::Invalid);
    }
    let mut header = [0u8; 100];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut header))
        .map_err(|_| Error::Incompatible)?;
    if header[..16] != *b"SQLite format 3\0"
        || header[18..20] != [1, 1]
        || header[60..64] != SCHEMA.to_be_bytes()
        || header[68..72] != APPLICATION.to_be_bytes()
    {
        return Err(Error::Incompatible);
    }
    Ok(())
}

fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_secs(2))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF;
                      PRAGMA temp_store=MEMORY;
                      PRAGMA foreign_keys=ON;
                      PRAGMA synchronous=EXTRA;",
    )?;
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if mode != "delete"
        || db.query_row("PRAGMA synchronous", [], |r| r.get::<_, i32>(0))? != 3
        || db.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, i32>(0))? != 1
    {
        return Err(Error::Incompatible);
    }
    Ok(db)
}

impl Workspace {
    /// Provision only in a fresh private, local broker directory. Never create
    /// a store implicitly after an open failure or reuse unrelated sidecars.
    pub fn create(root: &Path) -> Result<Self> {
        let path = database_path(root)?;
        if fs::read_dir(root)
            .map_err(|_| Error::Storage)?
            .next()
            .is_some()
        {
            return Err(Error::Conflict);
        }
        fs::File::create_new(&path).map_err(|_| Error::Storage)?;
        let mut db = connect(&path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("workspace/schema.sql"))?;
        tx.pragma_update(None, "application_id", APPLICATION)?;
        tx.pragma_update(None, "user_version", SCHEMA)?;
        tx.commit()?;
        Ok(Self { db })
    }

    pub fn open(root: &Path) -> Result<Self> {
        let path = database_path(root)?;
        check_header(&path)?;
        let mut store = Self {
            db: connect(&path)?,
        };
        let tx = store.begin()?;
        let integrity: String = tx.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        if integrity != "ok"
            || tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
                [],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::Storage);
        }
        tx.commit()?;
        Ok(store)
    }

    fn begin(&mut self) -> Result<Transaction<'_>> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let app: i32 = tx.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let version: i32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if (app, version) != (APPLICATION, SCHEMA) {
            return Err(Error::Incompatible);
        }
        Ok(tx)
    }

    /// Import approved bytes, edit a managed copy, or restore an earlier
    /// version as a new generation. There is no path or overwrite argument.
    pub fn apply(
        &mut self,
        proposal: &Proposal,
        bytes: &[u8],
        auth: &impl Authority,
        journal: &mut impl Journal,
    ) -> Result<i64> {
        proposal.validate(bytes)?;
        proposal.authorize(&self.db, auth, false)?;
        let hash = proposal.fingerprint()?;
        let next = proposal.base + 1;
        let tx = self.begin()?;
        proposal.authorize(&tx, auth, false)?;
        if let Some(old) = receipt(&tx, &proposal.operation)? {
            return Err(if old.fingerprint == hash {
                Error::CheckStatus
            } else {
                Error::Conflict
            });
        }
        proposal.authorize(&tx, auth, true)?;
        preconditions(&tx, proposal, bytes)?;
        if !journal.confirm(Event {
            operation: &proposal.operation,
            phase: Phase::Intent,
            approval: &proposal.approval,
            agent: &proposal.agent,
            verify_only: false,
            fingerprint: hash,
            generation: next,
        }) {
            return Err(Error::AuditUnavailable);
        }
        // A grant may have expired or been revoked while the journal flushed.
        proposal.authorize(&tx, auth, true)?;
        let changed = if matches!(proposal.action, Action::Import | Action::ImportFile(_)) {
            tx.execute(
                "INSERT INTO documents(id,owner,generation,policy) VALUES(?1,?2,1,?3)",
                params![proposal.document, proposal.user, proposal.policy],
            )?
        } else {
            tx.execute(
                "UPDATE documents SET generation=?1, policy=?2
                        WHERE id=?3 AND owner=?4 AND generation=?5 AND policy<=?2",
                params![
                    next,
                    proposal.policy,
                    proposal.document,
                    proposal.user,
                    proposal.base
                ],
            )?
        };
        if changed != 1 {
            return Err(Error::Conflict);
        }
        let review = serde_json::to_vec(proposal).map_err(|_| Error::Invalid)?;
        tx.execute("INSERT INTO versions(document,generation,operation,approval,fingerprint,content,pending,agent,review)
                    VALUES(?1,?2,?3,?4,?5,?6,1,?7,?8)",
            params![proposal.document, next, proposal.operation, proposal.approval, hash, bytes, proposal.agent,review])?;
        proposal.authorize(&tx, auth, true)?;
        // The commit result may be ambiguous. Never repeat it on that basis.
        tx.commit().map_err(|_| Error::CheckStatus)?;
        self.status(proposal, auth, journal)
            .map_err(|err| match err {
                Error::Pending => Error::Pending,
                _ => Error::CheckStatus,
            })
    }

    /// A retry checks an authenticated receipt. It never reapplies a change,
    /// consumes another approval or exposes the stored document.
    pub fn status(
        &mut self,
        proposal: &Proposal,
        auth: &impl Authority,
        journal: &mut impl Journal,
    ) -> Result<i64> {
        proposal.authorize(&self.db, auth, false)?;
        let tx = self.begin()?;
        proposal.authorize(&tx, auth, false)?;
        let old = receipt(&tx, &proposal.operation)?.ok_or(Error::UnknownOperation)?;
        if old.fingerprint != proposal.fingerprint()? {
            return Err(Error::Conflict);
        }
        let generation = old.generation;
        confirm(&tx, journal, &proposal.operation, old)?;
        tx.commit().map_err(|_| Error::CheckStatus)?;
        proposal.authorize(&self.db, auth, false)?;
        Ok(generation)
    }

    /// Broker maintenance, including after a client loses its grant. Return no
    /// document data. Each delivery is independent, bounded and restartable.
    pub fn reconcile(&mut self, journal: &mut impl Journal) -> Result<()> {
        let tx = self.begin()?;
        let mut query = tx.prepare("SELECT operation FROM versions WHERE pending=1 LIMIT 32")?;
        let work = query
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(query);
        tx.commit()?;
        let mut failed = false;
        for id in work {
            let tx = self.begin()?;
            let old = receipt(&tx, &id)?.ok_or(Error::Storage)?;
            if old.pending {
                match confirm(&tx, journal, &id, old) {
                    Err(Error::Pending) => failed = true,
                    result => result?,
                }
            }
            tx.commit().map_err(|_| Error::CheckStatus)?;
        }
        let remaining: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM versions WHERE pending=1)",
            [],
            |r| r.get(0),
        )?;
        if failed || remaining {
            Err(Error::Pending)
        } else {
            Ok(())
        }
    }
}

fn preconditions(tx: &Transaction<'_>, p: &Proposal, bytes: &[u8]) -> Result<()> {
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM versions WHERE approval=?1 UNION ALL SELECT 1 FROM exports WHERE approval=?1)",
        [&p.approval],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::ApprovalUsed);
    }
    let current = tx
        .query_row(
            "SELECT owner,generation,policy FROM documents WHERE id=?1",
            [&p.document],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    if let Some((owner, generation, policy)) = current {
        if p.user != owner || p.policy < policy {
            return Err(Error::Denied);
        }
        // A stale proposal can never succeed, even if completion is pending.
        // Only a proposal for the new head can wait for reconciliation.
        if p.base != generation {
            return Err(Error::Conflict);
        }
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM versions WHERE document=?1 AND pending=1 UNION ALL SELECT 1 FROM exports WHERE document=?1 AND result IS NULL)",
            [&p.document],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Pending);
        }
    } else if !matches!(p.action, Action::Import | Action::ImportFile(_)) {
        return Err(Error::Conflict);
    }
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM exports WHERE operation=?1)",
        [&p.operation],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::Conflict);
    }
    if let Action::Restore(from) = p.action {
        let matches: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM versions WHERE document=?1 AND generation=?2 AND content=?3)",
            params![p.document,from,bytes], |r| r.get(0))?;
        if !matches {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

struct Receipt {
    agent: String,
    approval: String,
    generation: i64,
    fingerprint: [u8; 32],
    pending: bool,
}

fn receipt(tx: &Transaction<'_>, operation: &str) -> Result<Option<Receipt>> {
    Ok(tx
        .query_row(
            "SELECT generation,fingerprint,pending,agent,approval FROM versions WHERE operation=?1",
            [operation],
            |r| {
                Ok(Receipt {
                    generation: r.get(0)?,
                    fingerprint: r.get(1)?,
                    pending: r.get(2)?,
                    agent: r.get(3)?,
                    approval: r.get(4)?,
                })
            },
        )
        .optional()?)
}

fn confirm(
    tx: &Transaction<'_>,
    journal: &mut impl Journal,
    operation: &str,
    old: Receipt,
) -> Result<()> {
    if !journal.confirm(Event {
        operation,
        phase: Phase::Completion,
        approval: &old.approval,
        agent: &old.agent,
        verify_only: !old.pending,
        fingerprint: old.fingerprint,
        generation: old.generation,
    }) {
        return Err(if old.pending {
            Error::Pending
        } else {
            Error::AuditUnavailable
        });
    }
    if old.pending
        && tx.execute(
            "UPDATE versions SET pending=0 WHERE operation=?1 AND pending=1",
            [operation],
        )? != 1
    {
        return Err(Error::Storage);
    }
    Ok(())
}
