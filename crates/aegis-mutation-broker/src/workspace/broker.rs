//! Trusted in-process coordinator. No command-line, HTTP or named-pipe
//! handler can issue grants, approve a review, or supply a storage path.
use super::*;
mod recovery;
mod transfer;
pub use recovery::Checkpoint;

#[cfg(test)]
mod tests;
use aegis_audit::managed::{Record, Step};
use aegis_core::now_unix_ms;
use aegis_runtime::{
    agent_store::AgentStore,
    approval_store::{
        ApprovalBinding, ApprovalScope, ApprovalStore, IssuedApproval, PendingApproval,
    },
    session_context::SessionContext,
};
use std::fs::File;

/// Established by the trusted host after explicit capability negotiation.
/// Only the current call borrows the bearer token. Never serialize this type.
pub struct Caller<'a> {
    pub session: &'a SessionContext,
    pub token: &'a str,
    pub contract: u16,
}

pub struct Edit<'a> {
    pub document: &'a str,
    pub operation: &'a str,
    pub action: Action,
    pub base: i64,
    pub bytes: &'a [u8],
}

pub struct Review {
    exact: Proposal,
    reservation: PendingApproval,
    len: u64,
}

impl Review {
    pub fn proposal(&self) -> &Proposal {
        &self.exact
    }
}

impl Action {
    fn purpose(&self) -> &'static str {
        match self {
            Self::Import => "managed_import",
            Self::ImportFile(_) => "managed_file_import",
            Self::Export(_) => "managed_export",
            Self::Edit => "managed_edit",
            Self::Restore(_) => "managed_restore",
        }
    }
}

impl Proposal {
    fn binding(&self, len: u64) -> Result<ApprovalBinding> {
        Ok(ApprovalBinding {
            agent_id: self.agent.clone(),
            user_sid: self.user.clone(),
            plan_hash: hex(&self.fingerprint()?),
            action: self.action.purpose().into(),
            source_path: None,
            destination_path: None,
            source_identity: None,
            destination_identity: Some(self.document.clone()),
            staged_artifact_id: Some(self.operation.clone()),
            staged_artifact_hash: Some(hex(&self.digest)),
            staged_artifact_len: Some(len),
            conflict: None,
            approval_level: "user".into(),
            scope: ApprovalScope::ManagedDocument,
            protected_os: false,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn approval_dir(root: &Path, id: &str) -> Result<PathBuf> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Error::Invalid);
    }
    Ok(root.join("approvals").join(id))
}

fn approvals(root: &Path, id: &str) -> Result<ApprovalStore> {
    let path = approval_dir(root, id)?;
    database_path(&path)?;
    ApprovalStore::load(path).map_err(|_| Error::Storage)
}

fn identity(session: &SessionContext) -> Result<(&str, &str, u32)> {
    session.require_user_session().map_err(|_| Error::Denied)?;
    let context = session.request_context();
    let sid = context.user_sid.as_deref().ok_or(Error::Denied)?;
    let session_id = context.session_id.ok_or(Error::Denied)?;
    if session_id == 0 || !valid_id(sid) || !valid_id(&context.agent_id) {
        return Err(Error::Denied);
    }
    Ok((&context.agent_id, sid, session_id))
}

struct Host {
    agents: PathBuf,
    root: PathBuf,
    workspace: [u8; 16],
    _pin: File,
}

impl Host {
    fn registered(&self, session: &SessionContext, token: Option<&str>) -> Result<()> {
        let (agent, _, _) = identity(session)?;
        database_path(&self.agents)?;
        let agents = AgentStore::load(&self.agents).map_err(|_| Error::Denied)?;
        if token.is_some_and(|t| {
            agents
                .authenticate(t)
                .is_none_or(|record| record.id != agent)
        }) || !agents
            .policy_engine()
            .map_err(|_| Error::Denied)?
            .agent_is_enabled(agent)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn grant(
        &self,
        db: &Connection,
        caller: &Caller<'_>,
        document: &str,
        action: &Action,
    ) -> Result<Grant> {
        if caller.contract != CONTRACT || !valid_id(document) {
            return Err(Error::Denied);
        }
        self.registered(caller.session, Some(caller.token))?;
        let (agent, user, _) = identity(caller.session)?;
        let (revision,expires):(i64,i64)=db.query_row(
            "SELECT revision,expires_ms FROM grants WHERE document=?1 AND agent=?2 AND owner=?3 AND action=?4 AND selector=?5",
            params![document,agent,user,action.purpose(),action.selector()?],|r| Ok((r.get(0)?,r.get(1)?)))
            .optional()?.ok_or(Error::Denied)?;
        let now = now_unix_ms();
        if now == 0 || expires <= 0 || now >= expires as u128 {
            return Err(Error::Denied);
        }
        Ok(Grant {
            negotiated_contract: caller.contract,
            user: user.into(),
            agent: agent.into(),
            document: document.into(),
            action: action.clone(),
            policy: revision,
            expires_ms: expires as u128,
        })
    }
}

struct Auth<'a> {
    host: &'a Host,
    caller: &'a Caller<'a>,
    proposal: &'a Proposal,
    proof: Option<(&'a str, u64)>,
}

impl Authority for Auth<'_> {
    fn current_grant(&self, db: &Connection) -> Option<Grant> {
        let p = self.proposal;
        if p.workspace != self.host.workspace || p.session != identity(self.caller.session).ok()?.2
        {
            return None;
        }
        self.host
            .grant(db, self.caller, &p.document, &p.action)
            .ok()
    }

    fn lookup(&self, approval: &str) -> Option<Approval> {
        let (secret, len) = self.proof?;
        let binding = self.proposal.binding(len).ok()?;
        let issued = approvals(&self.host.root, approval).ok()?;
        let expires_ms = issued
            .verify_managed(approval, secret, &binding, now_unix_ms())
            .ok()?;
        Some(Approval {
            exact: self.proposal.clone(),
            expires_ms,
        })
    }
}

enum Endpoint {
    #[cfg(windows)]
    Process(aegis_audit::managed::Client),
    #[cfg(windows)]
    Service(aegis_audit::managed::isolated::Client),
    #[cfg(test)]
    Isolated(Box<aegis_audit::managed::Ledger>),
    #[cfg(test)]
    Offline,
}

impl Endpoint {
    // Check the two stores together. A valid but older backup of either
    // store must not authorize a new write. An intent without a local commit
    // can legitimately be left behind after a rollback.
    fn validate_history(&mut self, db: &Connection, workspace: [u8; 16]) -> Result<()> {
        let expected = match self {
            #[cfg(windows)]
            Self::Process(c) => c.initial_completions(),
            #[cfg(windows)]
            Self::Service(c) => c.anchor().map_err(|_| Error::AuditUnavailable)?.completed,
            #[cfg(test)]
            Self::Isolated(log) => log.completed_count(),
            #[cfg(test)]
            Self::Offline => return Err(Error::AuditUnavailable),
        };
        let mut query = db.prepare(
            "SELECT v.review,v.content,v.fingerprint,v.operation,v.agent,v.generation,
                    v.document,v.approval,v.pending,d.owner,d.generation,d.policy
             FROM versions v JOIN documents d ON d.id=v.document",
        )?;
        let mut rows = query.query([])?;
        let mut verified = 0;
        while let Some(row) = rows.next()? {
            let p: Proposal =
                serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::Storage)?;
            p.validate(&row.get::<_, Vec<u8>>(1)?)
                .map_err(|_| Error::Storage)?;
            let record = Record {
                fingerprint: row.get(2)?,
                operation: row.get(3)?,
                agent: row.get(4)?,
                generation: row.get(5)?,
            };
            if matches!(p.action, Action::Export(_))
                || p.workspace != workspace
                || p.fingerprint()? != record.fingerprint
                || p.operation != record.operation
                || p.agent != record.agent
                || p.base + 1 != record.generation
                || p.document != row.get::<_, String>(6)?
                || p.approval != row.get::<_, String>(7)?
                || p.user != row.get::<_, String>(9)?
                || record.generation > row.get::<_, i64>(10)?
                || p.policy > row.get::<_, i64>(11)?
            {
                return Err(Error::Storage);
            }
            if self.check(Step::Verify, &record) {
                verified += 1;
            } else if !row.get::<_, bool>(8)? || !self.check(Step::HasIntent, &record) {
                return Err(Error::AuditUnavailable);
            }
        }
        verified += transfer::verify_exports(self, db, workspace)?;
        if verified != expected {
            return Err(Error::AuditUnavailable);
        }
        Ok(())
    }

    fn check(&mut self, step: Step, record: &Record) -> bool {
        match self {
            #[cfg(windows)]
            Self::Process(client) => client.confirm(step, record),
            #[cfg(windows)]
            Self::Service(client) => client.confirm(step, record),
            #[cfg(test)]
            Self::Isolated(ledger) => ledger.confirm(step, record).unwrap_or(false),
            #[cfg(test)]
            Self::Offline => false,
        }
    }
}

struct IndependentJournal {
    #[cfg(test)]
    cut: Option<transfer::Cut>,
    root: PathBuf,
    endpoint: Endpoint,
    #[cfg(all(test, windows))]
    stop_after: Option<Step>,
}

impl Journal for IndependentJournal {
    fn confirm(&mut self, e: Event<'_>) -> bool {
        let record = Record {
            operation: e.operation.into(),
            agent: e.agent.into(),
            generation: e.generation,
            fingerprint: e.fingerprint,
        };
        let step = match e.phase {
            Phase::Intent => Step::Intent,
            Phase::Completion if e.verify_only => Step::Verify,
            Phase::Completion => {
                // This event is constructed only from a committed SQL receipt.
                // A crash before the administrative marker leaves pending=1.
                let Ok(mut issued) = approvals(&self.root, e.approval) else {
                    return false;
                };
                if issued
                    .mark_managed_committed(e.approval, &hex(&e.fingerprint))
                    .is_err()
                {
                    return false;
                }
                Step::Complete
            }
        };
        let confirmed = self.endpoint.check(step, &record);
        #[cfg(all(test, windows))]
        if confirmed && self.stop_after == Some(step) {
            if let Endpoint::Process(channel) = &mut self.endpoint {
                channel.stop();
            }
            // Lose completion acknowledgement or interrupt after intent.
            return step == Step::Intent;
        }
        confirmed
    }
}

/// Hosted only by an explicitly built pilot. The service binary does not
/// instantiate this type. No generic authority or journal can be injected.
pub struct ManagedBroker {
    store: Workspace,
    host: Host,
    journal: IndependentJournal,
}

impl ManagedBroker {
    /// Trusted host only. Both roles and the workspace ID are supplied by
    /// protected administrator configuration, never an application request.
    #[cfg(windows)]
    pub fn start_isolated(
        parent: &Path,
        agents: &Path,
        create: bool,
        pair: aegis_audit::managed::isolated::Pair,
    ) -> Result<Self> {
        let id = pair.workspace;
        let mut client =
            aegis_audit::managed::isolated::Client::connect(pair).map_err(|_| Error::Denied)?;
        let anchor = client.anchor().map_err(|_| Error::AuditUnavailable)?;
        if create && anchor.sequence != 0 {
            return Err(Error::Conflict);
        }
        Self::connect_bound(parent, agents, create, Some(id), |_, _| {
            Ok(Endpoint::Service(client))
        })
    }

    /// Use the audit executable beside the trusted broker. No PATH search.
    #[cfg(windows)]
    pub fn start(parent: &Path, agents: &Path, create: bool) -> Result<Self> {
        let exe = std::env::current_exe().map_err(|_| Error::Storage)?;
        let auditor = exe.with_file_name("aegis-audit-broker.exe");
        Self::with_process(parent, agents, create, &auditor)
    }

    #[cfg(windows)]
    fn with_process(parent: &Path, agents: &Path, create: bool, exe: &Path) -> Result<Self> {
        Self::connect(parent, agents, create, |dir, id| {
            aegis_audit::managed::Client::start(exe, dir, id, create)
                .map(Endpoint::Process)
                .map_err(|_| Error::AuditUnavailable)
        })
    }

    fn connect(
        parent: &Path,
        agents: &Path,
        create: bool,
        open: impl FnOnce(&Path, [u8; 16]) -> Result<Endpoint>,
    ) -> Result<Self> {
        Self::connect_bound(parent, agents, create, None, open)
    }
    fn connect_bound(
        parent: &Path,
        agents: &Path,
        create: bool,
        expected: Option<[u8; 16]>,
        open: impl FnOnce(&Path, [u8; 16]) -> Result<Endpoint>,
    ) -> Result<Self> {
        database_path(agents)?;
        let root = parent.join("managed-v2");
        let pin = access::provision(&root, create).inspect_err(|_e| {
            #[cfg(test)]
            eprintln!("workspace_stage=directory category={_e:?}");
        })?;
        let data = root.join("data");
        let store = if create {
            Workspace::create(&data)
        } else {
            Workspace::open(&data)
        }
        .inspect_err(|_e| {
            #[cfg(test)]
            eprintln!("workspace_stage=database category={_e:?}");
        })?;
        if create && let Some(id) = expected {
            store.db.execute(
                "UPDATE workspace_identity SET id=?1 WHERE singleton=1",
                [id],
            )?;
        }
        let workspace = store.db.query_row(
            "SELECT id FROM workspace_identity WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        if expected.is_some_and(|id| id != workspace) {
            return Err(Error::Denied);
        }
        let mut endpoint = open(&root.join("audit"), workspace)?;
        endpoint.validate_history(&store.db, workspace)?;
        let host = Host {
            agents: agents.into(),
            root: root.clone(),
            workspace,
            _pin: pin,
        };
        let journal = IndependentJournal {
            #[cfg(test)]
            cut: None,
            root,
            endpoint,
            #[cfg(all(test, windows))]
            stop_after: None,
        };
        Ok(Self {
            store,
            host,
            journal,
        })
    }

    /// Trusted administration only. One current principal and action per
    /// document. Changing either invalidates all outstanding reviews.
    pub fn grant(
        &mut self,
        session: &SessionContext,
        document: &str,
        action: Action,
        expires_ms: i64,
    ) -> Result<i64> {
        let now = now_unix_ms();
        if !valid_id(document) || now == 0 || expires_ms <= 0 || expires_ms as u128 <= now {
            return Err(Error::Invalid);
        }
        self.host.registered(session, None)?;
        let (agent, user, _) = identity(session)?;
        let tx = self.store.begin()?;
        let revision=tx.query_row(
            "INSERT INTO grants(document,owner,agent,action,revision,expires_ms,selector) VALUES(?1,?2,?3,?4,1,?5,?6)
             ON CONFLICT(document) DO UPDATE SET agent=excluded.agent,action=excluded.action,selector=excluded.selector,
             revision=grants.revision+1, expires_ms=excluded.expires_ms WHERE grants.owner=excluded.owner
             RETURNING revision",params![document,user,agent,action.purpose(),expires_ms,action.selector()?],|r|r.get(0))
            .optional()?.ok_or(Error::Denied)?;
        tx.commit()?;
        Ok(revision)
    }

    pub fn revoke_grant(&mut self, session: &SessionContext, document: &str) -> Result<()> {
        let (agent, user, _) = identity(session)?;
        let tx = self.store.begin()?;
        if tx.execute(
            "UPDATE grants SET expires_ms=0,revision=revision+1
            WHERE owner=?1 AND agent=?2 AND document=?3 AND expires_ms>0",
            params![user, agent, document],
        )? != 1
        {
            return Err(Error::Denied);
        }
        tx.commit()?;
        Ok(())
    }

    /// Prepare a review without issuing authority or persisting proposed bytes.
    pub fn review(&mut self, caller: &Caller<'_>, edit: Edit<'_>) -> Result<Review> {
        if edit.action.is_transfer() {
            return Err(Error::Invalid);
        }
        self.review_bytes(caller, edit, None)
    }
    fn review_bytes(
        &mut self,
        caller: &Caller<'_>,
        edit: Edit<'_>,
        source: Option<[u8; 16]>,
    ) -> Result<Review> {
        if edit.bytes.len() > MAX_BYTES || !valid_id(edit.operation) {
            return Err(Error::Invalid);
        }
        let tx = self.store.begin()?;
        let grant = self.host.grant(&tx, caller, edit.document, &edit.action)?;
        let reservation = PendingApproval::reserve().map_err(|_| Error::Storage)?;
        let exact = Proposal {
            contract: caller.contract,
            session: identity(caller.session)?.2,
            workspace: self.host.workspace,
            user: grant.user,
            agent: grant.agent,
            document: grant.document,
            operation: edit.operation.into(),
            approval: reservation.id().into(),
            action: edit.action,
            base: edit.base,
            policy: grant.policy,
            digest: Sha256::digest(edit.bytes).into(),
            source,
        };
        exact.validate(edit.bytes)?;
        if receipt(&tx, &exact.operation)?.is_some() {
            return Err(Error::Conflict);
        }
        preconditions(&tx, &exact, edit.bytes)?;
        tx.commit()?;
        Ok(Review {
            exact,
            reservation,
            len: edit.bytes.len() as u64,
        })
    }

    /// Call only after the trusted operator accepts this immutable review.
    /// The secret goes to the caller once and never goes to the audit process.
    pub fn approve(
        &mut self,
        caller: &Caller<'_>,
        review: Review,
        ttl: Duration,
    ) -> Result<(Proposal, IssuedApproval)> {
        let tx = self.store.begin()?;
        let p = review.exact;
        let auth = Auth {
            host: &self.host,
            caller,
            proposal: &p,
            proof: None,
        };
        p.authorize(&tx, &auth, false)?;
        let grant = auth.current_grant(&tx).ok_or(Error::Denied)?;
        let now = now_unix_ms();
        let duration = ttl.as_millis().min(grant.expires_ms.saturating_sub(now));
        if duration == 0 || now == 0 {
            return Err(Error::Denied);
        }
        let dir = approval_dir(&self.host.root, &p.approval)?;
        fs::create_dir(&dir).map_err(|_| Error::Storage)?;
        let mut store = approvals(&self.host.root, &p.approval)?;
        let issued = review
            .reservation
            .issue_persisted(&mut store, p.binding(review.len)?, now, duration)
            .map_err(|_| Error::Storage)?;
        tx.commit()?;
        Ok((p, issued))
    }

    pub fn revoke_approval(&mut self, p: &Proposal) -> Result<()> {
        let tx = self.store.begin()?;
        if p.workspace != self.host.workspace
            || receipt(&tx, &p.operation)?.is_some()
            || transfer::exists(&tx, &p.operation)?
        {
            return Err(Error::Conflict);
        }
        let mut store = approvals(&self.host.root, &p.approval)?;
        let hash = hex(&p.fingerprint()?);
        if !store
            .list()
            .iter()
            .any(|item| item.id == p.approval && item.binding.plan_hash == hash)
        {
            return Err(Error::Denied);
        }
        if !store
            .revoke_persisted(&p.approval)
            .map_err(|_| Error::Storage)?
        {
            return Err(Error::Denied);
        }
        tx.commit()?;
        Ok(())
    }

    pub fn apply(
        &mut self,
        caller: &Caller<'_>,
        p: &Proposal,
        bytes: &[u8],
        approval_secret: &str,
    ) -> Result<i64> {
        if p.action.is_transfer() {
            return Err(Error::Invalid);
        }
        self.apply_bytes(caller, p, bytes, approval_secret)
    }
    fn apply_bytes(
        &mut self,
        caller: &Caller<'_>,
        p: &Proposal,
        bytes: &[u8],
        approval_secret: &str,
    ) -> Result<i64> {
        let auth = Auth {
            host: &self.host,
            caller,
            proposal: p,
            proof: Some((approval_secret, bytes.len() as u64)),
        };
        self.store.apply(p, bytes, &auth, &mut self.journal)
    }

    pub fn status(&mut self, caller: &Caller<'_>, p: &Proposal) -> Result<i64> {
        let auth = Auth {
            host: &self.host,
            caller,
            proposal: p,
            proof: None,
        };
        if matches!(p.action, Action::Export(_)) {
            return transfer::status(&mut self.store, &mut self.journal, &auth);
        }
        self.store.status(p, &auth, &mut self.journal)
    }

    pub fn reconcile(&mut self) -> Result<()> {
        self.store.reconcile(&mut self.journal)?;
        transfer::reconcile(&mut self.store, &mut self.journal)
    }
}
