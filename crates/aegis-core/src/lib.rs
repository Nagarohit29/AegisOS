//! AegisOS policy primitives. No shell execution or privileged OS calls.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub type AgentId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    SystemInfoRead,
    ProcessListRead,
    FileMetadataRead,
}

impl Capability {
    pub const fn risk_level(self) -> RiskLevel {
        RiskLevel::ReadOnly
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
                if agent.filesystem_roots.is_empty() {
                    return PolicyDecision::Deny("no_filesystem_roots_granted".into());
                }
                if !path_is_within_roots(target, &agent.filesystem_roots) {
                    return PolicyDecision::Deny("target_outside_approved_roots".into());
                }
            }
        }
        PolicyDecision::Allow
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

/// Append-only JSONL writer. ACLs and tamper-evidence are deployment concerns;
/// this type does not claim cryptographic tamper resistance.
pub struct AuditJournal {
    path: PathBuf,
}

impl AuditJournal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn append(&self, event: &AuditEvent) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        serde_json::to_writer(&mut file, event).map_err(io::Error::other)?;
        file.write_all(b"\n")?;
        file.sync_data()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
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
        }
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
        let parsed: AuditEvent = serde_json::from_str(contents.lines().next().unwrap()).unwrap();
        assert_eq!(parsed, event);
        fs::remove_dir_all(dir).unwrap();
    }
}
