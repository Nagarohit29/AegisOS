//! Dedicated v2 journal. Only the trusted broker's private channel can use
//! these receipts. Ordinary v1 append events are never treated as receipts.
use crate::{AuditStore, invalid_data};
use aegis_core::{AuditEvent, AuditPhase, Capability, PolicyDecision, now_unix_ms};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

#[cfg(windows)]
mod channel;
#[cfg(windows)]
pub mod isolated;
#[cfg(windows)]
pub use channel::{Client, serve};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub operation: String,
    pub agent: String,
    pub generation: i64,
    pub fingerprint: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Step {
    Intent,
    Complete,
    Verify,
    HasIntent,
    Cancel,
    VerifyCancelled,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    workspace_v2: [u8; 16],
    generation: i64,
    fingerprint: [u8; 32],
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    cancelled: bool,
}

impl Record {
    fn validate(&self) -> bool {
        self.generation > 0
            && [&self.operation, &self.agent].iter().all(|s| {
                !s.is_empty()
                    && s.len() <= 184
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
    }

    fn event(
        &self,
        workspace: [u8; 16],
        phase: AuditPhase,
        cancelled: bool,
    ) -> io::Result<AuditEvent> {
        let binding = Binding {
            workspace_v2: workspace,
            generation: self.generation,
            fingerprint: self.fingerprint,
            cancelled,
        };
        Ok(AuditEvent {
            timestamp_unix_ms: now_unix_ms(),
            request_id: self.operation.clone(),
            agent_id: self.agent.clone(),
            capability: Capability::FileMutation,
            phase,
            decision: PolicyDecision::Allow,
            outcome: Some(serde_json::to_string(&binding).map_err(invalid_data)?),
        })
    }
}

struct Entry {
    record: Record,
    completed: bool,
    cancelled: bool,
}

/// Rebuild the index only from the authenticated committed prefix. There is
/// no independently writable index that could be left ahead of a failed flush.
pub struct Ledger {
    store: AuditStore,
    workspace: [u8; 16],
    entries: BTreeMap<String, Entry>,
    failed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub sequence: u64,
    pub head: String,
    pub completed: usize,
}

impl Ledger {
    pub fn anchor(&self) -> Anchor {
        Anchor {
            sequence: self.store.sequence(),
            head: self.store.head_mac().to_owned(),
            completed: self.completed_count(),
        }
    }
    pub fn open(mut store: AuditStore, workspace: [u8; 16]) -> io::Result<Self> {
        let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
        store.visit_committed(|event| {
            let malformed = || invalid_data("invalid managed audit history");
            let binding: Binding =
                serde_json::from_str(event.outcome.as_deref().ok_or_else(malformed)?)
                    .map_err(invalid_data)?;
            let record = Record {
                operation: event.request_id.clone(),
                agent: event.agent_id.clone(),
                generation: binding.generation,
                fingerprint: binding.fingerprint,
            };
            if binding.workspace_v2 != workspace
                || event.capability != Capability::FileMutation
                || event.decision != PolicyDecision::Allow
                || !record.validate()
            {
                return Err(malformed());
            }
            match (event.phase, entries.get_mut(&record.operation)) {
                (AuditPhase::Authorization, None) if !binding.cancelled => {
                    entries.insert(
                        record.operation.clone(),
                        Entry {
                            record,
                            completed: false,
                            cancelled: false,
                        },
                    );
                }
                (AuditPhase::Execution, Some(prior))
                    if prior.record == record && !prior.completed =>
                {
                    prior.completed = true;
                    prior.cancelled = binding.cancelled;
                }
                _ => return Err(malformed()),
            }
            Ok(())
        })?;
        Ok(Self {
            store,
            workspace,
            entries,
            failed: false,
        })
    }

    /// Used once during the database/journal consistency check at startup.
    pub fn completed_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.completed)
            .count()
    }

    /// Reject an intent already completed, even if an old database copy is
    /// supplied. Verification may observe an existing pair but never create one.
    pub fn confirm(&mut self, step: Step, record: &Record) -> io::Result<bool> {
        if self.failed {
            return Err(io::Error::other("journal requires restart"));
        }
        if !record.validate() {
            return Ok(false);
        }
        let phase = match (step, self.entries.get(&record.operation)) {
            (_, Some(prior)) if &prior.record != record => return Ok(false),
            (Step::Intent, None) => AuditPhase::Authorization,
            (Step::Intent, Some(prior)) => return Ok(!prior.completed),
            (Step::Verify, Some(prior)) => return Ok(prior.completed && !prior.cancelled),
            (Step::VerifyCancelled, Some(prior)) => return Ok(prior.completed && prior.cancelled),
            (Step::HasIntent, Some(_)) => return Ok(true),
            (Step::Complete | Step::Cancel, Some(prior)) if prior.completed => {
                return Ok(prior.cancelled == (step == Step::Cancel));
            }
            (Step::Complete | Step::Cancel, Some(_)) => AuditPhase::Execution,
            (_, None) => return Ok(false),
        };
        let event = record.event(self.workspace, phase, step == Step::Cancel)?;
        // If the acknowledgement is uncertain, rebuild from the recovered
        // journal before handling any other request.
        self.failed = true;
        self.store.append(&event)?;
        self.entries.insert(
            record.operation.clone(),
            Entry {
                record: record.clone(),
                completed: matches!(step, Step::Complete | Step::Cancel),
                cancelled: step == Step::Cancel,
            },
        );
        self.failed = false;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct Temp(PathBuf);
    impl Temp {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "aegis-v2-log-{label}-{}-{}",
                std::process::id(),
                now_unix_ms()
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }

        fn journal(&self) -> AuditStore {
            AuditStore::open_with_segment_limit(&self.0, [6; 32], 1).unwrap()
        }
        fn open(&self) -> Ledger {
            Ledger::open(self.journal(), [7; 16]).unwrap()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn record() -> Record {
        Record {
            operation: "one".into(),
            agent: "agent".into(),
            generation: 1,
            fingerprint: [8; 32],
        }
    }

    #[test]
    fn receipts_require_a_matching_intent_and_survive_rotation() {
        let dir = Temp::new("rotate");
        let mut ledger = dir.open();
        let r = record();
        assert!(!ledger.confirm(Step::Complete, &r).unwrap());
        assert!(!ledger.confirm(Step::Verify, &r).unwrap());
        assert!(ledger.confirm(Step::Intent, &r).unwrap());
        assert!(ledger.confirm(Step::Intent, &r).unwrap());
        assert!(!ledger.confirm(Step::Verify, &r).unwrap());
        drop(ledger);
        let mut ledger = dir.open();
        for i in 0..3 {
            let mut wrong = r.clone();
            match i {
                0 => wrong.generation += 1,
                1 => wrong.agent.push('x'),
                _ => wrong.fingerprint[0] ^= 1,
            }
            assert!(!ledger.confirm(Step::Complete, &wrong).unwrap());
            assert!(!ledger.confirm(Step::Intent, &wrong).unwrap());
        }
        assert!(ledger.confirm(Step::Complete, &r).unwrap());
        drop(ledger);
        let mut ledger = dir.open();
        assert!(ledger.confirm(Step::Complete, &r).unwrap());
        assert!(ledger.confirm(Step::Verify, &r).unwrap());
        assert!(!ledger.confirm(Step::Intent, &r).unwrap());
        assert_eq!(ledger.store.sequence(), 2);
        assert_eq!(ledger.store.active_segment(), 2);
        drop(ledger);
        assert!(Ledger::open(dir.journal(), [0; 16]).is_err());
    }

    #[test]
    fn cancelled_release_cannot_be_confirmed_or_replayed_after_restart() {
        let temp = Temp::new("cancel");
        let r = record();
        let mut ledger = temp.open();
        assert!(!ledger.confirm(Step::Cancel, &r).unwrap());
        assert!(ledger.confirm(Step::Intent, &r).unwrap());
        assert!(ledger.confirm(Step::Cancel, &r).unwrap());
        drop(ledger);
        let mut ledger = temp.open();
        assert!(ledger.confirm(Step::VerifyCancelled, &r).unwrap());
        assert!(ledger.confirm(Step::Cancel, &r).unwrap());
        for step in [Step::Intent, Step::Complete, Step::Verify] {
            assert!(!ledger.confirm(step, &r).unwrap());
        }
        assert_eq!(ledger.anchor().sequence, 2);
    }

    #[test]
    fn uncertain_append_requires_reopening_and_cannot_duplicate_intent() {
        let dir = Temp::new("uncertain");
        let mut ledger = dir.open();
        crate::fail_head_persist_after_for_test(1);
        assert!(ledger.confirm(Step::Intent, &record()).is_err());
        assert!(ledger.confirm(Step::Intent, &record()).is_err());
        drop(ledger);
        let mut ledger = dir.open();
        assert!(ledger.confirm(Step::Intent, &record()).unwrap());
        assert_eq!(ledger.store.sequence(), 1);
    }

    #[test]
    fn rejects_mixed_or_out_of_order_history() {
        let dir = Temp::new("order");
        let mut store = dir.journal();
        store
            .append(
                &record()
                    .event([7; 16], AuditPhase::Execution, false)
                    .unwrap(),
            )
            .unwrap();
        assert!(Ledger::open(store, [7; 16]).is_err());
    }
}
