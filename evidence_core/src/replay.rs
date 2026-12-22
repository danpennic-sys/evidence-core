//! OP-EVIDENCE-001 §10 replay + §12 conformance evidence support.
//!
//! Deterministic derived-state replay over a D-3 record history.
//! Stored status is never read: states are recomputed from hashes,
//! links, and appended transition records only (R-10.1.2).
//!
//! History entries are either `Submitted` (present, no admission
//! decision yet -> Pending) or `Record` (presented for admission).
//! A Record that fails `D3Record::admit` is preserved as a Rejected
//! entry naming the failing rule (R-7.1.2); it never advances the
//! chain head. A Record whose `prev` does not equal the last verified
//! hash (genesis zeros first) is Corrupt, terminal, and outranks
//! Withdrawn/Superseded (R-8.2.8). Records after a break keep their
//! derived state with `unverified_history` set until a re-anchor
//! record (type "reanchor", payload {"last_verified_hash": <hex>,
//! "break_position": <n>}) referencing the break is admitted; the
//! flag clears forward only, never backward (R-8.2.9).
//!
//! Transition records are ordinary admitted records:
//! - type "withdrawal",   payload {"target": "<id>"}  -> target Withdrawn
//! - type "supersession", payload {"target": "<id>"}  -> target Superseded;
//!   the supersession record itself is the successor naming its
//!   predecessor. A second live successor for the same target is
//!   rejected as an event (R-8.2.7, at most one live successor).
//! Withdrawn/Superseded are terminal; originals are never deleted.
//!
//! Limits: replay proves consistency of the history under these
//! rules. It does not prove signer identity, truth, approval,
//! enforceability, or trusted time. See CONFORMANCE-12.md.

use crate::d3_jcs::D3Record;
use std::collections::BTreeMap;

const GENESIS_PREV: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq)]
pub enum ReplayEvent {
    /// Submitted, no admission decision recorded yet.
    Submitted(String),
    /// Presented for admission / already in the event store.
    Record(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedState {
    Pending,
    Admitted,
    Rejected,
    Superseded,
    Withdrawn,
    Corrupt,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReplayEntry {
    pub position: usize,
    /// Record id if it could be read, else None (rejected material is
    /// still preserved by position with its failing rule).
    pub id: Option<String>,
    pub state: DerivedState,
    pub unverified_history: bool,
    /// Failing rule / reason for Rejected and Corrupt entries.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReplayReport {
    pub entries: Vec<ReplayEntry>,
    /// Final derived state per record id (terminal states stick;
    /// Corrupt outranks Withdrawn/Superseded).
    pub states: BTreeMap<String, DerivedState>,
    pub first_break: Option<usize>,
    pub last_verified_hash: String,
}

fn target_of(rec: &D3Record) -> Option<String> {
    rec.payload
        .as_ref()?
        .get("target")?
        .as_str()
        .map(str::to_string)
}

/// Replay a history deterministically: same history, same report.
pub fn replay(history: &[ReplayEvent]) -> ReplayReport {
    let mut entries: Vec<ReplayEntry> = Vec::new();
    let mut states: BTreeMap<String, DerivedState> = BTreeMap::new();
    let mut successors: BTreeMap<String, String> = BTreeMap::new();
    let mut head = GENESIS_PREV.to_string();
    let mut first_break: Option<usize> = None;
    let mut unverified = false;
    // Head of the post-break segment, chained but unverified.
    let mut segment_head: Option<String> = None;
    let mut current_break: Option<usize> = None;

    for (position, event) in history.iter().enumerate() {
        let raw = match event {
            ReplayEvent::Submitted(raw) => {
                let id = serde_json::from_str::<serde_json::Value>(raw)
                    .ok()
                    .and_then(|v| v.get("id")?.as_str().map(str::to_string));
                let entry_state = match &id {
                    Some(id) => *states.entry(id.clone()).or_insert(DerivedState::Pending),
                    None => DerivedState::Pending,
                };
                entries.push(ReplayEntry {
                    position,
                    id,
                    state: entry_state,
                    unverified_history: unverified,
                    reason: None,
                });
                continue;
            }
            ReplayEvent::Record(raw) => raw,
        };

        let rec = match D3Record::admit(raw) {
            Ok(rec) => rec,
            Err(rule) => {
                // Rejection preserved as an event, rule named (R-7.1.2).
                let id = serde_json::from_str::<serde_json::Value>(raw)
                    .ok()
                    .and_then(|v| v.get("id")?.as_str().map(str::to_string));
                if let Some(id) = &id {
                    states.entry(id.clone()).or_insert(DerivedState::Rejected);
                }
                entries.push(ReplayEntry {
                    position,
                    id,
                    state: DerivedState::Rejected,
                    unverified_history: unverified,
                    reason: Some(rule),
                });
                continue;
            }
        };

        // Chain linkage: prev must equal last verified hash, or, in a
        // post-break segment, the segment head (state kept, flagged).
        let linked = rec.prev == head
            || (unverified && segment_head.as_deref() == Some(rec.prev.as_str()));
        if !linked {
            if first_break.is_none() {
                first_break = Some(position);
            }
            if current_break.is_none() {
                current_break = Some(position);
            }
            unverified = true;
            states.insert(rec.id.clone(), DerivedState::Corrupt);
            entries.push(ReplayEntry {
                position,
                id: Some(rec.id.clone()),
                state: DerivedState::Corrupt,
                unverified_history: true,
                reason: Some(format!(
                    "broken link: prev {} != last verified {}",
                    rec.prev, head
                )),
            });
            // Verified head does not advance across a break; the
            // corrupt record starts an unverified segment. No healing.
            segment_head = rec.hash.clone();
            continue;
        }

        // Admitted and linked. Apply transition semantics.
        let mut entry_state = DerivedState::Admitted;
        let mut reason = None;
        // Duplicate admitted id: identity forgery / ambiguity. Reject
        // the event; head does not advance (fail closed).
        if matches!(states.get(&rec.id),
            Some(DerivedState::Admitted | DerivedState::Withdrawn
                 | DerivedState::Superseded | DerivedState::Corrupt)) {
            entry_state = DerivedState::Rejected;
            reason = Some(format!("duplicate record id {}", rec.id));
        }
        // Transition validity: target must exist, be Admitted, not
        // self, and the transition must be in verified history.
        // Terminal states never flip; ghosts never materialize.
        if entry_state == DerivedState::Admitted
            && matches!(rec.typ.as_str(), "withdrawal" | "supersession") {
            match target_of(&rec) {
                None => {
                    entry_state = DerivedState::Rejected;
                    reason = Some("transition without string target".into());
                }
                Some(t) if t == rec.id => {
                    entry_state = DerivedState::Rejected;
                    reason = Some("transition targets itself".into());
                }
                Some(t) if unverified => {
                    entry_state = DerivedState::Rejected;
                    reason = Some(format!(
                        "transition on {t} in unverified history not applied"));
                }
                Some(t) if states.get(&t) != Some(&DerivedState::Admitted) => {
                    entry_state = DerivedState::Rejected;
                    reason = Some(format!(
                        "transition target {t} not Admitted: {:?}",
                        states.get(&t)));
                }
                _ => {}
            }
        }
        if entry_state == DerivedState::Admitted {
        match rec.typ.as_str() {
            "withdrawal" => {
                if let Some(target) = target_of(&rec) {
                    states.insert(target, DerivedState::Withdrawn);
                }
            }
            "supersession" => {
                if let Some(target) = target_of(&rec) {
                    if successors.contains_key(&target) {
                        entry_state = DerivedState::Rejected;
                        reason = Some(format!(
                            "second live successor for {target} (R-8.2.7)"
                        ));
                    } else {
                        successors.insert(target.clone(), rec.id.clone());
                        states.insert(target, DerivedState::Superseded);
                    }
                }
            }
            "reanchor" => {
                // Clears the flag forward only if it references the
                // last verified hash and the break position (R-8.2.9).
                let ok = rec.payload.as_ref().is_some_and(|p| {
                    p.get("last_verified_hash").and_then(|v| v.as_str())
                        == Some(head.as_str())
                        && p.get("break_position").and_then(|v| v.as_u64())
                            == current_break.map(|n| n as u64)
                });
                if ok && unverified {
                    unverified = false;
                    segment_head = None;
                    current_break = None;
                } else if ok {
                    reason = Some("re-anchor with no open break".into());
                } else if unverified {
                    reason = Some(
                        "re-anchor does not reference last verified hash + break"
                            .into(),
                    );
                }
            }
            _ => {}
        }
        }

        let entry_unverified = unverified;
        if entry_state == DerivedState::Admitted {
            states.insert(rec.id.clone(), DerivedState::Admitted);
            let h = rec.hash.clone().expect("admit verified hash present");
            if unverified {
                segment_head = Some(h);
            } else {
                head = h;
            }
        }
        entries.push(ReplayEntry {
            position,
            id: Some(rec.id.clone()),
            state: entry_state,
            unverified_history: entry_unverified,
            reason,
        });
    }

    ReplayReport {
        entries,
        states,
        first_break,
        last_verified_hash: head,
    }
}
