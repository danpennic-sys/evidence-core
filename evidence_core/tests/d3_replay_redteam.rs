//! Red-team regression: replay state forgery / healing / re-anchor abuse.
use evidence_core::d3_jcs::*;
use evidence_core::replay::*;

const ZEROS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
fn sealed(id: &str, typ: &str, payload: serde_json::Value, prev: &str) -> (String, String) {
    let mut rec = D3Record {
        id: id.into(), schema: "op-evidence.record.1".into(),
        admitted_at: "2026-12-22T08:00:00Z".into(), typ: typ.into(),
        payload: Some(payload), payload_ref: None,
        canon: CANON_JCS_SHA256_R0_1.into(), hash: None, prev: prev.into(),
        label: None, metadata: None,
    };
    rec.seal().unwrap();
    let h = rec.hash.clone().unwrap();
    (serde_json::to_string(&rec).unwrap(), h)
}
fn st(r: &ReplayReport, id: &str) -> Option<DerivedState> { r.states.get(id).copied() }

#[test]
fn duplicate_id_cannot_forge_or_overwrite() {
    let (a, ha) = sealed("a", "demo.record", serde_json::json!({"v": 1}), ZEROS);
    let (a2, _h) = sealed("a", "demo.record", serde_json::json!({"v": 2}), &ha);
    let r = replay(&[ReplayEvent::Record(a), ReplayEvent::Record(a2)]);
    assert_eq!(r.entries[1].state, DerivedState::Rejected);
    assert_eq!(st(&r, "a"), Some(DerivedState::Admitted));
}

#[test]
fn rejected_copy_cannot_downgrade_admitted() {
    let (a, _ha) = sealed("a", "demo.record", serde_json::json!({"v": 1}), ZEROS);
    let bad = a.replace("\"v\":1", "\"v\":99");
    let r = replay(&[ReplayEvent::Record(a), ReplayEvent::Record(bad)]);
    assert_eq!(r.entries[1].state, DerivedState::Rejected);
    assert_eq!(st(&r, "a"), Some(DerivedState::Admitted));
}

#[test]
fn ghost_and_terminal_transitions_rejected() {
    let (a, ha) = sealed("a", "demo.record", serde_json::json!({}), ZEROS);
    let (w1, hw1) = sealed("w1", "withdrawal", serde_json::json!({"target": "ghost"}), &ha);
    let r = replay(&[ReplayEvent::Record(a.clone()), ReplayEvent::Record(w1)]);
    assert_eq!(r.entries[1].state, DerivedState::Rejected);
    assert_eq!(st(&r, "ghost"), None);
    let _ = hw1;
    // Withdrawn is terminal: supersession after withdrawal rejected.
    let (w, hw) = sealed("w", "withdrawal", serde_json::json!({"target": "a"}), &ha);
    let (s, _hs) = sealed("s", "supersession", serde_json::json!({"target": "a"}), &hw);
    let r = replay(&[ReplayEvent::Record(a), ReplayEvent::Record(w), ReplayEvent::Record(s)]);
    assert_eq!(st(&r, "a"), Some(DerivedState::Withdrawn));
    assert_eq!(r.entries[2].state, DerivedState::Rejected);
}

#[test]
fn self_and_malformed_transitions_rejected() {
    let (a, ha) = sealed("a", "demo.record", serde_json::json!({}), ZEROS);
    let (w, _hw) = sealed("w", "withdrawal", serde_json::json!({"target": "w"}), &ha);
    let r = replay(&[ReplayEvent::Record(a.clone()), ReplayEvent::Record(w)]);
    assert_eq!(r.entries[1].state, DerivedState::Rejected);
    let (m, _hm) = sealed("m", "withdrawal", serde_json::json!({"target": 7}), &ha);
    let r = replay(&[ReplayEvent::Record(a), ReplayEvent::Record(m)]);
    assert_eq!(r.entries[1].state, DerivedState::Rejected);
}

#[test]
fn unverified_transition_not_applied_and_no_silent_healing() {
    let (a, ha) = sealed("a", "demo.record", serde_json::json!({}), ZEROS);
    let (x, hx) = sealed("x", "demo.record", serde_json::json!({}), ZEROS); // break
    let (w, _hw) = sealed("w", "withdrawal", serde_json::json!({"target": "a"}), &hx);
    let r = replay(&[
        ReplayEvent::Record(a), ReplayEvent::Record(x), ReplayEvent::Record(w),
    ]);
    assert_eq!(st(&r, "a"), Some(DerivedState::Admitted), "unverified withdrawal must not apply");
    assert_eq!(r.entries[2].state, DerivedState::Rejected);
    assert_eq!(r.last_verified_hash, ha, "verified head must not heal across break");
}

#[test]
fn reanchor_abuse_second_break_needs_own_reanchor() {
    let (a, ha) = sealed("a", "demo.record", serde_json::json!({}), ZEROS);
    let (x, hx) = sealed("x", "demo.record", serde_json::json!({}), ZEROS); // break 1
    let (r1, hr1) = sealed("r1", "reanchor",
        serde_json::json!({"last_verified_hash": ha, "break_position": 1}), &hx);
    let (y, hy) = sealed("y", "demo.record", serde_json::json!({}), ZEROS); // break 2 at 3
    // Stale re-anchor referencing break 1 must not clear break 2.
    let (r2, _hr2) = sealed("r2", "reanchor",
        serde_json::json!({"last_verified_hash": hr1, "break_position": 1}), &hy);
    let r = replay(&[
        ReplayEvent::Record(a), ReplayEvent::Record(x),
        ReplayEvent::Record(r1), ReplayEvent::Record(y),
        ReplayEvent::Record(r2),
    ]);
    assert_eq!(r.first_break, Some(1));
    assert!(r.entries[4].unverified_history, "stale re-anchor must not heal second break");
}

#[test]
fn submitted_after_admitted_does_not_regress() {
    let (a, _ha) = sealed("a", "demo.record", serde_json::json!({}), ZEROS);
    let r = replay(&[ReplayEvent::Record(a.clone()), ReplayEvent::Submitted(a)]);
    assert_eq!(r.entries[1].state, DerivedState::Admitted);
    assert_eq!(st(&r, "a"), Some(DerivedState::Admitted));
}
