//! OP-EVIDENCE-001 §12 conformance evidence (Rev 0.4 §12, vectors r0.2).
//! Item 1 vectors: d3_vectors.rs asserts fixture SHA-256
//! 251b4dc3a7e498967dfaf9616d59e63e433ad8dc017b585087762079b31fce61, 17/17.
//! Item 2 replay equivalence: below. Item 3 per-rule rejection: below.
//! Item 4 limits: CONFORMANCE-12.md. R-6.1.8 cross-implementation is
//! NOT proven here (Go twin evidence lives in operator-pages 46a14c2).
use evidence_core::d3_jcs::*;
use evidence_core::replay::*;
use sha2::{Digest, Sha256};

const ZEROS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn sealed(id: &str, typ: &str, payload: serde_json::Value, prev: &str) -> (String, String) {
    let mut rec = D3Record {
        id: id.into(),
        schema: "op-evidence.record.1".into(),
        admitted_at: "2026-12-22T08:00:00Z".into(),
        typ: typ.into(),
        payload: Some(payload),
        payload_ref: None,
        canon: CANON_JCS_SHA256_R0_1.into(),
        hash: None,
        prev: prev.into(),
        label: None,
        metadata: None,
    };
    rec.seal().unwrap();
    let h = rec.hash.clone().unwrap();
    (serde_json::to_string(&rec).unwrap(), h)
}

#[test]
fn fixture_hash_asserted() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cag-jcs-sha256-r0.2.vectors.json"
    );
    let raw = std::fs::read(path).unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(&raw)),
        "251b4dc3a7e498967dfaf9616d59e63e433ad8dc017b585087762079b31fce61"
    );
}

/// §12 item 2: one history with every state, post-break segment,
/// re-anchor; replay twice, identical report (R-10.1.1).
#[test]
fn replay_equivalence_all_states_post_break_reanchor() {
    let (a, ha) = sealed("a", "demo.record", serde_json::json!({"n": 1}), ZEROS);
    let (b, hb) = sealed("b", "demo.record", serde_json::json!({"n": 2}), &ha);
    let (w, hw) = sealed("w", "withdrawal", serde_json::json!({"target": "b"}), &hb);
    let (c, hc) = sealed("c", "demo.record", serde_json::json!({"n": 3}), &hw);
    let (s, hs) = sealed("s", "supersession", serde_json::json!({"target": "c"}), &hc);
    // Rejected: tampered payload, old hash.
    let bad = a.replace("\"n\":1", "\"n\":99").replace("\"id\":\"a\"", "\"id\":\"bad\"");
    // Corrupt: valid hash, prev does not link to head (hs).
    let (x, hx) = sealed("x", "demo.record", serde_json::json!({"n": 4}), ZEROS);
    // Post-break: chains from corrupt x, kept Admitted but unverified.
    let (y, hy) = sealed("y", "demo.record", serde_json::json!({"n": 5}), &hx);
    // Re-anchor referencing last verified hash (hs) + break position 7.
    let (r, hr) = sealed(
        "r",
        "reanchor",
        serde_json::json!({"last_verified_hash": hs, "break_position": 7}),
        &hy,
    );
    // After re-anchor: verified again.
    let (z, _hz) = sealed("z", "demo.record", serde_json::json!({"n": 6}), &hr);
    let (p, _hp) = sealed("p", "demo.record", serde_json::json!({"n": 7}), ZEROS);

    let history = vec![
        ReplayEvent::Record(a),       // 0 Admitted
        ReplayEvent::Record(b),       // 1 Admitted -> Withdrawn
        ReplayEvent::Record(w),       // 2 Admitted (withdrawal)
        ReplayEvent::Record(c),       // 3 Admitted -> Superseded
        ReplayEvent::Record(s),       // 4 Admitted (supersession)
        ReplayEvent::Record(bad),     // 5 Rejected, rule named
        ReplayEvent::Submitted(p),    // 6 Pending
        ReplayEvent::Record(x),       // 7 Corrupt, first break
        ReplayEvent::Record(y),       // 8 Admitted, unverified flag
        ReplayEvent::Record(r),       // 9 re-anchor, clears forward
        ReplayEvent::Record(z),       // 10 Admitted, verified
    ];
    let report = replay(&history);
    assert_eq!(report, replay(&history), "replay must be deterministic");
    assert_eq!(report.first_break, Some(7));
    let st = |id: &str| report.states.get(id).copied();
    assert_eq!(st("a"), Some(DerivedState::Admitted));
    assert_eq!(st("b"), Some(DerivedState::Withdrawn));
    assert_eq!(st("c"), Some(DerivedState::Superseded));
    assert_eq!(st("bad"), Some(DerivedState::Rejected));
    assert_eq!(st("p"), Some(DerivedState::Pending));
    assert_eq!(st("x"), Some(DerivedState::Corrupt));
    assert_eq!(st("y"), Some(DerivedState::Admitted));
    assert_eq!(st("z"), Some(DerivedState::Admitted));
    assert!(report.entries[5].reason.is_some(), "rejection names rule");
    assert!(report.entries[7].reason.as_deref().unwrap().contains("broken link"));
    assert!(report.entries[8].unverified_history, "post-break flagged");
    assert!(!report.entries[10].unverified_history, "re-anchor clears forward");
    assert!(report.entries[7].unverified_history, "never retroactive clean");
}

#[test]
fn corrupt_outranks_withdrawn_and_second_successor_rejected() {
    let (a, ha) = sealed("a", "demo.record", serde_json::json!({}), ZEROS);
    // Corrupt copy of a's successor position: broken prev.
    let (x, hx) = sealed("x", "demo.record", serde_json::json!({}), ZEROS);
    let (w, _hw) = sealed("w", "withdrawal", serde_json::json!({"target": "x"}), &hx);
    let report = replay(&[
        ReplayEvent::Record(a.clone()),
        ReplayEvent::Record(x),
        ReplayEvent::Record(w),
    ]);
    assert_eq!(report.states.get("x"), Some(&DerivedState::Corrupt));
    let _ = ha;

    let (s1, hs1) = sealed("s1", "supersession", serde_json::json!({"target": "a"}), &ha);
    let (s2, _hs2) = sealed("s2", "supersession", serde_json::json!({"target": "a"}), &hs1);
    let report = replay(&[
        ReplayEvent::Record(a),
        ReplayEvent::Record(s1),
        ReplayEvent::Record(s2),
    ]);
    assert_eq!(report.states.get("a"), Some(&DerivedState::Superseded));
    assert_eq!(report.entries[2].state, DerivedState::Rejected);
}

#[test]
fn stored_status_ignored() {
    // metadata status claims Admitted; broken link still derives Corrupt.
    let mut rec = D3Record {
        id: "x".into(), schema: "op-evidence.record.1".into(),
        admitted_at: "2026-12-22T08:00:00Z".into(), typ: "demo.record".into(),
        payload: Some(serde_json::json!({})), payload_ref: None,
        canon: CANON_JCS_SHA256_R0_1.into(), hash: None, prev: ZEROS.into(),
        label: None, metadata: Some(serde_json::json!({"status": "Admitted"})),
    };
    rec.seal().unwrap();
    let raw = serde_json::to_string(&rec).unwrap();
    let (a, _ha) = sealed("a", "demo.record", serde_json::json!({}), ZEROS);
    let report = replay(&[ReplayEvent::Record(a), ReplayEvent::Record(raw)]);
    assert_eq!(report.states.get("x"), Some(&DerivedState::Corrupt));
}

/// §12 item 3: each §6.1 / D-3 rejection rule with a failing input,
/// preserved as a rejection event naming the rule.
#[test]
fn per_rule_rejection_evidence() {
    let (valid, _h) = sealed("a", "demo.record", serde_json::json!({"n": 1}), ZEROS);
    let cases: Vec<(&str, String)> = vec![
        ("R-6.1.1 canonical hash mismatch", valid.replace("\"n\":1", "\"n\":2")),
        ("R-6.1.2 non-NFC string", valid.replace("\"n\":1", "\"s\":\"e\\u0301\"")),
        ("R-6.1.3 duplicate key", valid.replace("\"n\":1", "\"n\":1,\"n\":1")),
        ("R-6.1.4 fraction", valid.replace("\"n\":1", "\"n\":1.0")),
        ("R-6.1.4 exponent", valid.replace("\"n\":1", "\"n\":1e2")),
        ("R-6.1.4 -0", valid.replace("\"n\":1", "\"n\":-0")),
        ("R-6.1.4 out of range", valid.replace("\"n\":1", "\"n\":9007199254740992")),
        ("R-6.1.5 non-ASCII field name", valid.replace("\"n\":1", "\"é\":1")),
        ("R-6.1.6 admitted_at offset", valid.replace("2026-12-22T08:00:00Z", "2026-12-22T08:00:00+00:00")),
        ("R-6.1.7 payload_ref padding/base64", valid
            .replace("\"payload\":{\"n\":1}", "\"payload_ref\":\"sha-256:abc=\"")),
        ("R-6.1.9 lone surrogate", valid.replace("\"n\":1", "\"s\":\"\\ud83d\"")),
        ("D-3 unknown field", valid.replace("\"prev\"", "\"approved_by_client\":true,\"prev\"")),
        ("D-3 case-variant field", valid.replace("\"id\":\"a\"", "\"ID\":\"a\"")),
        ("D-3 both payload forms", valid.replace(
            "\"prev\"",
            &format!("\"payload_ref\":\"sha-256:{}\",\"prev\"", "0".repeat(64)),
        )),
        ("D-3 GENESIS prev literal", valid.replace(ZEROS, "GENESIS")),
        ("D-3 canon substitution", valid.replace("jcs-sha256-r0.1", "jcs-sha256-r9.9")),
        ("D-3 metadata shadows core", valid.replace(
            "\"prev\"", "\"metadata\":{\"hash\":\"x\"},\"prev\"")),
        ("D-3 empty id", valid.replace("\"id\":\"a\"", "\"id\":\"\"")),
        ("admission missing hash", {
            let rec: D3Record = serde_json::from_str(&valid).unwrap();
            valid.replace(&format!("\"hash\":\"{}\",", rec.hash.unwrap()), "")
        }),
    ];
    for (rule, raw) in &cases {
        assert!(D3Record::admit(raw).is_err(), "{rule} admitted: {raw}");
        let report = replay(&[ReplayEvent::Record(raw.clone())]);
        assert_eq!(report.entries[0].state, DerivedState::Rejected, "{rule}");
        assert!(report.entries[0].reason.is_some(), "{rule} must name rule");
    }
    // R-6.1.1 positive: key order does not change JCS bytes/hash.
    let rec: D3Record = serde_json::from_str(&valid).unwrap();
    assert_eq!(rec.compute_hash().unwrap(), rec.hash.clone().unwrap());
    // R-6.1.8 cross-implementation: NOT covered in this repo (see header).
}
