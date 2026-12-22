//! Red-team regression suite for D-3 JCS admission.
//! `admit` = the single public entrypoint for untrusted raw records.
use evidence_core::d3_jcs::*;

const HASH: &str = "e09fddcb070287ec6fd765aed388d7de0be05455c2468ca22d3e2ca50e1a28ab";
const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn valid() -> String {
    format!(r#"{{"admitted_at":"2026-12-21T23:11:55Z","canon":"jcs-sha256-r0.1","hash":"{HASH}","id":"rec-0001","payload":{{"note":"genesis"}},"prev":"{ZEROS}","schema":"op-evidence.record.1","type":"demo.record"}}"#)
}
/// Mutate valid record then re-seal hash via compute (for semantic attacks
/// where hash mismatch must not be the reason for rejection).
fn resealed(mut raw: String) -> String {
    // strip hash field, parse, compute, splice back
    raw = raw.replace(&format!(r#""hash":"{HASH}","#), "");
    if let Ok(rec) = serde_json::from_str::<D3Record>(&raw) {
        if let Ok(h) = rec.compute_hash() {
            return raw.replacen('{', &format!(r#"{{"hash":"{h}","#), 1);
        }
    }
    raw.replacen('{', &format!(r#"{{"hash":"{HASH}","#), 1)
}
fn admit(raw: &str) -> Result<D3Record, String> { D3Record::admit(raw) }
fn rejects(raw: &str) { assert!(admit(raw).is_err(), "admitted: {raw}"); }
fn rejects_resealed(raw: String) { let r = resealed(raw); assert!(admit(&r).is_err(), "admitted resealed: {r}"); }

#[test]
fn valid_admits_and_hash_verifies() {
    let rec = admit(&valid()).unwrap();
    rec.verify_hash().unwrap();
    assert_eq!(rec.hash.as_deref(), Some(HASH));
}

#[test]
fn tampered_payload_old_hash_rejected() {
    rejects(&valid().replace("genesis", "tampered"));
}
#[test]
fn missing_or_null_hash_rejected() {
    rejects(&valid().replace(&format!(r#""hash":"{HASH}","#), ""));
    rejects(&valid().replace(&format!(r#""hash":"{HASH}""#), r#""hash":null"#));
}
#[test]
fn serde_alone_is_not_admission_but_validates_semantics() {
    // duplicate nested key + -0: only admit() (scanner) can see raw tokens
    let raw = valid().replace(r#"{"note":"genesis"}"#, r#"{"n":1,"n":-0}"#);
    rejects(&raw);
    // semantically invalid via serde alone must also fail (custom Deserialize)
    let bad = valid().replace(r#""canon":"jcs-sha256-r0.1""#, r#""canon":"jcs-sha256-r9.9""#);
    assert!(serde_json::from_str::<D3Record>(&bad).is_err());
    let empty_id = valid().replace(r#""id":"rec-0001""#, r#""id":"""#);
    assert!(serde_json::from_str::<D3Record>(&empty_id).is_err());
}

#[test]
fn unknown_and_case_variant_fields() {
    for f in [r#""approved_by_client":true,"#, r#""signature":"abc","#, r#""ID":"x","#,
              r#""Id":"x","#, r#""HASH":"x","#, r#""note":"x","#, r#""payloadRef":"x","#,
              "\"\\u0069d2\":\"x\","] {
        rejects(&valid().replacen('{', &format!("{{{f}"), 1));
    }
    // escaped spelling of a real field is the same field (canonical), admitted
    let esc = valid().replace(r#""id":"rec-0001""#, r#""\u0069d":"rec-0001""#);
    admit(&esc).unwrap();
}

#[test]
fn duplicate_and_escape_duplicate_keys() {
    rejects(&valid().replace(r#""id":"rec-0001""#, r#""id":"a","id":"rec-0001""#));
    rejects(&valid().replace(r#""id":"rec-0001""#, r#""id":"a","\u0069d":"rec-0001""#));
    rejects_resealed(valid().replace(r#"{"note":"genesis"}"#, r#"{"a":1,"a":2}"#));
    rejects_resealed(valid().replace(r#"{"note":"genesis"}"#, r#"{"a":1,"\u0061":2}"#));
    rejects_resealed(valid().replace(r#"{"note":"genesis"}"#,
        r#"{"x":{"a":1,"a":2}}"#));
}

#[test]
fn number_forms() {
    for n in ["1.0","1e2","1E2","1e-7","-0","01","-01","+1",".5","1.","0x10",
              "9007199254740992","-9007199254740992","99999999999999999999999999","0e0","1_000"] {
        rejects(&valid().replace(r#"{"note":"genesis"}"#, &format!(r#"{{"n":{n}}}"#)));
    }
    for n in ["0","-1","9007199254740991","-9007199254740991"] {
        let raw = resealed(valid().replace(r#"{"note":"genesis"}"#, &format!(r#"{{"n":{n}}}"#)));
        admit(&raw).unwrap_or_else(|e| panic!("{n}: {e}"));
    }
}

#[test]
fn unicode_nfc_nfd_surrogates() {
    // NFD value (e + combining acute), raw and escaped
    rejects_resealed(valid().replace("genesis", "cafe\u{0301}"));
    rejects(&valid().replace("genesis", r"cafe\u0301"));
    // NFC value admitted
    admit(&resealed(valid().replace("genesis", "caf\u{00e9}"))).unwrap();
    // non-ASCII / space / empty / DEL field names in payload
    for k in ["\"\u{00e9}\":1", "\"a b\":1", "\"\":1", "\"a\u{007f}b\":1", "\"a\\tb\":1"] {
        rejects_resealed(valid().replace(r#"{"note":"genesis"}"#, &format!("{{{k}}}")));
    }
    // surrogates: lone high, lone low, reversed, valid pair
    rejects(&valid().replace("genesis", r"\ud83d"));
    rejects(&valid().replace("genesis", r"\ude00"));
    rejects(&valid().replace("genesis", r"\ude00\ud83d"));
    rejects(&valid().replace("genesis", r"\ud83dX"));
    admit(&resealed(valid().replace("genesis", r"\ud83d\ude00"))).unwrap();
    // bad escapes / unescaped control
    rejects(&valid().replace("genesis", r"\x41"));
    rejects(&valid().replace("genesis", "a\u{0001}b"));
}

#[test]
fn depth_cap() {
    let deep = format!("{}{}{}", "[".repeat(200), "1", "]".repeat(200));
    rejects(&valid().replace(r#"{"note":"genesis"}"#, &deep));
    let deep_obj = format!("{}1{}", "{\"a\":".repeat(200), "}".repeat(200));
    rejects(&valid().replace(r#"{"note":"genesis"}"#, &deep_obj));
    let ok = format!("{}{}{}", "[".repeat(50), "1", "]".repeat(50));
    admit(&resealed(valid().replace(r#"{"note":"genesis"}"#, &ok))).unwrap();
}

#[test]
fn prev_hash_payload_ref_forms() {
    for p in ["GENESIS","genesis", &"0".repeat(63), &"0".repeat(65),
              &"A".repeat(64), &format!("0x{}", "0".repeat(62)),
              &format!("sha-256:{ZEROS}"), &format!(" {ZEROS}")] {
        rejects_resealed(valid().replace(ZEROS, p));
    }
    for h in [&"E".repeat(64), &"e".repeat(63), ""] {
        rejects(&valid().replace(HASH, h));
    }
    // payload_ref forms
    let with_ref = |r: &str| valid().replace(r#""payload":{"note":"genesis"}"#,
        &format!(r#""payload_ref":"{r}""#));
    admit(&resealed(with_ref(&format!("sha-256:{ZEROS}")))).unwrap();
    for r in [ZEROS, &format!("sha256:{ZEROS}"), &format!("SHA-256:{ZEROS}"),
              &format!("sha-256:{}", "A".repeat(64)), &format!("sha-256:{}", "0".repeat(63)),
              &format!("sha-256:sha-256:{ZEROS}")] {
        rejects_resealed(with_ref(r));
    }
    // both / neither payload forms
    rejects_resealed(valid().replace(r#""payload":{"note":"genesis"}"#,
        &format!(r#""payload":{{"note":"genesis"}},"payload_ref":"sha-256:{ZEROS}""#)));
    rejects_resealed(valid().replace(r#""payload":{"note":"genesis"},"#, ""));
}

#[test]
fn canon_substitution() {
    for c in ["jcs-sha256-r0.2","JCS-SHA256-R0.1","jcs-sha256-r0.1 "," jcs-sha256-r0.1",
              "sha256","", "jcs-sha256-r0.1\\u0000"] {
        rejects_resealed(valid().replace("jcs-sha256-r0.1", c));
    }
}

#[test]
fn trailing_and_framing() {
    rejects(&format!("{} {{}}", valid()));
    rejects(&format!("{}x", valid()));
    rejects(&format!("\u{feff}{}", valid()));
    rejects("");
    rejects("[]");
    rejects("null");
    rejects(&valid()[..valid().len()-1]); // truncated
    admit(&format!("  {}\n", valid())).unwrap(); // surrounding ws ok
}

#[test]
fn metadata_smuggling_and_null_downgrade() {
    // authority/core names shadowed in metadata
    for m in [r#"{"hash":"x"}"#, r#"{"canon":"evil"}"#, r#"{"id":"other"}"#,
              r#"{"prev":"x"}"#, r#"{"signature":"x"}"#, r#"{"admitted_at":"x"}"#] {
        rejects_resealed(valid().replacen('{', &format!(r#"{{"metadata":{m},"#), 1));
    }
    // non-object metadata
    for m in [r#""approved""#, "true", "42", "[1]"] {
        rejects_resealed(valid().replacen('{', &format!(r#"{{"metadata":{m},"#), 1));
    }
    // benign metadata admitted, covered by hash
    admit(&resealed(valid().replacen('{',
        r#"{"metadata":{"framework":"cmmi","level":3},"#, 1))).unwrap();
    // null optional fields present-but-absent downgrade
    rejects(&valid().replacen('{', r#"{"metadata":null,"#, 1));
    rejects(&valid().replacen('{', r#"{"label":null,"#, 1));
    rejects_resealed(valid().replace(r#""payload":{"note":"genesis"}"#,
        &format!(r#""payload":null,"payload_ref":"sha-256:{ZEROS}""#)));
    rejects_resealed(valid().replacen('{', r#"{"payload_ref":null,"#, 1));
}

#[test]
fn empty_and_control_identity_fields() {
    for (from, to) in [(r#""id":"rec-0001""#, r#""id":"""#),
                       (r#""id":"rec-0001""#, r#""id":"  ""#),
                       (r#""schema":"op-evidence.record.1""#, r#""schema":"""#),
                       (r#""type":"demo.record""#, r#""type":"""#),
                       (r#""id":"rec-0001""#, r#""id":"a\nb""#),
                       (r#""type":"demo.record""#, r#""type":"a\tb""#)] {
        rejects_resealed(valid().replace(from, to));
    }
    rejects_resealed(valid().replacen('{', r#"{"label":"","#, 1));
}

#[test]
fn admitted_at_forms() {
    for t in ["2026-12-21T23:11:55+00:00","2026-12-21T23:11:55.123+00:00",
              "2026-12-21t23:11:55Z","2026-12-21T23:11:55z","2026-12-21 23:11:55Z",
              "2026-02-30T23:11:55Z","2026-13-21T23:11:55Z","2026-12-21T24:11:55Z",
              "2026-12-21T23:11:60Z","2026-12-21T23:11Z","2026-12-21",
              "2026-12-21T23:11:55,123Z","2026-12-21T23:11:55.Z",
              "+2026-12-21T23:11:55Z","2026-12-21T23:11:55+00:00Z"] {
        rejects_resealed(valid().replace("2026-12-21T23:11:55Z", t));
    }
    // fractional seconds with Z admitted
    admit(&resealed(valid().replace("2026-12-21T23:11:55Z",
        "2026-12-21T23:11:55.123Z"))).unwrap();
}

#[test]
fn seal_refuses_to_reseal_and_verify_catches_mutation() {
    let mut rec = admit(&valid()).unwrap();
    assert!(rec.seal().is_err(), "re-seal launders tampering");
    rec.payload = Some(serde_json::json!({"note":"tampered"}));
    assert!(rec.verify_hash().is_err());
    let mut fresh: D3Record = serde_json::from_str(
        &valid().replace(&format!(r#""hash":"{HASH}","#), "")).unwrap();
    fresh.seal().unwrap();
    assert_eq!(fresh.hash.as_deref(), Some(HASH));
}

#[test]
fn from_evidence_pack_seals_and_admits() {
    // Regression: pack timestamps carry +00:00, which D-3 rejects; the
    // mapping must normalize to Z so its own record can seal and admit.
    let pack = evidence_core::EvidencePack::new(
        "svc", "1", "1", serde_json::json!({}), serde_json::json!({}),
        vec![], "GENESIS".into(),
        evidence_core::RuntimeContext { node_id: "n".into(), pod_id: "p".into(), region: "r".into() },
        "sig".into());
    let mut rec = D3Record::from_evidence_pack(&pack, "op-evidence.record.1", "demo.record");
    assert!(rec.admitted_at.ends_with('Z'), "{}", rec.admitted_at);
    assert_eq!(rec.prev, ZEROS);
    rec.seal().unwrap();
    let raw = serde_json::to_string(&rec).unwrap();
    admit(&raw).unwrap();
}
