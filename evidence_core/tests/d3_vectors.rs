//! OP-EVIDENCE-001 vectors r0.2 harness. Fixture hash asserted before any case runs.
use evidence_core::d3_jcs::*;
use sha2::{Digest, Sha256};

#[test]
fn vectors_r02_17_of_17() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cag-jcs-sha256-r0.2.vectors.json");
    let raw = std::fs::read(path).unwrap();
    let fixture_hash = format!("{:x}", Sha256::digest(&raw));
    assert_eq!(fixture_hash, "251b4dc3a7e498967dfaf9616d59e63e433ad8dc017b585087762079b31fce61",
        "fixture swapped or edited; refusing to run");
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let mut pass = 0;
    for vec in v["vectors"].as_array().unwrap() {
        let name = vec["id"].as_str().unwrap();
        let ok = if let Some(raw_in) = vec.get("raw_input").and_then(|x| x.as_str()) {
            let adm = reject_forbidden_tokens(raw_in).and_then(|_| {
                let rec: D3Record = serde_json::from_str(raw_in).map_err(|e| e.to_string())?;
                rec.compute_hash().map(|_| ())
            });
            adm.is_err()
        } else if name == "record-d3-minimal" {
            let rec: D3Record = serde_json::from_value(vec["input"].clone()).unwrap();
            rec.compute_hash().unwrap() == vec["sha256_prefixed"].as_str().unwrap()
        } else if name == "record-appendix-b2-hash-only" {
            let bytes = emit_jcs(&vec["input"], 0).unwrap();
            let mut h = Sha256::new();
            h.update(OP_EVIDENCE_RECORD_PREFIX);
            h.update(&bytes);
            format!("{:x}", h.finalize()) == vec["sha256_prefixed"].as_str().unwrap()
        } else if vec["record_admission"].as_str() == Some("reject") {
            emit_jcs(&vec["input"], 0).is_err()
        } else {
            let bytes = emit_jcs(&vec["input"], 0).unwrap();
            format!("{:x}", Sha256::digest(&bytes)) == vec["sha256"].as_str().unwrap()
                && String::from_utf8(bytes).unwrap() == vec["canonical"].as_str().unwrap()
        };
        assert!(ok, "vector failed: {}", name);
        pass += 1;
    }
    assert_eq!(pass, 17);
}
