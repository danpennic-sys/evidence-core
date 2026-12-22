//! D-3 record + jcs-sha256-r0.1 hash (approved delta)
//!
//! Maps an EvidencePack into a D-3 record.
//! Hash = SHA-256( prefix || JCS(record with `hash` removed, `canon` present) )
//! Raw-token rejection before any Value is constructed.
//! Dual-path selected only by the `canon` field inside the hash.
//!
//! Patched 2026-12-21 per red-team: deny_unknown_fields, depth cap 128,
//! proper UTF-8 + surrogate-pair in scanner, 64-hex validation for prev/hash,
//! GENESIS mapped to 64 zeros in from_evidence_pack (literal rejected at admission),
//! payload_ref must be sha-256:<64-hex>, emit_jcs public.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::is_nfc;

/// Domain prefix fixed by the decided record.
pub const OP_EVIDENCE_RECORD_PREFIX: &[u8] = b"OP-EVIDENCE-RECORD-v1\n";

/// Canon identifier that selects the new path (must be inside the hashed record).
pub const CANON_JCS_SHA256_R0_1: &str = "jcs-sha256-r0.1";

/// Maximum nesting depth (scanner + emitter). Prevents stack overflow on adversarial input.
const MAX_DEPTH: usize = 128;

/// 64 zero bytes as lowercase hex (D-3 genesis prev).
const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct D3Record {
    pub id: String,
    pub schema: String,
    pub admitted_at: String,
    #[serde(rename = "type")]
    pub typ: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_ref: Option<String>,
    pub canon: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    pub prev: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

impl D3Record {
    /// Map an existing EvidencePack into a D-3 record.
    /// EvidencePack fields go inside `payload`. Signature is not a top-level field.
    ///
    /// If the pack's prev_hash is the literal "GENESIS", it is mapped to 64 zero hex
    /// digits. The literal form is never admitted in a D-3 record.
    pub fn from_evidence_pack(pack: &crate::EvidencePack, schema: &str, typ: &str) -> Self {
        let payload = serde_json::json!({
            "service": pack.service,
            "service_version": pack.service_version,
            "gateway_version": pack.gateway_version,
            "request": pack.request,
            "response": pack.response,
            "invariants": pack.invariants,
            "runtime_context": pack.runtime_context,
        });

        let prev = if pack.hash_chain.prev_hash == "GENESIS" {
            GENESIS_PREV.to_string()
        } else {
            pack.hash_chain.prev_hash.clone()
        };

        Self {
            id: pack.pack_id.clone(),
            schema: schema.to_string(),
            admitted_at: pack.created_at_utc.clone(),
            typ: typ.to_string(),
            payload: Some(payload),
            payload_ref: None,
            canon: CANON_JCS_SHA256_R0_1.to_string(),
            hash: None,
            prev,
            label: None,
            metadata: None,
        }
    }

    /// Compute the integrity hash. Only `hash` is removed; `canon` stays.
    pub fn compute_hash(&self) -> Result<String, String> {
        let mut for_hash = self.clone();
        for_hash.hash = None;

        let jcs_bytes = jcs_serialize_strict(&for_hash)?;

        let mut hasher = Sha256::new();
        hasher.update(OP_EVIDENCE_RECORD_PREFIX);
        hasher.update(&jcs_bytes);
        Ok(format!("{:x}", hasher.finalize()))
    }

    /// Set `hash` from the computed value.
    pub fn seal(&mut self) -> Result<(), String> {
        self.hash = Some(self.compute_hash()?);
        Ok(())
    }
}

/// Strict JCS serializer that rejects non-conforming tokens before emitting bytes.
/// Implements the approved rules: NFC, 0x21–0x7E field names, ±(2^53−1) integers,
/// exact escaping, no floats / 1.0 / 1e2 / -0 as tokens.
pub fn jcs_serialize_strict(record: &D3Record) -> Result<Vec<u8>, String> {
    validate_record(record)?;

    let value = serde_json::to_value(record).map_err(|e| e.to_string())?;
    // Remove the hash field if present so it is not serialized.
    let mut obj = value.as_object().unwrap().clone();
    obj.remove("hash");

    emit_jcs(&serde_json::Value::Object(obj), 0)
}

fn validate_record(r: &D3Record) -> Result<(), String> {
    if r.canon != CANON_JCS_SHA256_R0_1 {
        return Err(format!("unsupported canon: {}", r.canon));
    }
    if !is_rfc3339_utc(&r.admitted_at) {
        return Err("admitted_at not RFC 3339 UTC".into());
    }
    // Exactly one of payload / payload_ref
    match (&r.payload, &r.payload_ref) {
        (Some(_), None) | (None, Some(_)) => {}
        _ => return Err("exactly one of payload or payload_ref required".into()),
    }

    // prev must be exactly 64 lowercase hex digits (GENESIS literal is forbidden)
    if r.prev == "GENESIS" {
        return Err("literal GENESIS not admitted; use 64 zero hex digits".into());
    }
    if !is_64_lowercase_hex(&r.prev) {
        return Err("prev must be 64 lowercase hex digits".into());
    }

    // hash, if present, must be 64 lowercase hex
    if let Some(ref h) = r.hash {
        if !is_64_lowercase_hex(h) {
            return Err("hash must be 64 lowercase hex digits".into());
        }
    }

    // payload_ref, if present, must be "sha-256:" + 64 lowercase hex
    if let Some(ref pr) = r.payload_ref {
        if !is_sha256_ref(pr) {
            return Err("payload_ref must be sha-256:<64-lowercase-hex>".into());
        }
    }

    Ok(())
}

fn is_64_lowercase_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_sha256_ref(s: &str) -> bool {
    s.starts_with("sha-256:") && is_64_lowercase_hex(&s[8..])
}

fn is_rfc3339_utc(s: &str) -> bool {
    // Minimal check: ends with Z and parses as chrono.
    s.ends_with('Z') && chrono::DateTime::parse_from_rfc3339(s).is_ok()
}

/// Public JCS emitter for arbitrary values (enables generic vectors).
/// Depth-capped at MAX_DEPTH.
pub fn emit_jcs(v: &serde_json::Value, depth: usize) -> Result<Vec<u8>, String> {
    if depth > MAX_DEPTH {
        return Err(format!("nesting depth exceeds {}", MAX_DEPTH));
    }
    match v {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            // UTF-16 code unit order (identical to UTF-8 for ASCII names)
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));

            for k in &keys {
                if !is_printable_ascii(k) {
                    return Err(format!("field name not 0x21–0x7E: {}", k));
                }
            }

            let mut out = Vec::from(b"{");
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend(json_escape_string(k).as_bytes());
                out.push(b':');
                out.extend(emit_jcs(&map[*k], depth + 1)?);
            }
            out.push(b'}');
            Ok(out)
        }
        serde_json::Value::Array(arr) => {
            let mut out = Vec::from(b"[");
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend(emit_jcs(item, depth + 1)?);
            }
            out.push(b']');
            Ok(out)
        }
        serde_json::Value::String(s) => {
            if !is_nfc(s) {
                return Err("string not NFC".into());
            }
            Ok(json_escape_string(s).into_bytes())
        }
        serde_json::Value::Number(n) => {
            // Explicit bounds against ±(2^53 − 1). Reject floats and out-of-range.
            if let Some(i) = n.as_i64() {
                const MAX: i64 = (1i64 << 53) - 1;
                const MIN: i64 = -((1i64 << 53) - 1);
                if i < MIN || i > MAX {
                    return Err("integer outside ±(2^53-1); carry as string".into());
                }
                Ok(i.to_string().into_bytes())
            } else if let Some(u) = n.as_u64() {
                const MAX: u64 = (1u64 << 53) - 1;
                if u > MAX {
                    return Err("integer outside ±(2^53-1); carry as string".into());
                }
                Ok(u.to_string().into_bytes())
            } else {
                Err("floating-point or non-integer number forbidden".into())
            }
        }
        serde_json::Value::Bool(b) => Ok(if *b { b"true".to_vec() } else { b"false".to_vec() }),
        serde_json::Value::Null => Ok(b"null".to_vec()),
    }
}

fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Exact RFC 8785 / ECMAScript minimal escaping.
fn json_escape_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Raw-token rejection (must run before any serde_json::Value is built)
// ---------------------------------------------------------------------------

/// Scan raw JSON text and reject forms forbidden by R-6.1.3 / R-6.1.4
/// before any Value is constructed.
///
/// Rejects:
/// - duplicate object keys (R-6.1.3)
/// - number tokens that are not plain integers in ±(2^53−1):
///   `1.0`, `1e2`, `1E2`, `-0`, leading zeros, etc. (R-6.1.4)
/// - nesting deeper than MAX_DEPTH
/// - lone surrogates / bad unicode escapes
///
/// This is a recursive-descent scanner over the original bytes.
/// It does not build a Value; it only validates tokens.
pub fn reject_forbidden_tokens(raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    skip_ws(bytes, &mut i);
    scan_value(bytes, &mut i, &mut Vec::new(), 0)?;
    skip_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err("trailing data after JSON value".into());
    }
    Ok(())
}

fn scan_value(
    bytes: &[u8],
    i: &mut usize,
    key_stack: &mut Vec<String>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("nesting depth exceeds {}", MAX_DEPTH));
    }
    skip_ws(bytes, i);
    if *i >= bytes.len() {
        return Err("unexpected end".into());
    }
    match bytes[*i] {
        b'{' => scan_object(bytes, i, key_stack, depth),
        b'[' => scan_array(bytes, i, key_stack, depth),
        b'"' => {
            scan_string(bytes, i)?;
            Ok(())
        }
        b't' | b'f' | b'n' => scan_literal(bytes, i),
        b'-' | b'0'..=b'9' => scan_number(bytes, i),
        _ => Err(format!("unexpected byte at {}", *i)),
    }
}

fn scan_object(
    bytes: &[u8],
    i: &mut usize,
    key_stack: &mut Vec<String>,
    depth: usize,
) -> Result<(), String> {
    *i += 1; // {
    skip_ws(bytes, i);
    let mut seen = std::collections::HashSet::new();
    if *i < bytes.len() && bytes[*i] == b'}' {
        *i += 1;
        return Ok(());
    }
    loop {
        skip_ws(bytes, i);
        if *i >= bytes.len() || bytes[*i] != b'"' {
            return Err("object key must be string".into());
        }
        let key = scan_string(bytes, i)?;
        if !seen.insert(key.clone()) {
            return Err(format!("duplicate object key: {}", key));
        }
        skip_ws(bytes, i);
        if *i >= bytes.len() || bytes[*i] != b':' {
            return Err("expected ':' after key".into());
        }
        *i += 1;
        key_stack.push(key);
        scan_value(bytes, i, key_stack, depth + 1)?;
        key_stack.pop();
        skip_ws(bytes, i);
        if *i >= bytes.len() {
            return Err("unterminated object".into());
        }
        match bytes[*i] {
            b'}' => {
                *i += 1;
                return Ok(());
            }
            b',' => {
                *i += 1;
            }
            _ => return Err("expected ',' or '}'".into()),
        }
    }
}

fn scan_array(
    bytes: &[u8],
    i: &mut usize,
    key_stack: &mut Vec<String>,
    depth: usize,
) -> Result<(), String> {
    *i += 1; // [
    skip_ws(bytes, i);
    if *i < bytes.len() && bytes[*i] == b']' {
        *i += 1;
        return Ok(());
    }
    loop {
        scan_value(bytes, i, key_stack, depth + 1)?;
        skip_ws(bytes, i);
        if *i >= bytes.len() {
            return Err("unterminated array".into());
        }
        match bytes[*i] {
            b']' => {
                *i += 1;
                return Ok(());
            }
            b',' => {
                *i += 1;
            }
            _ => return Err("expected ',' or ']'".into()),
        }
    }
}

/// Proper string scanner: full UTF-8 code points + surrogate-pair \u handling.
/// Returns the decoded string (for duplicate-key comparison).
fn scan_string(bytes: &[u8], i: &mut usize) -> Result<String, String> {
    if *i >= bytes.len() || bytes[*i] != b'"' {
        return Err("expected string".into());
    }
    *i += 1;
    let mut out = String::new();
    while *i < bytes.len() {
        match bytes[*i] {
            b'"' => {
                *i += 1;
                return Ok(out);
            }
            b'\\' => {
                *i += 1;
                if *i >= bytes.len() {
                    return Err("unterminated escape".into());
                }
                match bytes[*i] {
                    b'"' | b'\\' | b'/' => {
                        out.push(bytes[*i] as char);
                        *i += 1;
                    }
                    b'b' => {
                        out.push('\u{0008}');
                        *i += 1;
                    }
                    b'f' => {
                        out.push('\u{000c}');
                        *i += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        *i += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        *i += 1;
                    }
                    b't' => {
                        out.push('\t');
                        *i += 1;
                    }
                    b'u' => {
                        // \uXXXX, with surrogate-pair support
                        // i currently points at 'u'; read_unicode_escape advances past the 4 hex
                        let cp = read_unicode_escape(bytes, i)?;
                        if (0xD800..=0xDBFF).contains(&cp) {
                            // High surrogate: next must be \u low surrogate
                            if *i + 1 < bytes.len() && bytes[*i] == b'\\' && bytes[*i + 1] == b'u' {
                                *i += 2; // consume \u
                                let low = read_hex4(bytes, i)?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let combined = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                    out.push(char::from_u32(combined).ok_or("bad surrogate pair")?);
                                } else {
                                    return Err("invalid low surrogate".into());
                                }
                            } else {
                                return Err("lone high surrogate".into());
                            }
                        } else if (0xDC00..=0xDFFF).contains(&cp) {
                            return Err("lone low surrogate".into());
                        } else if let Some(c) = char::from_u32(cp) {
                            out.push(c);
                        } else {
                            return Err("bad unicode escape".into());
                        }
                    }
                    _ => return Err("bad escape".into()),
                }
            }
            _ => {
                // Proper UTF-8 code point
                let remaining = &bytes[*i..];
                let s = std::str::from_utf8(remaining).map_err(|_| "invalid UTF-8 in string")?;
                let ch = s.chars().next().ok_or("invalid UTF-8 in string")?;
                if (ch as u32) < 0x20 {
                    return Err("unescaped control in string".into());
                }
                out.push(ch);
                *i += ch.len_utf8();
            }
        }
    }
    Err("unterminated string".into())
}

fn read_unicode_escape(bytes: &[u8], i: &mut usize) -> Result<u32, String> {
    // i points at 'u'
    if *i >= bytes.len() || bytes[*i] != b'u' {
        return Err("bad unicode escape".into());
    }
    *i += 1;
    read_hex4(bytes, i)
}

fn read_hex4(bytes: &[u8], i: &mut usize) -> Result<u32, String> {
    if *i + 4 > bytes.len() {
        return Err("bad unicode escape".into());
    }
    let hex = std::str::from_utf8(&bytes[*i..*i + 4]).map_err(|_| "bad unicode escape")?;
    let cp = u32::from_str_radix(hex, 16).map_err(|_| "bad unicode escape")?;
    *i += 4;
    Ok(cp)
}

fn scan_number(bytes: &[u8], i: &mut usize) -> Result<(), String> {
    let start = *i;
    if bytes[*i] == b'-' {
        *i += 1;
    }
    if *i >= bytes.len() || !bytes[*i].is_ascii_digit() {
        return Err("invalid number".into());
    }
    // Reject leading zeros (except the single digit 0)
    if bytes[*i] == b'0' {
        *i += 1;
        if *i < bytes.len() && bytes[*i].is_ascii_digit() {
            return Err("leading zero in number".into());
        }
    } else {
        while *i < bytes.len() && bytes[*i].is_ascii_digit() {
            *i += 1;
        }
    }
    // Reject decimal point, exponent, or -0
    if *i < bytes.len() && (bytes[*i] == b'.' || bytes[*i] == b'e' || bytes[*i] == b'E') {
        return Err("floating-point or exponent form forbidden (1.0 / 1e2 / etc.)".into());
    }
    let token = std::str::from_utf8(&bytes[start..*i]).unwrap();
    if token == "-0" {
        return Err("-0 forbidden".into());
    }
    // Range check against ±(2^53 − 1)
    if let Ok(n) = token.parse::<i128>() {
        const MAX: i128 = (1i128 << 53) - 1;
        const MIN: i128 = -((1i128 << 53) - 1);
        if n < MIN || n > MAX {
            return Err("integer outside ±(2^53-1); carry as string".into());
        }
    } else {
        return Err("number out of i128 range".into());
    }
    Ok(())
}

fn scan_literal(bytes: &[u8], i: &mut usize) -> Result<(), String> {
    let rest = &bytes[*i..];
    if rest.starts_with(b"true") {
        *i += 4;
        Ok(())
    } else if rest.starts_with(b"false") {
        *i += 5;
        Ok(())
    } else if rest.starts_with(b"null") {
        *i += 4;
        Ok(())
    } else {
        Err("invalid literal".into())
    }
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t' | b'\n' | b'\r') {
        *i += 1;
    }
}

#[cfg(test)]
mod raw_token_tests {
    use super::*;

    #[test]
    fn rejects_duplicate_key() {
        let raw = r#"{"a":1,"a":2}"#;
        assert!(reject_forbidden_tokens(raw).is_err());
    }

    #[test]
    fn rejects_float_forms() {
        assert!(reject_forbidden_tokens(r#"{"n":1.0}"#).is_err());
        assert!(reject_forbidden_tokens(r#"{"n":1e2}"#).is_err());
        assert!(reject_forbidden_tokens(r#"{"n":-0}"#).is_err());
        assert!(reject_forbidden_tokens(r#"{"n":01}"#).is_err());
    }

    #[test]
    fn accepts_plain_integer() {
        assert!(reject_forbidden_tokens(r#"{"n":42,"m":-1}"#).is_ok());
    }

    #[test]
    fn accepts_surrogate_pair() {
        // 😀 as \ud83d\ude00
        let raw = r#"{"e":"\ud83d\ude00"}"#;
        assert!(reject_forbidden_tokens(raw).is_ok());
    }

    #[test]
    fn rejects_lone_surrogate() {
        assert!(reject_forbidden_tokens(r#"{"e":"\ud83d"}"#).is_err());
    }
}
