# OP-EVIDENCE-001 §12 Conformance Evidence — evidence-core

Per revision (Rev 0.4 §12) and per vector-file hash
`251b4dc3a7e498967dfaf9616d59e63e433ad8dc017b585087762079b31fce61`.
This is evidence, not a whole-contract conformance claim.

## Covered
1. Vectors r0.2: 17/17 against the approved fixture, hash asserted
   before any case runs (`evidence_core/tests/d3_vectors.rs`,
   re-asserted in `d3_conformance12.rs`).
2. Replay equivalence: one history containing Pending, Admitted,
   Rejected, Withdrawn, Superseded, and Corrupt records, a post-break
   segment with unverified-history flags, and a re-anchor clearing
   the flag forward only. Replay is deterministic (same history,
   same report); stored status is ignored; Corrupt outranks
   Withdrawn; a second live successor is rejected.
   (`evidence_core/src/replay.rs`, `tests/d3_conformance12.rs`)
3. Rejection evidence: each R-6.1.1–R-6.1.7, R-6.1.9 and D-3
   admission rule demonstrated with a failing input preserved as a
   rejection event naming the rule.
4. Limits statement: below.

## Not covered here
- R-6.1.8 cross-implementation agreement: the Go twin evidence lives
  in operator-pages `tools/d3jcs/` (main 46a14c2), 17/17 on the same
  vectors. This repo alone does not prove it.
- Ratification authority (R-7.1.3/4), retention/checkpoints (§9.2),
  provenance completeness (§5), and payload_ref byte production
  (missing bytes = INDETERMINATE) are not implemented or tested here.
- No CI claim: tests are local `cargo test` evidence unless CI runs.

## Limits — what PASS does not prove
PASS / Admitted means consistency under the stated rules: canonical
form, hash recomputation, and chain linkage check out. It does not
prove signer identity, that the payload is true, that anyone
approved it, that it is legally enforceable, or that admitted_at is
trusted time. Admission is mechanical, never endorsement. A
fabricated-but-well-formed history replays clean; an unpinned key
can be substituted. Metadata assertions confer no authority.

## D-6 note
Implementation evidence now lives in evidence-core main. The
recommendation that spec+vectors be canonical in op-evidence-001
with evidence-core as implementation and evidence-delta-engine as
consumer remains a proposal; D-6 is still Daniel's decision.
