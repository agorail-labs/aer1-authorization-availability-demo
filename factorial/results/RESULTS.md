# Technical Report — Factorial Availability × Reported Use

## 1. What "verified" means here, and what it does not

Every result below rests on three claims that are easy to conflate
and are kept separate throughout:

1. **Verified committed bytes.** The published AER-1 conformance
   kit's core check recomputes the output commitment and the
   metadata block over a receipt's canonical bytes. When it passes,
   the bytes in hand are exactly the bytes the commitments commit
   to. Control T1 shows the contrapositive: edit the payload
   without recomputing the commitments and the core check fails —
   and the evaluator in this package derives *nothing* from such a
   receipt, because its entry points validate integrity before
   deriving findings.
2. **Authentication — not provided.** Statements and records carry
   unsigned digests (a study convention, labelled `[SIM]` in the
   fixtures). A digest is tamper-evidence over content and is
   useful for comparison against a trusted commitment; a digest
   traveling with editable data, on its own, authenticates neither
   the data nor its source. Control T2 exercises the gap: an
   availability statement whose asserted time was edited and whose
   digest was honestly recomputed is internally consistent — and
   the finding follows the edited assertion.
3. **Proof of actual enforcement — not provided.** The use claim
   read from a receipt is the executing system's assertion about
   itself, carried in the committed payload by application
   convention. This report grades claims (REFERENCE /
   CLAIM_OF_USE / CORROBORATED_USE) and checks them for
   consistency against the other evidence. Nothing here proves
   what any system actually applied; on unsigned, synthetic
   evidence, nothing could.

The evaluator is this package's own tooling. It is not AER-1
tooling, and the kit is never asked to judge authorization
semantics — AER-1 core verification establishes the first claim
above and, by its own statement, leaves authorization to other
specifications.

## 2. Design

One synthetic payment family; four histories; two factors varied
independently; everything else held constant and verified
byte-identical by the tests (issuer history, receipt statements,
the revision-1 availability statement, and — within a use row —
the execution receipt itself).

- Issuer history: revision 1 → destination A, effective
  2027-03-01; revision 2 → destination A, effective
  2027-03-10 10:04.
- Receipt statements: revision 2 received by the enforcing service
  at 2027-03-10 09:58 (revision 1 long before).
- Booking: 2027-03-10 10:05, to destination A, in all four.
- Factor 1, availability of revision 2 at the decision point:
  EARLY 10:02 / LATE 10:20 (retrospective statement, issued
  2027-03-11).
- Factor 2, reported use: the identity triple
  (authorization_id, revision_id, revision_digest) committed in
  the receipt's canonical payload names revision 1 or revision 2.

No completeness assertions and no enforcement statements are in
evidence: findings are witnessed findings, and reported use grades
CLAIM_OF_USE rather than CORROBORATED_USE.

## 3. The 2×2 findings (derived by the evaluator)

| History | Effective | Received | Available | Reported used | Grade | Flags / conflicts |
|---|---|---|---|---|---|---|
| F-EARLY-U1 | 2 | 2 | 2 | 1 | CLAIM_OF_USE | — |
| F-EARLY-U2 | 2 | 2 | 2 | 2 | CLAIM_OF_USE | — |
| F-LATE-U1 | 2 | 2 | 1 | 1 | CLAIM_OF_USE | — |
| F-LATE-U2 | 2 | 2 | 1 | 2 | CLAIM_OF_USE | USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY; ENFORCED_NOT_AVAILABLE_AT_DECISION |

Reading the table by factors: the availability factor moves only
the available finding; the use factor moves only the reported-used
finding; effective and received never move. That independence is
the design's point — and its limit: the factors interact only
through the *consistency* signals, which appear exactly where they
should. In F-LATE-U2 the reported use (2) exceeds what the
decision point could have applied on the availability evidence
(1): the evaluator flags the claim
USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY, reports the claim as
made, and keeps its grade. It does not call the claim false: the
availability statement is an unsigned assertion by the decision
point's platform, and the model preserves the discrepancy for a
policy to judge.

Both revisions permit the same destination (A) and the booking is
to A, by design: destination is a held-constant property of the
scenario, not a variable, so no destination-consistency signal
can fire anywhere in the factorial. The availability flag in
F-LATE-U2 is therefore the ONLY non-corroboration signal the
design produces — nothing else about those claims fails to
corroborate, and nothing about the corroborated claims (the other
three cells) is overstated.

## 4. Controls

Removal controls (each run against all four histories; the pattern
was uniform, so one row per control):

| Control | Effective | Received | Available | Reported used |
|---|---|---|---|---|
| R1 — availability statements removed | 2 | 2 | **INDETERMINATE** | as in the base history |
| R2 — receipt statements removed | 2 | **INDETERMINATE** | as in the base history | as in the base history |
| R3 — issuer history truncated to rev 1 | **1** | **1** | **1** | 1 (use-1 histories); **INDETERMINATE**, grade CLAIM_OF_USE_REJECTED (use-2 histories) |
| R4 — use claim stripped, commitments recomputed | 2 | 2 | as in the base history | **INDETERMINATE**, grade NONE |

R1 deserves one remark: in F-LATE-U2 the removal also removes the
USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY flag. Absence of evidence
preserves uncertainty in both directions — without the availability
statements there is no discrepancy to report, only an
indeterminate available finding and an uncorroborated claim.

R3 states its remainder precisely: with the history truncated,
revision 2 has no issuer record; every revision-2 statement fails
the join and is excluded as inconsistent evidence, so received and
available fall back to what the revision-1 statements establish
(1), effective is 1, and a revision-2 use claim cannot join and is
rejected. Revision 1 is the highest witnessed revision on the
retained evidence; this does not establish a complete revision-1 world.

Tamper controls:

| Control | Outcome |
|---|---|
| T1 — payload claim edited, commitments stale | Evaluator: **rejected by the integrity gate before any finding** (receipt hashes do not recompute). AER-1 kit core check: **FAIL** (`output_hash does not match sha256(canonical_bytes)`). The statements' own digests still recompute — the failure is in the receipt layer, which is the layer T1 targets. |
| T2 — availability time 10:02 → 10:20, digest honestly recomputed | Evidence set internally consistent; available finding moves 2 → 1; all other findings unchanged. Digest validity is not authentication (section 1, claim 2). |
| T3 — availability statements swapped EARLY ↔ LATE | Available findings swap with the statements (1 ↔ 2); all other findings unchanged. The evaluator reads statements, not scenario labels. |

Consistency control:

| Control | Outcome |
|---|---|
| C5 — a second availability statement for revision 2 asserts onset 10:20 alongside the 10:02 statement (both digests honestly computed) | An availability statement asserts FIRST availability — the time *from which* the revision was available at that point — so the two statements cannot both be true. **Both are excluded** as `CONFLICTING_AVAILABILITY_ONSETS` and the conflict is recorded; available falls back to revision 1 (revision 2 is unwitnessed, not "available at the earlier time"); effective, received and reported-used stand. Statement order does not change the outcome. Statements asserting the *same* onset agree and are retained (tested, not fixtured). |

Two evaluator rules the controls above rely on, stated once here:
a statement whose `issued_at` precedes the event time it reports
is rejected as inconsistent evidence (a retrospective attestation
is issued *after* the events it attests; the rejection is
temporal, and the statement's digest may recompute honestly); and
the integrity gate validates *every* execution receipt and
rejects any evidence set carrying other than exactly one — this
model evaluates a single booking, so an additional receipt, valid
or tampered, is out of model rather than ignored.

**R2, verified with the kit.** The receipt-removal control was
also checked with the AER-1 kit (section 5): the kit was run
against the execution receipt that remains in each R2 fixture.
All four remaining receipts **pass the kit's core check** (and
fail the producer profile on `inputs`, as in section 5). That is
all the kit can establish here, and it is worth being precise
about why: the kit validates execution receipts; receipt
*statements* are not kit inputs, so the kit has nothing to say
about them. The R2 result is therefore a clean separation — the
execution receipt's committed bytes verify exactly as before,
while the *received* finding is INDETERMINATE because the
statement evidence for it no longer exists. Kit verification of
the receipt does not substitute for the missing statements, and
the missing statements do not impeach the receipt.

## 5. AER-1 kit outcomes

Kit: the published AER-1 conformance kit 1.6.2, frozen in
`tooling/kit/` (provenance in `tooling/fetch_manifest.json`),
run offline. The kit is © 2026 Brennan Zambo and is distributed
under the MIT License (`tooling/kit/LICENSE`); it is included
unmodified. Full machine-readable results:
`results/kit_probe.json`.

| Receipt | Core check | Reference-producer profile | Id verdict |
|---|---|---|---|
| Genuine corpus vector receipt-01 (schema 0.3) | PASS | PASS | unverified |
| F-EARLY-U1 (schema 0.4) | PASS | FAIL — payload omits the `inputs` member | unverified |
| F-EARLY-U2 (schema 0.4) | PASS | FAIL — same | unverified |
| F-LATE-U1 (schema 0.4) | PASS | FAIL — same | unverified |
| F-LATE-U2 (schema 0.4) | PASS | FAIL — same | unverified |
| T1 tampered (schema 0.4) | **FAIL** — output_hash mismatch | FAIL — same | unverified |
| R2 remaining receipt, F-EARLY-U1 base (schema 0.4) | PASS | FAIL — same | unverified |
| R2 remaining receipt, F-EARLY-U2 base (schema 0.4) | PASS | FAIL — same | unverified |
| R2 remaining receipt, F-LATE-U1 base (schema 0.4) | PASS | FAIL — same | unverified |
| R2 remaining receipt, F-LATE-U2 base (schema 0.4) | PASS | FAIL — same | unverified |

Positive control: the kit's own full-corpus run passes —
`CONFORMANCE OK: 144 vectors, 147 checks` (147 PASS lines, exit 0).

The producer-profile failure is the known convention gap, reported
rather than repaired: the reference producer's payload carries an
`inputs` member; this package's payloads carry the booking facts
and the use claim instead. The profile is a producer convention
that core verifiers must not require, and changing the payload to
satisfy it would change the evidence under study. Public-URL
resolution was not performed (the synthetic receipts are
undeployed; their id verdict is `unverified`, as expected for
synthetic material), and anchor evaluation was not performed (the
receipts carry no anchor profile).

## 6. What is not shown

- No statement here is authenticated; every finding is conditional
  on the fixtures' assertions being taken at face value, under the
  stated ±30 s event-time convention.
- Reported use is a claim in every cell. The demonstration shows
  how such a claim is graded and cross-checked; it does not show
  any system enforcing, or failing to enforce, anything.
- Whether a booking *should* be judged against the effective, the
  received, the available, or the used revision is a policy
  choice. The evaluator derives the four facts and their
  consistency; it chooses no governing basis.
- Nothing here is a claim about AER-1 beyond the kit checks
  actually run: no defect, no production behaviour, no
  endorsement, no conformance claim beyond section 5.
