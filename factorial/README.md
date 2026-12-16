# Availability × Reported Use: A 2×2 Factorial Demonstration

A standalone executable demonstration composing AER-1 execution
receipts (draft-zambo-aer1-26) with the authorization-evidence model
of draft-garg-audit-authorization-in-force-01 (sections 10–11).

## The question

For one booking, four findings are distinct, each with
its own evidence and asserter role:

| Fact | Evidence | Asserter |
|---|---|---|
| Effective | the issuer's authorization history | issuer |
| Received | a receipt statement | receiving service |
| Available | an availability statement | decision point (or its platform) |
| Reported as used | the execution record, identifying the revision applied | executing system |

Earlier demonstrations in this repository vary one of these at a
time. This one varies two of them **independently, in a single
design**: the availability of revision 2 at the decision point, and
the revision the execution receipt reports having used. The cell
that motivates the design is the one neither single-factor case can
produce — a receipt that reports using revision 2 in a history
where revision 2 was **not yet available** when the booking was
made. Its committed bytes verify perfectly. The claim is genuinely
in them. The availability evidence still does not corroborate it.

## The design

One synthetic payment family, four histories. Held constant across
all four (byte-identical evidence, verified by the tests):

- issuer history: revision 1 → destination A (effective
  2027-03-01); revision 2 → destination A (effective
  2027-03-10 10:04);
- receipt statements: revision 2 received by the enforcing service
  at 09:58;
- the booking: 10:05, to destination A.

Varied:

- **Factor 1 — availability of revision 2** at the decision point:
  EARLY (available from 10:02, before the booking) or LATE (from
  10:20, after it). The statement is retrospective in both cases.
- **Factor 2 — reported use**: the identity triple committed in the
  receipt's canonical payload under `enforced_revision` (an
  application convention) names revision 1 or revision 2. The four
  receipts differ only in that claim and in the commitments derived
  from it; within one use row, the two receipts are byte-identical.

Derived findings (produced by the evaluator, never printed from
constants):

| History | Effective | Received | Available | Reported used | Grade |
|---|---|---|---|---|---|
| EARLY, use 1 | 2 | 2 | 2 | 1 | CLAIM_OF_USE |
| EARLY, use 2 | 2 | 2 | 2 | 2 | CLAIM_OF_USE |
| LATE, use 1 | 2 | 2 | 1 | 1 | CLAIM_OF_USE |
| LATE, use 2 | 2 | 2 | 1 | 2 ⚠ | CLAIM_OF_USE |

⚠ In LATE/use-2 the reported-used finding carries the explicit
flag `USE_CLAIM_INCONSISTENT_WITH_AVAILABILITY`: the claim names
revision 2, whose availability at the decision point is established
only from 10:20, after the 10:05 booking. The evaluator reports the
claim as made and keeps its grade; it does not call the claim
false — the availability statement is itself an unsigned assertion,
and the discrepancy is preserved, not resolved.

Both revisions permit the **same** destination (A), and the booking
is to A: destination is held constant as a property of the scenario,
not varied, so no destination-consistency signal can fire in this
design and confound the interaction. The only non-corroboration
signal in the factorial is the availability one above.

## Evidence semantics

Two definitions the evaluator implements exactly, because the
findings depend on them:

- **An availability statement asserts first availability (onset).**
  It states that the named revision was available to the named
  decision point *from* `available_at` — the time from which the
  revision was available, in the words of the -01 model. For this
  synthetic example, availability is assumed to persist through
  the booking once it begins; outages and reactivation are outside
  the model. No completeness or real-world observation is proven. It is not
  a mere observation that the revision was available at that time
  with onset unknown. Two statements for one revision at one point
  asserting the same onset agree; asserting *different* onsets,
  they conflict, and the evaluator excludes all of them and records
  `CONFLICTING_AVAILABILITY_ONSETS` rather than choosing one
  (control C5). This is a conservative reconciliation rule for
  nominal asserted onsets, not proof that two overlapping uncertain
  event intervals could not describe the same physical event.
- **A statement reporting a past event cannot be issued before that event.**
  Every statement here reports a past event; a statement whose
  `issued_at` precedes the event time it reports — a retrospective
  attestation in particular is issued after the events it attests —
  is rejected as inconsistent evidence. The rejection is temporal,
  not cryptographic: the statement's digest may recompute honestly
  over the inconsistent claim. The check compares nominal asserted
  timestamps; it is not proof of physical ordering across uncertain
  or unsynchronized clocks.

## Controls

Each removal control isolates one fact; each tamper control probes
a different layer of the evidence. All controls are checked-in
fixtures and are evaluated by the same run.

| Control | Change | Result |
|---|---|---|
| R1 | remove availability statements | available → INDETERMINATE; the other three facts stand; the LATE/use-2 flag disappears with its evidence |
| R2 | remove receipt statements | received → INDETERMINATE; the rest stand |
| R3 | issuer history truncated to revision 1 | effective cannot advance past 1; revision-2 statements lose their join target and are excluded; a revision-2 use claim is rejected |
| R4 | use claim stripped from the payload (commitments honestly recomputed) | reported-used → INDETERMINATE (grade NONE); the rest stand |
| T1 | payload use claim edited, commitments NOT recomputed | the receipt's committed bytes no longer verify: the evaluator's integrity gate rejects the evidence before any finding, and the AER-1 kit's core check FAILS |
| T2 | availability time edited, statement digest honestly recomputed | digest-valid; the available finding follows the edited assertion (2 → 1) |
| T3 | availability statements swapped between the EARLY and LATE histories | the findings swap with the statements — the evaluator reads evidence, not labels |
| C5 | a second availability statement for revision 2 asserts a different first-availability onset (10:20 vs 10:02), digest honestly recomputed | both statements excluded as `CONFLICTING_AVAILABILITY_ONSETS`; available falls back to revision 1; the other facts stand |

## Three things "verified" does not mean

The AER-1 kit's core check is run against the four baseline
receipts, the T1 tampered receipt, and the receipts remaining after
R2 (see results/RESULTS.md). Keep three claims separate:

1. **Committed bytes verified** — the kit recomputes the output
   commitment and the metadata block over the receipt's canonical
   bytes, and they match. This is a statement about bytes.
2. **Authentication** — *not provided*. The statements and records
   here carry unsigned digests (a study convention): tamper-evidence
   over content, useful against a trusted commitment. A digest
   traveling with editable data authenticates neither the data nor
   its source (control T2 is exactly this gap, exercised).
3. **Proof of actual enforcement** — *not provided*. A committed
   claim of use is the executing system's assertion about itself.
   This demonstration grades such claims (REFERENCE /
   CLAIM_OF_USE / CORROBORATED_USE) and checks them against the
   availability evidence; it does not — and on this evidence cannot
   — prove what a system actually applied.

## Reproduce

```
python3 run_all.py
```

One command, offline, Python 3 standard library only. It checks the
fixtures against the deterministic builder, evaluates all histories
and controls, probes the receipts with the published AER-1
conformance kit (frozen in `tooling/kit/`), runs the automated
tests, and re-runs the evaluation to confirm byte-identical output.
Expected output: `expected_output.txt`. Machine-readable results:
`results/derived_results.json`, `results/RESULTS_MATRIX.csv`,
`results/kit_probe.json`; the technical report is
`results/RESULTS.md`.

The kit in `tooling/kit/` is a third-party artifact: the published
AER-1 conformance kit 1.6.2, © 2026 Brennan Zambo, distributed
under the MIT License (see `tooling/kit/LICENSE`), retrieved from
zambo.dev (provenance and per-file hashes in
`tooling/fetch_manifest.json`). It is included **unmodified** so
the probe runs offline; this package's own code is in `src/`.

## Layout

```
run_all.py            one-command reproduction
expected_output.txt   captured output of a real run
fixtures/             the four histories (builder-generated)
fixtures/controls/    the removal and tamper control fixtures
src/                  evaluator, fixture builder, controls, kit probe
tests/                automated tests (stdlib unittest, zero skips)
results/              technical report and generated results
tooling/kit/          the published AER-1 conformance kit, frozen
SHA256SUMS            checksums over the package
```

## Limitations

- All data is synthetic. The receipts are undeployed: the kit's
  public-URL resolution is unsupported offline and is reported as
  not performed; anchor evaluation is not performed (the synthetic
  receipts carry no anchor profile). The inherited time-anchor
  helper is a simulation for regression tests only; its hypothetical
  anchored_at value denotes a pre-established conservative
  existence-by upper bound inclusive of timestamp accuracy, not raw
  genTime. It neither verifies RFC 3161 tokens nor authenticates a
  statement. No actual anchor is supplied in these histories.
- All statements are unsigned assertions by their named asserters,
  not authenticated (digest-bound only). Event times carry
  a ±30 s asserted-uncertainty convention; findings are witnessed
  findings — no completeness assertions are in evidence, so nothing
  is promoted to "highest actually in place".
- The synthetic receipts pass the kit's core check and fail its
  reference-producer profile on the missing `inputs` member. That
  profile is a producer convention which core verifiers must not
  require; the failure is reported, not repaired, because changing
  the payload to satisfy a producer convention would change the
  evidence under study.
- This demonstration claims no defect in AER-1, no production
  behaviour, no endorsement, and no conformance beyond the kit
  checks it actually runs. The evaluator in `src/` is this
  package's own tooling, not AER-1 tooling.

## References

- B. Zambo, "AER-1: A Portable Execution Receipt for AI Agent Tool
  Calls", draft-zambo-aer1-26, October 2026.
- A. Garg, "Evidence for Evaluating Changing Authorization: A
  Payments Case", draft-garg-audit-authorization-in-force-01,
  December 2026 (sections 10–11 state the evidence model this
  package implements).
