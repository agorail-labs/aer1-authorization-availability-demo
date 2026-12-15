# AER-1 Authorization Availability Demonstration

A reproducible example distinguishing **issuer-effective authorization**
from **locally available authorization**, using synthetic AER-1-style
execution receipts composed with a synthetic authorization history.

By Arjun Garg, Agorail Labs.

## The research question

An execution receipt can show what was booked, and when. An
authorization history can show what the issuer had approved, and from
when each approval was effective. Neither, on its own, answers a
different question an evaluator often needs: **what authorization did
the enforcing party actually hold at the instant of the booking?**

This demonstration composes the two record families on one synthetic
payment and shows that the answer splits in two:

- the **issuer-effective** finding — which approval revision was in
  force at the booking instant, on the issuer's asserted history; and
- the **locally available** finding — which revision the enforcing
  party held at that same instant.

The two findings can differ, and the difference is entirely a matter
of *when a revision became locally available* — a fact that lives in
neither record family alone.

## The two histories

Both histories share a **byte-identical** execution receipt and an
**identical** issuer authorization history. They differ in exactly
one substantive field: when revision 2 became locally available.

| Instant (2027-01-10, UTC) | Event |
|---|---|
| 09:50 | Revision 2 issued by the payer (approves destination B) |
| 10:02 | Acceptance. In history S4-B, revision 2 also becomes locally available at this instant |
| 10:04 | Revision 2 becomes **effective** (issuer-asserted effective time) |
| 10:05 | **Booking** to destination B — the instant committed in the receipt's canonical payload |
| 10:20 | In history S4-A, revision 2 becomes locally available only now |
| 2027-01-11 09:00 | Retrospective held-revisions attestation issued, reporting the historical held-from instants above |

| | Rev 2 held from | Issuer-effective at booking | Locally available at booking |
|---|---|---|---|
| **S4-A** | 10:20 (after booking) | rev 2 → B (matches booking) | rev 1 → A (does not match) |
| **S4-B** | 10:02 (before booking) | rev 2 → B (matches booking) | rev 2 → B (matches booking) |
| **S4-A, held evidence removed** | — | rev 2 → B (matches booking) | **INDETERMINATE** |

The issuer-effective finding does not move when only local
availability changes. The locally available finding does.

## Reproduce (one command)

Needs nothing but Python 3 — standard library only, offline, no
installation:

```sh
python3 run_standalone.py
```

The output is deterministic and matches `expected_output.txt`
byte-for-byte. Regression tests:

```sh
python3 -m unittest discover -s tests -v
```

Checksums for every file in this repository are in `SHA256SUMS`
(`sha256sum -c SHA256SUMS`).

## Expected results

The script verifies the pair's identities itself and prints, for each
history:

- receipts byte-identical: `True`, with the receipt's canonical
  SHA-256;
- issuer authorization histories identical: `True`;
- booking instant **derived from the receipt's committed canonical
  payload** (10:05), not from any fixture-level field — a disagreeing
  duplicate timestamp is rejected as inconsistent;
- S4-A: issuer-effective rev 2 → B, locally available rev 1 → A;
- S4-B: issuer-effective rev 2 → B, locally available rev 2 → B.

## The evidence-removal experiment

The third run removes the held-revisions evidence from S4-A and
re-evaluates. The locally available finding becomes
**INDETERMINATE** — it is not guessed — while the issuer-effective
finding, and the policy conclusion drawn on the issuer-effective
basis, remain **ESTABLISHED**. Evidence sufficiency is per finding:
the issuer-effective finding rests on the issuer history alone, so
removing held evidence cannot degrade it; the locally available
finding has no other source, so it falls.

## What is specification, what is synthetic, what is policy

- **[SPEC] Specification requirements.** The execution receipt
  follows the AER-1 draft's receipt vocabulary: it identifies the
  execution, records when it happened, and commits to its canonical
  payload bytes with a hash, so the booking instant and booked
  destination used here are read out of the committed payload, not
  asserted alongside it. The authorization-in-force draft contributes
  the evaluation model: approval revisions with asserted effective
  times, the distinction between a change's time of effect and the
  time it is recorded or becomes available, and evaluation against a
  chosen governing event.
- **[SIM] Synthetic and study assumptions.** Everything in the
  fixtures is invented: timestamps, identifiers, account references,
  amounts. Three constructions are this demonstration's assumptions,
  **not** requirements of either draft: (1) the digest convention for
  authorization records — SHA-256 over canonical JSON (UTF-8, keys
  sorted, separators `(',',':')`, no whitespace) of the record
  excluding its own digest field; (2) the retrospective
  held-revisions attestation form — an attestation issued after all
  reported events, carrying each revision's historical held-from
  instant; (3) the AER-1-style receipt construction used for the
  synthetic booking.
- **[POLICY] Application policy.** Which finding governs an
  evaluation — issuer-effective or locally available — and at which
  governing event (acceptance, booking, or another), is an
  application policy choice. **Neither draft makes that choice.**
  Where this demonstration prints a "policy conclusion", it is a
  conclusion under a declared basis, not a verdict either
  specification issues.

## Limitations

- This demonstration does **not** establish a defect in AER-1 or in
  the authorization-in-force draft. The split it shows is a property
  of composing the two record families, and the missing selection
  between the two findings is a policy matter the drafts leave open,
  not a flaw this work attributes to them.
- It establishes nothing about any **production system** — all data
  is synthetic, and no deployed system was exercised.
- It is not an **endorsement** by any draft author or by the IETF,
  and it claims no adoption or standing in any standards process.
- It does **not** claim full AER-1 conformance. Against the
  published AER-1 corpus tooling, the synthetic receipts pass the
  published **core check**, but **fail the reference-producer
  profile** because the payload omits the `inputs` member. That
  profile pins a reference producer convention; it is not an
  interoperability requirement, and core verifiers are not required
  to enforce it. The result is disclosed here rather than engineered
  away.
- **Public resolution was not performed.** AER-1 receipts resolve at
  a public URL in a live deployment; these synthetic receipts are not
  deployed anywhere, so live resolution checks were not performed and
  nothing here rests on them.
- Verifying the published corpus's integrity (its file hashes and
  evaluated-set digest) is a different activity from executing its
  conformance checks; this demonstration relies on the latter only
  for the core-check/profile result stated above.

## Files

- `run_standalone.py` — the demonstration (Python 3, stdlib only)
- `s4a.json`, `s4b.json` — the two synthetic fixtures
- `expected_output.txt` — expected output of the one command above
- `tests/test_demo.py` — regression tests (stdlib `unittest`)
- `SHA256SUMS` — checksums for every file in this repository
- `LICENSE` — MIT, for the original code in this repository
- `CITATION.cff` — citation metadata

## References

- B. Zambo, *AER-1: A Portable Execution Receipt for AI Agent Tool
  Calls*, draft-zambo-aer1-26 —
  <https://datatracker.ietf.org/doc/draft-zambo-aer1-26/>
- A. Garg, *Evidence for Evaluating Changing Authorization: A
  Payments Case*, draft-garg-audit-authorization-in-force-00 —
  <https://datatracker.ietf.org/doc/draft-garg-audit-authorization-in-force/>
- AER-1 corpus (kit snapshot 1.6.2: 144 vectors, 147 checks) —
  <https://zambo.dev/aer1/corpus.json>

## License

MIT — see `LICENSE`. The synthetic fixtures are released under the
same terms.
