# Pair 1 — Received vs Available at the Decision Point

A reproducible, self-contained example built around one question:
**can two payment histories share everything an evaluator usually
keeps — the same issuer authorization history, the same execution
receipt, the same receipt acknowledgment — and still differ in the
one fact that decides the case: whether the newer authorization
revision was available to the decision point when the booking was
made?**

Yes. This example constructs exactly such a pair, derives the
findings from the evidence with a small standalone evaluator, and
then removes the one distinguishing statement to show what it was
carrying.

By Arjun Garg, Agorail Labs. This example accompanies the AER-1
authorization availability demonstration in the parent repository
(`agorail-labs/aer1-authorization-availability-demo`, v0.1.0), which
distinguishes issuer-effective authorization from locally available
authorization on a related pair of histories.

## The two histories

Both histories concern one authorization with two revisions:

- **Revision 1** authorizes destination A and is effective from
  2027-01-01.
- **Revision 2** authorizes destination B and becomes effective at
  10:04 on 2027-01-10.

The receiving (enforcing) service acknowledges receipt of revision 2
at **09:58**. The booking happens at **10:05**, to destination **A**,
and the execution receipt's committed payload claims revision 1 was
the revision used. The two histories differ in exactly one
substantive field: the instant from which revision 2 was **available
at the decision point** (enforcement point EP-1) — 10:02 in member A,
10:20 in member B.

| Instant | Event |
|---|---|
| 2027-01-01 00:00 | Revision 1 effective (authorizes destination A) |
| 2027-01-01 00:10 | Receiving service acknowledges receipt of revision 1 |
| 2027-01-01 00:20 | Revision 1 available at the decision point |
| 2027-01-10 09:58 | Receiving service acknowledges receipt of revision 2 |
| 2027-01-10 10:02 | **Member A:** revision 2 available at the decision point |
| 2027-01-10 10:04 | Revision 2 effective (authorizes destination B) |
| 2027-01-10 10:05 | **Booking** to destination A, under revision 1 — the instant and destination committed in the receipt's canonical payload |
| 2027-01-10 10:20 | **Member B:** revision 2 available at the decision point only now |
| 2027-01-11 09:00 | The revision 2 availability statements are issued — retrospectively, after every event they report |

The availability statement for revision 2 is **retrospective** in
both members: issued the next day, it reports a historical
available-from instant. That is the honest shape of such a record —
it is a statement by the decision point about its own past
visibility, made after the fact — and the example keeps the issuance
time in the fixture rather than pretending the statement existed at
the booking instant.

## Reproduce (one command)

Needs nothing but Python 3 — standard library only, offline, no
installation:

```sh
python3 run_pair1.py
```

The output is deterministic and matches `expected_output.txt`
byte-for-byte. Regression tests:

```sh
python3 -m unittest discover -s tests -v
```

Checksums for the files in this directory are in `SHA256SUMS`
(`sha256sum -c SHA256SUMS`).

## Expected results

The script verifies the pair before it evaluates it:

- every digest in both histories recomputes over its record's
  content, and the execution receipt's `output_hash` and
  `metadata_hash` recompute over its committed canonical payload and
  metadata block;
- the shared evidence — issuer authorization history, execution
  receipts, and receipt statements — is **hash-identical** across the
  pair (canonical-JSON SHA-256 over the shared components:
  `sha256:9b5f00efa7421e8a5fa18a015b7666e6cc3681d73078c25cbce8edb468fa6d02`);
- everything except the availability statements (and the members'
  descriptive labels) is identical, and within the availability
  statements the only difference is revision 2's `available_at`:
  10:02 vs 10:20.

It then derives four findings per history, from the evidence. The
booking instant, booked destination, enforcement point and enforcing
service are read from the receipt's **committed canonical payload**,
not from any fixture-level field:

| Finding | Member A (available 10:02) | Member B (available 10:20) |
|---|---|---|
| Issuer-effective revision | 2 | 2 |
| Received revision | 2 | 2 |
| Locally available revision | **2** | **1** |
| Enforced revision (payload claim of use) | 1 | 1 |

The issuer-effective and received findings are identical. Only the
locally available finding differs — revision 2 in the first history,
revision 1 in the second — and it differs because of a fact recorded
in neither the issuer history, nor the receipt, nor the receipt
acknowledgment: the decision point's own availability statement.

Statements are validated before they are used: each statement's
identity triple (authorization ID, revision ID, revision digest)
must join to the unique issuer record for that revision, its
asserter must be in scope for its type, and availability asserted
before receipt on the modelled delivery route is rejected as
inconsistent. Revision selection follows issuer precedence, not
latest asserted time, and an asserted event time is read with a
30-second uncertainty interval, so a timing-uncertain candidate
yields an explicit uncertain finding rather than a guess. Absence of
a statement yields INDETERMINATE for its finding, never a negative
fact.

## The removal experiment

The script then removes every availability statement from each
history and re-evaluates:

| | Member A | Member B |
|---|---|---|
| Locally available, availability statements removed | INDETERMINATE | INDETERMINATE |
| Issuer-effective / received / enforced | 2 / 2 / 1 (unchanged) | 2 / 2 / 1 (unchanged) |

The locally available finding has no other source, so it falls —
to indeterminate, not to a guessed revision. The other findings rest
on other evidence and stand. Evidence sufficiency is per finding.

## What is specification, what is synthetic, what is policy

- **[SPEC] Specification requirements.** The execution receipt
  follows the AER-1 draft's receipt vocabulary: it identifies the
  execution and commits to its canonical payload bytes with a hash,
  so the booking instant, the booked destination and the payload's
  claim about which revision was used are read out of the committed
  payload, not asserted alongside it. The authorization-in-force
  draft contributes the evaluation model: approval revisions with
  asserted effective times, and the distinction between when a
  change takes effect, when it is recorded, and when it becomes
  available to the party who must act on it.
- **[SIM] Synthetic and study assumptions.** Everything in the
  fixture is invented: timestamps, identifiers, account references.
  The constructions this example adds are assumptions, **not**
  requirements of either draft: (1) the digest convention —
  SHA-256 over canonical JSON (UTF-8, keys sorted, separators
  `(',',':')`, no whitespace) of a record excluding its own digest
  field; a digest is tamper-evidence over content only, it is **not
  a signature** and authenticates nobody, and every statement in the
  fixture is labelled unsigned on exactly that basis; (2) the
  availability statement form itself, including its retrospective
  issuance; (3) the 30-second event-time uncertainty interval;
  (4) the AER-1-style receipt construction used for the synthetic
  booking.
- **[POLICY] Application policy.** Which finding governs an
  evaluation — issuer-effective, received, or locally available —
  is an application policy choice. **Neither draft makes that
  choice**, and this example does not make it either: it shows that
  the findings can differ and what evidence each one needs.

## Limitations

- All data is **synthetic**. No production system was exercised and
  nothing here establishes anything about any deployed system's
  behaviour.
- This example establishes **no defect** in AER-1 or in the
  authorization-in-force draft. The split it shows is a property of
  composing the record families; receipt at a service and
  availability at a decision point inside that service are different
  events, and a receipt acknowledgment does not by itself speak to
  the second.
- It is **not an endorsement** by any draft author or by the IETF,
  and it claims no adoption or standing in any standards process.
- It does **not** claim full AER-1 conformance for the synthetic
  receipt, and it performs no public resolution: AER-1 receipts
  resolve at a public URL in a live deployment, and these synthetic
  receipts are not deployed anywhere.
- The digest convention is a study assumption (see [SIM] above):
  it provides tamper-evidence over the fixture's content, not
  authentication of any statement's asserter.

## Discussion

The shared evidence is hash-identical across the pair. The
availability statement is the only distinguishing evidence, and it
is a statement by the decision point about its own visibility — not
a restatement of delivery, and not implied by the receipt
acknowledgment. A receiving service can honestly acknowledge a
revision at ingress while a worker deeper inside the same service
cannot yet act on it; unless some record speaks to visibility at
the decision point, an evaluator holding the issuer history, the
receipt and the acknowledgment cannot tell the two histories in
this pair apart.

Question for the AER-1 author: if the receiving service acknowledges
revision 2 at 09:58 but the booking worker loads it at 10:20, what
record would show whether that worker could use it for a 10:05
decision — and does the acknowledgment in the proposed deployment
refer to ingress, or to visibility at the decision point?

## Files

- `pair1.json` — the pair fixture (two synthetic histories)
- `run_pair1.py` — the standalone evaluator (Python 3, stdlib only)
- `expected_output.txt` — expected output of the one command above
- `tests/test_pair1.py` — regression tests (stdlib `unittest`)
- `SHA256SUMS` — checksums for the files in this directory

## Attribution and references

By Arjun Garg, Agorail Labs.

- B. Zambo, *AER-1: A Portable Execution Receipt for AI Agent Tool
  Calls*, draft-zambo-aer1-26 —
  <https://datatracker.ietf.org/doc/draft-zambo-aer1-26/>
- A. Garg, *Evidence for Evaluating Changing Authorization: A
  Payments Case*, draft-garg-audit-authorization-in-force-00 —
  <https://datatracker.ietf.org/doc/draft-garg-audit-authorization-in-force/>
- AER-1 corpus (kit snapshot 1.6.2: 144 vectors, 147 checks) —
  <https://zambo.dev/aer1/corpus.json>
- Parent demonstration: *AER-1 Authorization Availability
  Demonstration*, agorail-labs/aer1-authorization-availability-demo,
  v0.1.0 —
  <https://github.com/agorail-labs/aer1-authorization-availability-demo>

## License

MIT — see the parent repository's `LICENSE`. The synthetic fixture
is released under the same terms.
