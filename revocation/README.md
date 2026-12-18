# Revocation availability at the deciding worker

Author: Arjun Garg, Agorail Labs. Standalone synthetic follow-up, separate from the published Internet-Draft and earlier releases.

## Purpose

Follow-on to the existing pinned Pair 1 (6a203376c047577298a98544c6605aa8c452638d), which models authorization replacement. This candidate models a **terminal revocation of the same authorization**, not a new grant or a suspension. It is a standalone information-dependency example, not an APS implementation, interoperability test, or conformance claim. All identifiers, events, record contents and outcomes are invented. No live payment was made.

Both histories have identical issuer-issued active grant r1 and issuer-effective terminal revocation r2, boundary acceptance, prior worker availability and a decision record claiming use of the prior revision. Only evidence of the worker view differs. One worker observes the revocation before the decision, while the other sees it later (or has a scoped contemporaneous snapshot recording only the prior revision). Boundary acceptance does not itself imply worker availability. Conversely, the worker's stale view does not make revoked authority valid, nor does it justify or predict an APS admission verdict. For an APS-06 enforcement boundary, if the accepted revocation concerns a member of the chain being admitted, section 5.3 requires refusal in both histories; the worker's reported ALLOW is not admission. The common reported ALLOW is a synthetic record claim, not a successful execution.

The timeline has exact synthetic logical times (one assumed ordering; no physical clock synchronization claim):

| Event (logical time) | Both histories |
| --- | --- |
| 80 | Issuer's active grant r1 |
| 90 | Prior revision r1 becomes available at worker; its retained visibility through 120 is asserted at 140 |
| 100 | Issuer makes terminal revocation r2 effective for the same grant |
| 110 | Boundary accepts r2 |
| 120 | Worker decision record reports use of r1, ALLOW; application/execution not established |
| 115 vs 130 | First worker availability of r2, asserted retrospectively at 140 with uninterrupted retained visibility from that instant through 140 |

The separate contemporaneous variant replaces the retrospective statement with a synthetic complete, grant-scoped snapshot at decision time: r2 visible versus prior revision only. A snapshot's stated issuance time alone is not proof it existed at that time.

## Expected results

| Finding | Early | Late | Worker evidence removed |
| --- | --- | --- | --- |
| Issuer effective | Revoked | Revoked | Revoked |
| Boundary accepted | Revoked | Revoked | Revoked |
| Worker view | Revoked | Prior active revision only | Indeterminate |
| Reported used | r1 | r1 | r1 |
| Actual application | Not established | Not established | Not established |
| Admission policy verdict | Not evaluated | Not evaluated | Not evaluated |

The late worker's prior-only finding relies on the platform's deliberately scoped, complete claim of the first availability of r2 (after the decision), plus its explicit uninterrupted retention claim for r1 through the decision. For the early case, first availability alone does not establish decision-time visibility: the retrospective statement explicitly asserts continuous availability of r2 from its stated first instant through 140. Uncovered intervals are outside this fixture's model; incomplete or inconsistent scope/chronology is rejected, and removing the worker-view record yields indeterminate. The snapshot variant instead asserts the complete view at exactly 120. Neither kind independently proves the historical event. The worker view and issuer status are different findings. Which finding matters for a policy is outside this fixture.

## Trust and limits

All records are unsigned synthetic JSON, content-bound using SHA-256 over sorted, compact JSON. Digests detect content changes relative to the supplied digest; a resealed record can still be fictional, and digest verification authenticates neither authorship nor time. The fixed-role and fixed-object checks illustrate contextual binding, not authentication. The platform (platform.example) is the synthetic asserter of worker-view records, and the worker (platform.example/worker-1) is the scoped decision point. The prior grant is explicit, and the revocation and report of use bind its digest. Revocation availability binds the revocation digest. No signatures, trusted clocks or live timestamp tokens are checked. The timeline assumes exact logical times and a single defined boundary-to-worker route; uncertainty, partitions, multiple routes, concurrent updates, retroactive effective changes and reversible suspension/reinstatement are not modeled. Actual historical truth is explicitly **not independently verified**, even in the contemporaneous snapshot control.

A deployment would need scoped evidence from the platform operating the worker; authenticated, integrity-protected contemporaneous observations with appropriate timing/ordering proof could support stronger historical findings. A trusted timestamp on a later assertion can bound when that assertion existed, not independently prove earlier availability. This candidate does not implement such evidence mechanisms.

The evaluator is intentionally fixture-specific: fixed issuer, boundary, worker, grant, two revisions, one decision, terminal revocation only. It is not a reusable conformance or security verifier. Exact identity, source-role and chronology checks are not proof the claimed events happened.

## Reproduce

Python 3.12 standard library only:
```sh
sha256sum -c SHA256SUMS
python run_revocation_pair.py > /tmp/revocation-output.json
cmp /tmp/revocation-output.json expected_output.json
python -m unittest -v
```

Eighteen tests cover the shared evidence, both source variants, evidence ablation, absence of proof of actual application/policy verdict, tamper detection, resealed scope mismatch, modeled-route ordering, late statement mislabeled as contemporaneous, issuer and prior-grant binding, distinct platform asserter, explicit continuous coverage, malformed logical times, and missing rather than negative evidence. Four further tests, added in the correction described below, cover the separation of platform-held correlation from worker-visible revisions, contradictory visibility assertions, incorrect grant binding in the correlation record, and missing worker-evidence binding.

## Relationship to APS-06

The comparison is limited to the authorization evidence boundary. APS-06 section 5.3 rechecks temporal validity and accepted revocation state for the evaluated chain during admission. In the synthetic case, acceptance precedes the worker decision. If this were the relevant APS boundary and revoked chain, the revocation check would require refusal for both histories, independent of the worker's earlier view. The reported worker ALLOW is neither a valid APS admission nor proof of admission, dispatch, effect or enforcement. An APS decision reference binds the evaluated authority context; the example asks a separate evidentiary question about precisely when a newer fact became visible at an internal deciding worker. Neither the fixture nor the evaluator implements APS or assesses any APS implementation, requirement satisfaction, or actual behavior. The worker's stale view is never treated as valid authority.

References:
- Authorization in Force -02: https://datatracker.ietf.org/doc/draft-garg-audit-authorization-in-force/02/
- Frozen Pair 1: https://github.com/agorail-labs/aer1-authorization-availability-demo/tree/6a203376c047577298a98544c6605aa8c452638d/pair1
- APS-06 Section 5.3: https://datatracker.ietf.org/doc/html/draft-pidlisnyi-aps-06#section-5.3

All synthetic data and code in this directory are offered under the parent repository's MIT license. No independent validation of this new variant is claimed; reviewers may read the fixture and derive findings independently.

## Correction (additive, after independent reproduction)

On 16 December 2026 Tymofii Pidlisnyi evaluated this fixture with a separate reader, recorded his answers before opening the expected output, and reported all 40 compared fields matching (the evaluation was not fully blind: the expected difference between the histories had been described to him beforehand; he authorized citation of both of his reproductions). He observed that the late worker snapshot contained the revocation digest while asserting that the worker sees only the prior revision.

That observation was correct. The snapshot conflated two different things: a correlation reference held by the platform, which indexes the worker evidence against the issuer change it concerns, and the revisions actually visible to the worker. This correction, on a separate branch and without altering the originally tested commit or any earlier release, separates them:

- A new platform-held record (`platform_correlation`, asserter: the platform, marked `platform_held_not_worker_visible`) carries the binding to the correct grant, revocation event (change digest), decision point and decision. Verifiable binding is preserved through this record.
- Worker records no longer carry the revocation digest. A contemporaneous snapshot lists the revisions actually visible to the worker (`visible_revisions`): the revocation in the early history, the prior revision only in the late history. The late snapshot therefore no longer implies the worker observed the revocation.
- The evaluator refuses contradictory visibility assertions (a snapshot whose state and visible set disagree, or a worker record carrying the correlation digest), an incorrectly bound correlation record (wrong grant, change, worker or decision), and worker evidence presented without its correlation binding. Worker evidence absent entirely still yields indeterminate, not a negative finding.
- The retrospective/contemporaneous distinction is unchanged: the `first_available_assertion` remains a retrospective platform assertion; the `decision_snapshot` remains the synthetic contemporaneous control. Neither establishes historical truth.

All findings are unchanged: issuer effective and boundary accepted are revoked in both histories; worker view differs; reported use is r1; actual application, enforcement, historical truth and APS conformance remain **not established**. Under APS-06 section 5.3, on the stated assumptions (the boundary has accepted the revocation of a delegation in the evaluated chain before admission), the boundary must refuse admission in both histories; worker visibility is a separate evidentiary finding and changes nothing about that refusal.

## Timestamp clarification (additive, 18 December 2026)

Reviewing the correction above as code (he stated explicitly that he had not rerun the evaluator), Tymofii Pidlisnyi asked whether the `platform_correlation` record's `recorded` field is intended to establish when the correlation occurred, or is informational, noting that consistency between recorded timestamps should be distinguished from evidence that establishes when the correlation actually took place.

The field is **informational only**, and this clarification makes that explicit in the record construction, in the evaluator, and here:

- `recorded` is the platform's own asserted logical timestamp on its index entry. The evaluator does not read it and no finding depends on it.
- Mutually consistent asserted timestamps across these records therefore establish nothing about when the correlation actually occurred. Independently verified event timing would require evidence of a different kind, which this example does not carry.
- A regression test (`test_recorded_timestamp_is_informational`) pins the property: resealing the correlation record with any other `recorded` value — earlier than the decision, equal to it, or far later — leaves every finding unchanged.

No fixture, finding or historical result changes: the four distinct findings (issuer **effective**, boundary **received/accepted**, worker **available**, **reported used**) stand exactly as before, and the evaluator output remains identical to `expected_output.json`.
