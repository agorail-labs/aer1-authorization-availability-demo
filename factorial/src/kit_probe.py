#!/usr/bin/env python3
"""Probe the published AER-1 conformance kit (frozen in tooling/kit/,
offline) against this package's receipts.

The kit is AER-1's published tooling; this probe script is not, and
neither is the evaluator in src/evaluator.py. The probe reports,
per receipt:

  * the kit's CORE CHECK -- recomputation of the output commitment
    and the metadata block over the receipt's canonical bytes. This
    is what "the committed bytes verify" means, and it is all it
    means;
  * the REFERENCE-PRODUCER PROFILE -- a producer convention (the
    payload `inputs` member) that core verifiers must not require;
  * version/provenance binding and id binding, as reported by the
    kit.

What the kit cannot do offline or for undeployed synthetic receipts
(public-URL resolution; anchor evaluation) is reported as
unsupported / not performed, never simulated.

The kit is a third-party artifact: the published AER-1 conformance
kit 1.6.2, (c) 2026 Brennan Zambo, distributed under the MIT
License (tooling/kit/LICENSE), retrieved from zambo.dev; provenance
in tooling/fetch_manifest.json. It is included unmodified so this
probe runs offline. This probe script is this package's own
tooling, not part of the kit.

Writes results/kit_probe.json. Printed output is path-free and
deterministic.
"""
import importlib.util
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
KIT = ROOT / "tooling" / "kit"


def load_base_runner():
    spec = importlib.util.spec_from_file_location(
        "aer1_base_conformance", KIT / "base" / "conformance.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def probe(mod, receipt, label):
    core_fails = mod.check(receipt)
    is_legacy, bind_fails = mod.check_version_and_binding(receipt)
    profile_fails = mod.check_reference_profile(receipt)
    id_state, _id_fails = mod.evaluate_id_binding(receipt)
    return {
        "label": label,
        "core_check": "PASS" if not core_fails else "FAIL",
        "core_check_failures": core_fails,
        "version_and_binding": {"is_legacy": is_legacy,
                                "failures": bind_fails},
        "reference_producer_profile": {
            "result": "PASS" if not profile_fails else "FAIL",
            "failures": profile_fails,
            "note": "producer convention (payload 'inputs' member); "
                    "core verifiers must not require it"},
        "id_binding": {"state": id_state,
                       "id_verdict": mod.derive_id_verdict(receipt,
                                                           id_state)},
        "resolution": "UNSUPPORTED / NOT PERFORMED (offline probe; "
                      "synthetic receipts are not deployed at any "
                      "public URL)",
    }


def main():
    if not (KIT / "conformance.py").exists():
        print("tooling/kit missing")
        return 1
    mod = load_base_runner()
    results = {"kit": "AER-1 conformance kit 1.6.2 (frozen in "
                      "tooling/kit/; provenance in "
                      "tooling/fetch_manifest.json)",
               "probes": []}
    proc = subprocess.run([sys.executable, str(KIT / "conformance.py")],
                          capture_output=True, text=True, cwd=str(KIT))
    tail = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    results["full_corpus_run"] = {
        "command": "python3 tooling/kit/conformance.py",
        "exit_code": proc.returncode,
        "final_line": tail[-1] if tail else "",
        "pass_lines": proc.stdout.count("PASS"),
    }
    print("kit corpus run: exit=%d pass_lines=%d"
          % (proc.returncode, results["full_corpus_run"]["pass_lines"]))
    print("kit corpus final line: %s"
          % results["full_corpus_run"]["final_line"])
    genuine = json.loads(
        (KIT / "base/test-vectors/valid/receipt-01.json").read_text())
    results["probes"].append(probe(
        mod, genuine, "genuine corpus vector receipt-01 (schema 0.3)"))
    fixtures = ROOT / "fixtures"
    for name in ("f_early_u1", "f_early_u2", "f_late_u1", "f_late_u2"):
        fx = json.loads((fixtures / (name + ".json")).read_text())
        results["probes"].append(probe(
            mod, fx["execution_receipts"][0],
            "synthetic history %s receipt (schema 0.4, undeployed)"
            % fx["scenario_id"]))
    t1 = json.loads((fixtures / "controls"
                     / "t1_tampered_payload.json").read_text())
    results["probes"].append(probe(
        mod, t1["execution_receipts"][0],
        "tamper control T1 receipt (payload claim edited, commitments "
        "stale)"))
    # Receipt-removal controls (R2): the receipt STATEMENTS are
    # removed; the execution receipt itself is untouched. The kit
    # validates execution receipts only -- it has no statement
    # inputs -- so probing these receipts establishes exactly one
    # thing: the execution receipt's committed bytes still verify
    # after the removal. It establishes nothing about receipt by
    # the enforcing service; that fact rests on the statements,
    # which are gone (see results/RESULTS.md, section 4).
    for slug in ("f_early_u1", "f_early_u2", "f_late_u1", "f_late_u2"):
        fx = json.loads((fixtures / "controls"
                         / ("r2_%s.json" % slug)).read_text())
        results["probes"].append(probe(
            mod, fx["execution_receipts"][0],
            "receipt-removal control R2 on %s: execution receipt "
            "remaining after receipt statements were removed"
            % fx["base_scenario_id"]))
    for p in results["probes"]:
        print("probe %-58s core=%s profile=%s id_verdict=%s"
              % (p["label"], p["core_check"],
                 p["reference_producer_profile"]["result"],
                 p["id_binding"]["id_verdict"]))
    (ROOT / "results" / "kit_probe.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n")
    return 0 if proc.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
