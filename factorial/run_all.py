#!/usr/bin/env python3
"""Single-command reproduction for the factorial demonstration.

    python3 run_all.py

Runs, in order:
  1. fixture check -- the checked-in fixtures are byte-identical to
     the deterministic builder's output;
  2. evaluation -- the four histories and all controls are evaluated
     (results/derived_results.json, results/RESULTS_MATRIX.csv);
  3. the AER-1 kit probe -- the published conformance kit, offline,
     against the corpus (positive control) and this package's
     receipts (results/kit_probe.json);
  4. the automated tests (summary line only);
  5. a determinism re-run of steps 2-3 whose generated outputs must
     be byte-identical to the first run's.

Everything is offline and uses only the Python 3 standard library
(the kit's own runner included). Printed output is deterministic
and free of absolute paths, so it can be compared byte-for-byte
with expected_output.txt.
"""
import hashlib
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent
GENERATED = [ROOT / "results" / "derived_results.json",
             ROOT / "results" / "RESULTS_MATRIX.csv",
             ROOT / "results" / "kit_probe.json"]


def run(args, echo=True):
    if echo:
        print("+", " ".join(args), flush=True)
    proc = subprocess.run([sys.executable] + args, cwd=str(ROOT),
                          capture_output=not echo, text=True)
    if not echo and proc.stdout:
        pass  # re-run output intentionally discarded; bytes compared
    if proc.returncode != 0:
        if not echo:
            sys.stdout.write(proc.stdout or "")
            sys.stderr.write(proc.stderr or "")
        print("STEP FAILED: %s" % " ".join(args))
        return False
    return True


def snapshot():
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in GENERATED}


def main():
    print("factorial availability x reported-use demonstration", flush=True)
    if not run(["src/build_fixtures.py", "--check"]):
        return 1
    if not run(["src/evaluator.py"]):
        return 1
    if not run(["src/kit_probe.py"]):
        return 1
    if not run(["src/run_tests.py"]):
        return 1
    before = snapshot()
    if not run(["src/evaluator.py"], echo=False):
        return 1
    if not run(["src/kit_probe.py"], echo=False):
        return 1
    after = snapshot()
    if before != after:
        print("determinism: FAILED (generated outputs differ "
              "across runs)")
        return 1
    print("determinism: generated outputs byte-identical across "
          "two runs", flush=True)
    print("ALL STEPS PASSED", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
