#!/usr/bin/env python3
"""Run the package's unittest suites and print a deterministic
one-line summary (counts only; no timings, no paths).

Exit code is nonzero unless every test passes with zero skips.
"""
import io
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main():
    loader = unittest.TestLoader()
    suite = loader.discover(str(ROOT / "tests"),
                            top_level_dir=str(ROOT / "tests"))
    stream = io.StringIO()
    runner = unittest.TextTestRunner(stream=stream, verbosity=1)
    result = runner.run(suite)
    print("tests: ran=%d failures=%d errors=%d skipped=%d"
          % (result.testsRun, len(result.failures), len(result.errors),
             len(result.skipped)))
    if not result.wasSuccessful() or result.skipped:
        sys.stdout.write(stream.getvalue())
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
