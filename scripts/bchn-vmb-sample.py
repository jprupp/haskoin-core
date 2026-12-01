#!/usr/bin/env python3
"""Make data/bchn_vmb_sample.json, the sample of the VMB test vectors of
Bitcoin Cash Node that the test suite runs without a checkout of the node.

Usage: scripts/bchn-vmb-sample.py BCHN_SOURCE > data/bchn_vmb_sample.json

From every file of the pack of 2026 (invalid, nonstandard and standard), it
takes up to PER_FILE of the vectors whose transaction is small, spread over
the file, so that every family of opcodes is in the sample. It adds the
expected reasons and metrics of those vectors from the files of the node.
The choice depends only on the files, so the output is the same on each run.
"""

import json
import os
import sys

PACK = "2026"
PER_FILE = 7
MAX_VECTOR = 2600  # bytes of JSON for one vector


def main():
    root = os.path.join(sys.argv[1], "src", "test", "data")
    cases = []
    keys = set()
    for std, letter in (("invalid", "I"), ("nonstandard", "N"), ("standard", "S")):
        set_dir = os.path.join(root, "vmb_tests", f"bch_{PACK}_{std}")
        files = sorted(os.listdir(set_dir))
        only = set()
        for name in files:
            if name.endswith("scriptonly.json"):
                with open(os.path.join(set_dir, name), encoding="utf8") as f:
                    only.update(json.load(f))
        for name in files:
            if not name.endswith("vmb_tests.json"):
                continue
            with open(os.path.join(set_dir, name), encoding="utf8") as f:
                vectors = json.load(f)
            small = [v for v in vectors if len(json.dumps(v)) <= MAX_VECTOR]
            step = max(1, len(small) // PER_FILE)
            for v in small[::step][:PER_FILE]:
                cases.append([PACK, letter, v[0] in only, v])
                keys.add((v[0], letter))
    with open(os.path.join(root, "libauth_expected_test_fail_reasons.json"), encoding="utf8") as f:
        reasons = [r for r in json.load(f) if r[0] == PACK and (r[1], r[2]) in keys]
    with open(os.path.join(root, "libauth_expected_test_metrics.json"), encoding="utf8") as f:
        metrics = [m for m in json.load(f) if m[0] == PACK and (m[1], m[2]) in keys]
    out = {"cases": cases, "reasons": reasons, "metrics": metrics}
    # One entry per line, so that a diff of two samples can be read.
    sys.stdout.write("{\n")
    for i, field in enumerate(("cases", "reasons", "metrics")):
        sys.stdout.write(f'"{field}": [\n')
        rows = out[field]
        sys.stdout.write(",\n".join(json.dumps(r, separators=(",", ":")) for r in rows))
        sys.stdout.write("\n]" + (",\n" if i < 2 else "\n"))
    sys.stdout.write("}\n")


if __name__ == "__main__":
    main()
