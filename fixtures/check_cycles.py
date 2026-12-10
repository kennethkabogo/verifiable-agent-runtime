#!/usr/bin/env python3
"""
Cycle regression check.

Usage:
  cargo run --bin bench-suite --release 2>&1 | python3 fixtures/check_cycles.py
  python3 fixtures/check_cycles.py new_run.txt          # compare file against baseline
  python3 fixtures/check_cycles.py new.txt baseline.txt # explicit baseline

Exits 0 if all n=10000 rows are within TOLERANCE of the baseline; 1 otherwise.
"""

import os
import re
import sys

TOLERANCE = 0.02  # ±2%
BASELINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cycles_baseline.txt")

# matches lines like:
#   Leaf×1                                       n= 10000:       11080168 cycles
_ROW = re.compile(r"^(.+?)\s+n=\s*(\d+):\s*(\d+) cycles")


def parse(text: str) -> dict[tuple[str, int], int]:
    rows = {}
    for line in text.splitlines():
        m = _ROW.match(line)
        if m:
            label, n, cycles = m.group(1).strip(), int(m.group(2)), int(m.group(3))
            rows[(label, n)] = cycles
    return rows


def main():
    args = sys.argv[1:]

    if len(args) == 0:
        new_text = sys.stdin.read()
        baseline_path = BASELINE
    elif len(args) == 1:
        new_text = open(args[0]).read()
        baseline_path = BASELINE
    else:
        new_text = open(args[0]).read()
        baseline_path = args[1]

    try:
        baseline_text = open(baseline_path).read()
    except FileNotFoundError:
        print(f"error: baseline not found at {baseline_path}", file=sys.stderr)
        sys.exit(2)

    baseline = parse(baseline_text)
    new = parse(new_text)

    # only check n=10000 rows (highest n = lowest noise)
    checks = {k: v for k, v in baseline.items() if k[1] == 10_000}

    if not checks:
        print("error: no n=10000 rows found in baseline", file=sys.stderr)
        sys.exit(2)

    regressions = []
    missing = []
    ok = []

    for key, base_cycles in sorted(checks.items()):
        label, n = key
        if key not in new:
            missing.append(label)
            continue
        new_cycles = new[key]
        delta = (new_cycles - base_cycles) / base_cycles
        status = "OK" if abs(delta) <= TOLERANCE else "REGRESSION"
        row = f"  {status:<12} {label:<46} {base_cycles:>12} → {new_cycles:>12}  ({delta:+.1%})"
        if status == "REGRESSION":
            regressions.append(row)
        else:
            ok.append(row)

    for row in ok:
        print(row)
    for row in regressions:
        print(row)
    if missing:
        for label in missing:
            print(f"  MISSING      {label}")

    total = len(checks)
    n_ok = len(ok)
    n_fail = len(regressions) + len(missing)
    print(f"\n{n_ok}/{total} passed  ({n_fail} failed, tolerance ±{TOLERANCE:.0%})")

    sys.exit(0 if n_fail == 0 else 1)


if __name__ == "__main__":
    main()
