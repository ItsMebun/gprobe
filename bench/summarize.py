#!/usr/bin/env python3
"""Summarize hyperfine JSON exports as a Markdown table (median + p95)."""
import glob
import json
import os
import sys

ORDER = [
    ("res-gprobe-validated.json", "gprobe query (default directory validation)"),
    ("res-gprobe-trust.json", "gprobe query --trust (snapshot cache)"),
    ("res-rg-l-oracle.json", "rg -l -F -f <oracle names> (25/25 planted names)"),
    ("res-rg-l-exact.json", "rg -l -F computeBackoffWindow (8/25, exact only)"),
    ("res-grep-r-oracle.json", "grep -r -l -F -f <oracle names> (25/25)"),
    ("res-grep-r-l.json", "grep -r -l -F computeBackoffWindow (8/25)"),
    ("res-rg-files.json", "rg --files (listing only, no matching)"),
    ("res-find.json", "find -type f (listing only, no matching)"),
]


def p95(times):
    xs = sorted(times)
    if len(xs) == 1:
        return xs[0]
    pos = 0.95 * (len(xs) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(xs) - 1)
    frac = pos - lo
    return xs[lo] * (1 - frac) + xs[hi] * frac


def main():
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
    print("| Command | runs | median (ms) | p95 (ms) | min (ms) | max (ms) |")
    print("| --- | ---: | ---: | ---: | ---: | ---: |")
    for fname, label in ORDER:
        path = os.path.join(base, fname)
        if not os.path.exists(path):
            print(f"| {label} | missing | - | - | - | - |")
            continue
        try:
            with open(path) as f:
                data = json.load(f)
            res = data["results"][0]
        except (OSError, ValueError, KeyError):
            print(f"| {label} | pending | - | - | - | - |")
            continue
        ts = res["times"]
        print(
            f"| {label} | {len(ts)} | {res['median'] * 1000:.1f} | "
            f"{p95(ts) * 1000:.1f} | {min(ts) * 1000:.1f} | {max(ts) * 1000:.1f} |"
        )


if __name__ == "__main__":
    sys.exit(main())
