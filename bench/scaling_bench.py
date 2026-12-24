#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Benchmark-first scaling gate for gprobe.

Measures, per repository tree:

  * fresh full index build (cold);
  * unchanged incremental index run (the no-op write-skip fast path), checking
    that the GPIDX003 and GPBLM005 bytes are not rewritten;
  * one-file incremental add/update, with the probe file removed/reset between
    samples;
  * warm-cache structural, pattern, and semantic queries (median, p95, peak RSS);
  * index and bloom-sidecar sizes.

Pinned real-repository runs verify the checked-out git commit against
`bench/scaling_gates.json`, apply per-repository limits, write JSON/Markdown,
and exit non-zero on any gate failure.  Absolute timings are machine- and
filesystem-dependent; thresholds are regression ceilings for this sandbox, not
portable speed guarantees.
"""
import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_GATES = os.path.join(HERE, "scaling_gates.json")
DEFAULT_QUERY = os.path.join(HERE, "query.ts")
DEFAULT_PATTERN = os.path.join(HERE, "real_repo_pattern.txt")
DEFAULT_SEMANTIC = os.path.join(HERE, "real_repo_semantic.py")
PROBE_REL = "gprobe_bench_probe.ts"
PROBE_BODY = """function gprobeBenchProbe(alpha, beta, gamma) {
  let total = alpha + beta;
  for (let i = 0; i < 4; i++) {
    total = total + gamma;
  }
  return total;
}
"""


def git_commit(path):
    try:
        p = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=30)
        return p.stdout.strip() if p.returncode == 0 else ""
    except Exception:
        return ""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def run_measure(binary, args, env=None):
    """Run one process, returning (elapsed_ms, rss_kb, exitcode, stdout, stderr)."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        t0 = time.perf_counter()
        p = subprocess.Popen([binary] + args, stdout=out, stderr=err, env=env)
        _, status, ru = os.wait4(p.pid, 0)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        code = os.waitstatus_to_exitcode(status)
        out.seek(0)
        err.seek(0)
        stdout = out.read().decode("utf-8", "replace")
        stderr = err.read().decode("utf-8", "replace")
        # Linux ru_maxrss is KiB.
        rss_kb = int(ru.ru_maxrss)
    return elapsed_ms, rss_kb, code, stdout, stderr


def parse_doc(args, elapsed_ms, rss_kb, code, stdout, stderr):
    if code != 0:
        raise RuntimeError(
            f"gprobe failed rc={code} args={args!r}: {stderr[:500]} {stdout[:500]}")
    try:
        doc = json.loads(stdout)
    except Exception as exc:
        raise RuntimeError(f"non-JSON output for {args!r}: {stdout[:500]!r} ({exc})")
    return doc, elapsed_ms, rss_kb


def stats_for(samples):
    times = sorted(s[0] for s in samples)
    rss = max(s[1] for s in samples)
    n = len(times)
    p95_index = max(0, min(n - 1, int(0.95 * n + 0.999999) - 1))
    return {
        "runs": n,
        "median_ms": round(statistics.median(times), 3),
        "p95_ms": round(times[p95_index], 3),
        "max_ms": round(times[-1], 3),
        "max_rss_kb": rss,
    }


def measure_queries(binary, root, cache, runs, warmup, env):
    queries = [
        ("structural", ["query", root, "--query", DEFAULT_QUERY,
                        "--cache", cache, "--trust", "--top", "5"]),
        ("pattern", ["query", root, "--query", DEFAULT_PATTERN,
                     "--cache", cache, "--mode", "pattern", "--trust", "--top", "5"]),
        ("semantic", ["query", root, "--query", DEFAULT_SEMANTIC,
                      "--cache", cache, "--mode", "semantic", "--trust", "--top", "5"]),
    ]
    results = {}
    max_rss = 0
    all_ok = True
    for label, args in queries:
        for _ in range(warmup):
            measure_query = run_measure(binary, args, env)
            parse_doc(args, *measure_query)
        samples = []
        first_matches = None
        consistent = True
        for _ in range(runs):
            elapsed_ms, rss_kb, code, stdout, stderr = run_measure(binary, args, env)
            doc, elapsed_ms, rss_kb = parse_doc(args, elapsed_ms, rss_kb, code, stdout, stderr)
            samples.append((elapsed_ms, rss_kb))
            max_rss = max(max_rss, rss_kb)
            matches = json.dumps(doc.get("matches"), sort_keys=True)
            if first_matches is None:
                first_matches = matches
            elif matches != first_matches:
                consistent = False
        st = stats_for(samples)
        st["count"] = len(json.loads(first_matches or "[]"))
        st["deterministic_matches"] = consistent
        all_ok = all_ok and consistent
        results[label] = st
    return results, all_ok, max_rss


def bench_repo(binary, label, repo, cache_dir, runs, warmup, env):
    root = os.path.realpath(repo)
    cache = os.path.join(cache_dir, label + ".gpb")
    bloom = cache + ".bloom"
    for p in (cache, bloom):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass

    full_ms, full_rss, code, stdout, stderr = run_measure(
        binary, ["index", root, "--cache", cache, "--full"], env)
    idx_doc, full_ms, full_rss = parse_doc(
        ["index", root, "--cache", cache, "--full"], full_ms, full_rss, code, stdout, stderr)
    if idx_doc.get("mode") != "rebuilt":
        raise RuntimeError(f"{label}: fresh index did not report mode=rebuilt")
    if not os.path.isfile(bloom):
        raise RuntimeError(f"{label}: fresh index did not write {bloom}")
    index_bytes = os.path.getsize(cache)
    bloom_bytes = os.path.getsize(bloom)
    index_sha = sha256_file(cache)
    bloom_sha = sha256_file(bloom)

    noop_samples = []
    noop_modes = []
    for _ in range(runs):
        elapsed_ms, rss_kb, code, stdout, stderr = run_measure(
            binary, ["index", root, "--cache", cache], env)
        doc, elapsed_ms, rss_kb = parse_doc(
            ["index", root, "--cache", cache], elapsed_ms, rss_kb, code, stdout, stderr)
        noop_modes.append(doc.get("mode"))
        noop_samples.append((elapsed_ms, rss_kb))
    noop_unchanged = (all(m == "unchanged" for m in noop_modes) and
                      sha256_file(cache) == index_sha and
                      sha256_file(bloom) == bloom_sha)

    probe = os.path.join(root, PROBE_REL)
    if os.path.exists(probe):
        raise RuntimeError(f"{label}: probe path already exists: {PROBE_REL}")
    inc_samples = []
    inc_modes = []
    try:
        for i in range(runs):
            with open(probe, "w", encoding="utf-8") as f:
                f.write(PROBE_BODY + f"// probe {i}\n")
            elapsed_ms, rss_kb, code, stdout, stderr = run_measure(
                binary, ["index", root, "--cache", cache], env)
            doc, elapsed_ms, rss_kb = parse_doc(
                ["index", root, "--cache", cache], elapsed_ms, rss_kb, code, stdout, stderr)
            inc_modes.append(doc.get("mode"))
            inc_samples.append((elapsed_ms, rss_kb))
            os.unlink(probe)
            # Restore the exact indexed state; not part of the timed sample.
            reset_ms, reset_rss, rcode, rout, rerr = run_measure(
                binary, ["index", root, "--cache", cache, "--incremental"], env)
            rdoc, _, _ = parse_doc(
                ["index", root, "--cache", cache, "--incremental"],
                reset_ms, reset_rss, rcode, rout, rerr)
            if rdoc.get("mode") != "updated":
                raise RuntimeError(f"{label}: probe reset did not update index")
    finally:
        if os.path.exists(probe):
            os.unlink(probe)

    queries, q_ok, q_rss = measure_queries(binary, root, cache, runs, warmup, env)

    all_rss = max([full_rss] + [s[1] for s in noop_samples] +
                  [s[1] for s in inc_samples] + [q_rss])
    return {
        "label": label,
        "files": idx_doc.get("files"),
        "dirs": idx_doc.get("dirs"),
        "index_bytes": index_bytes,
        "bloom_bytes": bloom_bytes,
        "full_build": {
            "runs": 1,
            "median_ms": round(full_ms, 3),
            "p95_ms": round(full_ms, 3),
            "max_ms": round(full_ms, 3),
            "max_rss_kb": full_rss,
        },
        "noop": {
            **stats_for(noop_samples),
            "bytes_unchanged": noop_unchanged,
            "modes": noop_modes,
        },
        "incremental_one_file": {
            **stats_for(inc_samples),
            "modes": inc_modes,
            "restored": not os.path.exists(probe),
        },
        "queries": queries,
        "queries_deterministic": q_ok,
        "max_rss_kb": all_rss,
    }


def apply_limits(label, result, limits):
    failures = []
    checks = []

    def check(name, actual, limit, op="<="):
        ok = actual <= limit if op == "<=" else actual >= limit
        checks.append({"metric": name, "actual": actual, "limit": limit,
                       "op": op, "ok": ok})
        if not ok:
            failures.append(f"{label}: {name}={actual} failed {op} {limit}")

    if not limits:
        return checks, failures
    if "max_index_bytes" in limits:
        check("index_bytes", result["index_bytes"], limits["max_index_bytes"])
    if "max_bloom_bytes" in limits:
        check("bloom_bytes", result["bloom_bytes"], limits["max_bloom_bytes"])
    if "max_rss_kb" in limits:
        check("max_rss_kb", result["max_rss_kb"], limits["max_rss_kb"])
    for key in ("noop_median_ms", "noop_p95_ms"):
        if key in limits:
            src = "median_ms" if key.endswith("median_ms") else "p95_ms"
            check(key, result["noop"][src], limits[key])
    for key in ("incremental_median_ms", "incremental_p95_ms"):
        if key in limits:
            src = "median_ms" if key.endswith("median_ms") else "p95_ms"
            check(key, result["incremental_one_file"][src], limits[key])
    for mode in ("structural", "pattern", "semantic"):
        for suffix in ("median_ms", "p95_ms"):
            key = f"{mode}_{suffix}"
            if key in limits:
                check(key, result["queries"][mode][suffix], limits[key])
    for key in ("query_median_ms", "query_p95_ms"):
        if key in limits:
            src = "median_ms" if key.endswith("median_ms") else "p95_ms"
            worst = max(v[src] for v in result["queries"].values())
            check(key, worst, limits[key])

    # Structural invariants required regardless of numeric limits.
    for name, cond in (
        ("noop_bytes_unchanged", result["noop"]["bytes_unchanged"]),
        ("queries_deterministic", result["queries_deterministic"]),
        ("probe_restored", result["incremental_one_file"]["restored"]),
    ):
        checks.append({"metric": name, "actual": cond, "limit": True, "op": "==", "ok": cond})
        if not cond:
            failures.append(f"{label}: invariant {name} failed")
    return checks, failures


def render_markdown(report):
    lines = ["# gprobe scaling benchmark", ""]
    lines.append(f"Binary: `{report['version']}`; runs={report['runs']}, "
                 f"warmup={report['warmup']}")
    lines.append("")
    for r in report["results"]:
        lines.append(f"## {r['label']} ({r['files']} files, {r['dirs']} dirs)")
        lines.append("")
        if r.get("commit"):
            lines.append(f"Commit: `{r['commit']}`")
            lines.append("")
        lines.append("| Operation | Runs | Median (ms) | p95 (ms) | Max RSS (KiB) |")
        lines.append("| --- | ---: | ---: | ---: | ---: |")
        fb = r["full_build"]
        lines.append(f"| full index build | {fb['runs']} | {fb['median_ms']:.1f} | "
                     f"{fb['p95_ms']:.1f} | {fb['max_rss_kb']} |")
        for name, key in (("no-op index", "noop"),
                          ("one-file incremental", "incremental_one_file")):
            s = r[key]
            lines.append(f"| {name} | {s['runs']} | {s['median_ms']:.1f} | "
                         f"{s['p95_ms']:.1f} | {s['max_rss_kb']} |")
        for mode in ("structural", "pattern", "semantic"):
            s = r["queries"][mode]
            lines.append(f"| {mode} query ({s['count']} matches) | {s['runs']} | "
                         f"{s['median_ms']:.1f} | {s['p95_ms']:.1f} | {s['max_rss_kb']} |")
        lines.append("")
        lines.append(f"- index bytes: {r['index_bytes']}")
        lines.append(f"- bloom sidecar bytes: {r['bloom_bytes']}")
        lines.append(f"- no-op bytes unchanged: {r['noop']['bytes_unchanged']}")
        lines.append(f"- query matches deterministic: {r['queries_deterministic']}")
        if r.get("gate_checks"):
            failed = [c for c in r["gate_checks"] if not c["ok"]]
            lines.append(f"- gate checks: {len(r['gate_checks']) - len(failed)}/"
                         f"{len(r['gate_checks'])} passed")
            for c in failed:
                lines.append(f"  - FAIL {c['metric']}: {c['actual']} {c['op']} {c['limit']}")
        lines.append("")
    if report.get("failures"):
        lines.append("## Gate failures")
        lines.append("")
        for f in report["failures"]:
            lines.append(f"- {f}")
        lines.append("")
    else:
        lines.append("## Gate result: PASS")
        lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--gprobe", default=os.path.join(ROOT, "gprobe"))
    ap.add_argument("--repo", action="append", default=[],
                    help="label=path (repeatable). Default: synthetic representative fixture.")
    ap.add_argument("--gates", default=DEFAULT_GATES)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--workdir", default="")
    ap.add_argument("--json-out", default="")
    ap.add_argument("--report-out", default="")
    ap.add_argument("--no-commit-check", action="store_true")
    ap.add_argument("--no-gates", action="store_true")
    args = ap.parse_args()

    binary = os.path.abspath(args.gprobe)
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        print(f"gprobe binary not found or not executable: {binary}", file=sys.stderr)
        return 2
    env = dict(os.environ)
    env.pop("GPROBE_CACHE_DIR", None)

    gates_doc = {}
    if not args.no_gates and os.path.isfile(args.gates):
        with open(args.gates, encoding="utf-8") as f:
            gates_doc = json.load(f)

    if args.repo:
        target_specs = []
        for spec in args.repo:
            if "=" not in spec:
                print(f"--repo expects label=path: {spec}", file=sys.stderr)
                return 2
            label, path = spec.split("=", 1)
            target_specs.append((label, path))
    else:
        label, path = "synthetic-fixture", "/tmp/bench-fixture-30k"
        if not os.path.isdir(path):
            print(f"fixture not found: {path}; pass --repo label=path", file=sys.stderr)
            return 2
        target_specs = [(label, path)]

    workdir = args.workdir or tempfile.mkdtemp(prefix="gprobe-scaling-")
    os.makedirs(workdir, exist_ok=True)
    cache_dir = os.path.join(workdir, "cache")
    os.makedirs(cache_dir, exist_ok=True)

    ver = subprocess.run([binary, "version"], capture_output=True, text=True)
    version = ver.stdout.strip()

    results = []
    all_checks = []
    failures = []
    try:
        for label, path in target_specs:
            if not os.path.isdir(path):
                raise RuntimeError(f"repository not found: {path}")
            commit = git_commit(path)
            gcfg = (gates_doc.get("repos", {}) or {}).get(label, {})
            expected = gcfg.get("commit")
            if expected and not args.no_commit_check:
                if not commit:
                    failures.append(f"{label}: could not verify commit (expected {expected})")
                elif not commit.startswith(expected):
                    failures.append(
                        f"{label}: commit {commit} does not match pinned {expected}")
            r = bench_repo(binary, label, path, cache_dir, args.runs, args.warmup, env)
            r["commit"] = commit
            checks, fails = apply_limits(label, r, gcfg.get("limits"))
            r["gate_checks"] = checks
            all_checks.extend(checks)
            failures.extend(fails)
            results.append(r)
            print(f"BENCH {label}: {r['files']} files, index={r['index_bytes']}B, "
                  f"bloom={r['bloom_bytes']}B, noop_med={r['noop']['median_ms']:.1f}ms, "
                  f"inc_med={r['incremental_one_file']['median_ms']:.1f}ms, "
                  f"query_med=" + ",".join(
                      f"{m}:{r['queries'][m]['median_ms']:.1f}ms"
                      for m in ("structural", "pattern", "semantic")),
                  file=sys.stderr)
    except Exception as exc:
        print(f"benchmark error: {exc}", file=sys.stderr)
        return 2

    report = {
        "schema": "gprobe.scaling.v1",
        "version": version,
        "runs": args.runs,
        "warmup": args.warmup,
        "results": results,
        "gate_checks": all_checks,
        "failures": failures,
        "ok": not failures,
    }
    md = render_markdown(report)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write("\n")
    if args.report_out:
        with open(args.report_out, "w", encoding="utf-8") as f:
            f.write(md + "\n")
    print(md)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
