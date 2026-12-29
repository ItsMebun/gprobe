#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Benchmark and invariant gate for the headless HGC graph + zword lens.

Compares repeated flat source+binary retrieval (`gprobe query --binary`, which
probes/imports/sweeps/decompiles through zword on every call) with local-first
graph replay (`gprobe graph connect` over an already-ingested evidence space,
which makes zero zword calls). It also measures:

  * receipt completeness for every stored edge (exact receipt/source/binary
    key sets, one receipt per edge, candidate/inferred for source<->binary
    links, observed for source/binary observations);
  * zero engine calls and zero zword process invocations on repeated replay;
  * stale-edge detection after editing a source file;
  * explicit TTL no_evidence recording, contradiction with a positive edge,
    and expiry of the negative record;
  * binary-diff -> changed function -> source candidate -> fix-sibling impact.

By default the script discovers `ZWORD_BIN` or `zword` on PATH. If no real
zword binary is installed, pass `--zword-bin tests/zword_contract_double.py`
for deterministic contract validation; the report records which engine was
used. The harness itself never creates or emulates zword.

Usage:
  python3 bench/hgc_bench.py --gprobe ./gprobe --runs 5 --warmup 1
  python3 bench/hgc_bench.py --gprobe ./gprobe \
      --zword-bin tests/zword_contract_double.py \
      --out /tmp/hgc-bench
"""
import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_GATES = os.path.join(HERE, "hgc_gates.json")
CONTRACT_DOUBLE = os.path.join(ROOT, "tests", "zword_contract_double.py")

CHECK_TS = """function check_token(value) {
  if (value > 0) {
    return value * 2;
  }
  return 0;
}
function other_token(x) { return x + 1; }
"""

HELPER_C = """int helper_value(int x) {
    return x + 1;
}
"""

RECEIPT_KEYS = {
    "tool", "tool_version", "engine", "engine_version", "status",
    "confidence", "evidence_class", "source", "binary", "scores", "timestamp",
}
SOURCE_KEYS = {
    "root", "path", "snapshot", "root_hash", "file_hash", "span", "quote_hash",
}
BINARY_BASE_KEYS = {
    "binary_id", "path", "artifact_id", "function", "address",
    "pseudocode_line", "instruction_address", "instruction_bytes",
}
BINARY_OPTIONAL_KEYS = {"binary_file_hash", "evidence_hash"}
EVENT_KEYS = {
    "schema", "id", "obs", "kind", "relation", "subject", "subject_key",
    "subject_type", "object", "object_key", "object_type", "receipt",
    "observed_at", "expires_at",
}
ZWORD_ENV_KEYS = (
    "ZWORD_BIN", "ZWORD_DOUBLE_MODE", "ZWORD_DOUBLE_VERSION",
    "ZWORD_DOUBLE_LOG", "ZWORD_DOUBLE_RESPONSE", "ZWORD_DOUBLE_RESPONSE_FILE",
    "ZWORD_DOUBLE_PIDFILE", "ZWORD_DOUBLE_ENV", "ZWORD_DOUBLE_STDIN_OK",
    "ZWORD_DOUBLE_UNIQUE_IDS",
)


def write_file(path, content, binary=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if binary else "w"
    kwargs = {} if binary else {"encoding": "utf-8"}
    with open(path, mode, **kwargs) as f:
        f.write(content)


def percentile(values, p):
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, int(p * len(ordered) + 0.999999) - 1))
    return ordered[idx]


def timing_stats(samples):
    if not samples:
        return {"runs": 0, "median_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}
    return {
        "runs": len(samples),
        "median_ms": round(statistics.median(samples), 3),
        "p95_ms": round(percentile(samples, 0.95), 3),
        "max_ms": round(max(samples), 3),
    }


def run_gprobe(gprobe, args, env, timeout=180):
    t0 = time.perf_counter()
    p = subprocess.run([gprobe] + args, capture_output=True, text=True,
                       env=env, timeout=timeout)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    try:
        doc = json.loads(p.stdout)
    except Exception as exc:
        raise RuntimeError(
            f"gprobe did not return JSON for {args!r} (rc={p.returncode}): "
            f"stdout={p.stdout[:500]!r} stderr={p.stderr[:500]!r} ({exc})")
    if p.returncode != 0 or doc.get("ok") is not True:
        raise RuntimeError(
            f"gprobe failed rc={p.returncode} args={args!r}: {doc} {p.stderr[:400]}")
    return doc, elapsed_ms


def build_fixture(base):
    root = os.path.join(base, "root")
    write_file(os.path.join(root, "src/a.ts"), CHECK_TS)
    write_file(os.path.join(root, "src/c.ts"), CHECK_TS)
    write_file(os.path.join(root, "src/h.ts"), HELPER_C)
    query = os.path.join(base, "query.js")
    write_file(query, CHECK_TS)
    old_bin = os.path.join(base, "old.elf")
    new_bin = os.path.join(base, "new.elf")
    write_file(old_bin, b"oldbinary-v1-payload\n", binary=True)
    write_file(new_bin, b"newbinary-v2-payload\n", binary=True)
    cache_dir = os.path.join(base, "gcache")
    index_path = os.path.join(base, "index.gpb")
    return root, query, old_bin, new_bin, cache_dir, index_path


def validate_events(events):
    violations = []
    classes = {}
    relations = {}
    for i, ev in enumerate(events):
        def bad(reason):
            if len(violations) < 12:
                violations.append({"index": i, "id": ev.get("id"), "reason": reason})
        if set(ev) != EVENT_KEYS:
            bad("event key set mismatch")
            continue
        relations[ev["relation"]] = relations.get(ev["relation"], 0) + 1
        r = ev.get("receipt")
        if not isinstance(r, dict):
            bad("missing receipt")
            continue
        if set(r) != RECEIPT_KEYS:
            bad(f"receipt key set mismatch: {sorted(set(r))}")
            continue
        if not isinstance(r.get("timestamp"), (int, float)) or r["timestamp"] <= 0:
            bad("invalid receipt timestamp")
        src = r.get("source")
        if not isinstance(src, dict) or set(src) != SOURCE_KEYS:
            bad("source key set mismatch")
        else:
            span = src.get("span")
            if not isinstance(span, dict) or set(span) != {"start_line", "end_line"}:
                bad("source span key set mismatch")
        b = r.get("binary")
        if not isinstance(b, dict):
            bad("binary key set mismatch")
        else:
            bkeys = set(b)
            if not BINARY_BASE_KEYS <= bkeys <= (BINARY_BASE_KEYS | BINARY_OPTIONAL_KEYS):
                bad(f"binary key set mismatch: {sorted(bkeys)}")
        scores = r.get("scores")
        if not isinstance(scores, dict) or set(scores) != {"score", "shape", "exact"}:
            bad("scores key set mismatch")
        cls = r.get("evidence_class")
        classes[cls] = classes.get(cls, 0) + 1
        rel = ev["relation"]
        if rel == "corresponds_to":
            if r.get("engine") != "zword":
                bad("corresponds_to engine must be zword")
            if r.get("status") != "candidate" or r.get("confidence") != "candidate":
                bad("corresponds_to status/confidence must be candidate")
            if cls != "inferred":
                bad("corresponds_to evidence_class must be inferred")
            if not isinstance(b, dict) or not str(b.get("binary_file_hash", "")).startswith("fnv64:"):
                bad("corresponds_to missing binary_file_hash")
            if not isinstance(b, dict) or not str(b.get("evidence_hash", "")).startswith("fnv64:"):
                bad("corresponds_to missing evidence_hash")
        elif cls not in ("observed", "candidate", "inferred"):
            bad("invalid evidence_class")
    total = len(events)
    valid = total - len(violations)
    # Violations are capped; compute an exact completeness flag separately.
    complete = len(violations) == 0 and total > 0
    return {
        "total_events": total,
        "valid_events": valid if complete else max(0, total - len(violations)),
        "receipt_completeness_rate": 1.0 if complete else round(valid / max(1, total), 4),
        "all_receipts_complete": complete,
        "evidence_classes": classes,
        "relations": relations,
        "violations": violations,
    }


def log_lines(path):
    if not path or not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def read_events(cache_dir, space):
    path = os.path.join(cache_dir, "graph", space, "events.jsonl")
    if not os.path.exists(path):
        return [], path
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                out.append(json.loads(line))
    return out, path


def measure(args):
    gprobe = os.path.abspath(args.gprobe)
    if not os.path.isfile(gprobe):
        raise SystemExit(f"gprobe binary not found: {gprobe}")
    zword_bin = args.zword_bin or os.environ.get("ZWORD_BIN") or shutil.which("zword")
    if not zword_bin:
        raise SystemExit(
            "no zword binary found; install zword 0.2.x >= 0.2.6 or pass "
            "--zword-bin tests/zword_contract_double.py for deterministic contract validation")
    zword_bin = os.path.abspath(zword_bin)
    if not os.path.isfile(zword_bin):
        raise SystemExit(f"zword binary not found: {zword_bin}")
    is_contract_double = os.path.basename(zword_bin) == "zword_contract_double.py"
    gates_path = args.gates or DEFAULT_GATES
    with open(gates_path, encoding="utf-8") as f:
        gates = json.load(f)

    base = tempfile.mkdtemp(prefix="gprobe-hgc-bench-")
    if args.workdir:
        if os.path.exists(args.workdir):
            shutil.rmtree(args.workdir)
        os.makedirs(args.workdir)
        base = args.workdir
    root, query, old_bin, new_bin, cache_dir, index_path = build_fixture(base)
    log_path = os.path.join(base, "zword-calls.log") if is_contract_double else ""
    env = dict(os.environ)
    for k in ZWORD_ENV_KEYS:
        env.pop(k, None)
    env["GPROBE_CACHE_DIR"] = cache_dir
    env["ZWORD_BIN"] = zword_bin
    if is_contract_double:
        env["ZWORD_DOUBLE_MODE"] = "good"
        env["ZWORD_DOUBLE_LOG"] = log_path

    # Warm the source index once so both paths measure retrieval, not indexing.
    run_gprobe(gprobe, ["query", root, "--query", query, "--cache", index_path,
                        "--top", "20"], env)
    space = args.space
    ingest_doc, ingest_ms = run_gprobe(
        gprobe, ["link", "--root", root, "--binary", old_bin, "--query", query,
                 "--space", space, "--cache", index_path], env)
    events, events_path = read_events(cache_dir, space)
    receipts = validate_events(events)
    corr = [e for e in events if e["relation"] == "corresponds_to"]
    if not corr:
        raise RuntimeError("ingestion produced no corresponds_to candidate edges")
    from_key = corr[0]["subject_key"]
    to_key = corr[0]["object_key"]

    # Flat repeated source+binary retrieval: every call invokes zword again.
    flat_ms = []
    flat_engine_calls = []
    flat_links = []
    flat_log_deltas = []
    for i in range(args.warmup + args.runs):
        before_log = log_lines(log_path)
        doc, ms = run_gprobe(
            gprobe, ["query", root, "--query", query, "--cache", index_path,
                     "--top", "20", "--binary", old_bin], env)
        lens = doc.get("binary_lens") or {}
        delta = log_lines(log_path) - before_log if is_contract_double else None
        if i >= args.warmup:
            flat_ms.append(ms)
            flat_engine_calls.append(int(lens.get("engine_calls", 0)))
            flat_links.append(int(lens.get("returned", 0)))
            if is_contract_double:
                flat_log_deltas.append(delta)

    # Local-first graph replay of the same question: zero engine calls.
    replay_ms = []
    replay_engine_calls = []
    replay_local_first = []
    replay_connected = []
    replay_log_deltas = []
    for i in range(args.warmup + args.runs):
        before_log = log_lines(log_path)
        doc, ms = run_gprobe(
            gprobe, ["graph", "connect", "--space", space, "--from", from_key,
                     "--to", to_key, "--relations", "corresponds_to"], env)
        delta = log_lines(log_path) - before_log if is_contract_double else None
        if i >= args.warmup:
            replay_ms.append(ms)
            replay_engine_calls.append(int(doc.get("engine_calls", -1)))
            replay_local_first.append(doc.get("local_first") is True)
            replay_connected.append(doc.get("connected") is True
                                    and doc.get("status") == "evidence_found")
            if is_contract_double:
                replay_log_deltas.append(delta)

    flat_stats = timing_stats(flat_ms)
    replay_stats = timing_stats(replay_ms)
    flat_median = flat_stats["median_ms"]
    replay_median = replay_stats["median_ms"]
    speedup = round(flat_median / replay_median, 3) if replay_median > 0 else 0.0

    # Staleness: baseline should be fresh; edit a linked source file and check.
    stats_before, _ = run_gprobe(
        gprobe, ["graph", "stats", "--space", space], env)
    write_file(os.path.join(root, "src/a.ts"),
               CHECK_TS.replace("value * 2", "value * 7"))
    stats_after, _ = run_gprobe(
        gprobe, ["graph", "stats", "--space", space], env)
    stale_before = int(stats_before.get("stale_edges", 0))
    stale_after = int(stats_after.get("stale_edges", 0))
    total_edges = int(stats_after.get("edges", 0))
    stale_rate = round(stale_after / total_edges, 4) if total_edges else 0.0
    # Restore source for negative-evidence / final graph consistency.
    write_file(os.path.join(root, "src/a.ts"), CHECK_TS)

    # Negative evidence: explicit complete no_evidence with short TTL, conflict
    # with the positive correspondence, then expiry.
    neg_doc, _ = run_gprobe(
        gprobe, ["graph", "connect", "--space", space, "--from", from_key,
                 "--to", to_key, "--relations", "matches", "--record-negative",
                 "--complete", "--ttl", "1"], env)
    con_before, _ = run_gprobe(
        gprobe, ["graph", "contradictions", "--space", space], env)
    conflicts_before = sum(1 for c in con_before.get("contradictions", [])
                           if c.get("rule") == "no_evidence_conflict")
    time.sleep(1.15)
    stats_neg, _ = run_gprobe(
        gprobe, ["graph", "stats", "--space", space], env)
    con_after, _ = run_gprobe(
        gprobe, ["graph", "contradictions", "--space", space], env)
    conflicts_after = sum(1 for c in con_after.get("contradictions", [])
                          if c.get("rule") == "no_evidence_conflict")
    expired = int(stats_neg.get("no_evidence_expired", 0))
    active_neg = int(stats_neg.get("no_evidence_active", 0))
    negative = {
        "recorded": neg_doc.get("negative_evidence_recorded") is True,
        "status": neg_doc.get("status"),
        "ttl_seconds": 1,
        "conflicts_before_expiry": conflicts_before,
        "conflicts_after_expiry": conflicts_after,
        "expired_count": expired,
        "active_after_expiry": active_neg,
        "expiry_rate": 1.0 if expired >= 1 and active_neg == 0 else 0.0,
    }

    # Binary diff impact workflow.
    diff_space = space + "_diff"
    diff_doc, diff_ms = run_gprobe(
        gprobe, ["graph", "diff", "--space", diff_space, "--root", root,
                 "--cache", index_path, "--binary-old", old_bin,
                 "--binary-new", new_bin], env)
    changed = diff_doc.get("changed_functions", [])
    src_total = sum(len(f.get("source_candidates", [])) for f in changed)
    sib_total = sum(len((f.get("patch_impact") or {}).get("fix_siblings", []))
                    for f in changed)
    diff_summary = {
        "ms": round(diff_ms, 3),
        "binary_diff": diff_doc.get("binary_diff") is True,
        "complete": diff_doc.get("complete") is True,
        "changed_total": diff_doc.get("changed_total", 0),
        "changed_functions": len(changed),
        "source_candidates": src_total,
        "fix_siblings": sib_total,
        "analysis_complete": (diff_doc.get("retrieval") or {}).get("analysis_complete") is True,
        "candidate_inferred": all(
            sc.get("candidate") is True and sc.get("evidence_class") == "inferred"
            for f in changed for sc in f.get("source_candidates", [])),
    }

    flat_summary = {
        **flat_stats,
        "engine_calls_total": sum(flat_engine_calls),
        "engine_calls_per_call": round(
            statistics.mean(flat_engine_calls), 3) if flat_engine_calls else 0.0,
        "links_returned_per_call": round(
            statistics.mean(flat_links), 3) if flat_links else 0.0,
    }
    if is_contract_double:
        flat_summary["zword_process_calls_total"] = sum(flat_log_deltas)
        flat_summary["zword_process_calls_per_call"] = round(
            statistics.mean(flat_log_deltas), 3) if flat_log_deltas else 0.0
    replay_summary = {
        **replay_stats,
        "engine_calls_total": sum(replay_engine_calls),
        "zword_process_calls_total": (sum(replay_log_deltas)
                                      if is_contract_double else None),
        "local_first_all": all(replay_local_first),
        "connected_all": all(replay_connected),
    }

    gate_results = {
        "zero_engine_calls_on_replay": (
            replay_summary["engine_calls_total"] == 0
            and replay_summary["local_first_all"]
            and replay_summary["connected_all"]
            and (not is_contract_double
                 or replay_summary["zword_process_calls_total"] == 0)),
        "receipt_completeness": (
            receipts["all_receipts_complete"]
            and receipts["receipt_completeness_rate"]
            >= float(gates.get("require_receipt_completeness", 1.0))),
        "stale_detection": (
            stale_before == 0 and stale_after >= 1),
        "negative_ttl_conflict_expiry": (
            negative["recorded"] and conflicts_before >= 1
            and conflicts_after == 0 and negative["expiry_rate"] == 1.0),
        "diff_impact": (
            diff_summary["binary_diff"] and diff_summary["complete"]
            and diff_summary["changed_functions"] >= 1
            and diff_summary["source_candidates"] >= 1
            and diff_summary["candidate_inferred"]),
        "replay_faster_than_flat": (
            speedup >= float(gates.get("min_flat_to_replay_speedup", 1.0))
            and replay_stats["median_ms"] <= float(gates.get("max_replay_ms", 5000.0))),
    }
    ok = all(gate_results.values())
    result = {
        "schema": "gprobe.hgc_bench.v1",
        "ok": ok,
        "generated_at": int(time.time()),
        "gprobe": gprobe,
        "zword_bin": zword_bin,
        "zword_contract_double": is_contract_double,
        "runs": args.runs,
        "warmup": args.warmup,
        "space": space,
        "fixture": {
            "root": root,
            "query": query,
            "old_binary": old_bin,
            "new_binary": new_bin,
            "cache_dir": cache_dir,
        },
        "ingest": {
            "ms": round(ingest_ms, 3),
            "events_total": ingest_doc.get("graph", {}).get("events_total", 0),
            "engine_calls": (ingest_doc.get("retrieval") or {}).get("engine_calls", 0),
            "link_total": ingest_doc.get("link_total", 0),
        },
        "flat": flat_summary,
        "replay": replay_summary,
        "speedup": speedup,
        "receipts": receipts,
        "stale": {
            "stale_edges_before": stale_before,
            "stale_edges_after": stale_after,
            "edges_after": total_edges,
            "stale_rate": stale_rate,
            "detected": stale_before == 0 and stale_after >= 1,
        },
        "negative": negative,
        "diff_impact": diff_summary,
        "gates": gate_results,
    }

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "hgc_bench.json"), "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write("\n")
        with open(os.path.join(args.out, "hgc_bench.md"), "w", encoding="utf-8") as f:
            f.write(render_markdown(result))
    return result, base


def render_markdown(r):
    eng = "contract double" if r["zword_contract_double"] else "zword"
    lines = [
        "# gprobe HGC benchmark",
        "",
        f"- Schema: `{r['schema']}` — **{'PASS' if r['ok'] else 'FAIL'}**",
        f"- Engine: `{r['zword_bin']}` ({eng})",
        f"- Runs: {r['runs']} measured, {r['warmup']} warmup",
        f"- Graph ingestion: {r['ingest']['events_total']} events, "
        f"{r['ingest']['link_total']} links, {r['ingest']['ms']} ms",
        "",
        "## Repeated retrieval vs graph replay",
        "",
        "| Path | Median ms | p95 ms | Engine calls/call | zword processes/call |",
        "| --- | ---: | ---: | ---: | ---: |",
        f"| Flat `query --binary` | {r['flat']['median_ms']} | {r['flat']['p95_ms']} | "
        f"{r['flat']['engine_calls_per_call']} | "
        f"{r['flat'].get('zword_process_calls_per_call', 'n/a')} |",
        f"| Graph `connect` replay | {r['replay']['median_ms']} | {r['replay']['p95_ms']} | "
        f"{r['replay']['engine_calls_total'] / max(1, r['replay']['runs']):.3f} | "
        f"{r['replay'].get('zword_process_calls_total', 'n/a')} |",
        "",
        f"- Median speedup: **{r['speedup']}×**",
        f"- Replay local-first/all connected: {r['replay']['local_first_all']} / "
        f"{r['replay']['connected_all']}",
        f"- Replay zword process calls total: {r['replay'].get('zword_process_calls_total', 'n/a')}",
        "",
        "## Evidence invariants",
        "",
        f"- Receipt completeness: {r['receipts']['receipt_completeness_rate']} "
        f"({r['receipts']['valid_events']}/{r['receipts']['total_events']} events)",
        f"- Evidence classes: {r['receipts']['evidence_classes']}",
        f"- Relations: {r['receipts']['relations']}",
        f"- Stale edges after source edit: {r['stale']['stale_edges_before']} → "
        f"{r['stale']['stale_edges_after']} / {r['stale']['edges_after']} "
        f"(rate {r['stale']['stale_rate']})",
        f"- Negative evidence: recorded={r['negative']['recorded']}, "
        f"conflicts before expiry={r['negative']['conflicts_before_expiry']}, "
        f"after expiry={r['negative']['conflicts_after_expiry']}, "
        f"expired={r['negative']['expired_count']}, active={r['negative']['active_after_expiry']}",
        f"- Binary diff impact: {r['diff_impact']['changed_functions']} changed functions, "
        f"{r['diff_impact']['source_candidates']} source candidates, "
        f"{r['diff_impact']['fix_siblings']} fix siblings, "
        f"complete={r['diff_impact']['complete']}, {r['diff_impact']['ms']} ms",
        "",
        "## Gates",
        "",
    ]
    for k, v in sorted(r["gates"].items()):
        lines.append(f"- {'PASS' if v else 'FAIL'} `{k}`")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--gprobe", default=os.environ.get("GPROBE", os.path.join(ROOT, "gprobe")))
    ap.add_argument("--zword-bin", default=None,
                    help="zword-compatible CLI; defaults to ZWORD_BIN or PATH")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--space", default="bench")
    ap.add_argument("--gates", default=DEFAULT_GATES)
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--json", action="store_true", help="print JSON only")
    args = ap.parse_args(argv)
    if args.runs < 1 or args.warmup < 0:
        ap.error("--runs must be >= 1 and --warmup >= 0")
    result, base = measure(args)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(render_markdown(result), end="")
        print(f"\nWorkdir: {base}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
