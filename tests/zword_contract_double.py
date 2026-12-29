#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deterministic zword CLI contract test double.

This script is NOT zword and is never used by gprobe at runtime.  The test
suite selects it explicitly through ZWORD_BIN to exercise gprobe's real
process adapter, compatibility gate and response parsing without requiring a
Rust toolchain or an installed zword binary.  Its response shapes follow the
zword 0.2.7 read-only CLI contract (version build suffix, import without a
status field, numeric function addresses, object function names, callers/
callees arrays, strings[] find-string rows, diff class/counts fields and
transient preview-function-inventory pages).  Default "good" mode reports
complete statuses so the suite can test complete-analysis negative-evidence
gates; partial modes report the real 0.2.7 partial/pending statuses.

Environment controls:
  ZWORD_DOUBLE_MODE        good (default), unavailable, version_fail,
                           help_fail, missing_caps, no_source_caps,
                           hang_version, hang_command, hang_child, oversize,
                           invalid_json, command_fail, exit_127, preparing,
                           sweep_not_prepared, sweep_not_prepared_no_preview,
                           functions_partial, sweep_pages, decompile_partial,
                           diff_partial
  ZWORD_DOUBLE_VERSION     text printed for --version
                           (default zword 0.2.7 (commit 9b04013f2ab5, aarch64-unknown-linux-gnu))
  ZWORD_DOUBLE_LOG         append one JSON line per invocation (argv + marker)
  ZWORD_DOUBLE_ENV         marker recorded in the log
  ZWORD_DOUBLE_RESPONSE    raw JSON response string
  ZWORD_DOUBLE_RESPONSE_FILE  raw JSON response file
  ZWORD_DOUBLE_UNIQUE_IDS  derive binary_id from the imported path when "1"
  ZWORD_DOUBLE_PIDFILE     where hang_child writes the grandchild sleep PID
  ZWORD_DOUBLE_STDIN_OK    read stdin to EOF in command mode before responding
"""
import os
import sys

RAW_ARGS = sys.argv[1:]
LOG = os.environ.get("ZWORD_DOUBLE_LOG")
if LOG:
    import json
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps({"argv": RAW_ARGS,
                            "marker": os.environ.get("ZWORD_DOUBLE_ENV", "")}) + "\n")

MODE = os.environ.get("ZWORD_DOUBLE_MODE", "good")
VERSION = os.environ.get(
    "ZWORD_DOUBLE_VERSION",
    "zword 0.2.7 (commit 9b04013f2ab5, aarch64-unknown-linux-gnu)")


def is_partial_analysis_mode():
    return MODE in ("functions_partial", "sweep_not_prepared")


def strip_store(args):
    out = []
    i = 0
    while i < len(args):
        if args[i] == "--store":
            i += 2
            continue
        if args[i].startswith("--store="):
            i += 1
            continue
        out.append(args[i])
        i += 1
    return out


def arg_value(args, name, default=None):
    if name in args:
        idx = args.index(name)
        if idx + 1 < len(args):
            return args[idx + 1]
    return default


def arg_int(args, name, default):
    val = arg_value(args, name)
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def emit(doc):
    import json
    sys.stdout.write(json.dumps(doc, ensure_ascii=False) + "\n")
    sys.exit(0)


if RAW_ARGS == ["--version"]:
    if MODE == "unavailable":
        sys.exit(127)
    if MODE == "version_fail":
        sys.stderr.write("version unavailable\n")
        sys.exit(2)
    if MODE == "hang_version":
        import time
        time.sleep(30)
    if MODE == "hang_child":
        import subprocess
        import time
        child = subprocess.Popen(["sleep", "30"])
        pidfile = os.environ.get("ZWORD_DOUBLE_PIDFILE")
        if pidfile:
            with open(pidfile, "w", encoding="utf-8") as f:
                f.write(str(child.pid))
        time.sleep(30)
    print(VERSION)
    sys.exit(0)

if RAW_ARGS == ["--help"]:
    if MODE == "help_fail":
        sys.stderr.write("help unavailable\n")
        sys.exit(2)
    if MODE == "hang_version":
        import time
        time.sleep(30)
    required = ["import", "functions", "decompile", "callers", "callees",
                "xrefs", "find-string", "find-function", "function-at", "diff"]
    cmds = ["import", "functions", "preview-function-inventory",
            "decompile", "callers", "callees", "xrefs", "find-string",
            "find-function", "function-at", "diff",
            "source-import", "source-inventory", "source-search",
            "source-read", "source-build-symbols", "source-symbols"]
    if MODE == "missing_caps":
        cmds = [c for c in cmds
                if c not in ("find-function", "function-at", "diff",
                             "preview-function-inventory")
                and not c.startswith("source-")]
    if MODE == "no_source_caps":
        cmds = [c for c in cmds if not c.startswith("source-")]
    if MODE == "sweep_not_prepared_no_preview":
        cmds = [c for c in cmds if c != "preview-function-inventory"]
    print("Usage: zword <COMMAND> [OPTIONS]\n\nCommands:")
    for c in cmds:
        print(f"  {c:<22} zword command")
    sys.exit(0)

if MODE == "exit_127":
    sys.exit(127)
if MODE == "hang_command":
    import time
    time.sleep(30)
if MODE == "hang_child":
    import subprocess
    import time
    child = subprocess.Popen(["sleep", "30"])
    pidfile = os.environ.get("ZWORD_DOUBLE_PIDFILE")
    if pidfile:
        with open(pidfile, "w", encoding="utf-8") as f:
            f.write(str(child.pid))
    time.sleep(30)
if os.environ.get("ZWORD_DOUBLE_STDIN_OK") == "1":
    sys.stdin.buffer.read()

if MODE == "command_fail":
    sys.stderr.write("simulated zword command failure\n")
    sys.exit(3)
if MODE == "invalid_json":
    sys.stdout.write("this is not json\n")
    sys.exit(0)
if MODE == "oversize":
    sys.stdout.write('{"status":"complete","pseudocode":"' + ("A" * 300000) + '"}\n')
    sys.exit(0)

resp = os.environ.get("ZWORD_DOUBLE_RESPONSE", "")
rfile = os.environ.get("ZWORD_DOUBLE_RESPONSE_FILE")
if rfile:
    with open(rfile, "r", encoding="utf-8") as f:
        sys.stdout.write(f.read())
    sys.exit(0)
if resp:
    sys.stdout.write(resp)
    sys.exit(0)

ARGS = strip_store(RAW_ARGS)
cmd = ARGS[0] if ARGS else ""

FUNCTIONS = [
    {"address": 0x401000, "name": "check_token"},
    {"address": 0x401100, "name": "verify_token"},
    {"address": 0x401200, "name": "helper_value"},
]


def addr_hex(v):
    return hex(int(v))


PSEUDOCODE = {
    "0x401000": ("int check_token(int value) {\n"
                 "    if (value > 0) {\n"
                 "        return value * 2;\n"
                 "    }\n"
                 "    return 0;\n"
                 "}\n"),
    "check_token": ("int check_token(int value) {\n"
                    "    if (value > 0) {\n"
                    "        return value * 2;\n"
                    "    }\n"
                    "    return 0;\n"
                    "}\n"),
    "0x401100": ("int check_token(int value) {\n"
                 "    if (value > 0) {\n"
                 "        return value * 3;\n"
                 "    }\n"
                 "    return 0;\n"
                 "}\n"),
    "0x401200": ("int helper_value(int x) {\n"
                 "    return x + 1;\n"
                 "}\n"),
    "0x401300": ("int helper_value(int x) {\n"
                 "    return x + 2;\n"
                 "}\n"),
    "helper_value": ("int helper_value(int x) {\n"
                     "    return x + 1;\n"
                     "}\n"),
    "verify_token": ("int verify_token(int token) {\n"
                     "    if (token < 0) {\n"
                     "        return 0;\n"
                     "    }\n"
                     "    return token > 10;\n"
                     "}\n"),
}


def import_id(path):
    if os.environ.get("ZWORD_DOUBLE_UNIQUE_IDS") == "1":
        import hashlib
        digest = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]
        return "bin-" + digest
    return "bin-demo"


if cmd == "import":
    path = ARGS[1] if len(ARGS) > 1 else ""
    emit({"source": path, "path": path, "binary_id": import_id(path),
          "size": 0})

if cmd == "functions":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    if MODE in ("sweep_not_prepared", "sweep_not_prepared_no_preview"):
        emit({"status": "sweep_not_prepared",
              "message": "No native sweep exists for this binary. "
                         "Run sweep-prepare, then sweep-run until pending is 0."})
    if MODE == "preparing":
        off = arg_int(ARGS, "--offset", 0)
        emit({"status": "preparing", "binary_id": binary_id,
              "sweep_id": "sweep-1", "offset": off, "total": 0,
              "next_offset": off, "functions": []})
    off = arg_int(ARGS, "--offset", 0)
    lim = arg_int(ARGS, "--limit", len(FUNCTIONS))
    if lim < 1:
        lim = 1
    if MODE == "sweep_pages":
        FUNCS = FUNCTIONS + [
            {"address": 0x401300, "name": "page_four"},
            {"address": 0x401400, "name": "page_five"},
        ]
        lim = min(lim, 2)
    else:
        FUNCS = FUNCTIONS
    total = len(FUNCS)
    if off < 0:
        off = 0
    page = FUNCS[off:off + lim] if off < total else []
    nxt = off + len(page) if off + len(page) < total else None
    partial = MODE == "functions_partial"
    rows = [{"address": f["address"], "name": f["name"],
             "status": "pending" if partial else "complete"}
            for f in page]
    sweep = ({"status": "pending", "pending": total, "complete": 0,
              "candidate_count": total, "partial": 0, "unsupported": 0,
              "failed": 0, "discovery_status": "partial"}
             if partial else {"status": "complete"})
    emit({"status": "partial" if partial else "ok",
          "binary_id": binary_id, "sweep_id": "sweep-1",
          "sweep": sweep, "offset": off, "total": total,
          "next_offset": nxt, "functions": rows})

if cmd == "preview-function-inventory":
    path = ARGS[1] if len(ARGS) > 1 else ""
    off = arg_int(ARGS, "--offset", 0)
    lim = arg_int(ARGS, "--limit", len(FUNCTIONS))
    if lim < 1:
        lim = 1
    if MODE == "sweep_pages":
        FUNCS = FUNCTIONS + [
            {"address": 0x401300, "name": "page_four"},
            {"address": 0x401400, "name": "page_five"},
        ]
        lim = min(lim, 2)
    else:
        FUNCS = FUNCTIONS
    total = len(FUNCS)
    if off < 0:
        off = 0
    page = FUNCS[off:off + lim] if off < total else []
    nxt = off + len(page) if off + len(page) < total else None
    rows = [{"address": addr_hex(f["address"]), "name": f["name"],
             "confidence": "symbol_table", "named_by": ["symbol"],
             "extent": "next_start"}
            for f in page]
    emit({"artifact_sha256": "0" * 64, "functions": rows,
          "index": {"status": "partial",
                    "completeness": {"state": "incomplete"}},
          "next": "To save the input and build a reusable index, call "
                  "list_functions with the original path.",
          "next_offset": nxt, "note": "The index and input copy are transient.",
          "offset": off,
          "partial_note": "The index is partial: discovery did not decode "
                          "every executable byte or a bound was reached. "
                          "Rows are valid, but a missing row is not evidence "
                          "of absence.",
          "size": 0, "source": "discovery_only", "status": "partial",
          "storage": "transient", "total": total})

if cmd == "decompile":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    target = ARGS[2] if len(ARGS) > 2 else ""
    if MODE == "preparing":
        emit({"status": "preparing", "analysis_status": "preparing",
              "binary_id": binary_id, "address": target,
              "function": {"name": target}, "decompilation": {
                  "artifact_id": "", "status": "preparing", "coverage": 0.0},
              "pseudocode": ""})
    if MODE == "decompile_partial":
        pname = "check_token" if target in ("0x401000", "0x401100", "check_token") \
            else ("verify_token" if target == "verify_token" else
                  ("helper_value" if target in ("0x401200", "0x401300", "helper_value") else
                   (target or "check")))
        paddr = target if target.startswith("0x") else "0x401000"
        emit({"status": "partial", "analysis_status": "partial",
              "binary_id": binary_id, "address": paddr,
              "function": {"name": pname, "named_by": ["symbol"]},
              "decompilation": {
                  "artifact_id": "art-partial", "status": "partial",
                  "coverage": 0.4},
              "pseudocode": "int check_token(int value) { return value;",
              "complete_text": False})
    code = PSEUDOCODE.get(target)
    if code is None:
        code = ("int helper_value(int x) {\n    return x + 1;\n}\n")
    addr = target if target.startswith("0x") else "0x401000"
    name = "check_token" if target in ("0x401000", "0x401100", "check_token") \
        else ("verify_token" if target == "verify_token" else
              ("helper_value" if target in ("0x401200", "0x401300", "helper_value") else
               target))
    partial = is_partial_analysis_mode()
    emit({"status": "complete",
          "analysis_status": "partial" if partial else "complete",
          "binary_id": binary_id, "address": addr,
          "function": {"name": name, "named_by": ["symbol"]},
          "decompilation": {
              "artifact_id": "art-" + name.rsplit("0x", 1)[-1],
              "status": "complete", "coverage": 1.0,
              "ir_status": "partial" if partial else "complete"},
          "pseudocode": code, "lines": [], "complete_text": True,
          "instruction_address": "0x401004",
          "instruction_bytes": "4889d0"})

if cmd in ("callers", "callees", "xrefs"):
    status = "partial" if is_partial_analysis_mode() else "complete"
    if cmd == "callers":
        rows = [{"address": "0x402000", "name": "caller",
                 "call_sites": ["0x402010"], "via": "call"}]
        emit({"status": status, "callers": rows, "total": len(rows)})
    if cmd == "callees":
        rows = [{"address": "0x402100", "name": "callee",
                 "call_sites": ["0x401020"], "via": "call"}]
        emit({"status": status, "callees": rows, "total": len(rows)})
    rows = [{"function": {"address": "0x402000", "name": "caller"},
             "kind": "call", "source": "0x402010"}]
    emit({"status": status, "references": rows, "total": len(rows)})

if cmd == "find-string":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    needle = ARGS[2] if len(ARGS) > 2 else ""
    partial = is_partial_analysis_mode()
    doc = {"status": "partial" if partial else "complete",
           "binary_id": binary_id,
           "strings": [{"address": "0x403000", "text": needle,
                        "functions": [{"address": "0x401000",
                                       "name": "check_token",
                                       "sites": ["0x401010"]}],
                        "references_total": 1}],
           "total": 1}
    if partial:
        doc["references_note"] = (
            "The reference index is partial: more references may exist, and "
            "references_total 0 does not say that no code uses a string.")
    emit(doc)

if cmd == "find-function":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    query = ARGS[2] if len(ARGS) > 2 else ""
    off = arg_int(ARGS, "--offset", 0)
    lim = arg_int(ARGS, "--limit", len(FUNCTIONS))
    if lim < 1:
        lim = 1
    matches = [{"address": addr_hex(f["address"]), "name": f["name"],
                "kind": "function", "decompilable": True}
               for f in FUNCTIONS if query.lower() in f["name"].lower()]
    if not matches and query:
        matches = [{"address": "", "name": query, "kind": "function",
                    "status": "unresolved"}]
    total = len(matches)
    page = matches[off:off + lim] if off < total else []
    nxt = off + len(page) if off + len(page) < total else None
    if matches and matches[0]["address"]:
        status = "partial" if is_partial_analysis_mode() else "complete"
    else:
        status = "not_found"
    emit({"status": status, "binary_id": binary_id, "matches": page,
          "offset": off, "total": total, "next_offset": nxt})

if cmd == "function-at":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    addr = ARGS[2] if len(ARGS) > 2 else ""
    name = "helper_value" if addr in ("0x401200", "0x401300") else "check_token"
    status = "partial" if is_partial_analysis_mode() else "complete"
    emit({"status": status, "binary_id": binary_id,
          "function": {"address": addr, "name": name,
                       "confidence": "symbol_table", "named_by": ["symbol"]},
          "preceding_function": None, "candidate_function": None})

if cmd == "diff":
    old_id = ARGS[1] if len(ARGS) > 1 else "old"
    new_id = ARGS[2] if len(ARGS) > 2 else "new"
    if MODE == "diff_partial":
        emit({"status": "partial",
              "counts": {"changed": 1, "identical": 0, "added": 0,
                         "removed": 0, "matched": 1, "unmatched_old": 0,
                         "unmatched_new": 0, "ambiguous_groups": 0,
                         "by_basis": {"name": 1}},
              "most_changed": [], "rows": [], "total": 0,
              "offset": 0, "next_offset": None})
    view = arg_value(ARGS, "--view", "summary")
    name_contains = arg_value(ARGS, "--name-contains", "")
    rows = [
        {"class": "changed", "changes": ["instructions"], "basis": "name",
         "confidence": 1000, "similarity": 800,
         "old": {"address": "0x401000", "name": "check_token"},
         "new": {"address": "0x401100", "name": "check_token"}},
        {"class": "changed", "changes": ["instructions"], "basis": "name",
         "confidence": 1000, "similarity": 750,
         "old": {"address": "0x401200", "name": "helper_value"},
         "new": {"address": "0x401300", "name": "helper_value"}},
    ]
    if name_contains:
        rows = [r for r in rows if name_contains.lower() in r["old"]["name"].lower()]
    status = "partial" if is_partial_analysis_mode() else "complete"
    counts = {"changed": len(rows), "identical": 1, "added": 0,
              "removed": 0, "matched": len(rows) + 1,
              "unmatched_old": 0, "unmatched_new": 0,
              "ambiguous_groups": 0, "by_basis": {"name": len(rows)}}
    if view == "summary":
        emit({"status": status, "counts": counts,
              "most_changed": rows, "next": None, "view": "summary"})
    if view == "changed":
        off = arg_int(ARGS, "--offset", 0)
        lim = arg_int(ARGS, "--limit", len(rows))
        if lim < 1:
            lim = 1
        total = len(rows)
        page = rows[off:off + lim] if off < total else []
        nxt = off + len(page) if off + len(page) < total else None
        emit({"status": status, "counts": counts, "total": total,
              "offset": off, "next_offset": nxt, "rows": page,
              "view": "changed"})
    if view == "pair":
        pair = rows[0]
        emit({"status": status, "old": pair["old"], "new": pair["new"],
              "class": pair["class"], "changes": pair["changes"]})
    emit({"status": status, "counts": counts, "rows": rows,
          "total": len(rows), "offset": 0, "next_offset": None,
          "old": old_id, "new": new_id})

import json
print(json.dumps({"status": "ok", "binary_id": "bin-demo", "command": cmd}))
