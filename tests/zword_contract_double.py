#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deterministic zword CLI contract test double.

This script is NOT zword and is never used by gprobe at runtime.  The test
suite selects it explicitly through ZWORD_BIN to exercise gprobe's real
process adapter, compatibility gate and response parsing without requiring a
Rust toolchain or an installed zword binary.  Its responses follow the
zword 0.2.x read-only CLI contract (version, command list, paged functions,
decompile, references, find-function, function-at and diff views).

Environment controls:
  ZWORD_DOUBLE_MODE        good (default), unavailable, version_fail,
                           help_fail, missing_caps, no_source_caps,
                           hang_version, hang_command, hang_child, oversize,
                           invalid_json, command_fail, exit_127, preparing,
                           sweep_not_prepared, sweep_pages, diff_partial
  ZWORD_DOUBLE_VERSION     text printed for --version (default zword 0.2.6)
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
VERSION = os.environ.get("ZWORD_DOUBLE_VERSION", "zword 0.2.6")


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
    cmds = ["import", "functions", "decompile", "callers", "callees",
            "xrefs", "find-string", "find-function", "function-at", "diff",
            "source-import", "source-inventory", "source-search",
            "source-read", "source-build-symbols", "source-symbols"]
    if MODE == "missing_caps":
        cmds = cmds[:7]
    if MODE == "no_source_caps":
        cmds = cmds[:10]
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
    {"address": "0x401000", "name": "check_token", "kind": "function",
     "status": "complete"},
    {"address": "0x401100", "name": "verify_token", "kind": "function",
     "status": "complete"},
    {"address": "0x401200", "name": "helper_value", "kind": "function",
     "status": "complete"},
]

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
    emit({"status": "ok", "binary_id": import_id(path), "path": path})

if cmd == "functions":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    if MODE == "sweep_not_prepared":
        emit({"status": "sweep_not_prepared", "binary_id": binary_id,
              "sweep_id": "sweep-1", "functions": []})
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
            {"address": "0x401300", "name": "page_four", "kind": "function",
             "status": "complete"},
            {"address": "0x401400", "name": "page_five", "kind": "function",
             "status": "complete"},
        ]
        lim = min(lim, 2)
    else:
        FUNCS = FUNCTIONS
    total = len(FUNCS)
    if off < 0:
        off = 0
    page = FUNCS[off:off + lim] if off < total else []
    nxt = off + len(page) if off + len(page) < total else None
    emit({"status": "ok", "binary_id": binary_id, "sweep_id": "sweep-1",
          "sweep": {"status": "complete"}, "offset": off, "total": total,
          "next_offset": nxt, "functions": page})

if cmd == "decompile":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    target = ARGS[2] if len(ARGS) > 2 else ""
    if MODE == "preparing":
        emit({"status": "preparing", "analysis_status": "preparing",
              "binary_id": binary_id, "address": target,
              "function": target, "decompilation": {
                  "artifact_id": "", "status": "preparing", "coverage": 0.0},
              "pseudocode": ""})
    if MODE == "decompile_partial":
        emit({"status": "partial", "analysis_status": "partial",
              "binary_id": binary_id, "address": target,
              "function": target.split("0x")[-1] if target else "check",
              "decompilation": {
                  "artifact_id": "art-partial", "status": "partial",
                  "coverage": 0.4},
              "pseudocode": "int check_token(int value) { return value;"})
    code = PSEUDOCODE.get(target)
    if code is None:
        code = ("int helper_value(int x) {\n    return x + 1;\n}\n")
    addr = target if target.startswith("0x") else "0x401000"
    name = "check_token" if target in ("0x401000", "0x401100", "check_token") \
        else ("verify_token" if target == "verify_token" else
              ("helper_value" if target in ("0x401200", "0x401300", "helper_value") else
               target))
    emit({"status": "complete", "analysis_status": "complete",
          "binary_id": binary_id, "address": addr, "function": name,
          "decompilation": {"artifact_id": "art-" + name.rsplit("0x", 1)[-1],
                            "status": "complete", "coverage": 1.0},
          "pseudocode": code, "lines": [],
          "instruction_address": "0x401004",
          "instruction_bytes": "4889d0"})

if cmd in ("callers", "callees", "xrefs"):
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    refs = [{"address": "0x402000", "name": "caller",
             "call_sites": ["0x402010"]}]
    if cmd == "callees":
        refs = [{"address": "0x402100", "name": "callee",
                 "call_sites": ["0x401020"]}]
    emit({"status": "complete", "binary_id": binary_id,
          "references": refs})

if cmd == "find-string":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    needle = ARGS[2] if len(ARGS) > 2 else ""
    emit({"status": "ok", "binary_id": binary_id,
          "references": [{"address": "0x403000", "string": needle}]})

if cmd == "find-function":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    query = ARGS[2] if len(ARGS) > 2 else ""
    off = arg_int(ARGS, "--offset", 0)
    lim = arg_int(ARGS, "--limit", len(FUNCTIONS))
    if lim < 1:
        lim = 1
    matches = [f for f in FUNCTIONS if query.lower() in f["name"].lower()]
    if not matches and query:
        matches = [{"address": "", "name": query, "kind": "function",
                    "status": "unresolved"}]
    total = len(matches)
    page = matches[off:off + lim] if off < total else []
    nxt = off + len(page) if off + len(page) < total else None
    emit({"status": "complete" if matches and matches[0]["address"] else "not_found",
          "binary_id": binary_id, "matches": page, "offset": off,
          "total": total, "next_offset": nxt})

if cmd == "function-at":
    binary_id = ARGS[1] if len(ARGS) > 1 else "bin-demo"
    addr = ARGS[2] if len(ARGS) > 2 else ""
    fn = {"address": addr, "name": "check_token", "kind": "function",
          "status": "complete"}
    if addr == "0x401200":
        fn["name"] = "helper_value"
    emit({"status": "complete", "binary_id": binary_id,
          "function": fn, "preceding_function": None,
          "candidate_function": None})

if cmd == "diff":
    old_id = ARGS[1] if len(ARGS) > 1 else "old"
    new_id = ARGS[2] if len(ARGS) > 2 else "new"
    if MODE == "diff_partial":
        emit({"status": "partial", "counts": {"changed": 1, "identical": 0,
                                              "added": 0, "removed": 0,
                                              "unmatched": 0},
              "most_changed": [], "rows": [], "total": 0,
              "offset": 0, "next_offset": None})
    view = arg_value(ARGS, "--view", "summary")
    name_contains = arg_value(ARGS, "--name-contains", "")
    rows = [
        {"name": "check_token", "change": "modified",
         "old": {"address": "0x401000", "name": "check_token"},
         "new": {"address": "0x401100", "name": "check_token"}},
        {"name": "helper_value", "change": "modified",
         "old": {"address": "0x401200", "name": "helper_value"},
         "new": {"address": "0x401300", "name": "helper_value"}},
    ]
    if name_contains:
        rows = [r for r in rows if name_contains.lower() in r["name"].lower()]
    if view == "summary":
        emit({"status": "complete", "counts": {
                  "changed": len(rows), "identical": 1, "added": 0,
                  "removed": 0, "unmatched": 0},
              "most_changed": rows, "next": None})
    if view == "changed":
        off = arg_int(ARGS, "--offset", 0)
        lim = arg_int(ARGS, "--limit", len(rows))
        if lim < 1:
            lim = 1
        total = len(rows)
        page = rows[off:off + lim] if off < total else []
        nxt = off + len(page) if off + len(page) < total else None
        out = []
        for r in page:
            out.append({"name": r["name"], "change": r["change"],
                        "old_address": r["old"]["address"],
                        "new_address": r["new"]["address"],
                        "old": r["old"], "new": r["new"]})
        emit({"status": "complete", "total": total, "offset": off,
              "next_offset": nxt, "rows": out})
    if view == "pair":
        pair = rows[0]
        emit({"status": "complete", "old": pair["old"], "new": pair["new"],
              "name": pair["name"], "change": pair["change"]})
    emit({"status": "complete", "command": "diff", "old": old_id,
          "new": new_id, "rows": rows, "total": len(rows), "offset": 0,
          "next_offset": None, "counts": {"changed": len(rows)}})

import json
print(json.dumps({"status": "ok", "binary_id": "bin-demo", "command": cmd}))
