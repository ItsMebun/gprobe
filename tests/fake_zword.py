#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deterministic stand-in for the optional zword CLI (Phase 2 tests).

The fixture is selected through ZWORD_BIN and controlled by environment
variables so the test suite never needs a Rust toolchain or a real binary:

  FAKE_ZWORD_MODE     good (default), unavailable, version_fail, help_fail,
                      missing_caps, no_source_caps, hang_version, hang_command,
                      hang_child, oversize, invalid_json, command_fail,
                      exit_127
  FAKE_ZWORD_VERSION  text printed for --version (default: zword 0.2.6)
  FAKE_ZWORD_LOG      append one JSON line per invocation with argv/env marker
  FAKE_ZWORD_RESPONSE command response JSON (string) or file path in
                      FAKE_ZWORD_RESPONSE_FILE
  FAKE_ZWORD_PIDFILE  where hang_child writes the grandchild sleep PID
  FAKE_ZWORD_STDIN_OK read stdin to EOF in command mode before responding
"""
import json
import os
import subprocess
import sys
import time

ARGS = sys.argv[1:]
LOG = os.environ.get("FAKE_ZWORD_LOG")
if LOG:
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps({"argv": ARGS,
                            "marker": os.environ.get("FAKE_ZWORD_ENV", "")}) + "\n")

MODE = os.environ.get("FAKE_ZWORD_MODE", "good")
VERSION = os.environ.get("FAKE_ZWORD_VERSION", "zword 0.2.6")

if ARGS == ["--version"]:
    if MODE == "unavailable":
        sys.exit(127)
    if MODE == "version_fail":
        sys.stderr.write("version unavailable\n")
        sys.exit(2)
    if MODE == "hang_version":
        time.sleep(30)
    if MODE == "hang_child":
        child = subprocess.Popen(["sleep", "30"])
        pidfile = os.environ.get("FAKE_ZWORD_PIDFILE")
        if pidfile:
            with open(pidfile, "w", encoding="utf-8") as f:
                f.write(str(child.pid))
        time.sleep(30)
    print(VERSION)
    sys.exit(0)

if ARGS == ["--help"]:
    if MODE == "help_fail":
        sys.stderr.write("help unavailable\n")
        sys.exit(2)
    if MODE == "hang_version":
        time.sleep(30)
    cmds = ["import", "functions", "decompile", "callers", "callees",
            "xrefs", "find-string", "find-function", "function-at", "diff",
            "source-import", "source-inventory", "source-search",
            "source-read", "source-build-symbols", "source-symbols"]
    if MODE == "missing_caps":
        cmds = cmds[:7]  # drop find-function, function-at, diff and source-*
    if MODE == "no_source_caps":
        cmds = cmds[:10]  # required commands only; drop source-*
    print("Usage: zword <COMMAND> [OPTIONS]\n\nCommands:")
    for c in cmds:
        print(f"  {c:<22} fixture command")
    sys.exit(0)

if MODE == "exit_127":
    sys.exit(127)
if MODE == "hang_command":
    time.sleep(30)
if MODE == "hang_child":
    child = subprocess.Popen(["sleep", "30"])
    pidfile = os.environ.get("FAKE_ZWORD_PIDFILE")
    if pidfile:
        with open(pidfile, "w", encoding="utf-8") as f:
            f.write(str(child.pid))
    time.sleep(30)
if os.environ.get("FAKE_ZWORD_STDIN_OK") == "1":
    # A child that receives EOF on stdin returns immediately; a leaked writer
    # would keep this read blocked until the timeout.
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

resp = os.environ.get("FAKE_ZWORD_RESPONSE", "")
rfile = os.environ.get("FAKE_ZWORD_RESPONSE_FILE")
if rfile:
    with open(rfile, "r", encoding="utf-8") as f:
        sys.stdout.write(f.read())
    sys.exit(0)
if resp:
    sys.stdout.write(resp)
    sys.exit(0)

cmd = ARGS[0] if ARGS else ""
if cmd == "import":
    print(json.dumps({"status": "ok", "binary_id": "bin-demo",
                      "path": ARGS[1] if len(ARGS) > 1 else ""}))
elif cmd == "functions":
    print(json.dumps({"status": "ok", "binary_id": "bin-demo",
                      "sweep_id": "sweep-1", "offset": 0, "total": 1,
                      "next_offset": None,
                      "functions": [{"address": "0x401000", "name": "check",
                                     "kind": "function", "status": "complete"}]}))
elif cmd == "decompile":
    print(json.dumps({"status": "complete", "analysis_status": "complete",
                      "binary_id": "bin-demo", "address": "0x401000",
                      "function": "check",
                      "decompilation": {"artifact_id": "art-1",
                                        "status": "complete",
                                        "coverage": 1.0},
                      "pseudocode": "int check(int x) { return x > 0; }",
                      "lines": []}))
elif cmd in ("callers", "callees", "xrefs"):
    print(json.dumps({"status": "complete", "binary_id": "bin-demo",
                      "references": [{"address": "0x402000",
                                      "name": "caller",
                                      "call_sites": ["0x402010"]}]}))
elif cmd == "find-string":
    print(json.dumps({"status": "ok", "binary_id": "bin-demo",
                      "references": [{"address": "0x403000",
                                      "string": "needle"}]}))
else:
    print(json.dumps({"status": "ok", "command": cmd}))
