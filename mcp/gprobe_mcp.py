#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Thin MCP stdio wrapper around the compiled gprobe CLI.

This is a protocol adapter only: all indexing, matching, ranking and JSON
formatting stay in the Goose binary.  It speaks newline-delimited JSON-RPC
2.0 (the MCP stdio transport) and exposes one tool, `gprobe_search`, with the
same arguments and validation as the OpenCode V2 plugin.

Configure the client to run this script, optionally setting GPROBE_BIN to the
gprobe binary path (defaults to ~/.local/bin/gprobe).  No network access is
used and the wrapper never shells out through a command string.
"""
import json
import os
import subprocess
import sys
import tempfile

VERSION = "1.8.0"
TOOL_NAME = "gprobe_search"
DEFAULT_PROTOCOL = "2025-06-18"

TOOL_DESCRIPTION = (
    "Search a code tree by example, by structural pattern, or by lexical semantics. "
    "Default mode=structural finds exact copies, identifier-renamed copies, and close partial "
    "token-shape clones. mode=semantic uses deterministic canonical-term cosine similarity "
    "(not neural embeddings). mode=pattern matches language-agnostic token-shape patterns with "
    "$name captures, $_ any-token and ... scope-aware gaps. Patch-sibling search "
    "(diff_path or before_path+after_path) finds unfixed structural siblings and returns a "
    "review-only disclaimer. Structural search supports explain/diff drift, per_file multi-match, "
    "cross_language lexical role shapes, context=0..20 span/context output, and receipt=true "
    "deterministic index/prefilter receipts. Returns gprobe.result.v1 JSON or Markdown."
)

INPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "root": {
            "type": "string",
            "description": "Directory to search. Defaults to the server working directory.",
        },
        "query_path": {
            "type": "string",
            "description": "Path to a file containing the query code block, relative to root or the working directory.",
        },
        "snippet": {
            "type": "string",
            "description": "Inline code snippet or pattern written to a temporary query file.",
        },
        "diff_path": {
            "type": "string",
            "description": "Patch mode: path to a unified diff file.",
        },
        "before_path": {
            "type": "string",
            "description": "Patch mode: pre-fix code file; use with after_path.",
        },
        "after_path": {
            "type": "string",
            "description": "Patch mode: post-fix code file; use with before_path.",
        },
        "mode": {
            "type": "string",
            "enum": ["structural", "semantic", "pattern"],
            "description": "Search mode: structural (default), semantic, or pattern.",
        },
        "refresh": {
            "type": "boolean",
            "description": "Force a full re-index before searching (alias of full).",
        },
        "full": {
            "type": "boolean",
            "description": "Force a full index rebuild.",
        },
        "incremental": {
            "type": "boolean",
            "description": "Force an incremental metadata diff; conflicts with trust_index.",
        },
        "trust_index": {
            "type": "boolean",
            "description": "Skip directory-mtime validation and query the cached snapshot; conflicts with incremental.",
        },
        "top": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100,
            "description": "Maximum number of ranked matches to return (default 20).",
        },
        "min_shape": {
            "type": "number",
            "minimum": 0,
            "maximum": 1,
            "description": "Structural mode minimum query-token coverage (default 0.65).",
        },
        "min_score": {
            "type": "number",
            "minimum": 0,
            "maximum": 1,
            "description": "Semantic mode minimum cosine score (default 0.15).",
        },
        "explain": {
            "type": "boolean",
            "description": "Structural mode: include explanation, block context, and token drift.",
        },
        "diff": {
            "type": "boolean",
            "description": "Structural mode: include unified-style token diff lines (implies explain).",
        },
        "per_file": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100,
            "description": "Structural mode: maximum non-overlapping matches per file (default 1).",
        },
        "cross_language": {
            "type": "boolean",
            "description": "Structural mode: opt-in lexical role-shape matching across languages.",
        },
        "context": {
            "type": "integer",
            "minimum": 0,
            "maximum": 20,
            "description": "Structural mode: include span and +/- N context lines per match (lines truncate to ~240 bytes).",
        },
        "receipt": {
            "type": "boolean",
            "description": "Add a deterministic receipt with index snapshot and prefilter counts; not with ANSI output.",
        },
        "format": {
            "type": "string",
            "enum": ["json", "markdown"],
            "description": "Output rendering: json (default) or markdown.",
        },
    },
    "additionalProperties": False,
}


def fail(code, message):
    return {
        "content": [{
            "type": "text",
            "text": json.dumps({
                "schema": "gprobe.result.v1",
                "ok": False,
                "error": {"code": code, "message": message},
            }, ensure_ascii=False),
        }],
        "isError": True,
    }


def render_markdown(doc):
    lines = []
    mode = doc.get("mode") or (doc.get("query") or {}).get("mode") or "structural"
    lines.append(f"# gprobe {mode} results")
    lines.append("")
    if doc.get("disclaimer"):
        lines.append(f"> {doc['disclaimer']}")
        lines.append("")
    if mode == "structural" and doc.get("query"):
        q = doc["query"]
        lines.append(
            f"Query: `{q.get('path', '(snippet)')}` ({q.get('language', 'unknown')}, "
            f"{q.get('tokens', 0)} tokens, min_shape {q.get('min_shape', 0.65)})"
        )
        lines.append("")

    def append_receipt():
        r = doc.get("receipt")
        if not r:
            return
        idx = r["index"]
        pf = r["prefilter"]
        lines.append("")
        lines.append(
            f"Receipt: deterministic={str(r['deterministic']).lower()}, ordering={r['ordering']}, "
            f"index={idx['format']} v{idx['version']} snapshot={idx['snapshot']} "
            f"({idx['files']} files, {idx['dirs']} dirs, {idx['bytes']} bytes), "
            f"prefilter={pf['strategy']} (candidates={pf['candidates']}, "
            f"verified={pf['verified']}, skipped={pf['skipped']})"
        )

    matches = doc.get("matches") or []
    if not matches:
        lines.append("No matches.")
        append_receipt()
        return "\n".join(lines)
    for m in matches:
        where = f"{m['path']}:{m['line']}" if "line" in m else m["path"]
        score = m.get("score")
        score_s = f"{score:.4f}" if isinstance(score, (int, float)) else "?"
        lines.append(f"## {where} — {m.get('kind', '?')} (score {score_s})")
        meta = []
        if m.get("language"):
            meta.append(f"language={m['language']}")
        for key in ("shape", "exact", "token_shape", "role_shape", "raw"):
            val = m.get(key)
            if isinstance(val, (int, float)):
                meta.append(f"{key}={val:.4f}")
        if "matched_tokens" in m:
            meta.append(f"matched_tokens={m['matched_tokens']}")
        if meta:
            lines.append(f"- {', '.join(meta)}")
        if m.get("explanation"):
            lines.append(f"- {m['explanation']}")
        if m.get("span"):
            sp = m["span"]
            lines.append(f"- span: lines {sp['start_line']}-{sp['end_line']}")
        ctx = m.get("context")
        if ctx and ctx.get("lines"):
            lines.append("")
            lines.append("```")
            for cl in ctx["lines"]:
                mark = ">" if cl.get("matched") else " "
                lines.append(f"{mark} {str(cl['line']).rjust(5, ' ')} | {cl['text']}")
            lines.append("```")
        drift = m.get("drift")
        if drift:
            b = drift["block"]
            s = drift["summary"]
            lines.append(
                f"- block: {b['kind']} lines {b['start_line']}-{b['end_line']}; "
                f"rename={s['rename']}, literal={s['literal']}, insert={s['insert']}, "
                f"delete={s['delete']}, gap={s['gap']}, move={s['move']}, unchanged={s['unchanged']}"
            )
            if drift.get("changes"):
                lines.append("")
                lines.append("```diff")
                for c in drift["changes"]:
                    if c.get("query"):
                        lines.append(f"- {c['op']} [query:{c['query_line']}] {c['query']}")
                    if c.get("candidate"):
                        lines.append(f"+ {c['op']} [candidate:{c['candidate_line']}] {c['candidate']}")
                lines.append("```")
            lines.append("")
    append_receipt()
    return "\n".join(lines)


def resolve_file(path, root, cwd):
    if os.path.isabs(path):
        return path
    from_root = os.path.join(root, path)
    if os.path.exists(from_root):
        return from_root
    return os.path.join(cwd, path)


def call_gprobe(binary, args):
    try:
        p = subprocess.run([binary] + args, capture_output=True, text=True, timeout=600)
    except FileNotFoundError:
        return fail(
            "gprobe_unavailable",
            f"Could not run gprobe at {binary}. Build it with 'goose build gprobe.goose' and set GPROBE_BIN if needed.",
        )
    except Exception as exc:  # pragma: no cover - defensive path
        return fail("gprobe_invocation_failed", str(exc))
    try:
        doc = json.loads(p.stdout)
    except Exception:
        detail = (p.stderr or p.stdout)[:2000]
        return fail(
            "gprobe_output_invalid",
            f"gprobe did not return JSON (exit {p.returncode}): {detail}",
        )
    if not isinstance(doc, dict) or doc.get("schema") != "gprobe.result.v1" or not isinstance(doc.get("ok"), bool):
        return fail("gprobe_output_invalid", "gprobe returned an unexpected result schema.")
    if doc.get("ok") and not isinstance(doc.get("matches"), list):
        return fail("gprobe_output_invalid", "gprobe result is missing the matches array.")
    return doc


def execute_tool(args, cwd):
    if not isinstance(args, dict):
        return fail("invalid_options", "arguments must be an object.")
    input_ = args
    allowed = set(INPUT_SCHEMA["properties"].keys())
    extra = sorted(set(input_.keys()) - allowed)
    if extra:
        return fail("invalid_options", f"Unknown option(s): {', '.join(extra)}.")

    wants_patch = any(k in input_ for k in ("diff_path", "before_path", "after_path"))
    if wants_patch:
        if "query_path" in input_ or "snippet" in input_:
            return fail("invalid_options", "Patch inputs cannot be combined with query_path or snippet.")
        if "mode" in input_:
            return fail("invalid_options", "mode is not used with patch inputs.")
        has_diff = "diff_path" in input_
        has_before = "before_path" in input_
        has_after = "after_path" in input_
        if has_diff and (has_before or has_after):
            return fail("invalid_options", "Provide either diff_path or before_path+after_path, not both.")
        if not has_diff and not (has_before and has_after):
            return fail("missing_patch_input", "Patch mode requires diff_path or both before_path and after_path.")
        if input_.get("cross_language") or input_.get("explain") or input_.get("diff") or "per_file" in input_:
            return fail("invalid_options", "explain, diff, per_file, and cross_language are not valid with patch inputs.")
        if "context" in input_:
            return fail("invalid_options", "context is not valid with patch inputs.")
    else:
        if not input_.get("query_path") and not input_.get("snippet"):
            return fail("missing_query", "Provide either query_path (a file containing the query block) or snippet (inline code).")
        if input_.get("query_path") and input_.get("snippet"):
            return fail("ambiguous_query", "Provide only one of query_path or snippet.")
        mode = input_.get("mode")
        if mode is not None and mode not in ("structural", "semantic", "pattern"):
            return fail("invalid_mode", "mode must be structural, semantic, or pattern.")
        if (input_.get("explain") or input_.get("diff") or "per_file" in input_ or input_.get("cross_language")) \
                and mode is not None and mode != "structural":
            return fail("invalid_options", "explain, diff, and per_file are only valid in structural mode. cross_language is structural-only too.")
        if "context" in input_ and mode is not None and mode != "structural":
            return fail("invalid_options", "context is only valid in structural mode.")

    fmt = input_.get("format")
    if fmt is not None and fmt not in ("json", "markdown"):
        return fail("invalid_options", "format must be json or markdown.")
    per_file = input_.get("per_file")
    if "per_file" in input_ and (not isinstance(per_file, int) or isinstance(per_file, bool) or not 1 <= per_file <= 100):
        return fail("invalid_options", "per_file must be an integer from 1 to 100.")
    context = input_.get("context")
    if "context" in input_ and (not isinstance(context, int) or isinstance(context, bool) or not 0 <= context <= 20):
        return fail("invalid_options", "context must be an integer from 0 to 20.")
    if "receipt" in input_ and not isinstance(input_["receipt"], bool):
        return fail("invalid_options", "receipt must be a boolean.")
    top = input_.get("top")
    if "top" in input_ and (not isinstance(top, int) or isinstance(top, bool) or not 1 <= top <= 100):
        return fail("invalid_options", "top must be an integer from 1 to 100.")
    min_shape = input_.get("min_shape")
    if "min_shape" in input_ and (not isinstance(min_shape, (int, float)) or isinstance(min_shape, bool) or not 0 <= min_shape <= 1):
        return fail("invalid_options", "min_shape must be a number from 0 to 1.")
    min_score = input_.get("min_score")
    if "min_score" in input_ and (not isinstance(min_score, (int, float)) or isinstance(min_score, bool) or not 0 <= min_score <= 1):
        return fail("invalid_options", "min_score must be a number from 0 to 1.")
    if input_.get("incremental") and input_.get("trust_index"):
        return fail("invalid_options", "incremental and trust_index cannot be combined.")

    root_arg = input_.get("root") or cwd
    root = root_arg if os.path.isabs(root_arg) else os.path.abspath(os.path.join(cwd, root_arg))
    binary = os.environ.get("GPROBE_BIN") or os.path.join(os.path.expanduser("~"), ".local/bin/gprobe")

    temp_path = None
    try:
        if wants_patch:
            argv = ["patch", root]
            if "diff_path" in input_:
                argv += ["--diff", resolve_file(input_["diff_path"], root, cwd)]
            else:
                argv += ["--before", resolve_file(input_["before_path"], root, cwd)]
                argv += ["--after", resolve_file(input_["after_path"], root, cwd)]
        else:
            if "snippet" in input_:
                if not isinstance(input_["snippet"], str) or not input_["snippet"].strip():
                    return fail("empty_snippet", "snippet must not be empty.")
                fd, temp_path = tempfile.mkstemp(prefix="gprobe-mcp-", suffix=".txt")
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(input_["snippet"])
                query_arg = temp_path
            else:
                query_arg = resolve_file(input_["query_path"], root, cwd)
            argv = ["query", root, "--query", query_arg]
            if "mode" in input_:
                argv += ["--mode", input_["mode"]]
            if input_.get("explain") or input_.get("diff"):
                argv.append("--explain")
        if input_.get("refresh"):
            argv.append("--refresh")
        if input_.get("full"):
            argv.append("--full")
        if input_.get("incremental"):
            argv.append("--incremental")
        if input_.get("trust_index"):
            argv.append("--trust")
        if "top" in input_:
            argv += ["--top", str(input_["top"])]
        if "min_shape" in input_:
            argv += ["--min-shape", str(input_["min_shape"])]
        if "min_score" in input_:
            argv += ["--min-score", str(input_["min_score"])]
        if not wants_patch and "per_file" in input_:
            argv += ["--per-file", str(input_["per_file"])]
        if not wants_patch and input_.get("cross_language"):
            argv.append("--cross-language")
        if not wants_patch and "context" in input_:
            argv += ["--context", str(input_["context"])]
        if input_.get("receipt"):
            argv.append("--receipt")
        if not wants_patch and input_.get("diff"):
            argv.append("--diff")

        doc = call_gprobe(binary, argv)
        if isinstance(doc, dict) and "content" in doc:  # fail() result
            return doc
        if not doc.get("ok"):
            return {
                "content": [{"type": "text", "text": json.dumps(doc, ensure_ascii=False)}],
                "isError": True,
            }
        text = render_markdown(doc) if fmt == "markdown" else json.dumps(doc, ensure_ascii=False)
        return {"content": [{"type": "text", "text": text}]}
    finally:
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def handle_request(msg, cwd):
    """Return a JSON-RPC response dict, or None for notifications."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id") if isinstance(msg, dict) else None,
            "error": {"code": -32600, "message": "Invalid Request"},
        }
    method = msg.get("method")
    is_notification = "id" not in msg
    params = msg.get("params") or {}
    req_id = msg.get("id")
    if is_notification:
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        return None
    if method == "initialize":
        proto = params.get("protocolVersion") if isinstance(params, dict) else None
        if not isinstance(proto, str) or not proto:
            proto = DEFAULT_PROTOCOL
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "gprobe-mcp", "version": VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": [{
                "name": TOOL_NAME,
                "description": TOOL_DESCRIPTION,
                "inputSchema": INPUT_SCHEMA,
            }]},
        }
    if method == "tools/call":
        if not isinstance(params, dict) or params.get("name") != TOOL_NAME:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {params.get('name') if isinstance(params, dict) else None}"},
            }
        result = execute_tool(params.get("arguments") or {}, cwd)
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main():
    cwd = os.getcwd()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(msg, cwd)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
