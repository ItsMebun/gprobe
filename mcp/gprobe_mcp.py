#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Thin MCP stdio wrapper around the compiled gprobe CLI.

This is a protocol adapter only: all indexing, matching, ranking and JSON
formatting stay in the Goose binary.  It speaks newline-delimited JSON-RPC
2.0 (the MCP stdio transport) and exposes typed `gprobe_search` and
`gprobe_graph` tools with the same arguments, caps and validation as the
OpenCode V2 plugin.

Configure the client to run this script, optionally setting GPROBE_BIN to the
gprobe binary path (defaults to ~/.local/bin/gprobe).  No network access is
used and the wrapper never shells out through a command string.
"""
import json
import os
import subprocess
import sys
import tempfile

VERSION = "1.11.0"
TOOL_NAME = "gprobe_search"
GRAPH_TOOL_NAME = "gprobe_graph"
DEFAULT_PROTOCOL = "2025-06-18"
GRAPH_MAX_NODES = 25
GRAPH_MAX_EDGES = 50
GRAPH_MAX_BYTES = 16384
GRAPH_ACTIONS = [
    "stats", "entities", "nodes", "expand", "path", "connect", "explain",
    "contradictions", "diff", "export", "forget",
]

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
        "graph": {
            "type": "boolean",
            "description": "Opt in to persisting evidence edges into the headless graph (requires graph_space; default off).",
        },
        "graph_space": {
            "type": "string",
            "description": "Named graph space (1..32 chars from letters, digits, dot, underscore, hyphen); requires graph=true.",
        },
        "binary_path": {
            "type": "string",
            "description": "Optional binary path for the zword lens; adds a candidate binary_lens section (requires a compatible external zword).",
        },
        "bounded_engine": {
            "type": "boolean",
            "description": "Bound zword function sweeps to max_functions and report next_offset for resumable paging.",
        },
        "max_functions": {
            "type": "integer",
            "minimum": 1,
            "maximum": 256,
            "description": "Maximum binary functions per bounded zword sweep (implies bounded_engine).",
        },
        "offset": {
            "type": "integer",
            "minimum": 0,
            "description": "Resume offset for a bounded zword function sweep.",
        },
    },
    "additionalProperties": False,
}

GRAPH_TOOL_DESCRIPTION = (
    "Query, connect and inspect the optional headless HGC evidence graph (schema gprobe.graph.v1). "
    "Actions: stats, entities/nodes, expand, path, connect, explain, contradictions, diff, export, forget. "
    "connect is local-first and reuses stored evidence with zero zword calls; on a cache miss it can "
    "retrieve via the optional real zword binary lens when binary_path is supplied. diff with "
    "binary_old+binary_new+root maps changed binary functions to candidate source regions and fix-sibling "
    "patch impact. Every edge carries a receipt; no_evidence requires complete analysis and expires by TTL. "
    "Agent outputs are capped at 25 nodes, 50 edges and 16 KiB with explicit caps/truncated markers; "
    "source<->binary links are candidates, never proof of equivalence."
)

GRAPH_INPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "action": {
            "type": "string",
            "enum": GRAPH_ACTIONS,
            "description": "Graph action to run.",
        },
        "space": {
            "type": "string",
            "description": "Named graph space (default: default).",
        },
        "root": {
            "type": "string",
            "description": "Source root for connect/diff binary workflows; defaults to the working directory.",
        },
        "query_path": {
            "type": "string",
            "description": "Source query file for connect source-query retrieval; relative to root or cwd.",
        },
        "snippet": {
            "type": "string",
            "description": "Inline source snippet query for connect retrieval (written to a temporary file).",
        },
        "binary_path": {
            "type": "string",
            "description": "Binary path for connect retrieval or bounded binary sweep.",
        },
        "binary_old": {
            "type": "string",
            "description": "Old binary path for diff binary impact workflow.",
        },
        "binary_new": {
            "type": "string",
            "description": "New binary path for diff binary impact workflow.",
        },
        "cache_dir": {
            "type": "string",
            "description": "Graph cache root directory (defaults to GPROBE_CACHE_DIR or user cache).",
        },
        "node": {"type": "string", "description": "Node key or label for entities/expand."},
        "from": {"type": "string", "description": "Source node key or label for connect/path."},
        "to": {"type": "string", "description": "Target node key or label for connect/path."},
        "edge": {"type": "string", "description": "Edge id for explain."},
        "type": {"type": "string", "description": "Node type filter for nodes."},
        "relations": {"type": "string", "description": "Comma-separated relation filter."},
        "depth": {"type": "integer", "minimum": 0, "maximum": 5, "description": "Expansion/connect depth (0..5)."},
        "max_hops": {"type": "integer", "minimum": 1, "maximum": 8, "description": "Maximum path/connect hops (1..8)."},
        "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "CLI result limit (1..1000); agent output caps still apply."},
        "since": {"type": "integer", "minimum": 0, "description": "Only diff edges observed at/after this Unix timestamp."},
        "ttl": {"type": "integer", "minimum": 1, "maximum": 2592000, "description": "TTL seconds for recorded no_evidence."},
        "record_negative": {"type": "boolean", "description": "Explicitly record TTL no_evidence after complete analysis."},
        "complete": {"type": "boolean", "description": "Assert analysis completeness for --record-negative."},
        "bounded_engine": {"type": "boolean", "description": "Bound zword function sweeps; report next_offset."},
        "max_functions": {"type": "integer", "minimum": 1, "maximum": 256, "description": "Maximum binary functions per sweep (implies bounded_engine)."},
        "offset": {"type": "integer", "minimum": 0, "description": "Resume offset for bounded sweeps or diff paging."},
        "format": {
            "type": "string",
            "enum": ["json", "markdown"],
            "description": "Agent output rendering: json (default) or compact markdown.",
        },
        "export_format": {
            "type": "string",
            "enum": ["json", "jsonl", "mermaid"],
            "description": "CLI graph export format (default json); only used for action=export.",
        },
    },
    "required": ["action"],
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
    if "graph" in input_ and not isinstance(input_["graph"], bool):
        return fail("invalid_options", "graph must be a boolean.")
    if "graph_space" in input_ and not isinstance(input_["graph_space"], str):
        return fail("invalid_options", "graph_space must be a string.")
    if input_.get("graph"):
        if not input_.get("graph_space"):
            return fail("invalid_options", "graph=true requires graph_space.")
    elif "graph_space" in input_:
        return fail("invalid_options", "graph_space requires graph=true.")
    if "binary_path" in input_ and (not isinstance(input_["binary_path"], str) or not input_["binary_path"]):
        return fail("invalid_options", "binary_path must be a non-empty string.")
    if "bounded_engine" in input_ and not isinstance(input_["bounded_engine"], bool):
        return fail("invalid_options", "bounded_engine must be a boolean.")
    if "max_functions" in input_:
        mf = input_["max_functions"]
        if not isinstance(mf, int) or isinstance(mf, bool) or not 1 <= mf <= 256:
            return fail("invalid_options", "max_functions must be an integer from 1 to 256.")
    if "offset" in input_:
        off = input_["offset"]
        if not isinstance(off, int) or isinstance(off, bool) or off < 0:
            return fail("invalid_options", "offset must be a non-negative integer.")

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
        if "binary_path" in input_:
            argv += ["--binary", resolve_file(input_["binary_path"], root, cwd)]
        if input_.get("graph"):
            argv += ["--graph", "on", "--graph-space", input_["graph_space"]]
        if input_.get("bounded_engine"):
            argv.append("--bounded-engine")
        if "max_functions" in input_:
            argv += ["--max-functions", str(input_["max_functions"])]
        if "offset" in input_:
            argv += ["--offset", str(input_["offset"])]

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



def gfail(code, message):
    return {
        "content": [{
            "type": "text",
            "text": json.dumps({
                "schema": "gprobe.graph.v1",
                "ok": False,
                "error": {"code": code, "message": message},
            }, ensure_ascii=False),
        }],
        "isError": True,
    }


def cap_graph_document(doc):
    """Enforce the 25-node / 50-edge / 16 KiB agent output cap."""
    if not isinstance(doc, dict):
        return doc
    n_total = len(doc["nodes"]) if isinstance(doc.get("nodes"), list) else 0
    e_total = len(doc["edges"]) if isinstance(doc.get("edges"), list) else 0
    caps = dict(doc["caps"]) if isinstance(doc.get("caps"), dict) else {}
    caps.update({
        "max_nodes": GRAPH_MAX_NODES,
        "max_edges": GRAPH_MAX_EDGES,
        "max_bytes": GRAPH_MAX_BYTES,
    })
    doc["caps"] = caps
    if isinstance(doc.get("nodes"), list) and len(doc["nodes"]) > GRAPH_MAX_NODES:
        doc["nodes"] = doc["nodes"][:GRAPH_MAX_NODES]
        doc["nodes_truncated"] = True
        doc["truncated"] = True
    if isinstance(doc.get("edges"), list) and len(doc["edges"]) > GRAPH_MAX_EDGES:
        doc["edges"] = doc["edges"][:GRAPH_MAX_EDGES]
        doc["edges_truncated"] = True
        doc["truncated"] = True
    if isinstance(doc.get("links"), list) and len(doc["links"]) > GRAPH_MAX_EDGES:
        doc["links"] = doc["links"][:GRAPH_MAX_EDGES]
        doc["links_truncated"] = True
        doc["truncated"] = True
    if isinstance(doc.get("changed_functions"), list) and len(doc["changed_functions"]) > GRAPH_MAX_NODES:
        doc["changed_functions"] = doc["changed_functions"][:GRAPH_MAX_NODES]
        doc["changed_functions_truncated"] = True
        doc["truncated"] = True
    if isinstance(doc.get("contradictions"), list) and len(doc["contradictions"]) > GRAPH_MAX_EDGES:
        doc["contradictions"] = doc["contradictions"][:GRAPH_MAX_EDGES]
        doc["contradictions_truncated"] = True
        doc["truncated"] = True
    doc["output_truncated"] = bool(doc.get("truncated", False))

    def encoded_size():
        return len(json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    if encoded_size() > GRAPH_MAX_BYTES:
        doc["output_truncated"] = True
        doc["truncated"] = True
        array_keys = ("edges", "nodes", "links", "changed_functions",
                      "contradictions", "new_edges", "stale_edges")
        while encoded_size() > GRAPH_MAX_BYTES:
            dropped = False
            for key in array_keys:
                if isinstance(doc.get(key), list) and len(doc[key]) > 0:
                    doc[key] = doc[key][:-1]
                    doc[f"{key}_truncated"] = True
                    dropped = True
                    break
            if not dropped:
                break
        if encoded_size() > GRAPH_MAX_BYTES and isinstance(doc.get("text"), str):
            text = doc["text"]
            lo, hi = 0, len(text)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                doc["text"] = text[:mid]
                if encoded_size() <= GRAPH_MAX_BYTES:
                    lo = mid
                else:
                    hi = mid - 1
            doc["text"] = text[:lo]
            if lo < len(text):
                doc["text_truncated"] = True
                doc["truncated"] = True
                doc["output_truncated"] = True
        if encoded_size() > GRAPH_MAX_BYTES:
            keep = {}
            for key in ("schema", "ok", "action", "space", "path", "status",
                        "connected", "from", "to", "format", "caps", "truncated",
                        "output_truncated"):
                if key in doc:
                    keep[key] = doc[key]
            if isinstance(doc.get("text"), str):
                keep["text"] = ""
                keep["text_truncated"] = True
            keep["truncated"] = True
            keep["output_truncated"] = True
            keep["reason"] = "output exceeded 16384-byte agent cap; use narrower filters or paging"
            doc.clear()
            doc.update(keep)
    if n_total and isinstance(doc.get("nodes"), list):
        doc.setdefault("nodes_returned", len(doc["nodes"]))
        doc.setdefault("node_total", n_total)
    if e_total and isinstance(doc.get("edges"), list):
        doc.setdefault("edges_returned", len(doc["edges"]))
        doc.setdefault("edge_total", e_total)
    return doc


def render_graph_markdown(doc):
    action = doc.get("action", "graph")
    lines = [f"# gprobe graph {action}", ""]
    if not doc.get("ok", True):
        err = doc.get("error") or {}
        lines.append(f"Error: {err.get('code', 'error')} — {err.get('message', '')}")
        return "\n".join(lines)
    status = doc.get("status")
    if status:
        lines.append(f"Status: {status}" + (f" (connected={str(doc.get('connected')).lower()})" if "connected" in doc else ""))
    if doc.get("from") or doc.get("to"):
        lines.append(f"Path: `{doc.get('from', '?')}` → `{doc.get('to', '?')}`" +
                     (f" ({doc.get('hops')} hops)" if "hops" in doc else ""))
    if doc.get("retrieval"):
        r = doc["retrieval"]
        lines.append(f"Retrieval: {r.get('engine', 'zword')} status={r.get('status', '?')} "
                     f"available={str(r.get('available')).lower()} "
                     f"engine_calls={r.get('engine_calls', 0)} "
                     f"analysis_complete={str(r.get('analysis_complete')).lower()}")
    if doc.get("truncated") or doc.get("output_truncated"):
        caps = doc.get("caps") or {}
        lines.append(f"Output capped: nodes<={caps.get('max_nodes', GRAPH_MAX_NODES)}, "
                     f"edges<={caps.get('max_edges', GRAPH_MAX_EDGES)}, "
                     f"bytes<={caps.get('max_bytes', GRAPH_MAX_BYTES)} (truncated=true)")
    lines.append("")
    edges = doc.get("edges")
    if isinstance(edges, list) and edges:
        lines.append("## Evidence edges")
        for e in edges:
            r = e.get("receipt") or {}
            subj = (e.get("subject") or {}).get("label") or (e.get("subject") or {}).get("key") or "?"
            obj = (e.get("object") or {}).get("label") or (e.get("object") or {}).get("key") or "?"
            lines.append(
                f"- `{subj}` --{e.get('relation', '?')}--> `{obj}` "
                f"[receipt: engine={r.get('engine', '?')} status={r.get('status', '?')} "
                f"confidence={r.get('confidence', '?')} evidence_class={r.get('evidence_class', '?')}]"
            )
        lines.append("")
    nodes = doc.get("nodes")
    if isinstance(nodes, list) and nodes:
        lines.append("## Nodes")
        for n in nodes:
            lines.append(f"- [{n.get('type', '?')}] `{n.get('key', '?')}` {n.get('label', '')}".rstrip())
        lines.append("")
    changed = doc.get("changed_functions")
    if isinstance(changed, list) and changed:
        lines.append("## Changed binary functions")
        for f in changed:
            lines.append(f"- `{f.get('function', '?')}` change={f.get('change', '?')} "
                         f"old={f.get('old_address', '?')} new={f.get('new_address', '?')} "
                         f"source_candidates={f.get('source_candidate_total', 0)}")
            for sc in f.get("source_candidates") or []:
                sp = sc.get("span") or {}
                lines.append(f"  - source candidate {sc.get('path', '?')}:{sp.get('start_line', '?')}-{sp.get('end_line', '?')} "
                             f"score={sc.get('score', 0)} (candidate, manual review)")
            ps = f.get("patch_impact") or {}
            for sib in ps.get("fix_siblings") or []:
                lines.append(f"  - fix sibling {sib.get('path', '?')}:{sib.get('line', '?')} "
                             f"score={sib.get('score', 0)} (candidate, manual review)")
        lines.append("")
    if doc.get("text"):
        lines.append("```")
        lines.append(doc["text"])
        lines.append("```")
    return "\n".join(lines).rstrip()


def call_gprobe_graph(binary, argv, cwd):
    try:
        p = subprocess.run([binary] + argv, capture_output=True, text=True,
                           timeout=600, cwd=cwd)
    except FileNotFoundError:
        return gfail(
            "gprobe_unavailable",
            f"Could not run gprobe at {binary}. Build it with 'goose build gprobe.goose' and set GPROBE_BIN if needed.",
        )
    except Exception as exc:
        return gfail("gprobe_invocation_failed", str(exc))
    try:
        doc = json.loads(p.stdout)
    except Exception:
        if p.returncode == 0 and p.stdout.strip():
            export_format = "text"
            if "export" in argv:
                idx = argv.index("--format")
                if idx + 1 < len(argv):
                    export_format = argv[idx + 1]
            payload = p.stdout
            if len(payload.encode("utf-8")) > GRAPH_MAX_BYTES:
                payload = payload.encode("utf-8")[:GRAPH_MAX_BYTES].decode("utf-8", "ignore")
            return {
                "schema": "gprobe.graph.v1",
                "ok": True,
                "action": "export",
                "format": export_format,
                "text": payload,
                "truncated": True,
                "output_truncated": True,
                "caps": {
                    "max_nodes": GRAPH_MAX_NODES,
                    "max_edges": GRAPH_MAX_EDGES,
                    "max_bytes": GRAPH_MAX_BYTES,
                },
            }
        return gfail("gprobe_output_invalid",
                     f"gprobe did not return JSON (exit {p.returncode}): {(p.stderr or p.stdout)[:2000]}")
    if not isinstance(doc, dict) or doc.get("schema") != "gprobe.graph.v1" or not isinstance(doc.get("ok"), bool):
        return gfail("gprobe_output_invalid", "gprobe returned an unexpected graph schema.")
    return doc


def execute_graph_tool(args, cwd):
    if not isinstance(args, dict):
        return gfail("invalid_options", "arguments must be an object.")
    allowed = set(GRAPH_INPUT_SCHEMA["properties"].keys())
    extra = sorted(set(args.keys()) - allowed)
    if extra:
        return gfail("invalid_options", f"Unknown option(s): {', '.join(extra)}.")
    action = args.get("action")
    if action not in GRAPH_ACTIONS:
        return gfail("invalid_action", f"action must be one of: {', '.join(GRAPH_ACTIONS)}.")
    for key in ("space", "root", "query_path", "snippet", "binary_path",
                "binary_old", "binary_new", "cache_dir", "node", "from", "to",
                "edge", "type", "relations"):
        if key in args and not isinstance(args[key], str):
            return gfail("invalid_options", f"{key} must be a string.")
    for key in ("record_negative", "complete", "bounded_engine"):
        if key in args and not isinstance(args[key], bool):
            return gfail("invalid_options", f"{key} must be a boolean.")
    for key, lo, hi in (("depth", 0, 5), ("max_hops", 1, 8), ("limit", 1, 1000),
                        ("since", 0, None), ("ttl", 1, 2592000),
                        ("max_functions", 1, 256), ("offset", 0, None)):
        if key in args:
            v = args[key]
            if not isinstance(v, int) or isinstance(v, bool) or v < lo or (hi is not None and v > hi):
                rng = f"{lo}..{hi}" if hi is not None else f">= {lo}"
                return gfail("invalid_options", f"{key} expects an integer ({rng}).")
    fmt = args.get("format", "json")
    if fmt not in ("json", "markdown"):
        return gfail("invalid_options", "format must be json or markdown.")
    efmt = args.get("export_format", "json")
    if efmt not in ("json", "jsonl", "mermaid"):
        return gfail("invalid_options", "export_format must be json, jsonl, or mermaid.")
    if "snippet" in args and "query_path" in args:
        return gfail("invalid_options", "Provide only one of query_path or snippet.")
    if action == "diff" and (("binary_old" in args) != ("binary_new" in args)):
        return gfail("invalid_options", "binary_old and binary_new must be used together.")
    if action == "diff" and ("binary_old" in args) and not args.get("root"):
        return gfail("invalid_options", "binary diff impact requires root.")
    if "snippet" in args and not args["snippet"].strip():
        return gfail("invalid_options", "snippet must not be empty.")

    root_arg = args.get("root") or cwd
    root = root_arg if os.path.isabs(root_arg) else os.path.abspath(os.path.join(cwd, root_arg))
    binary = os.environ.get("GPROBE_BIN") or os.path.join(os.path.expanduser("~"), ".local/bin/gprobe")
    argv = ["graph", action]
    temp_path = None
    try:
        if args.get("space"):
            argv += ["--space", args["space"]]
        if "root" in args:
            argv += ["--root", root]
        if "cache_dir" in args:
            cd = args["cache_dir"]
            argv += ["--cache-dir", cd if os.path.isabs(cd) else os.path.abspath(os.path.join(cwd, cd))]
        if "binary_path" in args:
            argv += ["--binary", resolve_file(args["binary_path"], root, cwd)]
        if "binary_old" in args:
            argv += ["--binary-old", resolve_file(args["binary_old"], root, cwd)]
        if "binary_new" in args:
            argv += ["--binary-new", resolve_file(args["binary_new"], root, cwd)]
        if "query_path" in args:
            argv += ["--query", resolve_file(args["query_path"], root, cwd)]
        if "snippet" in args:
            fd, temp_path = tempfile.mkstemp(prefix="gprobe-mcp-", suffix=".txt")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(args["snippet"])
            argv += ["--query", temp_path]
        for key, flag in (("node", "--node"), ("from", "--from"), ("to", "--to"),
                          ("edge", "--edge"), ("type", "--type"),
                          ("relations", "--relations"), ("depth", "--depth"),
                          ("max_hops", "--max-hops"), ("limit", "--limit"),
                          ("since", "--since"), ("ttl", "--ttl"),
                          ("max_functions", "--max-functions"), ("offset", "--offset")):
            if key in args:
                argv += [flag, str(args[key])]
        if args.get("record_negative"):
            argv.append("--record-negative")
        if args.get("complete"):
            argv.append("--complete")
        if args.get("bounded_engine"):
            argv.append("--bounded-engine")
        if action == "export" and "export_format" in args:
            argv += ["--format", efmt]
        doc = call_gprobe_graph(binary, argv, cwd)
        if isinstance(doc, dict) and "content" in doc:
            return doc
        if not doc.get("ok"):
            return {
                "content": [{"type": "text", "text": json.dumps(doc, ensure_ascii=False, separators=(",", ":"))}],
                "isError": True,
            }
        doc = cap_graph_document(doc)
        text = render_graph_markdown(doc) if fmt == "markdown" else json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
        if len(text.encode("utf-8")) > GRAPH_MAX_BYTES and fmt == "markdown":
            text = text.encode("utf-8")[:GRAPH_MAX_BYTES].decode("utf-8", "ignore") + "\n\n[truncated at 16384-byte agent cap]"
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
            "result": {"tools": [
                {
                    "name": TOOL_NAME,
                    "description": TOOL_DESCRIPTION,
                    "inputSchema": INPUT_SCHEMA,
                },
                {
                    "name": GRAPH_TOOL_NAME,
                    "description": GRAPH_TOOL_DESCRIPTION,
                    "inputSchema": GRAPH_INPUT_SCHEMA,
                },
            ]},
        }
    if method == "tools/call":
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(params, dict) or name not in (TOOL_NAME, GRAPH_TOOL_NAME):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {name}"},
            }
        if name == GRAPH_TOOL_NAME:
            result = execute_graph_tool(params.get("arguments") or {}, cwd)
        else:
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
