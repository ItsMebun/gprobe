// SPDX-License-Identifier: MIT
// OpenCode V2 server plugin exposing the compiled Goose binary `gprobe`
// as first-class typed tools (`gprobe_search` and `gprobe_graph`).
//
// Discovery: copy this file to ~/.config/opencode/plugins/gprobe.ts
// (or a project's .opencode/plugins/gprobe.ts).  OpenCode loads the plugin
// file automatically; no config entry is required.  Tested with OpenCode v2.6.6.

import { Plugin } from "@opencode/plugin"
import { execFile } from "node:child_process"
import { mkdtemp, writeFile, rm, access } from "node:fs/promises"
import { constants as fsConstants } from "node:fs"
import { tmpdir, homedir } from "node:os"
import { join, resolve, isAbsolute } from "node:path"

interface GprobeDriftChange {
  op: "rename" | "literal" | "insert" | "delete" | "gap" | "move"
  tokens: number
  query: string
  candidate: string
  query_line: number
  candidate_line: number
}

interface GprobeDriftDiffLine {
  tag: "-" | "+"
  op: string
  line: number
  text: string
}

interface GprobeDrift {
  block: { kind: "brace" | "indent" | "keyword" | "none"; start_line: number; end_line: number }
  summary: {
    rename: number
    literal: number
    insert: number
    delete: number
    gap: number
    move: number
    unchanged: number
  }
  changes: GprobeDriftChange[]
  diff?: GprobeDriftDiffLine[]
  truncated: boolean
}

interface GprobeSpan {
  start_line: number
  end_line: number
}

interface GprobeContextLine {
  line: number
  text: string
  matched: boolean
}

interface GprobeContext {
  start_line: number
  end_line: number
  lines: GprobeContextLine[]
}

interface GprobeReceipt {
  deterministic: boolean
  ordering: string
  index: {
    format: string
    version: number
    snapshot: string
    bytes: number
    files: number
    dirs: number
  }
  prefilter: {
    strategy: string
    candidates: number
    verified: number
    skipped: number
  }
}

interface GprobeMatch {
  path: string
  mode?: "structural" | "semantic" | "pattern" | "patch"
  kind: "exact" | "renamed" | "partial" | "semantic" | "pattern" | "patch_sibling"
  language?: string
  score: number
  // structural fields
  shape?: number
  exact?: number
  token_shape?: number
  role_shape?: number
  line?: number
  matched_tokens?: number
  query_tokens?: number
  span?: GprobeSpan
  context?: GprobeContext
  // pattern fields
  pattern_tokens?: number
  captures?: Record<string, string>
  // patch fields
  raw?: number
  // semantic/pattern/patch explanation
  query_coverage?: number
  shared_terms?: string[]
  shared_count?: number
  explanation?: string
  drift?: GprobeDrift
}

interface GprobeResult {
  schema: "gprobe.result.v1"
  ok: boolean
  mode?: "structural" | "semantic" | "pattern" | "patch"
  disclaimer?: string
  error?: { code: string; message: string }
  query?: {
    path?: string
    mode?: "structural" | "semantic" | "pattern" | "patch"
    source?: string
    language?: string
    tokens?: number
    fingerprints?: number
    terms?: number
    min_shape?: number
    min_score?: number
    pattern_tokens?: number
    wildcards?: number
    variables?: number
    before_tokens?: number
    after_tokens?: number
    changed_before_tokens?: number
    changed_after_tokens?: number
    excluded_path?: string
    explain?: boolean
    diff?: boolean
    per_file?: number
    cross_language?: boolean
    context_lines?: number
  }
  receipt?: GprobeReceipt
  matches?: GprobeMatch[]
  stats?: Record<string, unknown>
  graph?: Record<string, unknown>
  binary_lens?: Record<string, unknown>
}

interface SearchInput {
  root?: string
  query_path?: string
  snippet?: string
  diff_path?: string
  before_path?: string
  after_path?: string
  mode?: "structural" | "semantic" | "pattern"
  refresh?: boolean
  full?: boolean
  incremental?: boolean
  trust_index?: boolean
  top?: number
  min_shape?: number
  min_score?: number
  explain?: boolean
  diff?: boolean
  per_file?: number
  cross_language?: boolean
  context?: number
  receipt?: boolean
  format?: "json" | "markdown"
  graph?: boolean
  graph_space?: string
  binary_path?: string
  bounded_engine?: boolean
  max_functions?: number
  offset?: number
}

type GraphAction =
  | "stats" | "entities" | "nodes" | "expand" | "path" | "connect"
  | "explain" | "contradictions" | "diff" | "export" | "forget"

interface GraphInput {
  action: GraphAction
  space?: string
  root?: string
  query_path?: string
  snippet?: string
  binary_path?: string
  binary_old?: string
  binary_new?: string
  cache_dir?: string
  node?: string
  from?: string
  to?: string
  edge?: string
  type?: string
  relations?: string
  depth?: number
  max_hops?: number
  limit?: number
  since?: number
  ttl?: number
  record_negative?: boolean
  complete?: boolean
  bounded_engine?: boolean
  max_functions?: number
  offset?: number
  format?: "json" | "markdown"
  export_format?: "json" | "jsonl" | "mermaid"
}

const GRAPH_ACTIONS: GraphAction[] = [
  "stats", "entities", "nodes", "expand", "path", "connect", "explain",
  "contradictions", "diff", "export", "forget",
]
const GRAPH_MAX_NODES = 25
const GRAPH_MAX_EDGES = 50
const GRAPH_MAX_BYTES = 16384

interface RunOutcome {
  stdout: string
  stderr: string
  code: number | null
  spawnError?: string
}

function runGprobe(binary: string, args: string[], signal: AbortSignal): Promise<RunOutcome> {
  return new Promise((resolveRun) => {
    execFile(
      binary,
      args,
      { encoding: "utf8", maxBuffer: 32 * 1024 * 1024, signal },
      (error, stdout, stderr) => {
        const err = error as (NodeJS.ErrnoException & { code?: number | string }) | null
        let code: number | null = 0
        let spawnError: string | undefined
        if (err) {
          if (typeof err.code === "number") code = err.code
          else {
            code = null
            spawnError = err.message
          }
        }
        resolveRun({ stdout: stdout ?? "", stderr: stderr ?? "", code, spawnError })
      },
    )
  })
}

async function fileExists(p: string): Promise<boolean> {
  try {
    await access(p, fsConstants.R_OK)
    return true
  } catch {
    return false
  }
}

function renderMarkdown(doc: GprobeResult): string {
  const lines: string[] = []
  const mode = doc.mode ?? doc.query?.mode ?? "structural"
  lines.push(`# gprobe ${mode} results`)
  lines.push("")
  if (doc.disclaimer) {
    lines.push(`> ${doc.disclaimer}`)
    lines.push("")
  }
  if (mode === "structural" && doc.query) {
    lines.push(
      `Query: \`${doc.query.path ?? "(snippet)"}\` (${doc.query.language ?? "unknown"}, ` +
      `${doc.query.tokens ?? 0} tokens, min_shape ${doc.query.min_shape ?? 0.65})`,
    )
    lines.push("")
  }
  const appendReceipt = () => {
    if (!doc.receipt) return
    const r = doc.receipt
    lines.push("")
    lines.push(
      `Receipt: deterministic=${r.deterministic}, ordering=${r.ordering}, ` +
      `index=${r.index.format} v${r.index.version} snapshot=${r.index.snapshot} ` +
      `(${r.index.files} files, ${r.index.dirs} dirs, ${r.index.bytes} bytes), ` +
      `prefilter=${r.prefilter.strategy} (candidates=${r.prefilter.candidates}, ` +
      `verified=${r.prefilter.verified}, skipped=${r.prefilter.skipped})`,
    )
  }
  const matches = doc.matches ?? []
  if (matches.length === 0) {
    lines.push("No matches.")
    appendReceipt()
    return lines.join("\n")
  }
  for (const m of matches) {
    const where = m.line !== undefined ? `${m.path}:${m.line}` : m.path
    const score = typeof m.score === "number" ? m.score.toFixed(4) : "?"
    lines.push(`## ${where} — ${m.kind} (score ${score})`)
    const meta: string[] = []
    if (m.language) meta.push(`language=${m.language}`)
    if (m.shape !== undefined) meta.push(`shape=${m.shape.toFixed(4)}`)
    if (m.exact !== undefined) meta.push(`exact=${m.exact.toFixed(4)}`)
    if (m.token_shape !== undefined) meta.push(`token_shape=${m.token_shape.toFixed(4)}`)
    if (m.role_shape !== undefined) meta.push(`role_shape=${m.role_shape.toFixed(4)}`)
    if (m.raw !== undefined) meta.push(`raw=${m.raw.toFixed(4)}`)
    if (m.matched_tokens !== undefined) meta.push(`matched_tokens=${m.matched_tokens}`)
    if (meta.length > 0) lines.push(`- ${meta.join(", ")}`)
    if (m.explanation) lines.push(`- ${m.explanation}`)
    if (m.span) {
      lines.push(`- span: lines ${m.span.start_line}-${m.span.end_line}`)
    }
    if (m.context && m.context.lines.length > 0) {
      lines.push("")
      lines.push("```")
      for (const cl of m.context.lines) {
        const mark = cl.matched ? ">" : " "
        lines.push(`${mark} ${String(cl.line).padStart(5, " ")} | ${cl.text}`)
      }
      lines.push("```")
    }
    if (m.drift) {
      const d = m.drift
      lines.push(
        `- block: ${d.block.kind} lines ${d.block.start_line}-${d.block.end_line}; ` +
        `rename=${d.summary.rename}, literal=${d.summary.literal}, ` +
        `insert=${d.summary.insert}, delete=${d.summary.delete}, ` +
        `gap=${d.summary.gap}, move=${d.summary.move}, unchanged=${d.summary.unchanged}`,
      )
      if (d.changes.length > 0) {
        lines.push("")
        lines.push("```diff")
        for (const c of d.changes) {
          if (c.query.length > 0) {
            lines.push(`- ${c.op} [query:${c.query_line}] ${c.query}`)
          }
          if (c.candidate.length > 0) {
            lines.push(`+ ${c.op} [candidate:${c.candidate_line}] ${c.candidate}`)
          }
        }
        lines.push("```")
      }
      lines.push("")
    }
  }
  const lens = doc.binary_lens as Record<string, any> | undefined
  if (lens) {
    lines.push("")
    lines.push(`## Binary lens (candidate; engine zword)`)
    lines.push(`- status=${lens.status ?? "?"}, available=${lens.available ?? false}, engine_calls=${lens.engine_calls ?? 0}, analysis_complete=${lens.analysis_complete ?? false}`)
    lines.push(`- uniqueness: ${lens.uniqueness ?? "candidate correspondence only"}`)
    const links = Array.isArray(lens.links) ? lens.links : []
    for (const l of links) {
      const sp = l.source?.span
      const where = l.source?.path ? `${l.source.path}:${sp?.start_line ?? "?"}-${sp?.end_line ?? "?"}` : "(no source region)"
      lines.push(`- candidate ${where} <-> ${l.function ?? "?"}@${l.address ?? "?"} score=${Number(l.score ?? 0).toFixed(4)} symbol_name_evidence=${l.symbol_name_evidence ?? false}`)
    }
  }
  appendReceipt()
  return lines.join("\n")
}

function capGraphDocument(input: Record<string, any>): Record<string, any> {
  const doc = input
  const nTotal = Array.isArray(doc.nodes) ? doc.nodes.length : 0
  const eTotal = Array.isArray(doc.edges) ? doc.edges.length : 0
  const existingCaps = (doc.caps && typeof doc.caps === "object") ? doc.caps : {}
  doc.caps = { ...existingCaps, max_nodes: GRAPH_MAX_NODES, max_edges: GRAPH_MAX_EDGES, max_bytes: GRAPH_MAX_BYTES }
  if (Array.isArray(doc.nodes) && doc.nodes.length > GRAPH_MAX_NODES) {
    doc.nodes = doc.nodes.slice(0, GRAPH_MAX_NODES)
    doc.nodes_truncated = true
    doc.truncated = true
  }
  if (Array.isArray(doc.edges) && doc.edges.length > GRAPH_MAX_EDGES) {
    doc.edges = doc.edges.slice(0, GRAPH_MAX_EDGES)
    doc.edges_truncated = true
    doc.truncated = true
  }
  for (const [key, limit] of [["links", GRAPH_MAX_EDGES], ["contradictions", GRAPH_MAX_EDGES], ["changed_functions", GRAPH_MAX_NODES]] as const) {
    if (Array.isArray(doc[key]) && doc[key].length > limit) {
      doc[key] = doc[key].slice(0, limit)
      doc[`${key}_truncated`] = true
      doc.truncated = true
    }
  }
  doc.output_truncated = Boolean(doc.truncated)
  const size = () => Buffer.byteLength(JSON.stringify(doc), "utf8")
  if (size() > GRAPH_MAX_BYTES) {
    doc.output_truncated = true
    doc.truncated = true
    const keys = ["edges", "nodes", "links", "changed_functions", "contradictions", "new_edges", "stale_edges"]
    let dropped = true
    while (size() > GRAPH_MAX_BYTES && dropped) {
      dropped = false
      for (const key of keys) {
        if (Array.isArray(doc[key]) && doc[key].length > 0) {
          doc[key] = doc[key].slice(0, -1)
          doc[`${key}_truncated`] = true
          dropped = true
          break
        }
      }
    }
    if (size() > GRAPH_MAX_BYTES && typeof doc.text === "string") {
      const text = doc.text
      let lo = 0
      let hi = text.length
      while (lo < hi) {
        const mid = Math.ceil((lo + hi) / 2)
        doc.text = text.slice(0, mid)
        if (size() <= GRAPH_MAX_BYTES) lo = mid
        else hi = mid - 1
      }
      doc.text = text.slice(0, lo)
      if (lo < text.length) {
        doc.text_truncated = true
        doc.truncated = true
        doc.output_truncated = true
      }
    }
    if (size() > GRAPH_MAX_BYTES) {
      const keep: Record<string, any> = {}
      for (const key of ["schema", "ok", "action", "space", "path", "status", "connected", "from", "to", "format", "caps", "truncated", "output_truncated"]) {
        if (key in doc) keep[key] = doc[key]
      }
      if (typeof doc.text === "string") {
        keep.text = ""
        keep.text_truncated = true
      }
      keep.truncated = true
      keep.output_truncated = true
      keep.reason = "output exceeded 16384-byte agent cap; use narrower filters or paging"
      return keep
    }
  }
  if (nTotal && Array.isArray(doc.nodes)) {
    if (doc.nodes_returned === undefined) doc.nodes_returned = doc.nodes.length
    if (doc.node_total === undefined) doc.node_total = nTotal
  }
  if (eTotal && Array.isArray(doc.edges)) {
    if (doc.edges_returned === undefined) doc.edges_returned = doc.edges.length
    if (doc.edge_total === undefined) doc.edge_total = eTotal
  }
  return doc
}

function renderGraphMarkdown(doc: Record<string, any>): string {
  const lines: string[] = []
  lines.push(`# gprobe graph ${doc.action ?? "graph"}`)
  lines.push("")
  if (doc.ok === false) {
    const err = doc.error ?? {}
    lines.push(`Error: ${err.code ?? "error"} — ${err.message ?? ""}`)
    return lines.join("\n")
  }
  if (doc.status) {
    lines.push(`Status: ${doc.status}${"connected" in doc ? ` (connected=${Boolean(doc.connected)})` : ""}`)
  }
  if (doc.from || doc.to) {
    lines.push(`Path: \`${doc.from ?? "?"}\` → \`${doc.to ?? "?"}\`${"hops" in doc ? ` (${doc.hops} hops)` : ""}`)
  }
  if (doc.retrieval) {
    const r = doc.retrieval
    lines.push(`Retrieval: ${r.engine ?? "zword"} status=${r.status ?? "?"} available=${Boolean(r.available)} engine_calls=${r.engine_calls ?? 0} analysis_complete=${Boolean(r.analysis_complete)}`)
  }
  if (doc.truncated || doc.output_truncated) {
    const c = doc.caps ?? {}
    lines.push(`Output capped: nodes<=${c.max_nodes ?? GRAPH_MAX_NODES}, edges<=${c.max_edges ?? GRAPH_MAX_EDGES}, bytes<=${c.max_bytes ?? GRAPH_MAX_BYTES} (truncated=true)`)
  }
  lines.push("")
  if (Array.isArray(doc.edges) && doc.edges.length > 0) {
    lines.push("## Evidence edges")
    for (const e of doc.edges) {
      const r = e.receipt ?? {}
      const subj = e.subject?.label ?? e.subject?.key ?? "?"
      const obj = e.object?.label ?? e.object?.key ?? "?"
      lines.push(`- \`${subj}\` --${e.relation ?? "?"}--> \`${obj}\` [receipt: engine=${r.engine ?? "?"} status=${r.status ?? "?"} confidence=${r.confidence ?? "?"} evidence_class=${r.evidence_class ?? "?"}]`)
    }
    lines.push("")
  }
  if (Array.isArray(doc.nodes) && doc.nodes.length > 0) {
    lines.push("## Nodes")
    for (const n of doc.nodes) {
      lines.push(`- [${n.type ?? "?"}] \`${n.key ?? "?"}\` ${n.label ?? ""}`.trimEnd())
    }
    lines.push("")
  }
  if (Array.isArray(doc.changed_functions) && doc.changed_functions.length > 0) {
    lines.push("## Changed binary functions")
    for (const f of doc.changed_functions) {
      lines.push(`- \`${f.function ?? "?"}\` change=${f.change ?? "?"} old=${f.old_address ?? "?"} new=${f.new_address ?? "?"} source_candidates=${f.source_candidate_total ?? 0}`)
      for (const sc of f.source_candidates ?? []) {
        lines.push(`  - source candidate ${sc.path ?? "?"}:${sc.span?.start_line ?? "?"}-${sc.span?.end_line ?? "?"} score=${sc.score ?? 0} (candidate, manual review)`)
      }
      for (const sib of f.patch_impact?.fix_siblings ?? []) {
        lines.push(`  - fix sibling ${sib.path ?? "?"}:${sib.line ?? "?"} score=${sib.score ?? 0} (candidate, manual review)`)
      }
    }
    lines.push("")
  }
  if (doc.text) {
    lines.push("```")
    lines.push(String(doc.text))
    lines.push("```")
  }
  return lines.join("\n").trimEnd()
}

export default Plugin.define({
  id: "gprobe",
  async setup(ctx) {
    const defaultRoot = ctx.location?.directory ?? process.cwd()
    const binary =
      (ctx.options?.binary as string | undefined) ??
      process.env.GPROBE_BIN ??
      join(homedir(), ".local/bin/gprobe")

    await ctx.tool.transform((editor) => {
      editor.namespace({
        name: "gprobe",
        description: "Structural retrieval engine powered by the Goose binary gprobe: clone search, relational shape patterns, deterministic lexical-semantic search, and fix-sibling patch search",
      })
      editor.add({
        name: "search",
        description:
          "Search a code tree by example, by structural pattern, or by lexical semantics. " +
          "Default mode=structural finds exact copies, identifier-renamed copies, and close partial " +
          "token-shape clones ranked by shape and literal-token similarity. mode=semantic uses " +
          "deterministic canonical-term cosine similarity (camelCase/snake_case word splitting plus " +
          "a small static synonym table; NOT neural embeddings) and scans indexed files live with an " +
          "advisory per-file bloom prefilter that only skips unchanged files proven not to share a " +
          "query term, returning score, shared_terms and an explanation. mode=pattern retrieves code matching " +
          "a language-agnostic token-shape pattern without an example clone or AST grammar: " +
          "keywords match their own keyword code, punctuation matches bytes, numbers/strings match " +
          "NUM/STR shape, literal identifiers match raw bytes, $name binds one identifier token (repeated names must match the same raw " +
          "bytes), $_ matches one arbitrary token, and ... matches a scope-aware gap of zero or more " +
          "tokens that cannot close a delimiter open at the gap start. Example recursive-function " +
          "pattern: function $fn ( ... ) { ... $fn ( ... ) ... }. Pattern results use a live scan " +
          "with the same advisory bloom prefilter and return line, matched_tokens, compactness score, " +
          "captures and an explanation. Patch-sibling search (diff_path or before_path+after_path) " +
          "infers the pre-fix token shape and fix delta from a unified diff or before/after files, " +
          "live-scans indexed files for unfixed structural siblings, excludes the diff target and " +
          "post-fix matches, and returns kind=patch_sibling with shape/raw scores and a review-only " +
          "disclaimer; it is not a security oracle or auto-patcher. " +
          "Structural queries can set explain=true for token drift classifications " +
          "(rename, literal, insert, delete, gap, move), grammar-free block context " +
          "(brace, Python indentation, Ruby/Shell keyword blocks), and diff=true for token diff lines; " +
          "format=\"markdown\" renders an OpenCode Markdown report, and per_file=1..100 returns " +
          "multiple non-overlapping occurrences per file. Structural mode can also set " +
          "cross_language=true for opt-in lexical keyword/literal/assignment/CALL role normalization " +
          "(e.g. def/function/fn/func share FUNC_DECL) with token_shape and role_shape reported " +
          "together and an explicit cross-language structural similarity, not semantic equivalence " +
          "caveat; it verifies all indexed files live and is heuristic, not an AST or semantic translator. " +
          "Use structural/semantic when you have an example snippet (>=4 tokens); use pattern when " +
          "you know the desired token shape or relational structure; use native grep for exact " +
          "text/regex queries. Agent output options: structural mode can set context=0..20 to add " +
          "each match's span and compact surrounding source lines (truncated to ~240 bytes per line), " +
          "and receipt=true adds a deterministic search receipt with index metadata snapshot, " +
          "prefilter strategy/candidates/verified/skipped counts, and ordering description. " +
          "Returns typed JSON (schema gprobe.result.v1) with mode, per-match " +
          "scores/metadata, and index/verification stats. The index persists in ~/.cache/gprobe and " +
          "updates incrementally by default when directory metadata changes; incremental=true " +
          "performs a metadata diff (size/mtime_ns/ctime_ns/language) even without directory changes, " +
          "full=true/refresh=true forces a full rebuild, and trust_index=true skips validation for " +
          "the fastest snapshot query.",
        input: {
          type: "object",
          properties: {
            root: {
              type: "string",
              description:
                "Directory to search. Defaults to the current project directory. Relative paths resolve from the project directory.",
            },
            query_path: {
              type: "string",
              description:
                "Path to a file containing the query code block. Relative paths resolve from root, then from the project directory.",
            },
            snippet: {
              type: "string",
              description:
                "Inline code snippet or pattern to use as the query instead of query_path (written to a temporary file; >=4 tokens for structural/semantic, >=1 non-wildcard token for pattern).",
            },
            diff_path: {
              type: "string",
              description:
                "Patch mode: path to a unified diff file. Relative paths resolve from root, then from the project directory. Provide this OR both before_path and after_path, not query_path/snippet/mode.",
            },
            before_path: {
              type: "string",
              description:
                "Patch mode: path to the pre-fix code snippet/file. Use with after_path.",
            },
            after_path: {
              type: "string",
              description:
                "Patch mode: path to the post-fix code snippet/file. Use with before_path.",
            },
            mode: {
              type: "string",
              enum: ["structural", "semantic", "pattern"],
              description:
                "Search mode: structural (default; token-shape clone fingerprints), semantic (deterministic lexical-semantic canonical-term cosine over indexed files, not neural embeddings), or pattern (relational token-shape pattern with $name captures, $_ any-token and ... scope-aware gaps).",
            },
            refresh: {
              type: "boolean",
              description:
                "Force a full re-index before searching (alias of full). Needed for guaranteed refresh after in-place edits or cache format changes.",
            },
            full: {
              type: "boolean",
              description:
                "Force a full index rebuild instead of reusing unchanged files (same effect as refresh).",
            },
            incremental: {
              type: "boolean",
              description:
                "Force an incremental metadata diff (file size/mtime_ns/ctime_ns/language) even when directory metadata matches, reusing unchanged files' fingerprints. Detects in-place edits (including same-size + same-mtime writes via ctime); conflicts with trust_index.",
            },
            trust_index: {
              type: "boolean",
              description:
                "Skip directory-mtime validation and query the cached index snapshot immediately (fastest, possibly stale; conflicts with incremental).",
            },
            top: {
              type: "integer",
              minimum: 1,
              maximum: 100,
              description: "Maximum number of ranked matches to return (default 20).",
            },
            min_shape: {
              type: "number",
              minimum: 0,
              maximum: 1,
              description:
                "Structural mode only: minimum fraction of query tokens that the best contiguous structural match must cover (default 0.65). Ignored in pattern and semantic modes.",
            },
            min_score: {
              type: "number",
              minimum: 0,
              maximum: 1,
              description:
                "Semantic mode only: minimum cosine similarity score for a match (default 0.15). Ignored in structural and pattern modes.",
            },
            explain: {
              type: "boolean",
              description:
                "Structural mode only: include per-match explanation, block context (brace/indent/keyword), and token drift classifications (rename, literal, insert, delete, gap, move).",
            },
            diff: {
              type: "boolean",
              description:
                "Structural mode only: include unified-style token diff lines in drift.diff (implies explain).",
            },
            per_file: {
              type: "integer",
              minimum: 1,
              maximum: 100,
              description:
                "Structural mode only: maximum non-overlapping matches to return per file (default 1).",
            },
            cross_language: {
              type: "boolean",
              description:
                "Structural mode only: opt-in lexical role normalization (FUNC_DECL/TYPE_DECL/LOOP/BRANCH/RETURN/TRY/THROW/ASSIGN/CALL and LITERAL_BOOL/NULL) so def/function/fn/func and similar keywords can align across languages. Reports both token_shape and role_shape with an explicit not-semantic-equivalence caveat; verifies all indexed files live (no role postings in GPIDX003).",
            },
            context: {
              type: "integer",
              minimum: 0,
              maximum: 20,
              description:
                "Structural mode only: include each match's token span and context lines within +/- N lines (0 returns just the span lines; lines truncate to ~240 bytes).",
            },
            receipt: {
              type: "boolean",
              description:
                "Add a top-level deterministic receipt (index format/version/snapshot/bytes/files/dirs and prefilter strategy/candidates/verified/skipped plus ordering description). Valid for query and patch modes; not with ANSI output.",
            },
            format: {
              type: "string",
              enum: ["json", "markdown"],
              description:
                "Output rendering: json (default; schema gprobe.result.v1) or markdown (readable report with drift diff).",
            },
            graph: {
              type: "boolean",
              description:
                "Opt in to persisting evidence edges into the headless graph (requires graph_space; default off).",
            },
            graph_space: {
              type: "string",
              description:
                "Named graph space (1..32 chars from letters, digits, dot, underscore, hyphen); requires graph=true.",
            },
            binary_path: {
              type: "string",
              description:
                "Optional binary path for the zword lens; adds a candidate binary_lens section (requires a compatible external zword).",
            },
            bounded_engine: {
              type: "boolean",
              description:
                "Bound zword function sweeps to max_functions and report next_offset for resumable paging.",
            },
            max_functions: {
              type: "integer",
              minimum: 1,
              maximum: 256,
              description: "Maximum binary functions per bounded zword sweep (implies bounded_engine).",
            },
            offset: {
              type: "integer",
              minimum: 0,
              description: "Resume offset for a bounded zword function sweep.",
            },
          },
          additionalProperties: false,
        },
        options: { namespace: "gprobe", codemode: true },
        execute: async (rawInput, context) => {
          const input = (rawInput ?? {}) as SearchInput
          const fail = (code: string, message: string) => ({
            content: JSON.stringify({
              schema: "gprobe.result.v1",
              ok: false,
              error: { code, message },
            }),
          })

          const wantsPatch = input.diff_path !== undefined ||
            input.before_path !== undefined || input.after_path !== undefined
          if (wantsPatch) {
            if (input.query_path !== undefined || input.snippet !== undefined) {
              return fail("invalid_options",
                "Patch inputs cannot be combined with query_path or snippet.")
            }
            if (input.mode !== undefined) {
              return fail("invalid_options", "mode is not used with patch inputs.")
            }
            const hasDiff = input.diff_path !== undefined
            const hasBefore = input.before_path !== undefined
            const hasAfter = input.after_path !== undefined
            if (hasDiff && (hasBefore || hasAfter)) {
              return fail("invalid_options",
                "Provide either diff_path or before_path+after_path, not both.")
            }
            if (!hasDiff && !(hasBefore && hasAfter)) {
              return fail("missing_patch_input",
                "Patch mode requires diff_path or both before_path and after_path.")
            }
            if (input.cross_language || input.explain || input.diff ||
                input.per_file !== undefined) {
              return fail("invalid_options",
                "explain, diff, per_file, and cross_language are not valid with patch inputs.")
            }
            if (input.context !== undefined) {
              return fail("invalid_options", "context is not valid with patch inputs.")
            }
          } else {
            if (!input.query_path && !input.snippet) {
              return fail(
                "missing_query",
                "Provide either query_path (a file containing the query block) or snippet (inline code).",
              )
            }
            if (input.query_path && input.snippet) {
              return fail("ambiguous_query", "Provide only one of query_path or snippet.")
            }
            if (input.mode !== undefined && input.mode !== "structural" &&
                input.mode !== "semantic" && input.mode !== "pattern") {
              return fail("invalid_mode", "mode must be structural, semantic, or pattern.")
            }
            if ((input.explain || input.diff || input.per_file !== undefined ||
                 input.cross_language) &&
                input.mode !== undefined && input.mode !== "structural") {
              return fail("invalid_options",
                "explain, diff, and per_file are only valid in structural mode. cross_language is structural-only too.")
            }
            if (input.context !== undefined && input.mode !== undefined &&
                input.mode !== "structural") {
              return fail("invalid_options", "context is only valid in structural mode.")
            }
          }
          if (input.format !== undefined && input.format !== "json" && input.format !== "markdown") {
            return fail("invalid_options", "format must be json or markdown.")
          }
          if (input.per_file !== undefined &&
              (!Number.isInteger(input.per_file) || input.per_file < 1 || input.per_file > 100)) {
            return fail("invalid_options", "per_file must be an integer from 1 to 100.")
          }
          if (input.context !== undefined &&
              (!Number.isInteger(input.context) || input.context < 0 || input.context > 20)) {
            return fail("invalid_options", "context must be an integer from 0 to 20.")
          }
          if (input.receipt !== undefined && typeof input.receipt !== "boolean") {
            return fail("invalid_options", "receipt must be a boolean.")
          }
          if (input.incremental && input.trust_index) {
            return fail("invalid_options", "incremental and trust_index cannot be combined.")
          }
          if (input.graph !== undefined && typeof input.graph !== "boolean") {
            return fail("invalid_options", "graph must be a boolean.")
          }
          if (input.graph_space !== undefined && typeof input.graph_space !== "string") {
            return fail("invalid_options", "graph_space must be a string.")
          }
          if (input.graph && !input.graph_space) {
            return fail("invalid_options", "graph=true requires graph_space.")
          }
          if (!input.graph && input.graph_space !== undefined) {
            return fail("invalid_options", "graph_space requires graph=true.")
          }
          if (input.binary_path !== undefined &&
              (typeof input.binary_path !== "string" || input.binary_path.length === 0)) {
            return fail("invalid_options", "binary_path must be a non-empty string.")
          }
          if (input.bounded_engine !== undefined && typeof input.bounded_engine !== "boolean") {
            return fail("invalid_options", "bounded_engine must be a boolean.")
          }
          if (input.max_functions !== undefined &&
              (!Number.isInteger(input.max_functions) || input.max_functions < 1 || input.max_functions > 256)) {
            return fail("invalid_options", "max_functions must be an integer from 1 to 256.")
          }
          if (input.offset !== undefined &&
              (!Number.isInteger(input.offset) || input.offset < 0)) {
            return fail("invalid_options", "offset must be a non-negative integer.")
          }

          const rootArg = input.root ?? defaultRoot
          const root = isAbsolute(rootArg) ? rootArg : resolve(defaultRoot, rootArg)

          const resolveFile = async (p: string): Promise<string> => {
            if (isAbsolute(p)) return p
            const fromRoot = resolve(root, p)
            return (await fileExists(fromRoot)) ? fromRoot : resolve(defaultRoot, p)
          }

          let tempDir: string | undefined
          try {
            let args: string[]
            if (wantsPatch) {
              args = ["patch", root]
              if (input.diff_path !== undefined) {
                args.push("--diff", await resolveFile(input.diff_path))
              } else {
                args.push("--before", await resolveFile(input.before_path as string))
                args.push("--after", await resolveFile(input.after_path as string))
              }
            } else {
              let queryFile: string
              if (input.snippet !== undefined) {
                if (input.snippet.trim().length === 0) {
                  return fail("empty_snippet", "snippet must not be empty.")
                }
                tempDir = await mkdtemp(join(tmpdir(), "gprobe-query-"))
                queryFile = join(tempDir, "query.txt")
                await writeFile(queryFile, input.snippet, "utf8")
              } else {
                queryFile = await resolveFile(input.query_path as string)
              }
              args = ["query", root, "--query", queryFile]
              if (input.mode !== undefined) args.push("--mode", input.mode)
              if (input.explain || input.diff) args.push("--explain")
            }
            if (input.refresh) args.push("--refresh")
            if (input.full) args.push("--full")
            if (input.incremental) args.push("--incremental")
            if (input.trust_index) args.push("--trust")
            if (typeof input.top === "number") args.push("--top", String(Math.trunc(input.top)))
            if (typeof input.min_shape === "number") args.push("--min-shape", String(input.min_shape))
            if (typeof input.min_score === "number") args.push("--min-score", String(input.min_score))
            if (!wantsPatch && input.per_file !== undefined) {
              args.push("--per-file", String(Math.trunc(input.per_file)))
            }
            if (!wantsPatch && input.cross_language) {
              args.push("--cross-language")
            }
            if (!wantsPatch && input.context !== undefined) {
              args.push("--context", String(Math.trunc(input.context)))
            }
            if (input.receipt) args.push("--receipt")
            if (input.binary_path !== undefined) {
              args.push("--binary", await resolveFile(input.binary_path))
            }
            if (input.graph) {
              args.push("--graph", "on", "--graph-space", input.graph_space as string)
            }
            if (input.bounded_engine) args.push("--bounded-engine")
            if (input.max_functions !== undefined) {
              args.push("--max-functions", String(Math.trunc(input.max_functions)))
            }
            if (input.offset !== undefined) {
              args.push("--offset", String(Math.trunc(input.offset)))
            }
            // Bare --diff is the structural drift-diff switch; place it last so
            // the CLI cannot mistake a following valued option for a diff path.
            if (!wantsPatch && input.diff) args.push("--diff")

            const outcome = await runGprobe(binary, args, context.signal)
            if (outcome.spawnError) {
              return fail(
                "gprobe_unavailable",
                `Could not run gprobe at ${binary}: ${outcome.spawnError}. Build it with 'goose build gprobe.goose' and set GPROBE_BIN if needed.`,
              )
            }

            let doc: GprobeResult
            try {
              doc = JSON.parse(outcome.stdout) as GprobeResult
            } catch {
              return fail(
                "gprobe_output_invalid",
                `gprobe did not return JSON (exit ${outcome.code}): ${(outcome.stderr || outcome.stdout).slice(0, 2000)}`,
              )
            }
            if (!doc || doc.schema !== "gprobe.result.v1" || typeof doc.ok !== "boolean") {
              return fail("gprobe_output_invalid", "gprobe returned an unexpected result schema.")
            }
            if (doc.ok && !Array.isArray(doc.matches)) {
              return fail("gprobe_output_invalid", "gprobe result is missing the matches array.")
            }
            if (input.format === "markdown" && doc.ok) {
              return { content: renderMarkdown(doc) }
            }
            return { content: JSON.stringify(doc) }
          } catch (err) {
            const message = err instanceof Error ? err.message : String(err)
            return fail("gprobe_invocation_failed", message)
          } finally {
            if (tempDir) {
              await rm(tempDir, { recursive: true, force: true }).catch(() => {})
            }
          }
        },
      })
      editor.add({
        name: "graph",
        description:
          "Query, connect and inspect the optional headless HGC evidence graph (schema gprobe.graph.v1). " +
          "Actions: stats, entities/nodes, expand, path, connect, explain, contradictions, diff, export, forget. " +
          "connect is local-first and reuses stored evidence with zero zword calls; on a cache miss it can " +
          "retrieve via the optional real zword binary lens when binary_path is supplied. diff with " +
          "binary_old+binary_new+root maps changed binary functions to candidate source regions and fix-sibling " +
          "patch impact. Every edge carries a receipt; no_evidence requires complete analysis and expires by TTL. " +
          "Agent outputs are capped at 25 nodes, 50 edges and 16 KiB with explicit caps/truncated markers; " +
          "source<->binary links are candidates, never proof of equivalence.",
        input: {
          type: "object",
          properties: {
            action: {
              type: "string",
              enum: GRAPH_ACTIONS,
              description: "Graph action to run.",
            },
            space: { type: "string", description: "Named graph space (default: default)." },
            root: {
              type: "string",
              description: "Source root for connect/diff binary workflows; defaults to the working directory.",
            },
            query_path: {
              type: "string",
              description: "Source query file for connect source-query retrieval; relative to root or cwd.",
            },
            snippet: {
              type: "string",
              description: "Inline source snippet query for connect retrieval (written to a temporary file).",
            },
            binary_path: {
              type: "string",
              description: "Binary path for connect retrieval or bounded binary sweep.",
            },
            binary_old: {
              type: "string",
              description: "Old binary path for diff binary impact workflow.",
            },
            binary_new: {
              type: "string",
              description: "New binary path for diff binary impact workflow.",
            },
            cache_dir: {
              type: "string",
              description: "Graph cache root directory (defaults to GPROBE_CACHE_DIR or user cache).",
            },
            node: { type: "string", description: "Node key or label for entities/expand." },
            from: { type: "string", description: "Source node key or label for connect/path." },
            to: { type: "string", description: "Target node key or label for connect/path." },
            edge: { type: "string", description: "Edge id for explain." },
            type: { type: "string", description: "Node type filter for nodes." },
            relations: { type: "string", description: "Comma-separated relation filter." },
            depth: { type: "integer", minimum: 0, maximum: 5, description: "Expansion/connect depth (0..5)." },
            max_hops: { type: "integer", minimum: 1, maximum: 8, description: "Maximum path/connect hops (1..8)." },
            limit: {
              type: "integer",
              minimum: 1,
              maximum: 1000,
              description: "CLI result limit (1..1000); agent output caps still apply.",
            },
            since: { type: "integer", minimum: 0, description: "Only diff edges observed at/after this Unix timestamp." },
            ttl: { type: "integer", minimum: 1, maximum: 2592000, description: "TTL seconds for recorded no_evidence." },
            record_negative: {
              type: "boolean",
              description: "Explicitly record TTL no_evidence after complete analysis.",
            },
            complete: {
              type: "boolean",
              description: "Assert analysis completeness for --record-negative.",
            },
            bounded_engine: { type: "boolean", description: "Bound zword function sweeps; report next_offset." },
            max_functions: {
              type: "integer",
              minimum: 1,
              maximum: 256,
              description: "Maximum binary functions per sweep (implies bounded_engine).",
            },
            offset: { type: "integer", minimum: 0, description: "Resume offset for bounded sweeps or diff paging." },
            format: {
              type: "string",
              enum: ["json", "markdown"],
              description: "Agent output rendering: json (default) or compact markdown.",
            },
            export_format: {
              type: "string",
              enum: ["json", "jsonl", "mermaid"],
              description: "CLI graph export format (default json); only used for action=export.",
            },
          },
          required: ["action"],
          additionalProperties: false,
        },
        options: { namespace: "gprobe", codemode: true },
        execute: async (rawInput, context) => {
          const input = (rawInput ?? {}) as GraphInput
          const gfail = (code: string, message: string) => ({
            content: JSON.stringify({
              schema: "gprobe.graph.v1",
              ok: false,
              error: { code, message },
            }),
          })
          const action = input.action
          if (!GRAPH_ACTIONS.includes(action)) {
            return gfail("invalid_action", `action must be one of: ${GRAPH_ACTIONS.join(", ")}.`)
          }
          for (const key of ["space", "root", "query_path", "snippet", "binary_path",
            "binary_old", "binary_new", "cache_dir", "node", "from", "to", "edge",
            "type", "relations"] as const) {
            if (input[key] !== undefined && typeof input[key] !== "string") {
              return gfail("invalid_options", `${key} must be a string.`)
            }
          }
          for (const key of ["record_negative", "complete", "bounded_engine"] as const) {
            if (input[key] !== undefined && typeof input[key] !== "boolean") {
              return gfail("invalid_options", `${key} must be a boolean.`)
            }
          }
          const intRanges: [keyof GraphInput, number, number | null][] = [
            ["depth", 0, 5], ["max_hops", 1, 8], ["limit", 1, 1000],
            ["since", 0, null], ["ttl", 1, 2592000], ["max_functions", 1, 256],
            ["offset", 0, null],
          ]
          for (const [key, lo, hi] of intRanges) {
            const v = input[key]
            if (v !== undefined) {
              if (typeof v !== "number" || !Number.isInteger(v) || v < lo || (hi !== null && v > hi)) {
                const rng = hi !== null ? `${lo}..${hi}` : `>= ${lo}`
                return gfail("invalid_options", `${String(key)} expects an integer (${rng}).`)
              }
            }
          }
          if (input.format !== undefined && input.format !== "json" && input.format !== "markdown") {
            return gfail("invalid_options", "format must be json or markdown.")
          }
          if (input.export_format !== undefined &&
              input.export_format !== "json" && input.export_format !== "jsonl" && input.export_format !== "mermaid") {
            return gfail("invalid_options", "export_format must be json, jsonl, or mermaid.")
          }
          if (input.snippet !== undefined && input.query_path !== undefined) {
            return gfail("invalid_options", "Provide only one of query_path or snippet.")
          }
          if (action === "diff" && ((input.binary_old !== undefined) !== (input.binary_new !== undefined))) {
            return gfail("invalid_options", "binary_old and binary_new must be used together.")
          }
          if (action === "diff" && input.binary_old !== undefined && !input.root) {
            return gfail("invalid_options", "binary diff impact requires root.")
          }
          if (input.snippet !== undefined && input.snippet.trim().length === 0) {
            return gfail("invalid_options", "snippet must not be empty.")
          }

          const rootArg = input.root ?? defaultRoot
          const root = isAbsolute(rootArg) ? rootArg : resolve(defaultRoot, rootArg)
          const resolveFile = async (p: string): Promise<string> => {
            if (isAbsolute(p)) return p
            const fromRoot = resolve(root, p)
            return (await fileExists(fromRoot)) ? fromRoot : resolve(defaultRoot, p)
          }
          let tempDir: string | undefined
          try {
            const args: string[] = ["graph", action]
            if (input.space) args.push("--space", input.space)
            if (input.root !== undefined) args.push("--root", root)
            if (input.cache_dir !== undefined) {
              const cd = input.cache_dir
              args.push("--cache-dir", isAbsolute(cd) ? cd : resolve(defaultRoot, cd))
            }
            if (input.binary_path !== undefined) {
              args.push("--binary", await resolveFile(input.binary_path))
            }
            if (input.binary_old !== undefined) {
              args.push("--binary-old", await resolveFile(input.binary_old))
            }
            if (input.binary_new !== undefined) {
              args.push("--binary-new", await resolveFile(input.binary_new))
            }
            if (input.query_path !== undefined) {
              args.push("--query", await resolveFile(input.query_path))
            }
            if (input.snippet !== undefined) {
              tempDir = await mkdtemp(join(tmpdir(), "gprobe-graph-"))
              const qfile = join(tempDir, "query.txt")
              await writeFile(qfile, input.snippet, "utf8")
              args.push("--query", qfile)
            }
            const valued: [keyof GraphInput, string][] = [
              ["node", "--node"], ["from", "--from"], ["to", "--to"],
              ["edge", "--edge"], ["type", "--type"], ["relations", "--relations"],
              ["depth", "--depth"], ["max_hops", "--max-hops"], ["limit", "--limit"],
              ["since", "--since"], ["ttl", "--ttl"], ["max_functions", "--max-functions"],
              ["offset", "--offset"],
            ]
            for (const [key, flag] of valued) {
              const v = input[key]
              if (v !== undefined) args.push(flag, String(v))
            }
            if (input.record_negative) args.push("--record-negative")
            if (input.complete) args.push("--complete")
            if (input.bounded_engine) args.push("--bounded-engine")
            if (action === "export" && input.export_format !== undefined) {
              args.push("--format", input.export_format)
            }
            const outcome = await runGprobe(binary, args, context.signal)
            if (outcome.spawnError) {
              return gfail(
                "gprobe_unavailable",
                `Could not run gprobe at ${binary}: ${outcome.spawnError}. Build it with 'goose build gprobe.goose' and set GPROBE_BIN if needed.`,
              )
            }
            let doc: Record<string, any> | undefined
            try {
              doc = JSON.parse(outcome.stdout) as Record<string, any>
            } catch {
              if (outcome.code === 0 && outcome.stdout.trim().length > 0) {
                let payload = outcome.stdout
                if (Buffer.byteLength(payload, "utf8") > GRAPH_MAX_BYTES) {
                  payload = Buffer.from(payload, "utf8").subarray(0, GRAPH_MAX_BYTES).toString("utf8")
                }
                const exportDoc = {
                  schema: "gprobe.graph.v1",
                  ok: true,
                  action: "export",
                  format: input.export_format ?? "json",
                  text: payload,
                  truncated: true,
                  output_truncated: true,
                  caps: { max_nodes: GRAPH_MAX_NODES, max_edges: GRAPH_MAX_EDGES, max_bytes: GRAPH_MAX_BYTES },
                }
                return {
                  content: input.format === "markdown"
                    ? renderGraphMarkdown(exportDoc)
                    : JSON.stringify(exportDoc),
                }
              }
              return gfail(
                "gprobe_output_invalid",
                `gprobe did not return JSON (exit ${outcome.code}): ${(outcome.stderr || outcome.stdout).slice(0, 2000)}`,
              )
            }
            if (!doc || doc.schema !== "gprobe.graph.v1" || typeof doc.ok !== "boolean") {
              return gfail("gprobe_output_invalid", "gprobe returned an unexpected graph schema.")
            }
            if (!doc.ok) return { content: JSON.stringify(doc) }
            const capped = capGraphDocument(doc)
            if (input.format === "markdown") {
              let md = renderGraphMarkdown(capped)
              if (Buffer.byteLength(md, "utf8") > GRAPH_MAX_BYTES) {
                md = Buffer.from(md, "utf8").subarray(0, GRAPH_MAX_BYTES).toString("utf8") +
                  "\n\n[truncated at 16384-byte agent cap]"
              }
              return { content: md }
            }
            return { content: JSON.stringify(capped) }
          } catch (err) {
            const message = err instanceof Error ? err.message : String(err)
            return gfail("gprobe_invocation_failed", message)
          } finally {
            if (tempDir) {
              await rm(tempDir, { recursive: true, force: true }).catch(() => {})
            }
          }
        },
      })
    })
  },
})
