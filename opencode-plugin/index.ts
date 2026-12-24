// SPDX-License-Identifier: MIT
// OpenCode V2 server plugin exposing the compiled Goose binary `gprobe`
// as a first-class typed tool (`gprobe_search`).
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
}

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
  appendReceipt()
  return lines.join("\n")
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
    })
  },
})
