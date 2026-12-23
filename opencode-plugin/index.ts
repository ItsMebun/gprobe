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

interface GprobeMatch {
  path: string
  mode?: "structural" | "semantic"
  kind: "exact" | "renamed" | "partial" | "semantic"
  language?: string
  score: number
  // structural fields
  shape?: number
  exact?: number
  line?: number
  matched_tokens?: number
  query_tokens?: number
  // semantic fields (deterministic lexical-semantic mode)
  query_coverage?: number
  shared_terms?: string[]
  shared_count?: number
  explanation?: string
}

interface GprobeResult {
  schema: "gprobe.result.v1"
  ok: boolean
  mode?: "structural" | "semantic"
  error?: { code: string; message: string }
  query?: {
    path: string
    mode?: "structural" | "semantic"
    language?: string
    tokens: number
    fingerprints: number
    terms?: number
    min_shape?: number
    min_score?: number
  }
  matches?: GprobeMatch[]
  stats?: Record<string, unknown>
}

interface SearchInput {
  root?: string
  query_path?: string
  snippet?: string
  mode?: "structural" | "semantic"
  refresh?: boolean
  full?: boolean
  incremental?: boolean
  trust_index?: boolean
  top?: number
  min_shape?: number
  min_score?: number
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
        description: "Query-by-example structural clone search powered by the Goose binary gprobe",
      })
      editor.add({
        name: "search",
        description:
          "Search a code tree by example for structural clones or lexically-semantic matches. " +
          "Default mode=structural finds exact copies, identifier-renamed copies, and close partial " +
          "token-shape clones ranked by shape and literal-token similarity. mode=semantic uses " +
          "deterministic canonical-term cosine similarity (camelCase/snake_case word splitting plus " +
          "a small static synonym table; NOT neural embeddings) and scans every indexed file, " +
          "returning score, shared_terms and an explanation. Use this tool when you have a function, " +
          "block, or short snippet (>=4 tokens) and want near-duplicates or renamed implementations; " +
          "use native grep for exact text/regex queries. Returns typed JSON (schema gprobe.result.v1) " +
          "with mode, per-match scores/metadata, and index/verification stats. The index persists in " +
          "~/.cache/gprobe and updates incrementally by default when directory metadata changes; " +
          "incremental=true performs a metadata diff (size/mtime_ns/ctime_ns/language) even without directory changes, " +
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
                "Inline code snippet to use as the query block instead of query_path (written to a temporary file; >=4 tokens).",
            },
            mode: {
              type: "string",
              enum: ["structural", "semantic"],
              description:
                "Search mode: structural (default; token-shape fingerprints) or semantic (deterministic lexical-semantic canonical-term cosine over indexed files, not neural embeddings).",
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
                "Structural mode only: minimum fraction of query tokens that the best contiguous structural match must cover (default 0.65).",
            },
            min_score: {
              type: "number",
              minimum: 0,
              maximum: 1,
              description:
                "Semantic mode only: minimum cosine similarity score for a match (default 0.15).",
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

          if (!input.query_path && !input.snippet) {
            return fail(
              "missing_query",
              "Provide either query_path (a file containing the query block) or snippet (inline code).",
            )
          }
          if (input.query_path && input.snippet) {
            return fail("ambiguous_query", "Provide only one of query_path or snippet.")
          }
          if (input.mode !== undefined && input.mode !== "structural" && input.mode !== "semantic") {
            return fail("invalid_mode", "mode must be structural or semantic.")
          }
          if (input.incremental && input.trust_index) {
            return fail("invalid_options", "incremental and trust_index cannot be combined.")
          }

          const rootArg = input.root ?? defaultRoot
          const root = isAbsolute(rootArg) ? rootArg : resolve(defaultRoot, rootArg)

          let tempDir: string | undefined
          let queryFile: string
          try {
            if (input.snippet !== undefined) {
              if (input.snippet.trim().length === 0) {
                return fail("empty_snippet", "snippet must not be empty.")
              }
              tempDir = await mkdtemp(join(tmpdir(), "gprobe-query-"))
              queryFile = join(tempDir, "query.txt")
              await writeFile(queryFile, input.snippet, "utf8")
            } else {
              const qp = input.query_path as string
              if (isAbsolute(qp)) {
                queryFile = qp
              } else {
                const fromRoot = resolve(root, qp)
                queryFile = (await fileExists(fromRoot)) ? fromRoot : resolve(defaultRoot, qp)
              }
            }

            const args = ["query", root, "--query", queryFile]
            if (input.mode !== undefined) args.push("--mode", input.mode)
            if (input.refresh) args.push("--refresh")
            if (input.full) args.push("--full")
            if (input.incremental) args.push("--incremental")
            if (input.trust_index) args.push("--trust")
            if (typeof input.top === "number") args.push("--top", String(Math.trunc(input.top)))
            if (typeof input.min_shape === "number") args.push("--min-shape", String(input.min_shape))
            if (typeof input.min_score === "number") args.push("--min-score", String(input.min_score))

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
