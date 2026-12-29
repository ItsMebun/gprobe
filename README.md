# gprobe

**Query-by-example structural clone search, relational shape patterns, a deterministic lexical-semantic mode, fix-sibling patch search, explainable drift diff, cross-language role shapes, agent context/receipts, an opt-in headless proof-carrying evidence graph, and an optional external zword binary lens, built in Goose and embedded as typed OpenCode and MCP tools.**

`gprobe` takes a code block and finds files with the same **token structure** — exact copies, renamed copies, and close partial clones — ranked by shape and literal similarity. It also has `--mode pattern`, a language-agnostic relational token-shape pattern mode with metavariable captures and scope-aware gaps (for questions like “find recursive functions that call themselves”), `--mode semantic`, a deterministic lexical-term cosine similarity search over canonical identifier/keyword terms (**not** neural embeddings), and `gprobe patch`, which infers the pre-fix shape and fix delta from a unified diff or before/after files to find unfixed structural siblings for review. Structural queries can opt into explainable token drift over grammar-free block context (`--explain`, bare `--diff`), multiple non-overlapping matches per file (`--per-file N`), human-readable ANSI output (`--format ansi` / `--ansi`), and `--cross-language` role normalization (reporting both `token_shape` and `role_shape` with an explicit *not semantic equivalence* caveat). It has a persistent versioned fingerprint index with incremental per-file metadata reuse and an opt-in append-only delta sidecar, a language-aware heuristic lexer covering 20 language profiles, optional match context windows (`--context 0..20`) and deterministic query/patch receipts (`--receipt`), and exposes results through the first-class OpenCode tool `gprobe_search` and a thin stdio MCP wrapper (`mcp/gprobe_mcp.py`). Pattern, semantic, and patch modes keep a live-scan correctness contract, with a v1.4 advisory per-file bloom sidecar that lets unchanged files proven non-matching be skipped without losing live-edit detection.

Example output from a small temporary demo tree with relative paths (current build, `elapsed_ms` varies per run; see [CLI usage](#cli-usage) for the full schema):

```sh
$ gprobe query tree --query query.ts --cache index.gpb --top 3
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"query.ts","mode":"structural","language":"typescript","tokens":60,"fingerprints":10,"min_shape":0.65},"matches":[{"path":"src/exact.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":2,"matched_tokens":60,"query_tokens":60},{"path":"src/renamed.ts","mode":"structural","kind":"renamed","language":"typescript","score":0.935,"shape":1.0,"exact":0.7833,"line":1,"matched_tokens":60,"query_tokens":60},{"path":"src/partial.ts","mode":"structural","kind":"partial","language":"typescript","score":0.8133,"shape":0.7333,"exact":1.0,"line":1,"matched_tokens":44,"query_tokens":60}],"stats":{"root":"tree","mode":"structural","index":"loaded","index_bytes":1367,"files":5,"dirs":2,"reused_files":5,"updated_files":0,"added_files":0,"removed_files":0,"renamed_files":0,"candidates":4,"verified":4,"total_matches":3,"returned":3,"elapsed_ms":11.482154}}
```

---

## Table of contents

- [Name and disambiguation](#name-and-disambiguation)
- [Why gprobe](#why-gprobe)
- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Build from source](#build-from-source)
- [Install](#install)
- [CLI usage](#cli-usage)
- [Headless evidence graph](#headless-evidence-graph-gprobegraphv1)
- [Optional zword binary lens](#optional-zword-binary-lens-gprobezwordv1)
- [Cross-domain HGC retrieval](#cross-domain-hgc-retrieval-phase-3)
- [Pattern mode](#relational-shape-pattern-mode)
- [Explainable drift and multi-match](#explainable-drift-blocks-and-multi-match-v16)
- [Cross-language role shapes](#cross-language-role-shapes-v17)
- [Agent context and receipts](#agent-context-and-receipts-v18)
- [Patch mode](#fix-sibling-patch-mode-gprobe-patch)
- [Semantic mode](#semantic-mode)
- [Incremental index updates](#incremental-index-updates)
- [Delta index sidecar](#delta-index-sidecar-v18)
- [OpenCode integration](#opencode-integration)
- [AI-agent setup prompts](#set-up-with-an-ai-agent-copy-paste-prompts)
- [MCP stdio wrapper](#mcp-stdio-wrapper)
- [Tests](#tests)
- [Benchmarks](#benchmarks)
- [Index format](#index-format)
- [Limitations](#limitations)
- [Prior art and scope](#prior-art-and-scope)
- [Project structure](#project-structure)
- [Uninstall / rollback](#uninstall--rollback)
- [License and third-party notices](#license-and-third-party-notices)

---

## Name and disambiguation

**`gprobe` = Goose probe.**

- **`g`** stands for **Goose**, the programming language this tool is written in and compiled with.
- **`probe`** means it probes a codebase using an example code block to find structurally similar code.

This repository is **`ItsMebun/gprobe`** — the Goose-based query-by-example structural clone search tool with the OpenCode V2 plugin `gprobe_search`.

It is **not** any of these unrelated projects that happen to use the same or a similar name:

| Name | What it is | Relation to this project |
| --- | --- | --- |
| [`ncbi/gprobe`](https://github.com/ncbi/gprobe) | Client app for the gRPC health-checking protocol | Unrelated; different tool and codebase |
| [`refcell/gprobe`](https://github.com/refcell/gprobe) / crates.io `gprobe` | A verbose CLI to probe go-ethereum data structures | Unrelated; different tool and codebase |
| `grep`, `ripgrep`, `fd`, `grep-like tools` | Literal/regex text search and file listing | Different approach; `gprobe` does structural token-shape clone search plus deterministic lexical-term similarity |

If you are looking for gRPC health checking or go-ethereum data probing, this is not that project. If you are looking for **“find code shaped like this example, including renamed copies, from Goose/OpenCode”**, this is the right repository.

---

## Why gprobe

Normal text search (`grep`, `ripgrep`) finds **literal strings**. If a function is copied and renamed, literal search misses the copy unless you already know the new name.

`gprobe` searches by **shape** in its default `structural` mode. It keeps keywords and punctuation, replaces ordinary identifiers with `ID`, numbers with `NUM`, and strings with `STR`, then indexes winnowed fingerprints of those normalized token sequences. In `semantic` mode it instead splits identifiers into words, folds a small static synonym list into canonical terms, and ranks files by deterministic TF/cosine similarity over identifiers and keywords.

| Tool | What it does | What it does not do |
| --- | --- | --- |
| `ripgrep`, GNU `grep` | Literal/regex text search | Cannot find renamed copies from the original function alone |
| Zoekt | Indexed substring/regex/symbol search | No token-shape clone ranking |
| ast-grep, Comby | AST/delimiter template matching | Requires a language grammar or supported template syntax and does not return ranked near-clone results; gprobe's pattern mode is a token-shape pattern over its heuristic lexer, not an AST matcher |
| Siamese | Research code-clone search over normalized Java + Elasticsearch | Not a language-agnostic, self-contained Goose binary or typed OpenCode tool |
| **gprobe** | Language-aware heuristic clone search with persistent incremental index, language-agnostic relational token-shape patterns, and deterministic lexical-semantic mode | Not a parser/compiler/AST matcher and not a neural embedding or program-semantics analyzer |

See [Prior art and scope](#prior-art-and-scope) for an honest discussion of what is novel here.

---

## Features

- **Query by example** — pass a file or inline code snippet; structural/semantic queries need at least **4 tokens** (short snippets are supported).
- **Relational shape patterns** — `--mode pattern` matches a token-shape pattern across indexed files without an AST grammar: literal identifiers match raw bytes, keywords match their own keyword code, numbers/strings match `NUM`/`STR`, `$name` binds one identifier token with repeated-use equality, `$_` matches any one token, and `...` is a scope-aware gap. Returns `captures`, compactness `score`, and one match per file. Pattern queries need at least **1 non-wildcard token**.
- **Three structural match classes** — `exact`, `renamed`, and `partial`; pattern mode returns `kind: "pattern"`; semantic mode returns `kind: "semantic"`; patch mode returns `kind: "patch_sibling"`.
- **Fix-sibling patch search (`gprobe patch`)** — accepts a unified diff (`--diff <file>`) or before/after files (`--before <file> --after <file>`), parses/tokenizes the pre-fix and post-fix spans directly without invoking git, requires 4–1000 tokens on each side, and live-scans indexed files for unfixed structural siblings. It excludes the diff target path and already-fixed copies (post-fix raw tokens for same-shape changes, post-fix changed shape near the match for structural changes), uses the advisory bloom prefilter when the changed pre-fix span contains stable keyword/punctuation anchors, ranks matches by `0.70 * shape_coverage + 0.30 * raw_agreement`, and includes a review-only disclaimer. It is a review assistant, not a dataflow/taint analyzer, security oracle, or auto-patcher; see [Fix-sibling patch mode](#fix-sibling-patch-mode-gprobe-patch).
- **Explainable drift, block context, and multi-match (v1.6)** — structural queries can add `--explain` to include a deterministic token-drift classification (`rename`, `literal`, `insert`, `delete`, `gap`, `move`), grammar-free enclosing block context (`brace`, `indent`, `keyword`, or `none`), and a human-readable `explanation`; bare `--diff` adds unified-style token diff lines. `--per-file N` (1–100) returns multiple non-overlapping occurrences per file, and `--format ansi`/`--ansi` renders a colored terminal report. All of these are gated so the default structural JSON schema is unchanged. See [Explainable drift and multi-match](#explainable-drift-blocks-and-multi-match-v16).
- **Cross-language role shapes (v1.7)** — structural queries can add `--cross-language` to normalize a small audited vocabulary of declaration/control-flow/keyword and literal tokens to structural roles (`FUNC_DECL`, `TYPE_DECL`, `LOOP`, `BRANCH`, `RETURN`, `TRY`, `THROW`, `ASSIGN`, `CALL`, `LITERAL_BOOL`, `LITERAL_NULL`), so `function`/`fn`/`func` and `true`/`True` can align across languages while raw tokens are retained for exact matching. Both `token_shape` and `role_shape` are reported and every match carries an explicit `cross-language structural similarity, not semantic equivalence` explanation. It is a lexical heuristic, scans every indexed file live, and keeps `GPIDX003` unchanged. See [Cross-language role shapes](#cross-language-role-shapes-v17).
- **Language-aware heuristic lexer (20 profiles)** — extension and interpreter-basename shebang detection select comment/string rules for Python, C, C++, Java, TypeScript, JavaScript, Rust, Go, shell, YAML, TOML, Ruby, PHP, C#, Kotlin, Swift, SQL, Lua, Dart, Scala, and an unknown-language fallback. It handles Python string prefixes/triple quotes, Rust raw strings, Java text blocks, JavaScript/TypeScript regex literals, SQL doubled-quote escapes, Lua long strings/comments, and shell heredocs. It is still a tokenizer, not a grammar-aware parser.
- **Persistent fingerprint index (v3)** — `GPIDX003`, storing per-file metadata (size, mtime and ctime in ns, language, token count, fingerprint range) and per-file fingerprints so unchanged files can be reused without re-tokenization. Same-size + same-mtime in-place edits are detected through ctime changes.
- **Advisory bloom prefilter for live scans (v1.4)** — pattern and semantic queries may use a best-effort sidecar at `cache + ".bloom"` (`GPBLM005`) holding per-file raw-token and canonical-term 4096-bit blooms, metadata, and a checksum. A file is skipped only when its sidecar metadata matches the index, the bloom proves the query cannot match, and a live `lstat` confirms the same size/mtime/ctime; bloom candidates, metadata changes, and missing/corrupt/old sidecars fall back to reading and tokenizing the live file. `stats.scanned` now counts files actually re-read/tokenized after this preflight (an intentional v1.4 change from counting all indexed files).
- **Incremental updates** — `gprobe index` defaults to a metadata diff; queries detect directory changes and update incrementally, while `--incremental` forces a per-file metadata diff even without directory mtime changes. A no-op incremental run with unchanged files/directories and a valid bloom sidecar returns `mode: "unchanged"` without rewriting the index or bloom. `--full`/`--refresh` force full rebuilds.
- **Opt-in delta index sidecar (v1.8)** — `gprobe index ... --delta` leaves the base `GPIDX003` file byte-identical and writes a bounded sidecar at `cache + ".delta"` (`GPDLT001`: base cache hash, directory overlay, up to 256 sequential upsert/delete ops, 1 MiB cap, FNV-1a 64-bit footer). Queries auto-detect and apply a valid matching sidecar; corrupt, mismatched-base, or over-limit deltas are ignored. Directory-layout changes, overflow, or sidecar write failure fall back to a canonical index rewrite and remove the stale sidecar. This is a CLI-only option (the plugin/MCP do not expose it).
- **Agent context and receipts (v1.8)** — structural queries can add `--context 0..20` to include the matched span line range and surrounding source lines (`span`, `context` with line numbers, text truncated to ~240 bytes, and a `matched` flag), and queries/patches can add `--receipt` for a deterministic audit block (`deterministic`, ordering, index format/version/snapshot/bytes/files/dirs, prefilter strategy/candidates/verified/skipped). Both are additive and gated; receipts combine base and delta hashes when a delta is active and are rejected with ANSI output.
- **Optional zword binary-lens bridge (v1.10)** — `gprobe zword status` and `gprobe zword call` discover an external `zword` (`ZWORD_BIN`/`PATH`), verify the `0.2.x >= 0.2.6` version and required read-only CLI capabilities, use an isolated store under the gprobe cache, and invoke an allowlisted command through a bounded argv-only process adapter (no shell, timeout with process-group kill, stdout/stderr caps). When a fresh store has no prepared sweep, the lens falls back to the optional read-only `preview-function-inventory` command and marks those transient rows incomplete rather than treating missing rows as absence. The bridge returns raw engine status/response with explicit non-negative-evidence flags, checks nested `analysis_status`/`decompilation.status`/`sweep.status` before claiming complete analysis, and never turns `preparing`/`partial`/`unsupported`/`failed`/`busy` into graph negatives. Validated live against official prebuilt zword `0.2.7` (commit `9b04013f2ab5`, aarch64) on fresh and prepared-sweep stores; the deterministic test double mirrors that 0.2.7 CLI/JSON contract. gprobe remains fully functional without zword.
- **Cross-domain HGC retrieval and candidate binary lens** — `gprobe query --binary` and `gprobe patch --binary` add a typed `binary_lens` (`gprobe.binary_lens.v1`) connecting source matches to bounded, resumable zword function sweeps (`--bounded-engine`, `--max-functions 1..256`, `--offset`). `gprobe link --root --binary (--query | --function)` performs explicit source↔binary or binary-function→source candidate retrieval with one receipt per edge; `gprobe graph connect --binary` retrieves on a local cache miss, and `gprobe graph diff --binary-old --binary-new --root` maps changed binary functions to candidate source regions and fix-sibling patch impact. Source↔binary links are always `candidate`/`inferred`, never proven equivalence; uncertain zword states never produce `no_evidence`.
- **Thin MCP stdio wrapper** — `mcp/gprobe_mcp.py` exposes typed `gprobe_search` and `gprobe_graph` tools over newline-delimited JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`) using the same input schemas as the OpenCode plugin, invoking the compiled binary as a subprocess (`GPROBE_BIN` or `~/.local/bin/gprobe`) with no network access. Graph agent output is capped at 25 nodes, 50 edges and 16 KiB with explicit `caps`/`truncated` markers.
- **Rare-fingerprint filtering** — only fingerprints appearing in at most 128 indexed files are kept as index keys/postings.
- **Exact verification** — KMP full normalized containment, else longest-common-substring DP over normalized tokens; raw-token agreement contributes to score and classification.
- **Adaptive partial threshold** — `14` tokens for normal queries (`qlen >= 14`); `ceil(0.65 * qlen)` for short queries (`qlen < 14`), at least 3 at the 4-token floor.
- **Ranked output** — structural `score = 0.70 * shape + 0.30 * exact`; pattern `score = pattern_tokens / matched_tokens` (compactness); semantic cosine score with `query_coverage` and shared canonical terms.
- **Structured JSON** with stable schema tags (`gprobe.result.v1`, `gprobe.index.v1`) and structured error codes. Additive `mode: "patch"` results include a `disclaimer`, changed-span metadata, and `shape`/`raw` scores.
- **Cache validation** — directory manifest (mtime + ctime) + validated per-file metadata and acyclic posting chains; `--trust` skips directory validation for the fastest snapshot query but still rejects structurally corrupt caches.
- **No external search process** — the hot path never invokes `rg`, `fd`, `grep`, or `find`. Only a small POSIX adapter for directory traversal/stat is written in C.
- **OpenCode V2 plugin** — registers typed `gprobe_search` (mode, incremental, full/refresh, snippet, score, explain/diff/per-file/format, cross-language role shapes, context/receipt, patch inputs, and Phase 3 binary-lens/graph options) and `gprobe_graph` (headless graph actions with 25-node/50-edge/16 KiB caps and Markdown rendering) in the `gprobe` namespace.

---

## How it works

### Pipeline

```text
INDEXING / INCREMENTAL UPDATE (once per tree, or metadata diff)
  walk directories (skip hidden, symlinks, non-regular, invalid UTF-8,
                     unreadable, binary, >1 MiB, >12,000 tokens, <4 tokens)
       │
       ▼
  detect language from extension (fallback: first-line shebang)
       │
       ▼
  tokenize + normalize to shapes
  (language-aware //, /* */, # comments; language-aware strings)
       │
       ▼
  5-token k-gram hashes + winnowing (window 10; only for >=14 tokens)
       │
       ▼
  incremental metadata diff (size, mtime_ns, ctime_ns, language) reuses
  unchanged files' stored tokens/fingerprints; re-tokenize changed/new files;
  rename heuristic pairs vanished/new paths with equal size/mtime/lang
       │
       ▼
  count document frequency per fingerprint (per-file deduplicated)
       │
       ▼
  keep fingerprints with df <= 128 as hash-table keys + postings
       │
       ▼
  write GPIDX003 binary index atomically
  (root + dir manifest + file metadata + all per-file fingerprints
   + hash table + postings)

QUERY
  tokenize + normalize the query (structural/semantic min 4 tokens;
  pattern min 1 non-wildcard token, max 4000 tokens)
       │
       ├── mode=pattern ──► compile tokens into literal/segment pieces,
       │                    `$name` bindings, `$_`, and `...` gaps
       │                    (max 64 variables, 32 effective gaps)
       │                    live-scan indexed files with the advisory bloom
       │                    preflight, tokenize candidates, DFS-match segments
       │                    with exact binding equality
       │                    and scope-aware gaps (a gap cannot close a
       │                    delimiter opened before the gap); report one
       │                    match per file with captures and compactness
       │
       ├── mode=semantic ──► extract canonical terms from identifiers
       │                     (weight 1.0) & keywords (0.15); fold static
       │                     synonyms; live-scan with advisory bloom preflight,
       │                     compute TF cosine, report matches >= min_score
       │
       ├── gprobe patch ──► parse unified diff or before/after pair, trim
       │                    common raw tokens to the changed span, tokenize
       │                    before/after, live-scan indexed files with bloom
       │                    preflight (when stable anchors exist in the changed
       │                    span), exclude diff target and already-fixed matches,
       │                    rank pre-fix siblings with a review-only disclaimer
       │
       └── mode=structural
             │
             ▼
  load compatible GPIDX003 cache or rebuild/update
  (dir mtime+ctime validation; --incremental metadata diff; --trust skips
   dir validation; --full/--refresh forces full rebuild)
             │
             ▼
  look up query fingerprints in hash table
  (if zero query fingerprints match the index — short <14-token query
   or all query fingerprints absent/too common — fall back to scanning
   all indexed files)
             │
             ▼
  verify each candidate:
    ├─ KMP full normalized containment, else
    ├─ DP longest common contiguous normalized run
    ├─ require run >= partial_floor(qlen):
    │    14 for qlen >= 14; ceil(0.65 * qlen) for qlen < 14
    ├─ shape = run / query_tokens, check --min-shape
    └─ exact = byte-identical raw tokens / run
             │
             ▼
  score = 0.70 * shape + 0.30 * exact
  kind  = exact | renamed | partial
             │
             ▼
  sort by score desc, exactness desc, file id asc; emit top N JSON
```

### Language detection and lexing

Language is detected from the file extension (case-insensitive); only when the extension is unknown is the first-line shebang (up to 256 bytes) consulted:

| Language (`language` field) | Extensions | Comment style | String notes |
| --- | --- | --- | --- |
| `python` | `.py`, `.pyw`, `.pyi` | `#` line comments | Triple-quoted `'''...'''` / `"""..."""` is one `STR` token; one- or two-letter string prefixes (`f`, `r`, `b`, `u`, and combinations such as `rb`/`br`/`fr`/`rf`) are consumed with the quoted string |
| `c` | `.c`, `.h` | `//`, `/* */` | `"` / `'` with backslash escapes; `#include`/`#define` are tokenized, not comments |
| `cpp` | `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx` | `//`, `/* */` | same as C |
| `java` | `.java` | `//`, `/* */` | same as C; `""" ... """` text blocks are scanned as one `STR` token |
| `typescript` | `.ts`, `.tsx`, `.mts`, `.cts` | `//`, `/* */` | template literals are scanned as one `STR` token; regex literals are recognized after expression-allowing tokens |
| `javascript` | `.js`, `.jsx`, `.mjs`, `.cjs` | `//`, `/* */` | same as TypeScript |
| `rust` | `.rs` | `//`, `/* */` | raw strings `r"..."`, `r#"..."#`, `br#"..."#` scan to the matching hash-terminated quote; other quotes use backslash escapes |
| `go` | `.go` | `//`, `/* */` | backtick raw strings consume to the next backtick with **no** backslash escapes |
| `shell` | `.sh`, `.bash`, `.zsh`, `.ksh`, `.fish` | `#` line comments | single-quoted strings have **no** backslash escapes; `<<EOF` / `<<-EOF` heredocs (including quoted delimiters) consume through the closing delimiter line as one `STR` token |
| `yaml` | `.yaml`, `.yml` | `#` line comments | generic quotes |
| `toml` | `.toml` | `#` line comments | generic quotes |
| `ruby` | `.rb`, `.rake`, `.gemspec` | `#` line comments | generic quotes |
| `php` | `.php`, `.phtml` | `//`, `#`, `/* */` | generic quoted strings (backslash escapes) |
| `csharp` | `.cs`, `.csx` | `//`, `/* */` | generic quotes (no verbatim/interpolated-string grammar) |
| `kotlin` | `.kt`, `.kts` | `//`, `/* */` | generic quotes (triple-quoted raw strings are not special-cased) |
| `swift` | `.swift` | `//`, `/* */` | generic quotes (no multiline/raw-string grammar) |
| `sql` | `.sql` | `--` line comments, `/* */` | `'`/`"` quoted tokens escape a quote by doubling it (`'O''Brien'`) |
| `lua` | `.lua` | `--` line comments, `--[[ ... ]]` block comments | `[[ ... ]]` long strings are one `STR` token; other quotes use backslash escapes |
| `dart` | `.dart` | `//`, `/* */` | generic quotes |
| `scala` | `.scala`, `.sc` | `//`, `/* */` | generic quotes |
| `unknown` | anything else | both `#` and `//`/`/* */` | all three quote characters with backslash escapes |

Shell `#` comment rule: a `#` starts a comment only at the start of input or when preceded by whitespace or a shell operator (`;`, `|`, `&`, `(`, `)`, `<`, `>`). Thus `${#items[@]}` and `foo#bar` are tokenized, not treated as comments. Python/YAML/TOML/Ruby/unknown shell `#` handling is unchanged.

Shebang rule: if the extension is unknown, the first line starting `#!` (up to 256 bytes) is split into whitespace-separated tokens. The interpreter token's basename is checked: `python*`/`pypy*` → Python; exact shell names `sh`, `bash`, `zsh`, `dash`, `ksh`, `ash`, `fish` → shell; `ruby*` → Ruby; `php*` → PHP; `lua*` → Lua; exact `node`/`nodejs`/`deno`/`bun` → JavaScript. If the interpreter is `env`, options (including `-S` with its following token) are skipped and the next non-option token is used. This is token/basename matching, not substring matching, so names such as `swashbuckler` or `pwsh` remain `unknown`. In the plugin, an inline `snippet` is written to a temporary `query.txt`, so it is detected as `unknown` unless it begins with a recognized shebang.

This is a **heuristic lexer**, not a parser: no AST or grammar. Regex literal recognition is a previous-token heuristic (division vs. regex can be misclassified), Rust raw strings require the `r`/`br` prefix form without leading whitespace handling beyond normal token boundaries, Lua long-bracket levels (`[=[ ... ]=]`) and PHP/C#/Kotlin/Swift raw or interpolated string forms are not parsed, and shell heredocs only recognize the simple `<<`/`<<-` delimiter form (here-strings `<<<` are not heredocs). Template interpolation is never split.

### Token-shape normalization

Whitespace (space, tab, newline, CR, vertical tab, form feed) and comments according to the detected language are skipped. Every remaining token gets a numeric shape code:

| Source token | Shape code |
| --- | --- |
| keyword (`function`, `let`, `for`, `if`, `return`, `def`, `fn`, ...) | distinct keyword code in `100..183` |
| ordinary identifier (`[A-Za-z_$][A-Za-z0-9_$]*`) | `ID` (`1`) |
| number (starts digit; consumes identifier chars and `.`) | `NUM` (`2`) |
| string (`"..."`, `'...'`, `` `...` `` with language rules above) | `STR` (`3`) |
| punctuation/operator byte | `512 + byte` |

Example — these two functions normalize to the same shape:

```ts
function computeBackoffWindow(attempts, baseDelay, maxDelay) {
  let wait = baseDelay;
  for (let i = 0; i < attempts; i++) {
    wait = Math.min(wait * 2, maxDelay);
    if (wait >= maxDelay) { break; }
  }
  return wait;
}
```

```ts
function calculateRetryWindow(retries, initialDelay, cap) {
  let pause = initialDelay;
  for (let i = 0; i < retries; i++) {
    pause = Math.min(pause * 2, cap);
    if (pause >= cap) { break; }
  }
  return pause;
}
```

```text
function ID ( ID , ID , ID ) {
  let ID = ID ;
  for ( let ID = NUM ; ID < ID ; ID ++ ) {
    ID = ID . ID ( ID * NUM , ID ) ;
    if ( ID >= ID ) { break ; }
  }
  return ID ;
}
```

The second file matches as **`renamed`** because the shape is identical while some raw tokens differ. Comments and whitespace outside strings are ignored, so reformatted/comment-only variants still match as `exact` when raw tokens are byte-identical.

### Winnowed fingerprints

- For a normalized sequence of at least **14 tokens**, every contiguous 5-token k-gram is hashed (FNV-1a over the five u32 shape codes, then splitmix64).
- A sliding window of 10 k-grams computes the minimum hash; that minimum is emitted whenever it differs from the previously emitted value.
- Any contiguous normalized run of at least `k + w - 1 = 14` tokens contributes at least one fingerprint. Queries with fewer than 14 tokens produce **zero** fingerprints and trigger the full-scan candidate fallback.
- During indexing, per-file fingerprints are deduplicated for document-frequency counting; only fingerprints appearing in at most 128 indexed files (`df <= 128`) become hash-table keys and postings. All per-file winnowed fingerprint lists are still stored in the index to support incremental reuse.

### Verification and scoring

For each structural candidate file, `gprobe` re-reads and tokenizes the file (raw tokens are not stored in the index; only fingerprints and metadata are):

1. **Full containment** is checked with KMP on normalized token sequences.
2. Otherwise, a row-wise DP computes the longest common contiguous normalized-token run (`O(query_tokens × file_tokens)` time, `O(file_tokens)` memory).
3. `partial` matches require `run >= partial_floor(qlen)`:
   - `14` when `qlen >= 14` (`MIN_PARTIAL_TOKENS`)
   - `ceil(0.65 * qlen)` when `qlen < 14`, e.g. `ceil(2.6) = 3` at the 4-token floor and `ceil(0.65 * 12) = 8`
   - and `shape >= --min-shape` (default `0.65`).
4. The aligned query and candidate runs are compared byte-for-byte to compute `exact = identical_raw_tokens / run`.
5. `score = 0.70 * shape + 0.30 * exact`, where `shape = run / query_tokens`.
6. Classification:
   - full containment and all raw tokens equal → `exact`
   - full containment but some raw token differs → `renamed`
   - no full containment → `partial`

By default each file yields at most one result (the best occurrence). `--per-file N` (1–100, structural mode) requests up to N non-overlapping occurrences per file; matches are collected across all files, sorted by the same ranking, and then capped by `--top`. Ties sort by `score` desc, `exact` desc, then internal file id asc. `line` is the 1-based line of the first candidate raw token in the matched run. JSON scores (`score`, `shape`, `exact`, `query_coverage`) are rounded to 4 decimals.

### Query result selection for short/common queries

Structural queries need at least **4 tokens** and at most **4000 tokens**. If no query fingerprint is found in the hash table (including every `<14`-token query, which has zero fingerprints, and queries whose fingerprints are all absent or too common with `df > 128`), and the index has at least one file, `gprobe` falls back to verifying **every indexed file** as a candidate. This makes short snippets and common boilerplate work, but also means short queries can produce many weak/shape-only matches and cost a full index scan.

If at least one query fingerprint matches the index, only files in those postings are candidates. A clone sharing only query fingerprints that are all above `df = 128` can therefore be missed when other query fingerprints do match; this is the rare-fingerprint recall bound.

### Relational shape pattern mode

`--mode pattern` (or plugin `mode: "pattern"`) answers structural questions that query-by-example cannot express when you do not already have a complete example: recursion, matching call pairs, repeated identifiers, required control-flow tokens, or shapes that occur with varying interiors. It is a **token-shape pattern** over the same heuristic lexer, not an AST/grammar matcher.

Pattern syntax over the query file's tokens:

| Pattern token | Matches | Capture |
| --- | --- | --- |
| `...` (three consecutive `.` tokens) | zero or more tokens between segments; **scope-aware** (see below) | none |
| `$name` (one identifier token starting with `$`) | one ordinary identifier (`ID`); repeated uses of the same name must match the same raw bytes | yes, under key `name` (without `$`) |
| `$_` | any one token (including punctuation, keyword, number, string) | none |
| keyword / number / string literal | keyword: the same keyword code; number: any `NUM`; string: any `STR` | none |
| punctuation/operator literal | the same punctuation byte | none |
| ordinary identifier literal | the same raw identifier bytes | none |

Semantics and limits:

- Leading/trailing `...` are redundant (matches may begin/end anywhere); consecutive `...` collapse into one gap. At least **1 non-wildcard token** is required (`pattern_empty` otherwise). Limits: at most 4000 query tokens, **64 metavariables**, and **32 effective wildcard gaps** (`pattern_too_complex`).
- Implicit gaps are not allowed: every gap must be written as `...`. A gap between segments is **scope-aware** — it may not place the next segment after consuming a token that drops delimiter depth (`()`, `[]`, `{}`) below the depth at the start of that gap, and (v1.6) it may not cross out of the grammar-free enclosing block that contains the gap start (brace, Python indentation, or Ruby/Shell keyword block). This keeps a gap inside the scope where it began, so a body pattern like `{ ... $fn ( ... ) ... }` does not cross the enclosing `}` into a later function, and Python/Ruby/Shell block patterns do not leak into a following block. The closing delimiter/terminator can still be matched by the next segment.
- Matching is deterministic leftmost/non-greedy: the earliest start for the first segment, then the earliest compatible start for each following segment, with metavariable backtracking/unbinding on failure. Failed states are memoized by `(segment index, search start, equality class of each bound metavariable)`, so repeated wildcard gaps over repeated tokens do not backtrack combinatorially. Each file reports at most one match. `line` is the 1-based line of the first matched token; `matched_tokens` is the span including gap tokens; `pattern_tokens` is the number of non-wildcard pattern tokens; the compactness score is `pattern_tokens / matched_tokens`.
- Pattern mode **live-scans indexed files** (comments/strings follow the file's language lexer) and does not use fingerprint postings. With the v1.4 advisory bloom sidecar, a file can be skipped before reading only when its sidecar metadata matches the index, the raw-token bloom proves at least one literal pattern anchor cannot be present, and a live `lstat` still matches the indexed size/mtime/ctime; all bloom candidates, metadata changes, and missing/corrupt sidecars are read and tokenized live. `stats.scanned` reports only files actually re-read/tokenized after that preflight. `--min-shape` and `--min-score` are ignored in pattern mode.
- Because keywords are matched by their distinct keyword code, a pattern using `function` matches `function` declarations, not Python `def`; cross-language use works when the token shapes align (for example `for $x in $xs` matches Python and shell loops).

Real example — find functions whose body calls themselves (the helper `caller` and non-recursive `square` are excluded because the gap cannot cross the function's closing `}`):

```sh
$ gprobe query tree --query rec.pat --cache index.gpb --mode pattern --top 3
{"schema":"gprobe.result.v1","ok":true,"mode":"pattern","query":{"path":"rec.pat","mode":"pattern","language":"unknown","tokens":21,"pattern_tokens":9,"wildcards":4,"variables":1},"matches":[{"path":"src/rec.js","mode":"pattern","kind":"pattern","language":"javascript","score":0.3103,"line":1,"matched_tokens":29,"pattern_tokens":9,"captures":{"fn":"fact"},"explanation":"structural token-shape pattern match; captures: fn=fact"}],"stats":{"root":"tree","mode":"pattern","index":"rebuilt","index_bytes":782,"files":2,"dirs":2,"reused_files":0,"updated_files":0,"added_files":2,"removed_files":0,"renamed_files":0,"scanned":2,"total_matches":1,"returned":1,"elapsed_ms":19.777846}}
```

Pattern JSON is additive on `gprobe.result.v1`: top-level `mode: "pattern"`; `query` has `pattern_tokens`, `wildcards`, `variables`; each match has `mode`/`kind: "pattern"`, `language`, `score`, `line`, `matched_tokens`, `pattern_tokens`, `captures`, and `explanation`; `stats` adds `scanned`. The `GPIDX003` index format is unchanged; the advisory bloom sidecar is separate (see [Advisory bloom sidecar](#advisory-bloom-sidecar-v14)).

---

### Explainable drift, blocks, and multi-match (v1.6)

Structural query mode can explain *how* a candidate differs from the query instead of returning only score/kind/line. All of these options are gated and structural-only, so the default structural JSON schema is unchanged.

- **`--explain`** — adds a human-readable `explanation` and a `drift` object to each match. Drift aligns the query and candidate tokens inside their enclosing block context using a deterministic global token alignment over normalized shape codes with raw-byte equality. Token changes are classified as:
  - `rename` — same shape, both identifier tokens, different raw bytes;
  - `literal` — same shape, different raw bytes for a non-identifier token (number/string/keyword/punctuation);
  - `insert` — candidate-only tokens;
  - `delete` — query-only tokens bracketed by aligned tokens (omitted code);
  - `gap` — query-only tokens at the edge of a partial match that are not bracketed by aligned tokens (unmatched query context);
  - `move` — paired equal-length candidate-only and query-only runs (at least 2 tokens) whose token-shape multisets are reordered copies of each other.
- **Blocks** — drift context is the smallest grammar-free block enclosing both the matched query span and the candidate span: `brace` (C-like/JS/TS/Go/Rust/unknown fallback), `indent` (Python `:` + indentation stack), `keyword` (Ruby `def`/`class`/`module`/`begin`/`case`/block-header `if`/`unless`/`while`/`until`/`for`/`do` … `end`; shell `if`/`fi`, `for|while|until`/`done`, `case`/`esac`), or `none` when no enclosing block is found. These spans are token-based heuristics, not an AST.
- **`--diff`** (bare flag in query mode) — implies `--explain` and adds unified-style token diff lines in `drift.diff` (`tag: "-"`, `op`, `line`, `text` for query-side lines; `tag: "+"` for candidate-side lines). In `patch` mode, `--diff <file>` still takes a unified-diff file path; query mode with a value after `--diff` remains a `usage` error.
- **Context cap and truncation** — drift context is capped at 320 query tokens and 480 candidate tokens around the match; when a block exceeds the cap, `drift.truncated` is `true` and changes are capped at 256 entries. Drift is block/context-level, not a statement-level AST diff.
- **`--per-file N`** (1–100) — collects up to N non-overlapping occurrences per file (best-ranked first), sorts globally, then applies `--top`. Default is 1 per file, preserving prior behavior.
- **`--format ansi`** or **`--ansi`** — renders a colored terminal report instead of JSON. `--format json` is the default. ANSI output alone does not enable drift; combine with `--explain` (and optionally `--diff`) to show drift lines. Invalid values or using `--explain`, `--diff`, `--per-file`, `--format`, or `--ansi` with `index`, `patch`, or non-structural query modes return a structured `usage` error; explicitly passing `--per-file 1` in semantic/pattern mode is still rejected.

Captured example (temporary demo tree with relative paths; `elapsed_ms`, byte counts, and timestamps vary per run). `renamed.js` is a rename + literal change, `inserted.js` inserts a statement, `deleted.js` omits one, and `moved.js` reorders a block:

```sh
$ gprobe query tree --query query.js --cache index.gpb --explain --diff --min-shape 0.0 --top 10
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"query.js","mode":"structural","language":"javascript","tokens":41,"fingerprints":8,"min_shape":0.0,"explain":true,"diff":true},"matches":[{"path":"src/renamed.js","mode":"structural","kind":"renamed","language":"javascript","score":0.9854,"shape":1.0,"exact":0.9512,"line":1,"matched_tokens":41,"query_tokens":41,"explanation":"renamed token-shape match; block brace 1-9; drift 1 rename, 1 literal, 0 insert, 0 delete, 0 gap, 0 move, 39 unchanged","drift":{"block":{"kind":"brace","start_line":1,"end_line":9},"summary":{"rename":1,"literal":1,"insert":0,"delete":0,"gap":0,"move":0,"unchanged":39},"changes":[{"op":"rename","tokens":1,"query":"compute","candidate":"calc","query_line":1,"candidate_line":1},{"op":"literal","tokens":1,"query":"2","candidate":"7","query_line":2,"candidate_line":2}],"truncated":false,"diff":[{"tag":"-","op":"rename","line":1,"text":"compute"},{"tag":"+","op":"rename","line":1,"text":"calc"},{"tag":"-","op":"literal","line":2,"text":"2"},{"tag":"+","op":"literal","line":2,"text":"7"}]}},{"path":"src/inserted.js","mode":"structural","kind":"partial","language":"javascript","score":0.8122,"shape":0.7317,"exact":1.0,"line":1,"matched_tokens":30,"query_tokens":41,"explanation":"partial token-shape match; block brace 1-9; drift 0 rename, 0 literal, 5 insert, 0 delete, 0 gap, 0 move, 41 unchanged","drift":{"block":{"kind":"brace","start_line":1,"end_line":9},"summary":{"rename":0,"literal":0,"insert":5,"delete":0,"gap":0,"move":0,"unchanged":41},"changes":[{"op":"insert","tokens":5,"query":"","candidate":"log ( wait ) ;","query_line":0,"candidate_line":7}],"truncated":false,"diff":[{"tag":"+","op":"insert","line":7,"text":"log ( wait ) ;"}]}},{"path":"src/deleted.js","mode":"structural","kind":"partial","language":"javascript","score":0.7439,"shape":0.6341,"exact":1.0,"line":2,"matched_tokens":26,"query_tokens":41,"explanation":"partial token-shape match; block brace 1-9; drift 0 rename, 0 literal, 0 insert, 5 delete, 0 gap, 0 move, 36 unchanged","drift":{"block":{"kind":"brace","start_line":1,"end_line":9},"summary":{"rename":0,"literal":0,"insert":0,"delete":5,"gap":0,"move":0,"unchanged":36},"changes":[{"op":"delete","tokens":5,"query":"; let wait = base","candidate":"","query_line":2,"candidate_line":0}],"truncated":false,"diff":[{"tag":"-","op":"delete","line":2,"text":"; let wait = base"}]}},{"path":"src/moved.js","mode":"structural","kind":"partial","language":"javascript","score":0.5732,"shape":0.3902,"exact":1.0,"line":1,"matched_tokens":16,"query_tokens":41,"explanation":"partial token-shape match; block brace 1-9; drift 0 rename, 0 literal, 0 insert, 0 delete, 0 gap, 7 move, 34 unchanged","drift":{"block":{"kind":"brace","start_line":1,"end_line":9},"summary":{"rename":0,"literal":0,"insert":0,"delete":0,"gap":0,"move":7,"unchanged":34},"changes":[{"op":"move","tokens":7,"query":"let done = wait + 1 ;","candidate":"; let done = wait + 1","query_line":7,"candidate_line":3}],"truncated":false,"diff":[{"tag":"-","op":"move","line":7,"text":"let done = wait + 1 ;"},{"tag":"+","op":"move","line":3,"text":"; let done = wait + 1"}]}}],"stats":{"root":"tree","mode":"structural","index":"rebuilt","index_bytes":1190,"files":4,"dirs":2,"reused_files":0,"updated_files":0,"added_files":4,"removed_files":0,"renamed_files":0,"candidates":4,"verified":4,"total_matches":4,"returned":4,"elapsed_ms":37.392077}}
```

ANSI rendering (escape codes stripped here; with `--format ansi` or `--ansi` the output contains ANSI color sequences):

```text
gprobe query tree mode=structural tokens=41 fingerprints=8 min_shape=0.0000 total_matches=4 elapsed_ms=14.0271
  src/renamed.js:1  renamed score=0.9854 shape=1.0000 exact=0.9512 tokens=41/41
    block=brace lines 1-9  drift: 1 rename, 1 literal, 0 insert, 0 delete, 0 gap, 0 move, 39 unchanged
    - rename [q:1] compute
    + rename [c:1] calc
    - literal [q:2] 2
    + literal [c:2] 7
```

Gated schema additions (only present when requested):

| Path | Fields |
| --- | --- |
| `query` | `explain: true` when `--explain`/`--diff`; `diff: true` when `--diff`; `per_file: N` when `--per-file` is passed |
| match | `explanation: string` when `--explain`/`--diff`; `drift: object` when `--explain`/`--diff` |
| `drift` | `block: {kind, start_line, end_line}`, `summary: {rename, literal, insert, delete, gap, move, unchanged}`, `changes: [{op, tokens, query, candidate, query_line, candidate_line}]`, `truncated: boolean`; adds `diff: [{tag, op, line, text}]` with `--diff` |

---

### Cross-language role shapes (v1.7)

`--cross-language` (plugin `cross_language: true`) is an opt-in structural query mode for locating code with similar structure across languages when keywords/literals differ. It is **lexical role normalization, not translation and not semantic equivalence**: it never parses syntax trees, infers types, or checks behavior.

- **Normalization** — after the normal language-aware tokenizer, every token keeps its original shape for `token_shape`/exact checks, and a parallel role code is built for matching:
  - literals: number → `LITERAL_NUM`, string → `LITERAL_STR`, boolean keywords → `LITERAL_BOOL`, null-like keywords → `LITERAL_NULL`;
  - core keywords: `function`/`def`/`fn`/`func`/`lambda` → `FUNC_DECL`; `class`/`struct`/`enum`/`interface`/`type` → `TYPE_DECL`; `for`/`while`/`loop`/`do` → `LOOP`; `if`/`else`/`elif`/`switch`/`case`/`default`/`match` → `BRANCH`; `return`/`yield` → `RETURN`; `try`/`catch` → `TRY`; `throw` → `THROW`; `true`/`false`/`True`/`False` → `LITERAL_BOOL`; `None`/`null`/`nil` → `LITERAL_NULL`;
  - language-gated keywords: Python `except`/`raise`; Python/JS/TS/Java `finally`; Ruby `begin`/`rescue`/`ensure`/`elsif`/`unless`/`when`/`until`/`raise`; shell `until`; C/C++ `NULL` (all mapped to the matching role above);
  - `=` → `ASSIGN`; an identifier immediately followed by `(` → `CALL` unless the previous token is a declaration/type keyword (heuristic); other identifiers → `ID`; all other tokens keep their original shape code.
- **Matching and scoring** — candidates are every indexed file because `GPIDX003` stores only token-shape fingerprints; each candidate is read, tokenized, and role-built live (`stats.candidates == stats.verified == stats.files`). KMP/DP runs operate on role sequences, preserving the same full/partial/adaptive-floor rules. `role_shape = matched_role_tokens / query_tokens` (also exposed as `shape` and used for `--min-shape`/`kind` gating). `token_shape` is the fraction of query length where the aligned original normalized shape codes agree (so inserted/deleted tokens count against it); `exact` is raw-token agreement over the aligned run. `score = 0.70 * role_shape + 0.30 * exact`; `kind` remains based on original raw equality (`exact` only when all aligned raw tokens match). Every match always includes `explanation` beginning with `cross-language structural similarity, not semantic equivalence`, and `--explain`/`--diff`/`--per-file`/ANSI remain available (drift itself still describes token-level changes).
- **Gating** — `--cross-language` is valid only for structural `query`; combining it with `index`, `patch`, `semantic`, or `pattern` returns a structured `usage` error. Non-cross structural/semantic/pattern/patch JSON schemas are unchanged.

Captured example (temporary demo tree with relative paths; `elapsed_ms`/byte counts vary). `query.js` has `function flow() ...`, `src/rust.rs` has `fn flow() ...`, and `src/go.go` has `func flow() ...`:

```sh
$ gprobe query tree --query query.js --cache index.gpb --cross-language --min-shape 0.9 --top 10
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"query.js","mode":"structural","language":"javascript","tokens":19,"fingerprints":2,"min_shape":0.9,"cross_language":true},"matches":[{"path":"src/rust.rs","mode":"structural","kind":"renamed","language":"rust","score":0.9842,"shape":0.9474,"exact":0.9474,"token_shape":0.9474,"role_shape":1.0,"line":1,"matched_tokens":19,"query_tokens":19,"explanation":"cross-language structural similarity, not semantic equivalence; role_shape=1.0000, token_shape=0.9474, exact=0.9474"},{"path":"src/go.go","mode":"structural","kind":"renamed","language":"go","score":0.9842,"shape":0.9474,"exact":0.9474,"token_shape":0.9474,"role_shape":1.0,"line":1,"matched_tokens":19,"query_tokens":19,"explanation":"cross-language structural similarity, not semantic equivalence; role_shape=1.0000, token_shape=0.9474, exact=0.9474"}],"stats":{"root":"tree","mode":"structural","index":"rebuilt","index_bytes":597,"files":4,"dirs":2,"reused_files":0,"updated_files":0,"added_files":4,"removed_files":0,"renamed_files":0,"candidates":4,"verified":4,"total_matches":2,"returned":2,"elapsed_ms":47.362462}}
```

Python literals `a = True; b = None; c = False` align with JS `a = true; b = null; c = false;` (role shape `1.0`, token shape `0.7273`), and `--explain --diff` composes with cross-language matching. ANSI output adds `cross_language=role_shape(not semantic equivalence)` and both similarity fields.

Gated schema additions for cross-language structural queries:

| Path | Fields |
| --- | --- |
| `query` | `cross_language: true` |
| match | `token_shape: number`, `role_shape: number`, and always `explanation: string` starting with `cross-language structural similarity, not semantic equivalence` (drift appendices when `--explain`/`--diff` is set) |

---

### Agent context and receipts (v1.8)

Two additive, gated options make results easier for agents to act on and audit:

- **`--context N`** (`0..20`, structural query only; plugin/MCP `context`) — adds `context_lines` to `query`, and per match adds:
  - `span: {start_line, end_line}` — the matched token span's 1-based line range.
  - `context: {start_line, end_line, lines: [{line, text, matched}]}` — source lines from `max(1, start_line - N)` through `end_line + N`; each line is marked `matched` when it lies inside the span. Line text is stripped of trailing `\r`, capped at about 240 bytes, and non-UTF-8 bytes are replaced for JSON output. `N=0` returns only matched lines. Context is read from the live candidate file used for verification, not stored in the index.
- **`--receipt`** (query or patch; plugin/MCP `receipt`) — adds a top-level `receipt` object:
  - `deterministic: true` and an `ordering` string matching the mode's sort order.
  - `index: {format, version, snapshot, bytes, files, dirs}`; `snapshot` is `fnv64:<hex>` of the canonical index bytes, combined with the applied delta hash when a delta sidecar is active.
  - `prefilter: {strategy, candidates, verified, skipped}` describing the candidate stage for that mode (`fingerprint_postings`, `full_scan_short_or_common`, `token_floor_bloom_raw_anchors`, `full_live_scan`, etc.). `skipped` means files not verified/tokenized after prefilter or exclusion; it is not a correctness claim by itself.
- Both options require JSON output: combining either with `--format ansi`/`--ansi` returns `usage`. `--context` is rejected outside structural `query` mode; `--receipt` is rejected with `index` and accepted with all query modes and `patch`.
- Default JSON key sets are unchanged when these options are absent.

### Fix-sibling patch mode (`gprobe patch`)

`gprobe patch` is a flanking-edit **review assistant**: given a unified diff or a before/after pair, it infers the pre-fix token shape and changed span, then finds indexed files that still look like the pre-fix code rather than the fixed code. It does **not** run git or any external search process, does **not** perform dataflow/taint analysis, and does **not** prove that a sibling is vulnerable or patch files.

Inputs and processing:

1. `--diff <file>` parses unified diff text directly, picks the changed hunk with the most `+`/`-` lines, rebuilds pre-fix and post-fix hunk text from context/`-`/`+` lines, and records the post-fix target path (`+++ b/<path>` → `<path>`) for exclusion. New-file/deletion-only hunks without both pre- and post-fix code return `patch_empty`; malformed/absent hunks return `patch_invalid`. `--before <file> --after <file>` treats the tokenized files themselves as the pre-fix/post-fix query spans. `--diff` cannot be combined with `--before`/`--after`.
2. Language is detected from the diff target path extension, else from `--after`/`--before` extension, else from a shebang; both pre- and post-fix spans require **4–1000 tokens** (`patch_too_short` / `patch_too_large`).
3. Common raw tokens are trimmed from both ends to find the changed span. If the token streams are identical, it returns `patch_nochange`.
4. Indexed files are live-scanned (same language-aware lexer and token-count floor as structural search). Advisory bloom preflight is enabled only when the changed pre-fix span contains stable keyword or punctuation token anchors; any accepted match span covers that changed span, so a file proved to contain none of those anchors cannot match. Identifier/literal-only changes have no stable changed-span anchors and therefore scan every indexed file live. Live metadata checks keep `--trust` safe for in-place edits.
5. A candidate must match at least the adaptive partial floor with `matched_tokens / before_tokens >= --min-shape`, cover the changed span (or insertion boundary), and pass `score = 0.70 * shape + 0.30 * raw >= --min-score` (default 0.15). The diff target path is excluded; already-fixed copies are excluded by comparing the changed raw tokens to the post-fix tokens when token shapes are identical, or by checking for the post-fix changed shape near the match when shapes differ. Results sort by score desc, matched_tokens desc, file id asc, line asc; currently each file yields at most one best match.
6. Each match reports `path`, `mode: "patch"`, `kind: "patch_sibling"`, `language`, `score`, `shape`, `raw`, `line`, `matched_tokens`, `query_tokens`, and an `explanation`. Top-level `disclaimer` states that results require manual review and are not a security oracle or auto-patcher.

Example (diff changes `eval(x)` to `safeExec(x)`; the diff target `lib/fixed.js` and the already-fixed copy `lib/fixed_copy.js` are not returned, leaving the unfixed sibling):

```sh
$ gprobe patch tree --diff fix.diff --cache index.gpb
{"schema":"gprobe.result.v1","ok":true,"mode":"patch","query":{"mode":"patch","source":"diff","language":"javascript","before_tokens":15,"after_tokens":15,"changed_before_tokens":1,"changed_after_tokens":1,"excluded_path":"lib/fixed.js"},"disclaimer":"structural review assistant: finds pre-fix sibling shapes, not a security oracle or auto-patcher; review manually","matches":[{"path":"lib/sibling.js","mode":"patch","kind":"patch_sibling","language":"javascript","score":0.92,"shape":1.0,"raw":0.7333,"line":1,"matched_tokens":15,"query_tokens":15,"explanation":"matches the pre-fix token shape across the changed region and lacks the post-fix signature; manual review required"}],"stats":{"root":"tree","mode":"patch","index":"rebuilt","index_bytes":614,"files":4,"dirs":2,"reused_files":0,"updated_files":0,"added_files":4,"removed_files":0,"renamed_files":0,"scanned":3,"preflight_skipped":0,"excluded_files":1,"total_matches":1,"returned":1,"elapsed_ms":31.722154}}
```

Patch mode is additive on `gprobe.result.v1`; see the schema tables under [CLI usage](#cli-usage). Error codes specific to patch mode: `patch_read_failed`, `patch_invalid`, `patch_too_large`, `patch_binary`, `patch_empty`, `patch_too_short`, `patch_nochange`.

---

### Deterministic lexical-semantic mode

`--mode semantic` (or plugin `mode: "semantic"`) is **not** neural embeddings, machine learning, an LLM, or a trained model. It is deterministic lexical similarity:

1. Tokenize with the same language-aware lexer; still require at least 4 query tokens.
2. From identifiers (`ID`, weight `1.0`) and language keywords (codes `100..183`, weight `0.15`) only, split raw token bytes into words:
   - split on non-ASCII-alpha characters (so `_`, `$`, digits separate words)
   - split camelCase boundaries (uppercase after lowercase/digit, or uppercase before lowercase)
   - lowercase ASCII; ignore words shorter than 2 or longer than 64 bytes.
3. Fold words through a small fixed synonym table with **17 canonical concepts**: `compute` (calculate/evaluate/...), `retry` (attempts/...), `backoff` (delay/wait/timeout/...), `window` (interval/span/duration/...), `get` (fetch/load/read/...), `set` (put/store/write/...), `create` (make/build/init/...), `delete` (remove/erase/drop/...), `size` (length/len/count/capacity/...), `error` (err/failure/exception/...), `check` (validate/verify/test/...), `find` (search/lookup/locate/...), `result` (output/...), `input` (arg/param/...), `list` (array/item/vector/...), `start` (begin/open/...), `end` (finish/stop/close/...).
4. Sum weights per canonical term (term frequency) and compute cosine similarity between query and file term-weight vectors.
5. Report matches with `score >= --min-score` (default `0.15`), sorted by score desc, dot product desc, file id asc. Each match includes `query_coverage` (fraction of query term weight shared), sorted canonical `shared_terms`, `shared_count`, and an `explanation` string.
6. Semantic mode **live-scans indexed files on every query** (no semantic vectors or postings are stored in the index). The advisory bloom sidecar can skip a file before reading only when its sidecar metadata matches the index, the canonical-word bloom proves no query canonical term can be present, and a live `lstat` still matches the indexed size/mtime/ctime; bloom candidates, stale metadata, and missing/corrupt sidecars are read, tokenized, and scored live. `stats.scanned` reports how many files were re-read/tokenized after this preflight (changed in v1.4; earlier versions counted every indexed file). It still uses the cached index to enumerate indexed files, but adds no semantic persistence to `GPIDX003`.

Semantic mode is deterministic and fast on small trees but has a live-scan cost proportional to candidate file bytes plus per-file metadata validation on every query. A query made only of literals/numbers/punctuation has zero semantic terms and returns no matches. Common keywords and the fixed synonym table can create false positives; raise `--min-score` and/or lower `--top` for precision. `--min-shape` and `--min-score` are ignored in pattern mode; `--min-shape` is ignored in semantic mode; `--min-score` is ignored in structural mode.

---

## Requirements

- **OS:** POSIX/Linux (uses `opendir`, `readdir`, `lstat`, `st_mtim`). Developed and tested on Linux aarch64.
- **Goose compiler:** v2026.6 tested on `PATH` (`goose --version`). Newer releases may work but were not tested here.
- **C compiler:** `gcc` or `clang` (used by `goose build` for the small `sys.c` adapter).
- **Python 3:** for the test suite and benchmark helper scripts.
- **OpenCode:** v2.6.6 tested for the V2 plugin. Optional.
- **Benchmarking (optional):** `hyperfine`, `ripgrep`.
- **zword (optional):** an external `zword` CLI (`0.2.x >= 0.2.6`, Apache-2.0, <https://github.com/sai2fast/zword>) only when using `gprobe zword`; it is not vendored, and `gprobe` source features work without it. No Rust toolchain is needed to build or use `gprobe`.

---

## Build from source

### 1. Install Goose

Install a Goose release from the [Goose releases page](https://github.com/aardappel/goose/releases) and put its directory on `PATH`. Or build the standalone compiler from source (the commands below follow Goose's README; a C++20 compiler, CMake 3.27+, and Python 3 are required):

```sh
git clone https://github.com/aardappel/goose
cd goose
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
cmake --install build --prefix "$HOME/.local" --config Release
export PATH="$HOME/.local/bin:$PATH"
goose --version
```

`gprobe` uses Goose's core imports (`std`, `dictionary`, `os`, `json`, `math`), so optional graphics/audio/physics packages are not needed.

### 2. Build gprobe

```sh
git clone https://github.com/ItsMebun/gprobe
cd gprobe
goose check gprobe.goose
goose build gprobe.goose
./gprobe version
```

Current version output:

```text
gprobe 1.10 (Goose structural retrieval engine: clone search, relational shape patterns, lexical-semantic mode, fix-sibling patch search, explainable drift diff, cross-language role shapes, agent context and receipts, delta index sidecar, headless evidence graph gprobe.graph.v1, advisory bloom prefilter, optional zword bridge)
```

`goose build` reads `gprobe.build`:

```text
c_sources = ["sys.c"];
output = "gprobe";
```

This produces the native executable `./gprobe` in the repository root.

### Make shortcuts

```sh
make check      # goose check gprobe.goose
make build      # goose build gprobe.goose
make test       # build + python3 tests/run_tests.py
make install    # install binary + OpenCode plugin to ~/.local and ~/.config
make clean      # remove ./gprobe
```

---

## Install

```sh
make install
```

This installs:

- `~/.local/bin/gprobe`
- `~/.config/opencode/plugins/gprobe.ts`

No `/usr/bin`, `/bin`, `/etc`, or system-wide configuration is modified.

To install manually:

```sh
install -d ~/.local/bin ~/.config/opencode/plugins
install -m 755 ./gprobe ~/.local/bin/gprobe
install -m 644 ./opencode-plugin/index.ts ~/.config/opencode/plugins/gprobe.ts
```

---

## CLI usage

```text
gprobe index <root> [--cache <file>] [--incremental] [--delta]
                    [--full] [--refresh]
gprobe query <root> --query <file> [--cache <file>] [--top N]
                    [--min-shape 0.65] [--min-score 0.15]
                    [--mode structural|pattern|semantic]
                    [--explain] [--diff] [--per-file N]
                    [--cross-language] [--context 0..20] [--receipt]
                    [--ansi] [--format json|ansi]
                    [--graph on|off --graph-space <name>]
                    [--binary <path>] [--bounded-engine]
                    [--max-functions 1..256] [--offset N]
                    [--refresh] [--full] [--incremental] [--trust]
gprobe patch <root> (--diff <file> | --before <file> --after <file>)
                    [--cache <file>] [--top N]
                    [--min-shape 0.65] [--min-score 0.15]
                    [--receipt]
                    [--graph on|off --graph-space <name>]
                    [--binary <path>] [--bounded-engine]
                    [--max-functions 1..256] [--offset N]
                    [--refresh] [--full] [--incremental] [--trust]
gprobe link --root <dir> --binary <path> (--query <file> | --function <name-or-address>)
                    [--cache <file>] [--space <name>] [--top N]
                    [--min-shape 0.55] [--min-score 0.45]
                    [--bounded-engine] [--max-functions 1..256] [--offset N]
gprobe graph <stats|entities|nodes|expand|path|connect|explain|contradictions|diff|export|forget>
                    [--space <name>] [--node <key-or-label>]
                    [--from <key-or-label>] [--to <key-or-label>]
                    [--edge <id>] [--type <node-type>] [--relations a,b]
                    [--depth N] [--max-hops N] [--since <epoch>] [--limit N]
                    [--format json|jsonl|mermaid]
                    [--record-negative --complete --ttl <seconds>]
                    [--root <dir>] [--binary <path>] [--query <file>]
                    [--binary-old <path> --binary-new <path>]
                    [--bounded-engine] [--max-functions 1..256] [--offset N]
gprobe zword status [--timeout-ms N]
gprobe zword call [--timeout-ms N] <read-only-command> [args...]
gprobe version
```

There is no `--help` flag; `gprobe` with no arguments or `gprobe help` returns a structured `usage` error with exit code 2.

| Option | Default | Description |
| --- | --- | --- |
| `<root>` | required | Directory to index or search. Trailing `/` characters are trimmed (except for `/` itself). |
| `--cache <file>` | default cache path | Index file path. Default is `$GPROBE_CACHE_DIR` if set, else `$HOME/.cache/gprobe/gprobe-<16-hex>.gpb` (fallback `/tmp/gprobe-cache/...` if `HOME` is unavailable); the default directory is created automatically, while a custom `--cache` parent directory must already exist. |
| `--query <file>` | required for `query` | Query code file: non-empty, ≤ 4 MiB, non-binary (NUL not in first 8192 bytes). Structural/semantic: 4–4000 tokens (<4 → `query_too_short`). Pattern: 1–4000 tokens with at least one non-wildcard token (`pattern_empty` / `pattern_too_complex`). Over 4 MiB / empty / >4000 tokens → `query_too_large`. Rejected with `patch`. |
| `--diff` | off (query); required `<file>` for `patch` unless `--before`/`--after` | Structural query mode: bare `--diff` flag adds unified-style token diff lines to `drift` (implies `--explain`; no value allowed, so `--diff <file>` in query mode is a `usage` error). Patch mode: `--diff <file>` names a unified diff file (≤ 4 MiB) for fix-sibling search; the changed hunk with the most `+`/`-` lines is used and the `+++` target path is excluded. Cannot be combined with `--before`/`--after`. |
| `--explain` | off | Structural query only: add per-match `explanation` and deterministic `drift` (`block`, `summary`, `changes`, `truncated`). |
| `--per-file N` | `1` | Structural query only: maximum non-overlapping occurrences returned per file (1–100), selected best-ranked first before the global `--top` cap. |
| `--cross-language` | off | Structural query only: normalize audited keyword/literal/`=`/identifier-call tokens to structural roles before matching, report `token_shape` and `role_shape`, use role coverage as shape/`--min-shape`, and verify every indexed file live. Always adds the not-semantic-equivalence explanation. |
| `--context N` | off | Structural query only: add matched `span` and `context` window of `N` lines (`0..20`) around the match per file match. Requires JSON output; rejected with ANSI or non-structural modes. |
| `--receipt` | off | Query and patch: add deterministic top-level `receipt` (`deterministic`, `ordering`, `index` format/version/snapshot/bytes/files/dirs, `prefilter` strategy/candidates/verified/skipped). Requires JSON output; rejected with `index`. |
| `--delta` | off | `index` only: when an existing compatible base cache exists, write changed records to `cache + ".delta"` (`GPDLT001`) and leave the base `GPIDX003` bytes untouched; falls back to a canonical rewrite on layout change/overflow/write failure. Conflicts with `--full`/`--refresh`; rejected for `query`/`patch`. |
| `--ansi` | off | Structural query only: render the colored ANSI report instead of JSON. Does not by itself enable drift; combine with `--explain`/`--diff`. |
| `--format json\|ansi` | `json` | Structural query only: output format; `json` keeps `gprobe.result.v1`, `ansi` is equivalent to `--ansi`. Any other value returns `usage`. |
| `--before <file>` | required with `--after` for `patch` | Pre-fix code file/snippet (≤ 4 MiB, 4–1000 tokens). Inferred as the query shape. Cannot be combined with `--diff`. |
| `--after <file>` | required with `--before` for `patch` | Post-fix code file/snippet (≤ 4 MiB, 4–1000 tokens). Used to infer the fix delta and exclude already-fixed matches. Cannot be combined with `--diff`. |
| `--mode structural\|pattern\|semantic` | `structural` | `structural` = token-shape clone search; `pattern` = language-agnostic relational token-shape pattern with captures and scope-aware gaps; `semantic` = deterministic canonical-term lexical cosine (not neural embeddings). |
| `--top N` | `20` | Maximum matches returned (1–1000 for CLI; plugin caps 1–100). `stats.returned` reflects the cap; `stats.total_matches` counts all matches before the cap. |
| `--min-shape F` | `0.65` | Structural and patch modes: minimum `matched_tokens / query_tokens` (or `before_tokens`) for a match. Range 0.0–1.0. Ignored in pattern and semantic modes. |
| `--min-score F` | `0.15` | Semantic and patch modes: minimum cosine similarity (semantic) or `0.70 * shape + 0.30 * raw` (patch) score. Range 0.0–1.0. Ignored in structural and pattern modes. |
| `--refresh` | off | Force a full index rebuild before searching (`index`: mode `rebuilt`; `query`: `stats.index: "rebuilt"`). Alias of `--full` in effect. |
| `--full` | off | Force a full index rebuild instead of reusing unchanged files. Same effect as `--refresh`; takes precedence if combined with `--incremental`. |
| `--incremental` | off | Force a per-file metadata diff (path, size, mtime_ns, ctime_ns, language) and reuse unchanged files' tokens/fingerprints even when directory mtimes match. On `gprobe index` this is already the default behavior with a compatible cache; on `query` it detects in-place edits, including same-size + same-mtime writes whose ctime changed. Conflicts with `--trust`. |
| `--trust` | off | Query only: skip directory-manifest validation and query the cached snapshot immediately (fastest, possibly stale). Still validates cache structure/root (including posting-chain acyclicity and metadata bounds) and rebuilds if missing/corrupt/incompatible. Conflicts with `--incremental`. |
| `--graph on\|off` | `off` | Query and patch only: opt in to appending proof-carrying source evidence to the headless evidence graph (`gprobe.graph.v1`). When `on`, the result gains an additive top-level `graph` summary; the default `gprobe.result.v1` keys and behavior are unchanged when `off`. Requires `--graph-space` and JSON output; rejected for `index`. |
| `--graph-space <name>` | none | Graph space name when `--graph on`: 1–32 characters from letters, digits, `.`, `_`, `-`. Stored at `$GPROBE_CACHE_DIR/graph/<space>/events.jsonl` (fallback `$HOME/.cache/gprobe/graph/<space>/events.jsonl`). Providing it without `--graph on` returns `usage`. |
| `--binary <path>` | none | Query/patch: add a candidate `binary_lens` (`gprobe.binary_lens.v1`) using an optional compatible `zword`. `link`: binary to link. `graph connect`: retrieve on local graph cache miss. Missing/incompatible zword returns a typed `zword_unavailable`/`zword_incompatible` lens without failing source search or writing negative evidence. |
| `--bounded-engine` | off | Bound zword function sweeps to `--max-functions` and report `next_offset` for resumable paging. A bounded or incomplete sweep is never eligible for `no_evidence`. |
| `--max-functions N` | `25` | Maximum binary functions per zword sweep (`1..256`; implies `--bounded-engine`). Decompilation/link work is further capped internally (≤8 functions, ≤64 KiB pseudocode). |
| `--offset N` | `0` | Resume offset for bounded zword function sweeps or binary diff paging. |

Environment: `GPROBE_GRAPH=on|off` and `GPROBE_GRAPH_SPACE=<name>` provide defaults when the explicit flags are absent (explicit flags win); `GPROBE_GRAPH_SPACE` always requires graph persistence to be on. Graph/zword paths still honor `GPROBE_CACHE_DIR`.

Notes on flag scope/precedence:

- `--refresh`/`--full` win over `--incremental` when both are passed (no conflict error).
- `--incremental` and `--trust` together return a `usage` error with exit code 2.
- The CLI parses the common option set for all subcommands; query-only options such as `--mode`, `--min-score`, `--min-shape`, `--query`, and `--trust` are parsed but have no effect on `index`. `index` with `--incremental` behaves like plain `index`. Patch inputs `--diff <file>`/`--before`/`--after` are only valid with `patch`; `--query` is rejected with `patch`; `--diff` and `--before`/`--after` cannot be combined. `--mode` is ignored by `patch`.
- Explain/drift, cross-language, and context options (`--explain`, bare query `--diff`, `--per-file`, `--format`, `--ansi`, `--cross-language`, `--context`) are valid only for structural `query` mode; using them with `index`, `patch`, `semantic`, or `pattern` returns `usage` even if `--per-file 1` restates the default. `--context`/`--receipt` with ANSI output returns `usage`; `--receipt` is valid for queries and `patch`, rejected with `index`.
- Value-taking options (`--query`, `--cache`, `--top`, `--min-shape`, `--min-score`, `--mode`, patch `--diff`, `--before`, `--after`, `--format`, `--per-file`, `--context`) reject a missing value with a structured `usage` error (exit 2); unknown options also return `usage`. `--context` must be an integer in `0..20`. `--delta` is a boolean index flag; combining it with `--full`/`--refresh` or using it with `query`/`patch` returns `usage`. In structural query mode, bare `--diff` is a boolean flag and a following non-option value (e.g. `--diff query.js`) returns `usage`.
- `--cache` is not exposed by the OpenCode plugin; plugin calls use the binary's default cache path (including `$GPROBE_CACHE_DIR` if set in the plugin's environment).

### Headless evidence graph (`gprobe.graph.v1`)

`gprobe` can keep an optional, append-only evidence log that links source queries to the exact source regions they matched. It is off by default and does not use a daemon, server, SQLite, or Python:

```sh
GPROBE_CACHE_DIR=.cache gprobe query src --query fix.ts --graph on --graph-space myproj
GPROBE_CACHE_DIR=.cache gprobe graph stats --space myproj
GPROBE_CACHE_DIR=.cache gprobe graph entities --space myproj --type source_region
GPROBE_CACHE_DIR=.cache gprobe graph connect --space myproj --from query:<key> --to region:<key>
```

- Graph log: append-only JSONL at `$GPROBE_CACHE_DIR/graph/<space>/events.jsonl` (or `$HOME/.cache/gprobe/...`, fallback `/tmp/gprobe-cache/...`). Appends use a locked `O_APPEND` C helper with mode `0600`; sizes are capped (`524288` bytes, `1200` events) and compacted in place by keeping the newest evidence under both limits. Per-call ingestion is capped (`200` events).
- No edge without a receipt. `relation` events have a nested `receipt` with `tool`, `tool_version`, `engine`, `engine_version`, `status`, `confidence`, `evidence_class`, source `root`/`path`/`snapshot`/`root_hash`/`file_hash`/`span`/`quote_hash`, binary fields, `scores`, and `timestamp`; source bytes/symbols are `observed`, while query matches and clones are `candidate`/heuristic, never proven equivalence. The event log stores hashes and bounded IDs, not source copies.
- Query/patch ingestion adds `contained_in` (source region → source snapshot), `matches` for each returned match, and `clone_of` for exact/renamed structural matches. `corresponds_to` between source and binary is reserved for the optional binary lens and is always labelled `candidate`.
- Actions: `stats`, `entities`/`nodes` (filters: `--type`, `--relations`, `--since`, `--limit`), `expand` (`--node`, `--depth 0..5`), `path` (`--from`, `--to`, `--max-hops 1..8`), `connect` (local-first; zero engine calls on a graph hit; missing evidence reports typed `retrieval.status: "zword_unavailable"` when the optional binary lens is not configured), `explain` (`--edge <id>`), `contradictions`, `diff` (`--since`), `export` (`json`, `jsonl`, `mermaid`), and `forget` (deletes the space log). Results use `schema: "gprobe.graph.v1"`; errors use the same schema.
- Staleness is recomputed from source content hashes: if a referenced source file changed or disappeared, dependent edges report `stale: true` in graph views and `graph diff` (`stale_edges`), and new queries append fresh evidence alongside the stale edges. `no_evidence` events expire after their TTL and are never written unless an explicit complete analysis records them (`graph connect --record-negative --complete`). Contradictions surface explicit `contradicts` edges, live `no_evidence` vs positive relations, and conflicting functional `same_as` claims, always with the underlying receipts.
- The graph command uses the **same trust boundary as the index cache**: it is local cache data, not a cryptographic proof system or a remote service. `forget` removes one space log only.

### Optional zword binary lens (`gprobe.zword.v1`)

`zword` is an optional external reverse-engineering engine, discovered at `ZWORD_BIN` or as `zword` on `PATH`. It is never vendored, `gprobe` does not invoke a shell, and the source index/query/patch/graph core works unchanged when `zword` is absent.

```sh
gprobe zword status
ZWORD_BIN=/opt/zword/bin/zword gprobe zword call decompile bin-demo check
```

- **Compatibility contract.** `gprobe` runs `zword --version` (accepting a build-detail suffix such as `0.2.7 (commit ..., target)` while rejecting pre-release/malformed text), requires `0.2.x` with patch `>= 0.2.6`, then probes `zword --help` for the required CLI capabilities (`import`, `functions`, `decompile`, `callers`, `callees`, `xrefs`, `find-string`, `find-function`, `function-at`, `diff`). Optional `preview-function-inventory` is reported separately and enables the read-only fresh-store function preview fallback; optional `source-*` capabilities are reported separately and only block those calls. Missing executables, older/newer-incompatible versions, missing commands, malformed version output and probe failures fail closed with typed statuses/errors (`zword_unavailable`, `zword_incompatible`, `zword_failed`); a future zword change must keep this contract or be rejected rather than silently mis-ingested.
- **Isolated store.** Every call is given `--store $GPROBE_CACHE_DIR/zword` (fallback `$HOME/.cache/gprobe/zword`, `/tmp/gprobe-cache/zword`); the directory is created on first call. A caller-supplied `--store`/`--store=...` is refused with `zword_command_denied` (or `usage` before the command name), so zword never reads or writes `.zword` in the current directory.
- **Read-only allowlist.** Only analysis/read commands are callable: `import`, `functions`, `preview-function-inventory`, `decompile`, `callers`, `callees`, `xrefs`, `find-string`, `find-function`, `function-at`, `diff`, and optional `source-import`, `source-inventory`, `source-search`, `source-read`, `source-build-symbols`, `source-symbols`. Debugger, emulation/execution, `patch_write`, annotation/type mutation, materialization and decryption commands are denied before launch.
- **Bounded process adapter.** `sys.c` forks and calls `execvp` directly with an argv array (no shell), closes stdin unless input is supplied, caps arguments (64 args, 4096 bytes/arg, 64 KiB total), stdout (256 KiB) and stderr (8 KiB), enforces a whole-call timeout (default 30 s, CLI `--timeout-ms 1..60000`) and kills the process group on timeout. Errors distinguish `zword_timeout`, `zword_output_capped`, `zword_invalid_json` and `zword_failed`.
- **No negative evidence from uncertain engine states.** `gprobe zword call` wraps the engine's JSON as `schema: "gprobe.zword.v1"` with `transport_status`, verbatim `engine_status`, `retryable` (`preparing`/`busy`), `analysis_complete` (requiring complete top-level status plus complete nested `analysis_status`/`decompilation.status`/`sweep.status`/`index.status` when present), and explicit `negative_evidence_eligible: false` / `negative_evidence_recorded: false`. For example, a 0.2.7 `decompile` with `status: "complete"` but `analysis_status: "partial"` is reported with `analysis_complete: false`. `preparing`, `partial`, `unsupported`, `failed`, `busy`, `dirty` and unknown states never become graph `no_evidence`; this bridge layer does not itself append any graph edges. Engine output fields are returned as the engine's JSON (`response`), with source/binary provenance kept separate from gprobe heuristic scores.
- **Status schema.** `gprobe zword status` returns `schema: "gprobe.zword.v1"`, `ok: true`, `status` (`ready`, `zword_unavailable`, `zword_incompatible`, `zword_timeout`, `zword_output_capped`, `zword_failed`), `ready`/`available`/`compatible`, discovery source, parsed `version`, version range, isolated store path, `capabilities_probed`, per-command `capabilities`, `required_capabilities`, `missing_capabilities`, `allowed_commands`, denied command classes, and the negative-evidence policy. Status probing does not create the store or graph log.
- **Exit codes.** Usage and bridge failures print a `gprobe.zword.v1` error object with exit code 2 and a structured `code` (for example `zword_command_denied`, `zword_capability_unavailable`, `zword_timeout`, `zword_output_capped`, `zword_invalid_json`, `zword_unavailable`, `zword_incompatible`, `zword_failed`).
- **Scope.** This bridge exposes and policy-checks the optional engine; cross-domain graph linking, source↔binary candidates, binary diff-to-patch-impact workflows and plugin/MCP graph fields are layered on top as described next. zword's own `inferred` pseudocode remains inferred and must never be labelled observed source or proven equivalence.

### Cross-domain HGC retrieval (Phase 3)

All cross-domain flows are optional and additive; default `query`/`patch` JSON remains `gprobe.result.v1` byte-compatible outside `elapsed_ms`. They require a compatible external `zword`; without one, commands still succeed where source search is involved and report typed `zword_unavailable` with no negative evidence.

- **Query/patch binary lens.** `gprobe query <root> --query q --binary app.bin` and `gprobe patch <root> --before old --after new --binary app.bin` append a top-level `binary_lens` object (`schema: "gprobe.binary_lens.v1"`) beside the normal source result. The lens imports the binary, runs a bounded function sweep (default 25, `--bounded-engine --max-functions N --offset N` for resumable paging; if zword answers `sweep_not_prepared` on a fresh store, the optional read-only `preview-function-inventory` fallback supplies transient positive rows while reporting `sweep_status: "transient"`, `complete: false`, `status: "partial"` and never treating missing rows as absence), decompiles up to 8 prioritized functions (names containing the query file stem first), scores decompiled pseudocode against the source query and source regions with the deterministic shape/lexical scorer, and emits `links` that are always `candidate`/`inferred`. Source shape/lexical scores and zword symbol/DWARF-name evidence (`symbol_name_evidence`) are reported separately. With `--graph on --graph-space S`, each link adds `contained_in` (function/artifact→binary, observed) and `corresponds_to` (source region↔binary function, candidate/inferred) edges with full receipts, including binary file hash and pseudocode evidence hash. `--offset` resumes from `functions.next_offset`; `--bounded-engine`/`--max-functions` set `analysis_complete: false` when the sweep is truncated.
- **Explicit `gprobe link`.** `gprobe link --root R --binary B --query Q [--space S]` scores the current bounded function sweep against `Q` and matching source regions; `gprobe link --root R --binary B --function NAME_OR_ADDRESS [--space S]` resolves the binary function via `find-function`/`function-at`, decompiles it, and matches its pseudocode to source regions. Output is `gprobe.graph.v1` with `action: "link"`, `mode` (`source_to_binary` or `binary_function_to_source`), `candidate: true`, `links`, `retrieval`, `graph`, `edges`, and explicit `caps`. Every graph edge carries one receipt. The uniqueness wording is limited to this exact source/binary/query combination, never general binary-to-source equivalence.
- **Local-first `graph connect` and binary retrieval.** `graph connect --from ... --to ...` returns stored evidence with `engine_calls: 0` and `local_first: true` (no zword probe/call, including after graph replay). On a cache miss, supply `--binary B` with `--root R` plus either `--query Q` (source query→binary) or `--to <function>` (binary function→source) to retrieve through the real zword lens and ingest candidate edges. Negative `no_evidence` is only written with `--record-negative --complete --ttl N` after a complete (non-bounded), fully imported/decompiled analysis and existing endpoints; `partial`, `preparing`, `unsupported`, `failed`, `busy` or bounded sweeps are never negative evidence. Negative records expire at `expires_at` and are then reported expired by `graph stats`/`contradictions`.
- **Binary diff → changed function → source region → patch impact.** `gprobe graph diff --space S --root R --binary-old OLD --binary-new NEW [--cache C] [--limit N] [--offset N]` imports both binaries, reads zword `diff` summary + changed rows, verifies/decompiles each changed function on both sides, persists observed `contained_in`/`changed_in` edges, matches old/new pseudocode to candidate source regions (`source_candidates`, candidate/inferred), runs patch-sibling impact over the changed pseudocode (`patch_impact.fix_siblings`, candidate/inferred), and returns `binary_diff: true` with `old`/`new` binary metadata, `summary`, `changed_functions`, `retrieval`, `graph`, `edges`, and `caps`. Changed functions, source candidates and fix siblings are capped (25/5/10 per output) with explicit truncation fields.
- **Staleness, contradictions and replay.** Source↔binary and source edges are checked against source root/path/file-hash/span changes and binary file hash/identity; changed source/binary content marks dependent edges `stale: true` instead of silently trusting them. `graph contradictions` reports explicit `contradicts`, live `no_evidence` conflicting with a positive relation, and conflicting functional `same_as` claims with receipts. Repeated identical retrieval/ingestion is deduplicated by observation identity and local `connect` replay uses zero zword calls.
- **Agent surfaces.** The OpenCode plugin exposes `gprobe_search` graph/binary options and a typed `gprobe_graph` tool; `mcp/gprobe_mcp.py` mirrors both schemas and actions (`stats`, `entities`/`nodes`, `expand`, `path`, `connect`, `explain`, `contradictions`, `diff`, `export`, `forget`). Graph outputs are capped at 25 nodes, 50 edges and 16 KiB with `caps`, `nodes_returned`/`edge_total`, `truncated`/`output_truncated` markers; Markdown rendering shows compact paths, edges with receipt summaries, and changed-function candidates.

### Fresh captured examples

Captured with the v1.8 build in a temporary directory using relative paths (`tree/`, `query.ts`, `index.gpb`); `elapsed_ms` and byte counts/stat values vary with corpus and run. The fixture has five TypeScript files (`exact.ts`, `reflow.ts`, `renamed.ts`, `partial.ts`, `unrelated.ts`) and a 60-token query.

Build an index (or update it incrementally if a compatible v3 cache exists):

```sh
$ gprobe index tree --cache index.gpb
{"schema":"gprobe.index.v1","ok":true,"root":"tree","cache_path":"index.gpb","mode":"rebuilt","dirs":2,"files":5,"tokens":239,"stored_fingerprints":39,"kept_fingerprints":11,"postings":39,"index_bytes":1428,"reused_files":0,"updated_files":0,"added_files":5,"removed_files":0,"renamed_files":0}
```

Structural query (exact, reformatted-exact, renamed, and partial clones; `--top 3` shows the first three):

```sh
$ gprobe query tree --query query.ts --cache index.gpb --top 3
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"query.ts","mode":"structural","language":"typescript","tokens":60,"fingerprints":10,"min_shape":0.65},"matches":[{"path":"src/exact.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":2,"matched_tokens":60,"query_tokens":60},{"path":"src/reflow.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":1,"matched_tokens":60,"query_tokens":60},{"path":"src/renamed.ts","mode":"structural","kind":"renamed","language":"typescript","score":0.935,"shape":1.0,"exact":0.7833,"line":1,"matched_tokens":60,"query_tokens":60}],"stats":{"root":"tree","mode":"structural","index":"loaded","index_bytes":1428,"files":5,"dirs":2,"reused_files":5,"updated_files":0,"added_files":0,"removed_files":0,"renamed_files":0,"candidates":4,"verified":4,"total_matches":4,"returned":3,"elapsed_ms":113.958154}}
```

After an in-place edit to `tree/src/partial.ts` and adding `tree/src/added.ts`, forcing a metadata diff with `--incremental` detects the changes and reuses unchanged files (4 reused, 1 updated, 1 added):

```sh
$ gprobe query tree --query query.ts --cache index.gpb --incremental --top 2
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"query.ts","mode":"structural","language":"typescript","tokens":60,"fingerprints":10,"min_shape":0.65},"matches":[{"path":"src/exact.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":2,"matched_tokens":60,"query_tokens":60},{"path":"src/reflow.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":1,"matched_tokens":60,"query_tokens":60}],"stats":{"root":"tree","mode":"structural","index":"updated","index_bytes":1648,"files":6,"dirs":2,"reused_files":4,"updated_files":1,"added_files":1,"removed_files":0,"renamed_files":0,"candidates":5,"verified":5,"total_matches":5,"returned":2,"elapsed_ms":112.122846}}
```

Full rebuild (`--full`, same as `--refresh`):

```sh
$ gprobe index tree --cache index.gpb --full
{"schema":"gprobe.index.v1","ok":true,"root":"tree","cache_path":"index.gpb","mode":"rebuilt","dirs":2,"files":6,"tokens":299,"stored_fingerprints":49,"kept_fingerprints":11,"postings":49,"index_bytes":1648,"reused_files":0,"updated_files":0,"added_files":6,"removed_files":0,"renamed_files":0}
```

Index metadata diff with no changes reports `mode: "unchanged"`, reuses all files, and skips rewriting the index/bloom when they are already valid:

```sh
$ gprobe index tree --cache index.gpb --incremental
{"schema":"gprobe.index.v1","ok":true,"root":"tree","cache_path":"index.gpb","mode":"unchanged","dirs":2,"files":6,"tokens":299,"stored_fingerprints":49,"kept_fingerprints":11,"postings":49,"index_bytes":1648,"reused_files":6,"updated_files":0,"added_files":0,"removed_files":0,"renamed_files":0}
```

Context window and deterministic receipt (`--context 1 --receipt`; line text is real source text, non-matched context line marked `"matched":false`):

```sh
$ gprobe query tree --query query.ts --cache index.gpb --top 1 --context 1 --receipt
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"query.ts","mode":"structural","language":"typescript","tokens":60,"fingerprints":10,"min_shape":0.65,"context_lines":1},"matches":[{"path":"src/exact.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":2,"matched_tokens":60,"query_tokens":60,"span":{"start_line":2,"end_line":11},"context":{"start_line":1,"end_line":11,"lines":[{"line":1,"text":"// lead","matched":false},{"line":2,"text":"function computeBackoffWindow(attempts, baseDelay, maxDelay) {","matched":true},{"line":3,"text":"  let wait = baseDelay;","matched":true},{"line":4,"text":"  for (let i = 0; i < attempts; i++) {","matched":true},{"line":5,"text":"    wait = Math.min(wait * 2, maxDelay);","matched":true},{"line":6,"text":"    if (wait >= maxDelay) {","matched":true},{"line":7,"text":"      break;","matched":true},{"line":8,"text":"    }","matched":true},{"line":9,"text":"  }","matched":true},{"line":10,"text":"  return wait;","matched":true},{"line":11,"text":"}","matched":true}]}}],"receipt":{"deterministic":true,"ordering":"score desc, exact desc, fid asc, line asc","index":{"format":"GPIDX003","version":3,"snapshot":"fnv64:c3275bf0d17e4449","bytes":1648,"files":6,"dirs":2},"prefilter":{"strategy":"fingerprint_postings","candidates":5,"verified":5,"skipped":1}},"stats":{"root":"tree","mode":"structural","index":"loaded","index_bytes":1648,"files":6,"dirs":2,"reused_files":6,"updated_files":0,"added_files":0,"removed_files":0,"renamed_files":0,"candidates":5,"verified":5,"total_matches":5,"returned":1,"elapsed_ms":151.211692}}
```

Semantic mode (deterministic canonical-term cosine; not embeddings):

```sh
$ gprobe query tree --query query.ts --cache index.gpb --mode semantic --top 2
{"schema":"gprobe.result.v1","ok":true,"mode":"semantic","query":{"path":"query.ts","mode":"semantic","language":"typescript","tokens":60,"fingerprints":10,"terms":14,"min_score":0.15},"matches":[{"path":"src/exact.ts","mode":"semantic","kind":"semantic","language":"typescript","score":1.0,"query_coverage":1.0,"shared_terms":["backoff","base","break","compute","for","function","if","let","math","max","min","retry","return","window"],"shared_count":14,"explanation":"cosine similarity over canonical identifier/keyword terms; shared: backoff, base, break, compute, for, function, if, let, math, max, min, retry, return, window"},{"path":"src/reflow.ts","mode":"semantic","kind":"semantic","language":"typescript","score":1.0,"query_coverage":1.0,"shared_terms":["backoff","base","break","compute","for","function","if","let","math","max","min","retry","return","window"],"shared_count":14,"explanation":"cosine similarity over canonical identifier/keyword terms; shared: backoff, base, break, compute, for, function, if, let, math, max, min, retry, return, window"}],"stats":{"root":"tree","mode":"semantic","index":"loaded","index_bytes":1648,"files":6,"dirs":2,"reused_files":6,"updated_files":0,"added_files":0,"removed_files":0,"renamed_files":0,"scanned":5,"total_matches":5,"returned":2,"elapsed_ms":15.393539}}
```

Short 4-token query (`wait = baseDelay;`) in a `.txt` file: zero fingerprints, full-scan fallback, language `unknown`, and broad shape-only matches (5 total matches before `--top 2`):

```sh
$ gprobe query tree --query short.txt --cache index.gpb --top 2
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"short.txt","mode":"structural","language":"unknown","tokens":4,"fingerprints":0,"min_shape":0.65},"matches":[{"path":"src/exact.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":3,"matched_tokens":4,"query_tokens":4},{"path":"src/partial.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":2,"matched_tokens":4,"query_tokens":4}],"stats":{"root":"tree","mode":"structural","index":"loaded","index_bytes":1648,"files":6,"dirs":2,"reused_files":6,"updated_files":0,"added_files":0,"removed_files":0,"renamed_files":0,"candidates":6,"verified":6,"total_matches":5,"returned":2,"elapsed_ms":60.319693}}
```

Pattern mode (relational shape pattern with captures; the pattern file is `function $fn ( ... ) { ... $fn ( ... ) ... }`):

```sh
$ gprobe query rec2 --query rec.pat --cache rec2.gpb --mode pattern --top 3
{"schema":"gprobe.result.v1","ok":true,"mode":"pattern","query":{"path":"rec.pat","mode":"pattern","language":"unknown","tokens":21,"pattern_tokens":9,"wildcards":4,"variables":1},"matches":[{"path":"src/rec.js","mode":"pattern","kind":"pattern","language":"javascript","score":0.2647,"line":1,"matched_tokens":34,"pattern_tokens":9,"captures":{"fn":"fact"},"explanation":"structural token-shape pattern match; captures: fn=fact"}],"stats":{"root":"rec2","mode":"pattern","index":"rebuilt","index_bytes":473,"files":1,"dirs":2,"reused_files":0,"updated_files":0,"added_files":1,"removed_files":0,"renamed_files":0,"scanned":1,"total_matches":1,"returned":1,"elapsed_ms":42.231077}}
```

Language-profile example (`langs/sample.sql` has a doubled-quote string `'O''Brien'`; its `language` is `sql`):

```sh
$ gprobe query langs --query langs/sample.sql --cache langs.gpb --top 2
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"langs/sample.sql","mode":"structural","language":"sql","tokens":15,"fingerprints":1,"min_shape":0.65},"matches":[{"path":"sample.sql","mode":"structural","kind":"exact","language":"sql","score":1.0,"shape":1.0,"exact":1.0,"line":1,"matched_tokens":15,"query_tokens":15}],"stats":{"root":"langs","mode":"structural","index":"rebuilt","index_bytes":1720,"files":8,"dirs":1,"reused_files":0,"updated_files":0,"added_files":8,"removed_files":0,"renamed_files":0,"candidates":1,"verified":1,"total_matches":1,"returned":1,"elapsed_ms":74.955077}}
```

Opt-in delta sidecar: after adding a file, `index --delta` leaves the base `GPIDX003` bytes untouched (`base_unchanged=yes`) and writes a small sidecar; the next query auto-applies it and reports the combined snapshot:

```sh
$ gprobe index d --cache d.gpb --incremental --delta
{"schema":"gprobe.index.v1","ok":true,"root":"d","cache_path":"d.gpb","mode":"updated","dirs":2,"files":3,"tokens":130,"stored_fingerprints":20,"kept_fingerprints":10,"postings":20,"index_bytes":764,"reused_files":2,"updated_files":0,"added_files":1,"removed_files":0,"renamed_files":0}
$ gprobe query d --query query.ts --cache d.gpb --top 5 --receipt
{"schema":"gprobe.result.v1","ok":true,"mode":"structural","query":{"path":"query.ts","mode":"structural","language":"typescript","tokens":60,"fingerprints":10,"min_shape":0.65},"matches":[{"path":"src/a.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":1,"matched_tokens":60,"query_tokens":60},{"path":"src/c.ts","mode":"structural","kind":"exact","language":"typescript","score":1.0,"shape":1.0,"exact":1.0,"line":1,"matched_tokens":60,"query_tokens":60}],"receipt":{"deterministic":true,"ordering":"score desc, exact desc, fid asc, line asc","index":{"format":"GPIDX003","version":3,"snapshot":"fnv64:43782c68639229db","bytes":764,"files":3,"dirs":2},"prefilter":{"strategy":"fingerprint_postings","candidates":2,"verified":2,"skipped":1}},"stats":{"root":"d","mode":"structural","index":"loaded","index_bytes":764,"files":3,"dirs":2,"reused_files":3,"updated_files":0,"added_files":0,"removed_files":0,"renamed_files":0,"candidates":2,"verified":2,"total_matches":2,"returned":2,"elapsed_ms":47.901846}}
```

3-token query error (exit code 2):

```json
{"schema":"gprobe.result.v1","ok":false,"error":{"code":"query_too_short","message":"query needs at least 4 tokens"}}
```

Gated option errors (exit code 2):

```json
{"schema":"gprobe.result.v1","ok":false,"error":{"code":"usage","message":"--context requires structural query mode"}}
```

### `gprobe query` result (`gprobe.result.v1`)

Top-level fields:

| Field | Description |
| --- | --- |
| `schema` | `"gprobe.result.v1"` |
| `ok` | `true` on success, `false` on error |
| `mode` | `"structural"`, `"pattern"`, `"semantic"`, or `"patch"` (top level) |
| `disclaimer` | Patch mode only: review-assistant disclaimer string |
| `query` | Query metadata object |
| `matches` | Array of ranked matches (empty array on success with none) |
| `stats` | Index/search statistics |
| `error` | `{code, message}` only when `ok` is false |

`query` object fields:

| Field | Mode | Description |
| --- | --- | --- |
| `path` | query modes | Query path string as supplied to `--query` (absent in patch mode) |
| `mode` | all | `"structural"` / `"pattern"` / `"semantic"` / `"patch"` |
| `source` | patch | `"diff"` or `"before_after"` |
| `language` | all | Detected query language string |
| `tokens` | query modes | Normalized query token count (≥ 4 for structural/semantic; ≥ 1 non-wildcard for pattern) |
| `before_tokens`, `after_tokens` | patch | Token counts of the pre-fix and post-fix patch spans |
| `changed_before_tokens`, `changed_after_tokens` | patch | Token counts in the trimmed changed span on each side |
| `excluded_path` | patch | Diff target relative path excluded by `--diff`, or `""` for before/after |
| `fingerprints` | structural, semantic | Winnowed query fingerprint count (0 for <14 tokens) |
| `min_shape` | structural | Effective structural threshold |
| `explain` | structural | Present as `true` when `--explain` or `--diff` was requested |
| `diff` | structural | Present as `true` when bare query `--diff` was requested |
| `per_file` | structural | Present with the requested N when `--per-file N` was passed |
| `cross_language` | structural | Present as `true` when `--cross-language` was requested |
| `pattern_tokens` | pattern | Non-wildcard pattern token count |
| `wildcards` | pattern | Effective wildcard gaps between segments |
| `variables` | pattern | Distinct `$name` metavariables |
| `terms` | semantic | Number of distinct canonical query terms |
| `min_score` | semantic | Effective semantic threshold |

Structural match fields: `path` (relative, `/` separators, no leading `./`), `mode` (`"structural"`), `kind` (`"exact"` | `"renamed"` | `"partial"`), `language` (indexed file language), `score`, `shape`, `exact`, `line` (1-based line of first matched candidate raw token), `matched_tokens` (run length), `query_tokens`. When `--explain`/`--diff` is requested, structural matches also include `explanation` and `drift` (`block`, `summary`, `changes`, `truncated`; plus `diff` with `--diff`) as described in [Explainable drift and multi-match](#explainable-drift-blocks-and-multi-match-v16). With `--cross-language`, structural matches additionally include `token_shape` and `role_shape` and always include an `explanation` containing `cross-language structural similarity, not semantic equivalence`; `shape` is the role coverage used for thresholding, `score = 0.70 * role_shape + 0.30 * exact`, and the explanation appends drift details when `--explain`/`--diff` is also set.

Pattern match fields: `path`, `mode` (`"pattern"`), `kind` (`"pattern"`), `language` (indexed file language), `score` (compactness `pattern_tokens / matched_tokens`), `line` (1-based line of first matched token), `matched_tokens` (span including gap tokens), `pattern_tokens`, `captures` (object keyed by variable name without `$`), `explanation` (`"structural token-shape pattern match"` plus optional captures).

Semantic match fields: `path`, `mode` (`"semantic"`), `kind` (`"semantic"`), `language`, `score`, `query_coverage`, `shared_terms` (sorted canonical term names), `shared_count`, `explanation` (human-readable string starting `"cosine similarity over canonical identifier/keyword terms; shared: ..."`).

Patch match fields: `path`, `mode` (`"patch"`), `kind` (`"patch_sibling"`), `language`, `score`, `shape` (matched pre-fix token coverage), `raw` (raw-token agreement ratio), `line` (1-based line of first matched candidate raw token), `matched_tokens`, `query_tokens` (pre-fix token count), `explanation` (review reminder string).

`stats` fields:

| Field | Modes | Description |
| --- | --- | --- |
| `root` | all | Root argument (trailing slashes trimmed) |
| `mode` | all | `"structural"` / `"pattern"` / `"semantic"` / `"patch"` |
| `index` | all | `"rebuilt"` / `"updated"` / `"loaded"` |
| `index_bytes` | all | Size of index file read |
| `files` | all | Indexed file count |
| `dirs` | all | Directory manifest entry count (includes root) |
| `reused_files`, `updated_files`, `added_files`, `removed_files`, `renamed_files` | all | File accounting from the index action (full rebuild counts all indexed files as added, reuse 0; loaded reports reused = files) |
| `candidates` | structural | Candidate files collected from postings or fallback |
| `verified` | structural | Candidates successfully re-read and tokenized for verification |
| `scanned` | pattern, semantic, patch | Files successfully re-read/tokenized in the live scan after the advisory bloom preflight (v1.4 semantics change; files skipped as definite non-candidates are not counted) |
| `preflight_skipped` | patch | Files skipped by bloom preflight or the raw-anchor check before tokenization |
| `excluded_files` | patch | Indexed files excluded because they match the diff target path (0 for before/after) |
| `total_matches` | all | Matches found before `--top` cap |
| `returned` | all | Matches emitted after `--top` cap |
| `elapsed_ms` | all | Wall-clock processing time in milliseconds |

### `gprobe index` result (`gprobe.index.v1`)

`gprobe index` writes only the index and emits:

```json
{"schema":"gprobe.index.v1","ok":true,"root":"tree","cache_path":"index.gpb","mode":"rebuilt","dirs":2,"files":5,"tokens":225,"stored_fingerprints":35,"kept_fingerprints":15,"postings":35,"index_bytes":1367,"reused_files":0,"updated_files":0,"added_files":5,"removed_files":0,"renamed_files":0}
```

Fields: `schema` (`"gprobe.index.v1"`), `ok`, `root`, `cache_path`, `mode` (`"rebuilt"` | `"updated"` | `"unchanged"`), `dirs`, `files`, `tokens` (total normalized tokens in indexed files), `stored_fingerprints` (per-file fingerprint entries collected before DF filtering), `kept_fingerprints` (unique hash-table keys with `df <= 128`), `postings` (unique kept fingerprint/file postings), `index_bytes`, and incremental accounting `reused_files`, `updated_files`, `added_files`, `removed_files`, `renamed_files`.

### Errors

Errors exit with code `2` and emit JSON:

```json
{"schema":"gprobe.result.v1","ok":false,"error":{"code":"query_too_short","message":"query needs at least 4 tokens"}}
```

Error codes: `usage`, `root_missing`, `query_read_failed`, `query_binary`, `query_too_large`, `query_too_short`, `pattern_empty`, `pattern_too_complex`, `patch_read_failed`, `patch_invalid`, `patch_too_large`, `patch_binary`, `patch_empty`, `patch_too_short`, `patch_nochange`, `cache_write_failed`, `cache_read_failed`, `cache_corrupt`.

---

## Semantic mode

Use semantic mode when you want deterministic lexical similarity across identifiers/literals/shapes rather than structural clones:

```sh
gprobe query ./repo --query examples/retry.ts --mode semantic --min-score 0.20 --top 10
```

Key properties and limits:

- Not neural embeddings, no trained model, no vector database; scores depend only on canonical terms and term weights in `gprobe.goose`.
- Splits camelCase/snake_case/digit/dollar boundaries, lowercases ASCII words of length 2–64, and folds a fixed 17-concept synonym table; words not in the table remain their own canonical term.
- Weights identifiers `1.0` and language keywords `0.15`; repeated terms accumulate; score is unnormalized TF cosine similarity (no IDF, no positional semantics).
- `shared_terms` are the canonical terms shared with the query (sorted); `query_coverage` is the shared query term weight divided by total query term weight.
- Live-scans indexed files on every semantic query with the advisory bloom prefilter; raises no structural candidates and does not use the fingerprint postings for candidate reduction.
- Common keywords or a shared synonym can match unrelated code; short queries and the default `min_score` of `0.15` are especially permissive. Raise `--min-score` for precision.
- Language detection/lexer caveats still apply; tokens that are not identifiers or keywords (strings, numbers, punctuation) contribute nothing to semantic terms.

---

## Incremental index updates

`gprobe` v3 stores directory entries (`relative path`, `mtime_ns`, `ctime_ns`) and per-file metadata (`size`, `mtime_ns`, `ctime_ns`, detected `language`, token count, fingerprint slice). It uses metadata in two ways:

- **`gprobe index <root>`** (no `--full`/`--refresh`): if a compatible `GPIDX003` cache exists for the same root, runs an incremental metadata diff. Unchanged paths with equal `size + mtime_ns + ctime_ns + language` reuse stored token count and fingerprints without opening/re-tokenizing the file. For an unknown extension, the old shebang-derived language is adopted only when the file metadata is unchanged, so an edited file re-runs shebang detection. Changed/new files are re-tokenized. Vanished old records and new paths with equal `size + mtime_ns` and compatible language are paired by a rename heuristic and their fingerprints reused (`renamed_files`). Output `mode` is `"unchanged"` or `"updated"`; a full rebuild reports `"rebuilt"`. Initial build counts indexed files in `added_files`; full rebuild also counts all indexed files as added with `reused_files: 0`.
- **`gprobe query <root>` default**: loads a compatible cache, validates the directory manifest only (relative directory paths + mtimes + ctimes), and loads it if valid (`stats.index: "loaded"`). If directory metadata differs (add/remove/rename), it runs the incremental metadata diff and reports `"updated"` if anything changed, reusing unchanged files rather than rebuilding from scratch.
- **`gprobe query --incremental`**: runs the metadata diff even when directory metadata is unchanged, detecting in-place edits by file size/mtime/ctime/language changes. Unchanged files are reused.
- **`gprobe query --trust`**: skips directory validation and uses the parsed cache immediately (`"loaded"`), even if files/directories changed. It still validates cache structure and root (including metadata bounds and posting-chain validity); corrupt/missing/incompatible caches are rebuilt. Conflicts with `--incremental`.
- **`--refresh` / `--full`**: force full re-tokenization and index rewrite (`"rebuilt"` on index, `"rebuilt"` in query stats). Take precedence over `--incremental` if combined.

Important caveats:

- Default validated queries only check directory mtime+ctime, so **in-place edits to existing files do not change directory metadata** and are not noticed by a default query; use `--incremental`, `gprobe index`, or `--full`/`--refresh`.
- The metadata diff assumes equal `size + mtime_ns + ctime_ns + language` means unchanged content. Ordinary same-size/same-mtime in-place writes change ctime and are detected, but an edit also preserving/restoring ctime (or rapid changes within filesystem timestamp granularity/races) can still be missed; `--full`/`--refresh` guarantees re-tokenization.
- The rename heuristic pairs vanished and new paths by equal size/mtime/compatible language (not ctime, since rename ctime behavior varies); collisions (multiple equal-size/mtime files) can theoretically reuse another file's fingerprints. `--full`/`--refresh` avoids this.
- Incremental updates to the canonical index rewrite the complete `GPIDX003` file and recompute document frequencies/hash table/postings across all files; they reuse per-file tokenization/fingerprints, not append-only storage. An opt-in `--delta` update instead leaves the base index untouched and records changed records in a bounded sidecar (see [Delta index sidecar](#delta-index-sidecar-v18)).
- A no-op incremental run (unchanged directory manifest, all files matching metadata, and a valid bloom sidecar matching the index) returns `mode: "unchanged"` without rewriting the index or bloom and without recomputing DF/postings. This fast path is observable in benchmarks (no-op median 10.1 s vs a 26.2 s one-run full rebuild, ~2.6× faster, on the 4,950-file Django tree in the final pinned run) and preserves byte-identical caches.
- Caches written by `GPIDX001` (version 1), `GPIDX002` (version 2), or with different K/W/DF_CAP/root are rejected and trigger a full rebuild. Atomic file writing prevents partially written caches.
- The advisory bloom sidecar `<cache>.bloom` (`GPBLM005`) is written best-effort alongside a successfully written index. Reused unchanged files copy a matching sidecar entry, while renamed/updated/new files rebuild their entry from live content; a missing, old, or corrupt sidecar is regenerated by reading reused files without changing the index's `mode`/accounting. Queries treat the sidecar as advisory: missing/unreadable/corrupt/stale entries simply fall back to live file scans. Its trailing checksum is non-cryptographic FNV-1a 64-bit for accidental corruption detection, not authentication. An `--incremental --delta` update does **not** rewrite the bloom sidecar; its stale entries remain sound because a query rejects any sidecar entry whose `(size, mtime, ctime)` no longer matches the effective (delta-applied) index metadata, and missing entries fall back to live scans.

---

## Delta index sidecar (v1.8)

`gprobe index <root> --cache <file> --incremental --delta` (or plain `--delta` when a compatible base cache already exists) is an **opt-in** storage optimization. It keeps the base `GPIDX003` file byte-identical and writes a sidecar at `<cache>.delta` containing only changed records. The default CLI/plugin/MCP behavior, canonical rebuilds, and `GPIDX003` remain unchanged; delta is not exposed by the plugin or MCP wrapper.

Sidecar format (`GPDLT001`, all integers little-endian, FNV-1a 64-bit footer):

```text
magic "GPDLT001"
u32 root_len + root bytes
u64 base_cache_hash              # FNV-1a 64 over the base GPIDX003 bytes
u32 ndirs
  ndirs × { i64 dir_mtime_ns, i64 dir_ctime_ns }   # full directory overlay
repeated operations, concatenated:
  kind = 1 (upsert): u8 kind, u32 rel_len, rel bytes,
                     i32 dir_id, i32 tokens, i32 language,
                     i64 size, i64 mtime_ns, i64 ctime_ns,
                     u32 fp_len, u64 fp_len × fingerprints
  kind = 2 (delete): u8 kind, u32 rel_len, rel bytes
u64 fnv64(all preceding bytes)   # checksum trailer
```

- **Bounds:** at most **256** total operations (existing sidecar ops plus newly emitted ops) and **1 MiB** total sidecar bytes; upsert fields are validated with the same ranges as `GPIDX003` (file count/token/fingerprint bounds, valid relative paths/names, directory ids).
- **Read path:** after parsing the base `GPIDX003`, queries compute its FNV-1a hash and look for `<cache>.delta`. A sidecar is applied only if magic, checksum, root, base hash, directory count, and all operations validate; upsert/delete ops are replayed sequentially over the loaded base records, then document frequencies/hash table/postings are rebuilt in memory. Invalid, corrupt, mismatched-base, or absent sidecars are silently ignored (base index still works).
- **Write path / fallback:** `--delta` writes the sidecar atomically only when the directory layout is unchanged (same directory paths/order), the base hash is available, and the operation/size limits are respected. Any mismatch, overflow, or write failure falls back to the canonical `finalize_index` rewrite and deletes the stale `.delta` sidecar. Canonical rebuilds and non-delta incremental updates also delete an existing `.delta` sidecar.
- **Receipts:** with a valid delta applied, `receipt.index.snapshot` combines the base snapshot hash with the delta hash (`fnv64:`), so the receipt changes when the delta changes even though the base `GPIDX003` bytes stay fixed.
- **Trade-offs:** queries that apply a delta spend extra work parsing the sidecar and rebuilding tables in memory; delta indexes are best for small edits between rebuilds and are not a replacement for periodic canonical compaction. Use `gprobe index --full`/`--refresh` to compact back to a single base cache.

## OpenCode integration

The plugin at `opencode-plugin/index.ts` uses the OpenCode V2 server plugin API:

```ts
import { Plugin } from "@opencode/plugin"

export default Plugin.define({
  id: "gprobe",
  async setup(ctx) {
    await ctx.tool.transform((editor) => {
      editor.namespace({ name: "gprobe", description: "..." })
      editor.add({ name: "search", /* JSON schema + executor */ })
    })
  },
})
```

Copy it to `~/.config/opencode/plugins/gprobe.ts` (or a project's `.opencode/plugins/gprobe.ts`). OpenCode auto-discovers the file; no `opencode.jsonc` entry is required.

Registered tool: **`gprobe_search`** in namespace **`gprobe`**.

Binary resolution: plugin option `binary` (passed via `ctx.options`, e.g. `{ "binary": "/path/to/gprobe" }`), else environment `GPROBE_BIN`, else `~/.local/bin/gprobe`. The plugin runs `gprobe` with structured argv via `execFile` (no shell), honors `context.signal` for cancellation, parses JSON stdout, verifies `schema === "gprobe.result.v1"` / `ok` / `matches` shape, and returns the JSON as tool content. CLI errors with `ok: false` are returned as structured JSON.

### Set up with an AI agent (copy-paste prompts)

Paste one of these prompts into an OpenCode chat that can run shell commands. The agent will check prerequisites, run the commands, and report what it installed. Reload or restart OpenCode afterward so the plugin loads; the tools appear as `gprobe_search` and `gprobe_graph`.

**1. Full setup from scratch (machine-wide)**

```text
Set up gprobe from https://github.com/ItsMebun/gprobe on this machine for OpenCode, following its README. Check for git, python3, make, a C compiler, and Goose (goose --version). If Goose is missing, install an official Goose release under ~/.local/bin or build it from source; ask me before any command that needs sudo. Clone gprobe to ~/gprobe (do not overwrite an existing checkout without asking), then run goose check gprobe.goose, goose build gprobe.goose, python3 tests/run_tests.py, and make install. make install must place the binary at ~/.local/bin/gprobe and the OpenCode plugin at ~/.config/opencode/plugins/gprobe.ts. Verify gprobe version works and ~/.local/bin is on PATH. Do not install optional zword or modify system-wide files unless I ask. Report installed paths, the test result, and remind me to restart/reload OpenCode so the gprobe_search and gprobe_graph tools appear.
```

**2. Add gprobe to an existing OpenCode project (project-scoped plugin)**

```text
Add gprobe to this OpenCode project using a project-scoped plugin. Locate a local gprobe checkout or clone https://github.com/ItsMebun/gprobe to a directory outside my project (ask before overwriting any existing checkout), so you have opencode-plugin/index.ts. Use the gprobe binary from GPROBE_BIN or ~/.local/bin/gprobe; if neither exists, build it in that checkout with goose check gprobe.goose and goose build gprobe.goose (ask me for help if Goose is missing) and install it to ~/.local/bin with make install. Copy opencode-plugin/index.ts to .opencode/plugins/gprobe.ts in this project; if that file already exists, back it up and ask me before replacing it. OpenCode auto-discovers the plugin, so do not edit opencode.jsonc. Verify the plugin file and binary exist and are readable/executable. Do not modify files outside this project or system-wide configuration. Report what you changed and remind me to reload/restart OpenCode and confirm the gprobe_search and gprobe_graph tools are available.
```

**3. Optional zword binary lens**

```text
Enable and verify the optional zword binary lens for gprobe. zword is external and must not be vendored. Check zword --version and ZWORD_BIN; gprobe requires zword 0.2.x with patch >= 0.2.6 and the read-only analysis commands listed in the gprobe README. If no compatible zword is installed, download an official prebuilt release for this OS/architecture from https://github.com/sai2fast/zword and put the binary at ~/.local/bin/zword or ~/zword-bin/zword (ask before building from source or using sudo). Set ZWORD_BIN to its path or ensure it is on PATH. Run gprobe zword status and verify status is ready, the version is compatible, and required capabilities are true. If I have not given you a test root, query file, and binary, ask me for them, then smoke-test with gprobe query ROOT --query FILE --binary BINARY --bounded-engine --max-functions 5 and confirm partial/incomplete analysis is reported accurately and no_evidence is not written. Do not enable graph persistence or change system-wide configuration unless I ask.
```

Tips:

- Run the prompt from the directory where you want the agent to work; review each command it proposes if you are cautious about installs.
- The project-scoped prompt still needs a working `gprobe` executable (`GPROBE_BIN` or `~/.local/bin/gprobe`); it only avoids the global OpenCode plugin install.
- The zword prompt is optional and independent: gprobe source search, patch, and graph workflows work without zword.
- If the agent gets stuck, point it to the [Build from source](#build-from-source), [Install](#install), [OpenCode integration](#opencode-integration), and [MCP stdio wrapper](#mcp-stdio-wrapper) sections of this README.

### Input schema

| Field | Type | Description |
| --- | --- | --- |
| `root` | string | Directory to search; relative paths resolve from project directory; defaults to current project location |
| `query_path` | string | Path to query code file; absolute or relative (checked relative to `root`, then project directory) |
| `snippet` | string | Inline code or pattern used as the query (written to a temporary `query.txt` file, cleaned up after the call); must be non-empty; ≥4 tokens for structural/semantic, ≥1 non-wildcard token for pattern |
| `diff_path` | string | Patch mode: unified diff path (resolved relative to `root`, then project directory); invokes `gprobe patch --diff`. Cannot combine with query inputs or `before_path`/`after_path` |
| `before_path` | string | Patch mode: pre-fix code path; must be paired with `after_path`; invokes `gprobe patch --before ... --after ...` |
| `after_path` | string | Patch mode: post-fix code path; must be paired with `before_path` |
| `mode` | `"structural"` \| `"semantic"` \| `"pattern"` | Query mode; default `structural` (the plugin validates this enum before invocation). Pattern mode returns `captures`, `pattern_tokens`, `line`, `matched_tokens`, and `explanation`. Not accepted with patch inputs |
| `refresh` | boolean | Force full rebuild before search; alias of `full` |
| `full` | boolean | Force full index rebuild instead of reusing unchanged files; same effect as `refresh` |
| `incremental` | boolean | Force metadata diff (size/mtime_ns/ctime_ns/language) even when directory metadata matches, reusing unchanged fingerprints; conflicts with `trust_index` |
| `trust_index` | boolean | Skip directory-mtime validation and query cached snapshot immediately; conflicts with `incremental` |
| `top` | integer 1–100 | Maximum matches returned (default 20). Plugin schema caps at 100; CLI accepts up to 1000 |
| `min_shape` | number 0–1 | Structural mode only: minimum shape coverage (default 0.65) |
| `min_score` | number 0–1 | Semantic mode only: minimum cosine similarity (default 0.15) |
| `explain` | boolean | Structural mode only: include per-match `explanation`, block context, and token drift classifications; rejected with semantic/pattern |
| `diff` | boolean | Structural mode only: include unified-style token diff lines in `drift.diff`; implies `explain`; rejected with semantic/pattern |
| `per_file` | integer 1–100 | Structural mode only: maximum non-overlapping matches per file (default 1); rejected with semantic/pattern |
| `cross_language` | boolean | Structural mode only: opt-in lexical role-shape matching across languages (`token_shape` + `role_shape`, not semantic equivalence) |
| `context` | integer 0–20 | Structural mode only: include `span` and `N` lines of context around each match; requires JSON output |
| `receipt` | boolean | Add deterministic `receipt` with index snapshot and prefilter counts; query/patch only; rendering includes it in JSON or Markdown |
| `format` | `"json"` \| `"markdown"` | Output rendering (default `json`); `markdown` returns a readable report with drift/block summary and diff lines. CLI error JSON remains structured JSON |

For query modes, provide exactly one of `query_path` or `snippet`; both or neither returns structured tool error (`ambiguous_query` / `missing_query`). For patch mode, provide `diff_path` or both `before_path` and `after_path` (patch inputs combined with query inputs/mode return `invalid_options`; incomplete patch inputs return `missing_patch_input`). Invalid query `mode` returns `invalid_mode`; `explain`, `diff`, `per_file`, `cross_language`, or `context` with a non-structural `mode` returns `invalid_options`; `per_file` outside 1–100, `context` outside 0–20, or invalid `format` returns `invalid_options`; `receipt` with patch inputs is passed through (valid), `receipt` with no query/patch inputs is not reachable; `incremental` + `trust_index` returns `invalid_options`; blank snippet returns `empty_snippet`. Spawn/parse failures return `gprobe_unavailable`, `gprobe_output_invalid`, or `gprobe_invocation_failed`. The plugin passes `--context N` and `--receipt` to the CLI and renders `span`, `context.lines`, and `receipt` in Markdown output. Patch results include the CLI `disclaimer`; the plugin returns them as JSON without removing it (or renders it in Markdown when `format: "markdown"`).

The plugin does not pass `--cache`, so it uses `gprobe`'s default cache location (`$GPROBE_CACHE_DIR` if set in the server environment, else `~/.cache/gprobe/gprobe-<hash>.gpb`).

The single-file global install at `~/.config/opencode/plugins/gprobe.ts` was originally live-tested with OpenCode v2.6.6; the current revision's plugin options (including `context`, `receipt`, `cross_language`, and Markdown rendering) are covered by `tests/run_tests.py`'s plugin-contract source check, but a live OpenCode server was not re-tested in this revision. The project-scoped and packaged-plugin-directory options below are documented integration paths; the MCP stdio wrapper is covered by a standalone stdio test (initialize, notifications, tools/list, JSON+Markdown calls, context/receipt, patch, errors).

### When the agent should use it

- Use `gprobe_search` in `structural` mode when you have a function or code block and want to find exact, renamed, or near-duplicate implementations, including across languages by token shape.
- Use `gprobe_search` in `pattern` mode when you know the token shape or a relation but not a full example — recursive self-calls, repeated identifiers (`$fn ( $x , $x )`), required control-flow tokens with `...` gaps, or cross-language shapes. Remember it is a token-shape pattern, not an AST grammar, and it scans indexed files live.
- Use `gprobe_search` in `semantic` mode when you want deterministic lexical/canonical-term similarity (for example renamed concepts with shared words/synonyms), accepting that it is not neural semantic understanding.
- Use structural `explain`/`diff` when you need to review *what changed* between the query and a candidate (renames, literals, inserted/deleted/moved tokens) rather than only a match score; use `per_file` when a file may contain several distinct occurrences of the same shape, and `format: "markdown"` when a readable report is more useful than raw JSON.
- Use `gprobe_search` patch inputs (`diff_path` or `before_path`+`after_path`) after fixing a bug pattern to find other files with the pre-fix token shape for manual review; treat results as leads, not proof, and do not auto-apply changes.
- Use normal `grep`/regex for short phrases, exact identifiers, logs, and error messages; use longer queries/`min_score`/`min_shape` to reduce short-query false positives.

### Alternative integration paths

- **Project plugin:** copy `opencode-plugin/index.ts` to `<repo>/.opencode/plugins/gprobe.ts`.
- **Packaged local plugin:** place a `package.json` + `index.ts` in `~/.config/opencode/plugins/gprobe-package/` and list it under `plugins` in `opencode.jsonc`, optionally passing `{ "binary": "/path/to/gprobe" }`.
- **MCP server:** `mcp/gprobe_mcp.py` is a thin newline-delimited JSON-RPC 2.0 stdio wrapper exposing `gprobe_search` for non-OpenCode MCP clients; see [MCP stdio wrapper](#mcp-stdio-wrapper). The V2 plugin is preferred for OpenCode because it registers the typed tool directly.

---

## MCP stdio wrapper

`mcp/gprobe_mcp.py` is a **thin protocol adapter** (Python 3, standard library only): all indexing, matching, ranking, and JSON output stay in the compiled Goose binary. It speaks newline-delimited JSON-RPC 2.0 over stdio and exposes `gprobe_search` (with the same argument names, validation, JSON results, and Markdown rendering as the OpenCode plugin) and `gprobe_graph` (graph actions with 25-node/50-edge/16 KiB caps, truncation markers, and compact Markdown rendering); the schemas mirror `opencode-plugin/index.ts`. It makes no network requests and invokes the binary with an argument vector, never a shell command string.

```text
initialize                     -> protocolVersion (echoed), capabilities.tools, serverInfo gprobe-mcp 1.11.0
notifications/initialized      -> no response
ping                           -> {}
tools/list                     -> gprobe_search and gprobe_graph tools + input schemas
tools/call {name, arguments}   -> MCP content [{type:text, text: JSON or Markdown}]
```

Configuration:

- Binary resolution: `GPROBE_BIN` environment variable, else `~/.local/bin/gprobe`. If it cannot be spawned, the tool result is an `isError: true` structured JSON error (`gprobe_unavailable`).
- Arguments: `root` (defaults to the wrapper process's current working directory), `query_path`/`snippet` or patch `diff_path`/`before_path`+`after_path`, `mode`, `refresh`/`full`/`incremental`/`trust_index`, `top` (1–100), `min_shape`, `min_score`, `explain`, `diff`, `per_file`, `cross_language`, `context` (0–20), `receipt`, and `format` (`json`|`markdown`). Search arguments also accept `binary_path`, `graph`, `graph_space`, `bounded_engine`, `max_functions`, and `offset` (same caps as the plugin). `gprobe_graph` accepts `action` (`stats`, `entities`/`nodes`, `expand`, `path`, `connect`, `explain`, `contradictions`, `diff`, `export`, `forget`) plus `space`, `root`, `query_path`, `snippet`, `binary_path`, `binary_old`, `binary_new`, `cache_dir`, `node`, `from`, `to`, `edge`, `type`, `relations`, `depth`, `max_hops`, `limit`, `since`, `ttl`, `record_negative`, `complete`, `bounded_engine`, `max_functions`, `offset`, `format` (`json`|`markdown`), and `export_format` (`json`|`jsonl`|`mermaid`). Graph agent outputs are capped at 25 nodes, 50 edges and 16384 bytes with explicit `caps`, `truncated` and `output_truncated` markers. There is no `--cache` option for source search; binary/graph calls use `cache_dir`/`$GPROBE_CACHE_DIR` or the default cache directory (`~/.cache/gprobe/...`).
- Relative `query_path`/patch paths are resolved against `root`, then the wrapper's working directory; an inline `snippet` is written to a temporary file and removed after the call (same behavior as the plugin).
- The wrapper does not add `--delta`; delta remains CLI-only. Errors from the CLI (`ok:false`) are returned as structured JSON content with `isError: true`; unknown tools/methods return JSON-RPC errors (`-32602`/`-32601`).

Example stdio session (newline-delimited; second line is a notification and gets no response):

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gprobe_search","arguments":{"root":"tree","query_path":"query.ts","top":1,"receipt":true}}}' \
  | python3 mcp/gprobe_mcp.py
```

The first response is `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"gprobe-mcp","version":"1.11.0"}}}`; the second wraps the `gprobe.result.v1` JSON (including `receipt`) in `content[0].text`. Configure an MCP client to run `python3 /path/to/mcp/gprobe_mcp.py` (optionally with `GPROBE_BIN`).

---

## Tests

```sh
goose build gprobe.goose
python3 tests/run_tests.py
```

The suite has **60 tests** and compares output with `tests/ref_impl.py`, an independent brute-force Python implementation of the query semantics (including language-aware lexer rules, interpreter-basename shebangs, shell `#` word rules, adaptive partial floor, deterministic semantic search with score snapping, and relational pattern compilation/matching).

Coverage includes:

- empty trees, no-match queries, wrong-shape candidates
- exact / renamed / literal-changed / whitespace-and-comment-reformatted / partial clones
- score ranking, `--min-shape`, `--min-score`, and `--top`
- Unicode paths round-tripped through JSON
- binary file skipping and binary query rejection
- symlink skipping (file, directory, broken link)
- permission-denied directories (executed as uid/gid `65534` via `setpriv`)
- short/missing/invalid query and usage errors (including 4-token floor and 2/3-token rejection)
- incremental add/remove/rename, in-place edit via `--incremental`, index CLI `unchanged`/`updated`/`--full`, larger 40-file reuse counts, stale/default and `--refresh`/`--trust`
- incremental-vs-full equivalence across 6 mutation stages (same-size+mtime edit, shrink/blank/remove/revive/add-binary, shebang language change, renames/extension change, binary replacement): incremental cache bytes, structural matches, and semantic matches must equal a fresh full rebuild
- same-size + same-mtime in-place edit detected via `ctime_ns` by `index`/`--incremental`; default snapshot remains loaded without metadata diff
- language-aware lexing: Python `#`, triple strings/docstrings, `//` floor division, strict interpreter-basename shebang detection; C preprocessor `#include`/`#define`, C++ detection; Go raw backtick strings, TS/JS template literals; shell `#` rules (`${#var}`, `foo#bar`) plus YAML/TOML/Ruby `#` comments and unknown fallback
- short snippets 4–14 tokens indexed/found exactly, zero-fingerprint fallback, adaptive partial floor (`ceil(0.65q)`), short `.txt` plugin-like snippets
- pattern mode: relational recursion with scope-aware gaps rejecting non-recursive/cross-function decoys; cross-language loops and shape rules (keywords/NUM/STR/literal identifiers); repeated `$name` equality with backtracking; failed-state memo regression for repeated wildcard gaps; `...` normalization; captures and compactness score; one-token and `$_` any-token patterns; `pattern_empty`/`pattern_too_complex`; live scan with `--trust` and `--incremental`; comments/strings ignored; independent reference agreement; plugin contract
- advisory bloom sidecar: skips definite pattern/semantic misses while reporting reduced `stats.scanned`; respects canonical semantic synonyms; detects in-place edits under `--trust`; falls back safely on missing/corrupt/checksum-flipped/old sidecars; regenerates sidecar for unchanged caches without marking the index updated; and rekeys entries after rename
- patch mode: diff-derived pre-fix span and schema; diff-target and already-fixed copy exclusion for same-shape raw and structural changes; literal-change no-anchor behavior; bloom preflight skips for changed-span anchors; live in-place edits under `--trust`; before/after Python mode; usage/read/invalid/empty/short/no-change/token-limit errors
- explainable drift/block/ANSI mode: default structural schema unchanged; `--explain` and `--diff` gated fields; brace block lines; `rename`/`literal`/`insert`/`delete`/`move` classes and diff lines; `--format ansi`/`--ansi` gating; invalid option combinations; Python indentation, Ruby keyword, and shell brace/keyword block scopes; partial-edge `gap` classification; multi-match `--per-file` cap/top/overlap/line behavior and plugin drift schema/Markdown contract
- cross-language role shapes: JS/Rust/Go `function`/`fn`/`func` alignment with `role_shape=1.0` versus distinct `token_shape`, role-shape `--min-shape` thresholding, Python `True`/`False`/`None` versus JS `true`/`false`/`null` literal roles, gated `--explain`/`--diff`/ANSI output and caveat, per-language self-match conformance for all 12 language profiles, rejection of non-structural/patch/index uses, and plugin contract checks
- Phase 4 language profiles and lexer edges: PHP/C#/Kotlin/Swift/SQL/Lua/Dart/Scala detection, extensions/aliases/shebangs, comment and string rules, doubled-quote SQL escapes, Python string prefixes, Rust raw strings, Java text blocks, JS/TS regex literals, Lua long strings/comments, shell heredocs, and Kotlin/JS role alignment
- agent context/span/receipt: `--context 0..20` span/context lines/truncation, deterministic receipts across structural/semantic/pattern/patch, receipt snapshot stability and delta hash combination, gating against ANSI and non-structural modes/index, and plugin schema/Markdown contract
- MCP stdio wrapper: `initialize`, notifications, `ping`, `tools/list` schema, JSON and Markdown tool calls, context/receipt, patch receipt, structured errors (`missing_query`, `invalid_options`, unknown tool), and offline argv invocation with temporary snippet cleanup
- delta index sidecar: base `GPIDX003` byte preservation, query overlay with receipts, append/delete updates, directory-layout fallback to canonical rewrite, corrupt-sidecar recovery, and `--delta` gating against `--full`/`--refresh`/query/patch
- pattern regression: a gap beginning at a nested block header can skip that block (for example recursion after a leading `if`) while scope-aware gaps still reject cross-function/non-recursive decoys
- semantic mode reference agreement, renamed/cross-language concept retrieval, short semantic snippet, deterministic ordering, normalization/shared-term checks, exact `score=1.0` accepted at `--min-score 1.0`, validation/errors
- corrupt cache recovery: 2-node posting cycles, orphan postings, duplicate keys, empty-slot key pollution, invalid token/fingerprint/size/language fields, duplicate paths, old magic, and truncation boundaries all rebuild cleanly under `--trust` without hanging
- duplicate occurrences and first-occurrence line numbers
- hidden files, empty/blank files, newline in filename
- common-fingerprint fallback (140 identical files pushing all fingerprints above `df <= 128`, top cap enforced)
- CLI edge validation and output schema stability: schema key sets, trailing-slash trimming, missing option values, numeric ranges, mode validation, 4000/4001 query-token boundary
- headless HGC graph core: `query --graph on --graph-space S`/`GPROBE_GRAPH` opt-in, append-only locked JSONL events with exact receipt/source/binary key sets, one receipt per edge, `stats`/`entities`/`nodes`/`expand`/`path`/`connect`/`explain`/`contradictions`/`diff`/`export`/`forget`, local-first zero-engine-call replay, TTL-expiring explicit `no_evidence` gating, contradictions/conflicts, staleness on source and binary hash changes, caps/compaction, corrupt-line recovery, and forget
- optional zword bridge: discovery via `ZWORD_BIN`/`PATH`, `0.2.x >= 0.2.6` version and required CLI capability probing, isolated store path and `--store` rejection, read/analysis command allowlist excluding debugger/patch_write/emulation/execution, bounded argv-only process adapter with timeout process-group kill/stdout+stderr caps/stdin EOF, uncertainty-state mapping that never becomes negative evidence, and no graph writes from `gprobe zword call`
- Phase 3 cross-domain HGC: query/patch `binary_lens` bounded/resumable sweeps and complete sweeps, candidate source↔binary links and receipts, explicit `link` source-query and binary-function modes, local-first `graph connect` replay and cache-miss binary retrieval/sweep-only modes, `--cache-dir`/env space handling, negative-evidence gating/TTL expiry and contradictions, binary diff→changed function→source candidate→fix-sibling patch impact with paging/partial states, stale source/binary invalidation, and MCP/plugin graph tools with 25-node/50-edge/16 KiB caps, truncation markers, Markdown rendering and validation

The permission-denied test requires `setpriv` and a readable copy of the binary; it passes when run as root or as a user allowed to use `setpriv`.

---

## Benchmarks

Precomputed results are in `bench/results/` and summarized by `python3 bench/summarize.py`.

**Provenance caveat:** the 30,000-file fixture captures below are from the earlier 2026-12-22 `GPIDX001` build, before incremental metadata, language-aware lexing, short-snippet support, pattern mode, semantic mode, and the v1.4 bloom prefilter were added. They are retained as a historical baseline and were **not re-run** for this revision. The current `GPIDX003` index is larger per directory/file record because it stores mtime_ns + ctime_ns metadata and all per-file fingerprints. A separate v1.4 comparison on two real GitHub repositories is reported below.

### Fixture

- 30,000 synthetic source files (~120 MB) across 601 directories (`.ts`, `.py`, `.go`, `.rs`, `.java`, `.c`)
- 8 exact copies and 17 renamed copies of a planted target function
- query: `bench/query.ts` (60 tokens, 10 winnowed fingerprints)
- captured pre-upgrade index: 1,102,026 bytes; 30,000 files; 9 kept hash-table keys; 194 postings; the build reported 874,691 per-file fingerprint entries before the `df <= 128` filter (`stored_fingerprints` in `gprobe.index.v1`)
- index build: ~35.8 s in the benchmark environment (one-time)

### Results (warm cache, hyperfine; pre-upgrade capture)

| Command | runs | median (ms) | p95 (ms) |
| --- | ---: | ---: | ---: |
| `gprobe query` (default validation, 25/25) | 10 | 753.7 | 877.0 |
| `gprobe query --trust` (snapshot, 25/25) | 10 | 53.5 | 62.2 |
| `rg -l -F -f <oracle names>` (25/25) | 5 | 9449.7 | 20531.8 |
| `rg -l -F computeBackoffWindow` (8/25) | 5 | 8352.4 | 8688.1 |
| `grep -r -l -F -f <oracle names>` (25/25) | 5 | 22730.4 | 25721.6 |
| `grep -r -l -F computeBackoffWindow` (8/25) | 5 | 50187.6 | 67801.3 |
| `rg --files` (listing only) | 10 | 454.8 | 517.3 |
| `find -type f` (listing only) | 10 | 1518.3 | 2687.7 |

The oracle baselines are given both planted identifier names ahead of time (`computeBackoffWindow` and `calculateRetryWindow`). In the historical snapshot, `gprobe` was given only the query file and found all 25 planted clones.

Timings are from a proot-like Linux aarch64 sandbox with high syscall overhead; absolute numbers are environment-specific. The saved JSON files under `bench/results/` sanitize the local tool invocations to `rg`, `/bin/grep`, `/bin/find`, and `./gprobe` (no private binary paths). Reproduce with:

```sh
# Build fixture and index
python3 bench/gen_fixture.py --out /tmp/bench-fixture-30k
./gprobe index /tmp/bench-fixture-30k --cache /tmp/gprobe-bench.idx

# Run hyperfine comparisons (requires hyperfine and ripgrep)
RG=/path/to/rg bench/run_bench.sh

# Print summary table
python3 bench/summarize.py
```

### v1.4 real-repository comparison (2026-12-24)

The v1.4 live-scan prefilter was measured on two public GitHub trees cloned at specific commits and indexed fresh with the v1.4 binary. The v1.3 binary (`14cedb7`, before the sidecar) queried the same `GPIDX003` cache and ignored the sidecar; the v1.4 binary queried the same cache using `GPBLM005`. Both modes used `--trust --top 1`, so timings isolate query execution rather than directory validation. Results (`matches` arrays, including scores, lines, captures and semantic terms) were verified identical between old and new builds.

| Repository (commit) | Files / size | Mode | v1.3 median | v1.4 median | Speedup | v1.3 → v1.4 `scanned` | Matches |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Flask `49943b5` | 203 / 3.5 MB | pattern | 305.5 ms | 185.8 ms | 1.64× | 200 → 21 | 3 = 3 |
| Flask `49943b5` | 203 / 3.5 MB | semantic | 310.7 ms | 272.7 ms | 1.14× | 203 → 125 | 19 = 19 |
| Django `bb4be85` | 4,950 / 85 MB | pattern | 7,060.5 ms | 3,760.7 ms | 1.88× | 4,905 → 226 | 116 = 116 |
| Django `bb4be85` | 4,950 / 85 MB | semantic | 6,975.3 ms | 5,676.7 ms | 1.23× | 4,950 → 1,766 | 441 = 441 |

Queries: pattern `isinstance ( $x , str )`; semantic `retry_request(session, timeout, verify_certificate, proxy)` preceded by a comment. Hyperfine warmup/runs: Flask 4 warmup + 15 runs, Django 2 warmup + 5 runs; medians are reported because the sandbox filesystem is noisy (individual runs varied by hundreds of milliseconds on Flask and by seconds on Django). Fresh v1.4 index/sidecar sizes were 494,704 / 219,233 bytes for Flask and 6,450,050 / 5,419,926 bytes for Django. These numbers are environment-specific (Linux aarch64 sandbox with high per-syscall overhead) and are not a general speedup guarantee. The semantic prefilter is intentionally conservative: files sharing common query terms such as `request`/`check` remain candidates and are still read/tokenized, and skipped files require one live `lstat` to detect edits. `stats.scanned` is lower than file count by design in v1.4 (see [Advisory bloom sidecar](#advisory-bloom-sidecar-v14)).

Reproduce the comparison on pinned clones (requires `hyperfine` and Python 3; build the baseline from tag `v1.3.0` with Goose):

```sh
git clone https://github.com/pallets/flask /tmp/gprobe-flask
git -C /tmp/gprobe-flask checkout 49943b5
git clone https://github.com/django/django /tmp/gprobe-django
git -C /tmp/gprobe-django checkout bb4be85

# Build a baseline binary from the v1.3.0 tag
git worktree add --detach /tmp/gprobe-v1.3 v1.3.0
(cd /tmp/gprobe-v1.3 && goose build gprobe.goose)

# Fresh index per repo, output parity check, and hyperfine comparison
bash bench/real_repo_bench.sh \
  --baseline /tmp/gprobe-v1.3/gprobe \
  /tmp/gprobe-flask /tmp/gprobe-django
```

The script uses the committed queries `bench/real_repo_pattern.txt` and `bench/real_repo_semantic.py`, indexes each repository fresh with the candidate binary, runs both binaries against the same cache with `--trust`, compares the `matches` arrays, and writes sanitized hyperfine/query JSON plus a Markdown summary to a fresh temporary directory (printed on completion, or choose `--out DIR`). Defaults are 5 runs with 2 warmup runs (`--runs`, `--warmup`, `--top`, `--workdir`, and `--gprobe` are configurable). The table above used 15 runs/4 warmup on Flask and 5 runs/2 warmup on Django, so pass those settings per repo to approximate its run counts. Results depend on machine, filesystem and load; the script reproduces the method, not exact timings.

### v1.8 pinned scaling and regression gates (2026-12-24)

`bench/scaling_bench.py` verifies the pinned Flask (`49943b5`) and Django (`bb4be85`) checkouts, measures fresh full indexing, unchanged incremental/no-op indexing (requiring byte-identical `GPIDX003` and `GPBLM005` files), one-file incremental updates with probe reset, and warm-cache structural/pattern/semantic queries, then applies the ceilings in `bench/scaling_gates.json`.

Final v1.8 run (`--runs 3 --warmup 1`; full build is one sample and p95 with three samples is the maximum):

| Repo | Operation | Runs | Median (ms) | p95 (ms) | Max RSS (KiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| Flask | full index build | 1 | 661.4 | 661.4 | 17,080 |
| Flask | no-op index | 3 | 245.7 | 250.9 | 17,804 |
| Flask | one-file incremental | 3 | 250.3 | 280.5 | 17,804 |
| Flask | structural query (0 matches) | 3 | 411.0 | 480.4 | 17,804 |
| Flask | pattern query (3 matches) | 3 | 196.9 | 198.9 | 17,804 |
| Flask | semantic query (5 matches) | 3 | 260.2 | 267.9 | 17,804 |
| Django | full index build | 1 | 26,196.9 | 26,196.9 | 27,704 |
| Django | no-op index | 3 | 10,074.1 | 10,226.6 | 48,124 |
| Django | one-file incremental | 3 | 9,887.3 | 10,216.0 | 48,112 |
| Django | structural query (0 matches) | 3 | 345.8 | 354.9 | 35,248 |
| Django | pattern query (5 matches) | 3 | 3,101.4 | 3,235.6 | 35,444 |
| Django | semantic query (5 matches) | 3 | 4,132.8 | 4,167.1 | 35,560 |

Index/bloom sidecar sizes were 494,156 / 219,245 bytes for Flask and 6,407,934 / 5,417,698 bytes for Django. No-op runs left both cache files byte-identical, query matches were deterministic across runs, the incremental probe was restored, and all **36/36 gate checks** passed (18 per repository). Absolute timings vary heavily on this sandbox; the gates are regression guardrails, not portable speed targets. Because p95 with three runs is the maximum sample, an earlier v1.8 pass with a 75.6 s Django no-op I/O outlier (24.5 s median) caused the no-op p95 ceiling to be widened from 40 s to 90 s before this final run. Reproduce:

```sh
python3 bench/scaling_bench.py --gprobe ./gprobe \
  --repo flask=/tmp/gprobe-flask --repo django=/tmp/gprobe-django \
  --gates bench/scaling_gates.json --runs 3 --warmup 1 \
  --report-out /tmp/gprobe-scaling.md
```

### HGC flat retrieval vs graph replay (2026-12-29)

`bench/hgc_bench.py` compares repeated flat `query --binary` calls (which
invoke the external binary engine each time) with local-first `graph connect`
replay over an ingested evidence space, and gates receipt completeness,
staleness, TTL negative-evidence expiry, and binary-diff/patch-impact output.
The final local run (`--runs 5 --warmup 1 --space bench`) used
`tests/zword_contract_double.py` as the engine because a live zword binary and
Rust toolchain were unavailable in this environment; it validates gprobe
workflows/gates with deterministic contract responses, not zword runtime
performance.

| Path | Median (ms) | p95 (ms) | Engine calls/call | zword processes/call |
| --- | ---: | ---: | ---: | ---: |
| Flat `query --binary` | 3,947.772 | 4,135.136 | 5 | 7 |
| Graph `connect` replay | 67.179 | 97.932 | 0 | 0 |

Graph ingestion (6 events, 2 candidate links) took 5,073.989 ms. Replay was
local-first, returned `evidence_found` with zero engine/zword calls, and was a
**58.765×** median speedup on this fixture. Gates passed **6/6**: receipt
completeness 1.0 (6/6 events; 4 observed `contained_in`, 2 inferred
`corresponds_to`), stale edges after source edit 0 → 2/6 (0.3333),
TTL negative evidence recorded/conflicted/expired (1 before expiry, 0 after,
1 expired, 0 active), and diff impact complete with 2 changed functions, 5
source candidates, and 5 fix siblings. Timings are sandbox-specific; see
[`docs/REPORT.md`](docs/REPORT.md) §5.6 for details.

```sh
python3 bench/hgc_bench.py --gprobe ./gprobe \
  --zword-bin tests/zword_contract_double.py \
  --runs 5 --warmup 1 --space bench --out /tmp/hgc-bench-final
```

An extended design/evaluation report is in [`docs/REPORT.md`](docs/REPORT.md).

---

## Index format

Cache file magic is **`GPIDX003`** (8 ASCII bytes) and the binary version field is **`3`**; all integers are little-endian. `GPIDX001` (v1) and `GPIDX002` (v2) caches are rejected and rebuilt.

```text
magic "GPIDX003"
u32 version (=3), K=5, W=10, DF_CAP=128
u32 root_len + root bytes
u32 ndirs
  ndirs × { i64 dir_mtime_ns, i64 dir_ctime_ns, u32 rel_off, u32 rel_len }
u32 relbuf_len + relbuf bytes
u32 nfiles
  nfiles × { i32 dir_id, u32 name_off, u32 name_len, i32 tokens,
             i32 lang, i64 size, i64 mtime_ns, i64 ctime_ns,
             u32 fp_off, u32 fp_len }
u32 nameblob_len + nameblob bytes
u32 nfps
  nfps × { u64 fingerprint }          # all per-file fingerprints, concatenated
u32 table_cap (power of two)
  table_cap × { u64 key, i32 head }   # head: -2 empty, -1 none, else posting index
u32 npostings
  npostings × { i32 file_id, i32 next }   # next: -1 end
```

The loader bounds-checks every length/offset, requires the root string to match the current root exactly, and validates directory paths (unique, root once, valid relative UTF-8, no `.`/`..`/empty components, no NUL) and file names/slices (valid UTF-8, no `/`/NUL, unique full paths). It validates language (`0..20`), token counts (`4..12000`), sizes (`1..1 MiB`), fingerprint slice consistency (`0` fingerprints for 4–13 tokens, otherwise `1..tokens-13`), power-of-two hash-table capacity, table sanity (empty slots carry key `0`, used slots have nonnegative heads and unique keys), and posting indices. Every posting must belong to exactly one acyclic hash chain (cycles, cross-links, and orphaned postings are rejected), and the file must end exactly after postings. Corrupt, truncated, mismatched-root, or old-version caches trigger a rebuild on normal operations (and also on `--trust`, which only skips directory-manifest validation, not structural cache parsing).

---

## Advisory bloom sidecar (v1.4)

Pattern and semantic queries keep live-scan correctness: they read and tokenize the live file for any candidate and never trust cached content blindly. To avoid reading files that cannot possibly match, `gprobe index` also writes a best-effort sidecar at `<cache>.bloom` (magic `GPBLM005`, all integers little-endian) after the index write succeeds. It is advisory and **not part of the `GPIDX003` index format**; old binaries ignore it and the index remains valid if it is missing or corrupt.

```text
magic "GPBLM005"
u32 root_len + root bytes
u32 nentries
  nentries × { u32 rel_path_len + rel_path bytes,
               i64 size, i64 mtime_ns, i64 ctime_ns,
               1024-byte bloom: 512 bytes raw-token region + 512 bytes canonical-word region }
u64 fnv64(all preceding bytes)          # checksum trailer
```

Each 1024-byte bloom region is 4096 bits with two hash positions per key. The raw-token region marks every raw token's FNV-1a hash (used by pattern literal anchors). The canonical-word region marks identifier/keyword words split exactly like semantic extraction (ASCII/camelCase splitting, lowercase, synonym-canonical hashes via the fixed table); comments, strings, numbers and punctuation do not contribute to this region.

Query preflight for each indexed file:

1. If the sidecar is missing, unreadable, has invalid magic/bounds/UTF-8/root, or fails its checksum, skip the sidecar entirely and use the existing live-scan fallback (raw-byte anchor check for pattern, raw alias scan for semantic).
2. Otherwise require the sidecar entry's path and `(size, mtime_ns, ctime_ns)` to equal the loaded index record; on any mismatch, scan the live file.
3. Probe all pattern anchor hashes (raw-token region) or all canonical query term hashes (canonical-word region). A bloom negative proves the key is absent, so the file can be skipped **only after** a live `lstat` confirms the file's `(size, mtime_ns, ctime_ns)` still matches the indexed snapshot. Any bloom positive, `lstat` failure or metadata difference falls through to reading/tokenizing the live file. Semantic preflight is skipped when the query has zero canonical terms.

Bloom false positives only cost an extra live read; false negatives cannot occur for matching files because every indexed raw token or canonical term present in a matching file is marked, and an in-place edit changes metadata so the stale entry is rejected. `stats.scanned` reports files that were actually read and tokenized after this preflight (v1.4 change; previously it reported all indexed pattern candidates/semantic files). The sidecar checksum uses FNV-1a 64-bit for accidental corruption detection, not cryptographic authentication. Sidecar size is roughly 1 KB + path/metadata overhead per indexed file; queries never fail because of a missing or bad sidecar.

---

## Limitations

- **Heuristic lexer, not a parser** — comments and strings follow the extension/shebang-selected rules above, not language grammars. `#` is a comment in Python/YAML/TOML/Ruby/PHP and unknown fallback; in shell it starts a comment only at start or after whitespace/operator (so `${#var}` and `foo#bar` are preserved); it is tokenized in C/C++/Java/TS/JS/Rust/Go/C#/Kotlin/Swift/Dart/Scala. Shebang detection matches interpreter token basenames (with `env` option skipping), not arbitrary substrings. String/regex edge handling is deliberately narrow: Python `f`/`r`/`b`/`u` prefixes and triple quotes, Rust `r`/`br` raw strings, Java `"""` text blocks, JS/TS regex literals after expression-allowing tokens, SQL doubled-quote escapes, Lua `--[[ ]]` comments and `[[ ]]` long strings, and simple shell `<<`/`<<-` heredocs are recognized; interpolation is never split, Rust/C# verbatim or Kotlin/Swift multiline/raw forms, Lua long-bracket levels, PHP heredocs, and general shell quoting/expansion are not parsed. Cross-language matches mean token-shape similarity, not semantic equivalence.
- **Pattern mode is heuristic token matching, not AST matching** — keywords match their exact keyword code, so `function` does not match `def`; identifiers/strings/numbers/punctuation follow the heuristic lexer above; gaps are scope-aware over delimiter depth (`()`, `[]`, `{}`) and grammar-free enclosing block spans (brace, Python indentation, Ruby/Shell keyword blocks), which are heuristics rather than grammars, so unbalanced delimiters, unusual indentation, or language constructs outside those rules can produce false positives/negatives; matching is leftmost/non-greedy and reports at most one match per file; it live-scans indexed files (with the advisory bloom prefilter, unchanged files proven not to contain literal anchors are skipped; patterns without literal anchors or files with matching anchors still cost live read/tokenization) and uses backtracking over gaps/metavariables with failed-state memoization; repeated wildcard gaps over repeated tokens collapse, but very large files or pathological patterns can still be slower than indexed modes. `--min-shape`/`--min-score` are ignored.
- **Patch mode is a structural review assistant, not vulnerability detection** — it matches pre-fix token shapes via the heuristic lexer and excludes post-fix signatures; it does not analyze data flow, taint, reachability, sanitization, or semantics, and can miss siblings with different structure or false-positive on unrelated code sharing the shape. Matching covers the diff hunk/context only (`--diff`) or the supplied files (`--before`/`--after`); hunks without both pre- and post-fix code (e.g. new-file patches) return `patch_empty`. Completely identifier- or literal-only changed spans contain no stable keyword/punctuation anchor, so bloom preflight cannot skip files and every indexed file is live-read/tokenized. Currently each file yields at most one best match, and diff parsing handles standard unified hunk text only (no git invocation, timestamps/tabs trimmed heuristically).
- **Semantic mode is deterministic lexical similarity, not neural embeddings** — no trained model/vectors/IDF/stemming beyond a fixed 17-concept synonym table; ASCII identifier/keyword terms only; common keywords and shared synonyms can cause false positives; it live-scans indexed files on every query, with the advisory bloom prefilter skipping unchanged files proven not to share any query canonical term; files sharing common terms remain candidates, so cost still grows with candidate bytes; `--min-score` default 0.15 is permissive; queries without identifier/keyword terms return no matches. Raw cosine scores above `0.999999999` are snapped to `1.0` so identical vectors pass `--min-score 1.0` and scores never exceed 1.0.
- **Minimum query size** — queries need at least **4 tokens**; 2–3 token queries return `query_too_short` (`query needs at least 4 tokens`). Files under 4 tokens are skipped. Partial matches need at least 14 contiguous normalized tokens for `qlen >= 14`, or `ceil(0.65 * qlen)` for short queries `< 14` (at least 3 at the 4-token floor), plus `shape >= --min-shape`.
- **Short-query false positives and cost** — queries under 14 tokens produce zero fingerprints, triggering full-scan verification of every indexed file; tiny shapes like `ID = ID ;` can match many files. A 4-token demo query matched all 5 demo files before `--top`. Use longer snippets, stricter `--min-shape`, or inspect `matched_tokens`/`score`.
- **Rare-fingerprint recall bound** — candidate retrieval relies on shared fingerprints with `df <= 128`. If at least one query fingerprint matches the index, only postings candidates are verified, so a clone sharing only fingerprints above the cap could be missed. The zero-matched-fingerprint case falls back to scanning all indexed files.
- **Incremental metadata caveats** — default query validation only checks directory mtime+ctime, so in-place edits of existing files can stay stale until `--incremental`, `gprobe index`, or `--full`/`--refresh`. Metadata diff reuses a file when size, mtime_ns, ctime_ns, and language match; ordinary same-size + same-mtime writes change ctime and are detected, but edits also preserving/restoring ctime (or coarse timestamp granularity/races) can be missed. The rename heuristic still pairs on size+mtime+language and can in theory pair collisions incorrectly. Canonical incremental updates rewrite the entire index and recompute DF/postings; they reuse tokenization/fingerprints, not storage deltas. An unchanged run with valid bloom/index skips the rewrite. Opt-in `--delta` updates leave the base index byte-identical and append bounded sidecar ops; queries pay sidecar parse/overlay/reindex cost, and `--delta` falls back to canonical rewrite on directory-layout change, >256 ops, >1 MiB, or write failure. A stale/corrupt delta is ignored rather than failing the query; use `--full`/`--refresh` to compact.
- **Snapshot cache semantics** — `--trust` skips directory validation and may return stale results, but still requires a structurally valid compatible cache (including acyclic posting chains and bounded metadata) for the same root; corrupt/missing/incompatible cache triggers a full rebuild. `--incremental` conflicts with `--trust`.
- **Skipped entries** — hidden entries, symlinks (never followed), non-regular files, unreadable directories, invalid-UTF-8 names, empty files, binary-like files (NUL in first 8192 bytes), files >1 MiB, files >12,000 tokens, and files <4 tokens are skipped. Directory depth >64, relative-directory paths >3000 bytes, or full path buffer overflow (4096-byte C buffer; checks at 3900 bytes) are skipped.
- **Verification cost** — candidate files are re-read and re-tokenized per query; DP is quadratic in query/candidate token counts for non-exact partial candidates. Semantic mode re-tokenizes all indexed files per query.
- **Cross-language role shapes are lexical, not semantic** — `--cross-language` maps a small audited vocabulary (`function`/`def`/`fn`/`func`/`lambda`, `class`/`struct`/`enum`/`interface`/`type`, `for`/`while`/`loop`/`do`, `if`/`else`/`elif`/`switch`/`case`/`default`/`match`, `return`/`yield`, `try`/`catch`, `throw`, `true`/`false`/`True`/`False`, `None`/`null`/`nil`, a few language-gated words such as Python `except`/`raise`, Ruby `begin`/`rescue`/`ensure`/`elsif`/`unless`/`when`/`until`, shell `until`, and C/C++ `NULL`, plus `=` and identifier-before-`(` calls) to structural roles over the existing lexer. Language-gated words only apply in their listed language; everything else keeps its original token shape. `CALL` uses a previous-token declaration heuristic and can misclassify calls/declarations; statements, scopes, types, and runtime behavior are not analyzed. `GPIDX003` stores no role fingerprints, so `--cross-language` verifies every indexed file live (candidate/verified counts equal file counts), making it slower than indexed default structural search. `kind` and raw exactness still use original tokens, and role matches are advisory structural similarity, **not** semantic equivalence or a cross-language bug/security oracle.
- **Explainable drift and multi-match are heuristic, context-level aids** — drift aligns tokens, not statements or AST nodes, over the smallest grammar-free block enclosing the match, with query/candidate context capped at 320/480 tokens (and change entries capped at 256, setting `drift.truncated`). Block detection for Ruby/Shell keywords and Python indentation is heuristic (including Ruby's first-token `if`/`unless`/`while`/`until`/`for`/`do` and shell `if/fi`, `for|while|until/done`, `case/esac`); construct forms outside those rules may yield `none` or imperfect spans. `move` pairing requires equal-length delete/insert runs (≥2 tokens) whose shape multisets are reorderings; other reorderings appear as insert/delete. Edge query deletions are labeled `gap` only for partial matches, and aligned-but-renamed tokens are not structural moves. `--per-file N` returns at most N non-overlapping occurrences per file selected by the same score ranking; heavily overlapping shapes or duplicates below the candidate/overlap logic may be under-reported. `--explain`/`--diff` add work only for verified matches and do not change matching, ranking, or the default JSON schema. `--context` windows are computed from the live candidate file's lines after matching (not stored), cap each line at ~240 bytes and replace non-UTF-8 bytes; a match whose file changes between index metadata and read is still reported against the read contents. `--receipt` reports deterministic metadata/counts for the call; it is not a cryptographic signature and does not prove no files changed outside the validated metadata model.
- **Output/format** — scores are rounded to 4 decimals in JSON; `stats.total_matches` is pre-`--top`, `returned` is post-cap. CLI `--top` accepts 1–1000 while the plugin/MCP schemas cap at 100. The plugin and MCP wrapper do not expose `--cache` or `--delta`. ANSI output (`--ansi`/`--format ansi`) is a human-readable terminal rendering for structural queries only; `--format ansi` with `--explain` prints drift lines, while `--ansi` alone does not enable drift. `--context` and `--receipt` require JSON output and are rejected with ANSI.
- **Tie ordering** — matches with equal score (and dot product/semantic tie or exactness) are ordered by internal index file id, which follows directory traversal order and can change across rebuilds.
- **Platform** — POSIX-only C adapter with a 4096-byte path buffer; compiled for Linux aarch64 in the reference environment. Not Windows-portable as written.
- **MCP wrapper scope** — the stdio wrapper is a thin local adapter with two tools (`gprobe_search`, `gprobe_graph`), stdio newline-delimited JSON-RPC only (no HTTP/SSE, resources, prompts, or server-initiated requests), and a 600-second subprocess timeout per call. It trusts the local `GPROBE_BIN` path and inherits the CLI's cache/security model; it has no authentication or sandboxing of its own. Live MCP client interoperability beyond the in-repo stdio test is not claimed.
- **Benchmark provenance** — the 30,000-file fixture numbers in this repo were captured on the earlier `GPIDX001` build and were not re-run; treat them as historical baselines, not current measurements. The v1.4 real-repository comparison and v1.8 scaling benchmark are current for the listed commits/environment but are not general performance guarantees. `bench/scaling_gates.json` contains sandbox-specific regression ceilings, not portable speed targets.
- **Advisory bloom sidecar** — the sidecar is optional and advisory; missing/unreadable/corrupt/stale sidecars fall back to live scans. Its FNV-1a checksum detects accidental corruption only, not tampering. A maliciously crafted valid sidecar could cause false-negative skips (it is local cache data under the same trust model as the index); rebuild with `--full`/`--refresh` for a clean cache. Sidecar generation adds index-build work and disk space (~5.4 MB for the 4,950-file Django tree vs 6.45 MB index). `stats.scanned` means files actually re-read/tokenized after preflight, not all indexed files.
- **Headless evidence graph is advisory evidence, not proof** — `gprobe.graph.v1` records deterministic observations and candidate heuristic links; it does not prove source/binary equivalence and performs no binary analysis by itself. JSONL logs are capped and compacted by rewriting under the append lock (concurrent readers/compaction are not a transaction); corrupt or truncated lines are skipped and counted in `corrupt_lines`. Staleness uses FNV-1a file/quote hashes, which detect accidental changes but are not cryptographic authentication. Negative `no_evidence` records are only written by explicit complete-analysis calls, expire by TTL, and never treat partial/unsupported/failed/busy engine states as negative evidence. The graph core works without `zword`; binary-lens actions remain typed `zword_unavailable` until an optional compatible engine is configured. The v1.10 `gprobe zword` bridge is a bounded, read-only process adapter with an interaction allowlist, not a sandbox: it trusts the configured zword executable and its output within the caps, does not yet itself publish binary graph edges, and does not prove source/binary equivalence. zword is optional, external, and not bundled; compatibility is enforced only for the declared `0.2.x >= 0.2.6` CLI/capability contract, not for arbitrary zword or MCP APIs.

---

## Prior art and scope

Clone detection and code-clone search are established research areas. In particular:

- **Siamese** (`UCL-CREST/Siamese`) is a research code-clone search engine using normalization, n-grams, and query reduction for Java over Elasticsearch.
- Classic clone detectors include CCFinder, NiCad, SourcererCC, and Deckard; contemporary duplicate-code tools include PMD CPD, `jscpd`, `dupehound`, and `weavatrix-clone`.
- Structural search tools include ast-grep, Comby, Semgrep, and Zoekt.
- Deterministic lexical similarity (bag-of-words/TF cosine, identifier splitting, synonym folding) is also well-established; `gprobe`'s semantic mode explicitly does not claim neural embeddings or model training.

A non-exhaustive public search on 2026-12-22 (GitHub repository search, Sourcegraph global code search, npm, crates.io) did not find this exact package — the Goose implementation, `gprobe.result.v1` contract, and OpenCode V2 `gprobe_search` integration. That check searched the then-current `GPIDX001` magic; it was not re-run for later `GPIDX002`/`GPIDX003` revisions, the semantic mode, or the new relational pattern mode. Pattern matching with metavariables is established prior art (ast-grep, Comby); `gprobe`'s pattern mode is a token-shape/language-agnostic variant inside its heuristic-lexer structural retrieval tool, not an AST matcher. The general capability has prior art, and the name `gprobe` is used by unrelated projects.

**What “unique” means here:** unique means the **exact public combination/implementation and interface** described in this repository — the Goose binary, `gprobe.result.v1` contract, validated `GPIDX003` rare-fingerprint index with incremental metadata reuse, heuristic lexer, relational token-shape pattern mode, deterministic lexical-semantic mode, fix-sibling patch search, gated explainable drift/block diff, cross-language role-shape matching, and typed OpenCode V2 `gprobe_search` integration — was not found in the public sources checked. It does **not** mean the name, individual algorithms, clone search, pattern matching, or lexical similarity are unique or first-ever, and it is not a universal negative ("nobody ever built this"). Details are in [`docs/REPORT.md`](docs/REPORT.md#21b-public-uniqueness-check-2026-12-22).

---

## Project structure

```text
.
├── README.md
├── Makefile
├── LICENSE
├── THIRD_PARTY_NOTICES.md
├── .gitignore
├── gprobe.goose              # All search/indexing logic in Goose
├── sys.c                     # POSIX directory/stat, locked graph append, bounded argv-only process adapter
├── gprobe.build              # Goose build manifest
├── opencode-plugin/
│   └── index.ts              # OpenCode V2 typed `gprobe_search` and `gprobe_graph` tools
├── mcp/
│   └── gprobe_mcp.py         # Thin MCP stdio JSON-RPC wrapper (stdlib only)
├── tests/
│   ├── run_tests.py          # 60 correctness tests
│   ├── zword_contract_double.py         # Deterministic zword CLI contract test double for tests
│   └── ref_impl.py           # Independent brute-force structural + pattern + semantic reference
├── bench/
│   ├── gen_fixture.py        # Synthetic 30k-file corpus generator
│   ├── query.ts              # Exact query example
│   ├── query_renamed.ts      # Renamed query example
│   ├── oracle_names.txt      # Identifier oracle for literal baselines
│   ├── run_bench.sh          # Synthetic-fixture hyperfine benchmark script
│   ├── real_repo_bench.sh    # v1.3-vs-v1.4 real-repository benchmark script
│   ├── real_repo_pattern.txt # Pattern query for real_repo_bench.sh
│   ├── real_repo_semantic.py # Semantic query for real_repo_bench.sh
│   ├── scaling_bench.py      # v1.8 pinned-repo scaling/RSS/no-op benchmark + gates
│   ├── scaling_gates.json    # Regression ceilings for pinned Flask/Django commits
│   ├── hgc_bench.py          # HGC flat-vs-graph-replay benchmark, receipt/stale/negative/diff gates
│   ├── hgc_gates.json        # HGC benchmark gate thresholds
│   ├── summarize.py          # Median/p95 table generator
│   └── results/              # Saved hyperfine JSON exports (pre-upgrade capture)
└── docs/
    └── REPORT.md             # Extended design + evaluation report
```

---

## Uninstall / rollback

```sh
make uninstall
# or:
rm -f ~/.config/opencode/plugins/gprobe.ts ~/.local/bin/gprobe
rm -rf ~/.cache/gprobe
```

Removing the plugin file unloads the `gprobe` tool from OpenCode.

---

## License and third-party notices

The original source in this repository — `gprobe.goose`, `sys.c`, `opencode-plugin/index.ts`, tests, benchmark scripts, and documentation — is released under the **MIT License**; see [LICENSE](LICENSE). Source files carry `// SPDX-License-Identifier: MIT` / `# SPDX-License-Identifier: MIT` where present.

- **Goose** (`aardappel/goose`, Apache License 2.0) is a separate project and programming language. It is required to build `gprobe` but is not included in this repository. If you redistribute a compiled `gprobe` binary, review Goose's license and notices for its runtime.
- **OpenCode** is a separate project; this repository contains a plugin for its V2 plugin API (`@opencode/plugin`) but does not include OpenCode itself.
- Other tools named in the documentation (`ripgrep`, GNU `grep`, `find`, Zoekt, ast-grep, Comby, Siamese, etc.) are mentioned only for comparison; no code from them is included.
- This project is independent and is not affiliated with or endorsed by Goose, OpenCode, or the cited tools. Their names are used only to identify them.

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the full notice.

`gprobe` runs locally and makes no network requests. Its index stores the root path, relative paths, directory and file mtimes/ctimes, file sizes/languages/token counts, and winnowed token-shape fingerprints; it does not store file contents or raw tokens.
