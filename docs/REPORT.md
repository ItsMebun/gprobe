# gprobe — Structural Retrieval Engine: Query-by-Example Clones, Relational Shape Patterns, Deterministic Lexical-Semantic Search, Cross-Language Role Shapes, Agent Context/Receipts, Headless Evidence Graph, and Delta Index Sidecar

**Deliverable:** native Goose tool + persistent incremental index + language-aware heuristic lexer (20 profiles) + short-snippet support + relational token-shape pattern mode + deterministic lexical-semantic mode + advisory bloom live-scan prefilter (v1.4) + fix-sibling patch search (v1.5) + explainable drift diff, block-aware gaps, and multi-match (v1.6) + cross-language role shapes (v1.7) + agent context/receipts, opt-in delta index sidecar, scaling benchmark gates, and thin MCP stdio wrapper (v1.8) + OpenCode V2 typed tool + headless proof-carrying evidence graph `gprobe.graph.v1` (v1.10 HGC Phase 1) + optional read-only zword bridge (Phase 2) + cross-domain binary lens/link/diff-impact retrieval and graph agent tools (Phase 3) + HGC flat-vs-replay benchmark gates (Phase 4)
**Date:** 2026-12-29 (30,000-file fixture benchmark captures in §5.2 are from the earlier 2026-12-22 build; §5.4 adds a v1.4 real-repository comparison, §5.5 the v1.8 scaling regression-gate run, and §5.6 the Phase 4 HGC benchmark run)
**Source tree:** repository root (this report is `docs/REPORT.md`)
**Installed artifacts:** `~/.local/bin/gprobe`, `~/.config/opencode/plugins/gprobe.ts`
**Verdict:** **SHIP** — correctness gate **60/60** on the current v1.10 build (Goose v2026.6, Linux aarch64), with all Phase 4 HGC benchmark gates passing against the deterministic zword 0.2.7 contract test double (§5.6), plus live smoke validation against the official prebuilt `zword 0.2.7` binary on fresh and prepared-sweep stores. The §5.2 synthetic-fixture numbers are historical pre-upgrade captures and were not re-run; §5.4 reports the v1.4 vs v1.3 real-repository comparison, §5.5 reports the v1.8 pinned-repository scaling run, and §5.6 reports the HGC flat-vs-graph-replay benchmark.

---

## 1. Executive summary

`gprobe` takes a code block as a query and finds files containing the same
**token structure** — exact copies, identifier/literal-renamed copies, or close
partial clones — ranked by a shape/exactness score. It also provides a
language-agnostic relational pattern mode (`--mode pattern`) that matches
token-shape patterns with `$name` captures, `$_` any-token, and `...`
scope-aware gaps (for example, find functions that call themselves), and a
separate deterministic lexical-semantic mode (`--mode semantic`) that splits
identifiers into canonical words, folds a fixed synonym table, and ranks files
by cosine similarity over identifier/keyword terms; it is **not** a neural
embedding model. The tool is implemented almost entirely in the Goose
programming language (v2026.6), compiled to a native aarch64 ELF binary, and
exposed to OpenCode v2.6.6 as a first-class typed tool `gprobe_search` in the
`gprobe` namespace.

Current implementation changes in this revision:

- **Headless proof-carrying evidence graph (v1.10 HGC Phase 1):** opt-in via `query`/`patch --graph on --graph-space S` or `GPROBE_GRAPH=on`/`GPROBE_GRAPH_SPACE`; append-only locked JSONL at `$GPROBE_CACHE_DIR/graph/<space>/events.jsonl` with size/event caps and in-place compaction. Every edge stores one receipt (exact `tool,tool_version,engine,engine_version,status,confidence,evidence_class,source,binary,scores,timestamp` key set, source and binary provenance fields); source observations are `observed`, query/clone links are candidate/heuristic, and source↔binary links are always `candidate`/`inferred`. CLI actions cover `stats`, `entities`/`nodes`, `expand`, `path`, `connect` (local-first, zero engine calls on hit), `explain`, `contradictions`, `diff`, `export`, and `forget`; staleness tracks source/binary content hashes; `no_evidence` requires explicit complete analysis, expires by TTL, and is never inferred from incomplete/uncertain states. Default source-search JSON (`gprobe.result.v1`/`gprobe.index.v1`) is unchanged when graph mode is off.
- **Optional external zword bridge (v1.10 HGC Phase 2):** `gprobe zword status` and `gprobe zword call` discover an external `zword` via `ZWORD_BIN`/`PATH`, enforce `0.2.x >= 0.2.6` plus required CLI capabilities, use an isolated `$GPROBE_CACHE_DIR/zword` store, deny caller-supplied stores, and invoke only an allowlisted read/analysis command set (including the optional `preview-function-inventory` fresh-store fallback) plus optional `source-*` commands through an argv-only bounded process adapter (no shell, timeout process-group kill, 256 KiB stdout / 8 KiB stderr caps). The bridge accepts the real 0.2.7 version build-detail suffix, import JSON without a `status` field, numeric/hex addresses, object function names, callers/callees/xrefs row shapes, strings[] find-string rows and diff class/count rows. Completeness requires complete top-level and nested statuses (`analysis_status`, `decompilation.status`, `sweep.status`, `index.status`); uncertain engine states (`preparing`, `partial`, `unsupported`, `failed`, `busy`, `dirty`) never become negative evidence. The bridge itself writes no graph edges, and gprobe works without zword with typed `zword_unavailable`/`zword_incompatible` results. Live-validated against official prebuilt zword `0.2.7` (commit `9b04013f2ab5`, aarch64-unknown-linux-gnu).
- **Cross-domain HGC retrieval (v1.10 HGC Phase 3):** `query`/`patch --binary` add an additive `binary_lens` (`gprobe.binary_lens.v1`) with bounded/resumable zword sweeps (`--bounded-engine`, `--max-functions 1..256`, `--offset`); when a fresh store answers `sweep_not_prepared`, the read-only `preview-function-inventory` fallback supplies transient positive rows marked partial/incomplete (never absence). Explicit `gprobe link --root --binary (--query | --function)` emits candidate source↔binary links with one receipt per edge; local-first `graph connect --binary` retrieves and ingests on cache miss; `graph diff --binary-old/--binary-new` maps changed binary functions to candidate source regions and fix-sibling patch impact with paging/partial states and partial decompile statuses; source/binary hash changes invalidate stale edges; MCP and OpenCode plugin expose graph/binary search options and a typed `gprobe_graph` tool capped at 25 nodes, 50 edges and 16 KiB with explicit truncation markers and Markdown rendering.
- **HGC benchmark gates (v1.10 HGC Phase 4):** `bench/hgc_bench.py` + `bench/hgc_gates.json` compare repeated flat `query --binary` calls against local-first `graph connect` replay, checking zero replay engine/zword calls, receipt completeness (exact key sets and evidence classes), stale-edge detection, negative-evidence conflict/TTL expiry, binary-diff→source/fix-sibling impact, and replay speedup. Results are reported in §5.6.

- **Agent context and receipts (v1.8):** structural queries can add `--context 0..20` (plugin/MCP `context`) to include each match's `span: {start_line, end_line}` and `context: {start_line, end_line, lines: [{line, text, matched}]}` with lines truncated to ~240 bytes and non-UTF-8 bytes replaced; query/patch can add `--receipt` to include a deterministic `receipt` (`deterministic`, `ordering`, index format/version/snapshot/bytes/files/dirs, prefilter strategy/candidates/verified/skipped). Receipts combine the base index hash with the delta hash when a delta sidecar is active. Both are additive/gated, require JSON output (rejected with ANSI), and leave default JSON key sets unchanged.
- **Language profiles and lexer edges (v1.8):** eight new profiles — PHP, C#, Kotlin, Swift, SQL, Lua, Dart, Scala (`LANG_PHP=13`..`LANG_SCALA=20`, `LANG_MAX=20`, extension aliases and PHP/Lua shebangs) — plus lexer edges: Python string prefixes/triple quotes, Rust raw strings (`r"..."`, `r#"..."#`, `br#"..."#`), Java `"""` text blocks, JS/TS regex literals (previous-token heuristic), SQL doubled-quote escapes, Lua `--[[ ]]`/`[[ ]]` long forms, and simple shell `<<`/`<<-` heredocs. `GPIDX003` is unchanged and language validation now accepts `0..20`; Kotlin/JS role alignment was verified.
- **Index scaling and no-op fast path (v1.8):** when an incremental metadata diff finds nothing changed, the directory manifest matches, and the bloom sidecar is valid/matching, `gprobe index` returns `mode: "unchanged"` without rewriting the index/bloom or recomputing DF/postings (preserving byte-identical incremental/full equivalence). Opt-in `--delta` (`gprobe index ... --delta`, CLI only) leaves the base `GPIDX003` byte-identical and writes a bounded sidecar `cache + ".delta"` (`GPDLT001`, base FNV-1a hash, full directory overlay, sequential upsert/delete ops, ≤256 ops / 1 MiB, FNV-1a footer). Queries auto-apply a valid matching delta and ignore corrupt/mismatched ones; directory-layout changes, overflow, or write failure fall back to a canonical rewrite and delete the sidecar. Delta writes leave the bloom sidecar untouched (metadata mismatch or missing entries still fall back to live scanning). `bench/scaling_bench.py` + `bench/scaling_gates.json` add pinned-commit Flask/Django benchmark gating for index/bloom size, RSS, no-op/incremental/indexing and query medians/p95s.
- **Thin MCP stdio wrapper (v1.8):** `mcp/gprobe_mcp.py` is a standard-library-only newline-delimited JSON-RPC 2.0 adapter exposing `gprobe_search` with the plugin's schema/validation and JSON/Markdown rendering, invoking the Goose binary via `GPROBE_BIN`/`~/.local/bin/gprobe` and structured argv (no shell, no network). Covered by a standalone stdio test.
- **Pattern gap regression fix (v1.8):** a `...` gap that begins exactly at a nested block header can skip that block (e.g. recursion after a leading `if`), while gaps starting inside a block still cannot leave it; covered by the pattern test fixture.

- **Cross-language role shapes (v1.7):** structural queries can add `--cross-language` (plugin `cross_language: true`) to build a parallel role sequence over the existing lexer and match role shapes instead of original keyword/literal shapes. The audited vocabulary maps declaration keywords (`function`/`def`/`fn`/`func`/`lambda` → `FUNC_DECL`; `class`/`struct`/`enum`/`interface`/`type` → `TYPE_DECL`), control keywords (`for`/`while`/`loop`/`do` → `LOOP`; `if`/`else`/`elif`/`switch`/`case`/`default`/`match` → `BRANCH`; `return`/`yield` → `RETURN`; `try`/`catch` → `TRY`; `throw` → `THROW`), literals (`LITERAL_NUM`/`LITERAL_STR`/`LITERAL_BOOL`/`LITERAL_NULL`, including `true`/`false`/`True`/`False` and `None`/`null`/`nil`), a small language-gated set (Python `except`/`raise`, Python/JS/TS/Java `finally`, Ruby `begin`/`rescue`/`ensure`/`elsif`/`unless`/`when`/`until`/`raise`, shell `until`, C/C++ `NULL`), `=` → `ASSIGN`, and identifier-before-`(` → `CALL` (with a previous-token declaration heuristic). Both `token_shape` and `role_shape` are reported; `shape` and `--min-shape` use role coverage, `score = 0.70 * role_shape + 0.30 * exact`, and every match always includes `explanation` with the explicit caveat `cross-language structural similarity, not semantic equivalence`. Because `GPIDX003` has no role postings, cross-language queries verify every indexed file live (same recall, no index format change); drift/explain/diff/ANSI/per-file compose with it, and gated schema additions keep default structural/semantic/pattern/patch JSON unchanged. Non-structural/patch/index uses return `usage` errors. The plugin exposes typed `cross_language`, `token_shape`, and `role_shape` fields and Markdown rendering.
- **Explainable drift, block context, block-aware gaps, and multi-match (v1.6):** structural queries gain gated options `--explain` (per-match `explanation` plus deterministic token `drift` over grammar-free block context), bare `--diff` (implies explain and adds unified-style token diff lines), `--per-file N` (1–100 non-overlapping occurrences per file, default 1), and `--format ansi`/`--ansi` (colored terminal output). Drift aligns query and candidate tokens inside the smallest enclosing block — `brace`, Python `indent`, Ruby/Shell `keyword`, or `none` — and classifies `rename` (same shape, identifier raw change), `literal` (same shape, non-identifier raw change), `insert`, `delete`, `gap` (edge query-only tokens of a partial match), and `move` (equal-length reordered-shape delete/insert runs). Context is capped at 320 query / 480 candidate tokens, changes at 256 entries, with `drift.truncated`. Pattern gaps are now also block-aware: a `...` gap cannot cross out of the enclosing grammar-free block that contains its start. All new fields/options are gated and structural-only so the default structural/semantic/pattern/patch JSON schemas and `GPIDX003` remain unchanged; invalid option combinations return structured `usage` errors. The plugin exposes typed `explain`/`diff`/`per_file`/`format` options and a Markdown renderer.
- **Advisory bloom live-scan prefilter (v1.4):** pattern and semantic queries keep their live-scan correctness contract but consult an optional best-effort sidecar at `<cache>.bloom` (magic `GPBLM005`) containing per-file metadata, a 4096-bit raw-token bloom (pattern anchors), a 4096-bit canonical-word bloom (semantic terms), and a trailing FNV-1a 64-bit checksum. A file is skipped only when the sidecar is valid, its entry metadata matches the index, the bloom proves the query cannot match, and a live `lstat` confirms the same size/mtime/ctime; bloom positives, metadata changes, and missing/corrupt/old sidecars fall back to reading and tokenizing the live file. `finalize_index` writes the sidecar atomically after a successful index write and migrates/rebuilds entries for reused files. `GPIDX003` is unchanged. `stats.scanned` in pattern/semantic now counts files actually re-read/tokenized after preflight instead of all indexed files (intentional v1.4 semantics change).

- **Fix-sibling patch search (v1.5):** `gprobe patch <root> (--diff <file> | --before <file> --after <file>)` parses unified diff text directly or accepts before/after files (no git subprocess), tokenizes pre/post spans (4–1000 tokens each), trims common raw tokens to the changed span (returning `patch_nochange` if identical), and live-scans indexed files with a bloom preflight built only from stable keyword/punctuation anchors inside the changed span (literal/identifier-only changes scan all files). It excludes the diff target path and already-fixed copies (post-fix raw tokens for same-shape changes; post-fix changed shape near the match for structural changes), enforces the adaptive partial floor, `--min-shape`, and `--min-score` (`0.70*shape + 0.30*raw`), returns additive `mode: "patch"` / `kind: "patch_sibling"` results with a review-assistant disclaimer, and adds tests for diff/before-after parsing, fixed-site exclusion, bloom skips, live `--trust` edits, and error paths. It is a review assistant, not a dataflow/taint analyzer, security oracle, or auto-patcher.
- **Relational shape pattern mode (`--mode pattern`):** compiles a query file
  into literal token-shape elements, `$name` one-identifier bindings (repeated
  names must match the same raw token bytes), `$_` any-one-token wildcards, and
  `...` token gaps. Max 64 metavariables and 32 effective gaps; at least one
  non-wildcard token; queries up to 4000 tokens. Matching is deterministic
  leftmost/non-greedy over indexed files (live re-read/re-tokenize with the
  v1.4 advisory bloom preflight; see below). Gaps between segments are **scope-aware**: they may not place
  the next segment after consuming a delimiter that drops `()`/`[]`/`{}` depth
  below the depth at the gap start, so a function body pattern does not cross
  its closing `}` into the next function. Output is additive on
  `gprobe.result.v1` (`mode`/`kind: "pattern"`, `line`, `matched_tokens`,
  `pattern_tokens`, compactness `score = pattern_tokens/matched_tokens`,
  `captures`, `explanation`, stats `scanned`). Index format remains
  `GPIDX003`. Plugin `mode` enum includes `"pattern"`.

- **Incremental index updates (v3):** `GPIDX003` stores per-file `size`,
  `mtime_ns`, `ctime_ns`, language, token count, fingerprint slice, and all
  per-file fingerprints, plus per-directory `mtime_ns`/`ctime_ns`. `gprobe
  index` defaults to a metadata diff and reuses unchanged files'
  tokenization/fingerprints; queries detect directory-manifest changes and
  update incrementally, and `--incremental` forces a per-file metadata diff for
  in-place edits (including same-size + same-mtime writes, detected via ctime).
  Unknown-extension shebang language is re-detected on metadata changes.
  `--full`/`--refresh` force full rebuilds. Stats report `reused_files`,
  `updated_files`, `added_files`, `removed_files`, `renamed_files`.
- **Language-aware heuristic lexing (20 profiles):** extension and
  interpreter-basename shebang detection select comment and string rules for
  Python, C, C++, Java, TypeScript, JavaScript, Rust, Go, shell, YAML, TOML,
  Ruby, PHP, C#, Kotlin, Swift, SQL, Lua, Dart, Scala, and an unknown fallback;
  C preprocessor `#` directives are tokenized rather than treated as comments;
  Python triple strings are one `STR`; Go raw backticks and shell single
  quotes do not process backslash escapes; JS/TS template literals are scanned
  as one `STR`; Python prefixes, Rust raw strings, Java text blocks, JS/TS
  regex literals, SQL doubled quotes, Lua long strings/comments, and simple
  shell heredocs are handled as documented in README. Shell `#` starts a
  comment only at start or after whitespace/shell operator (so `${#var}` and
  `foo#bar` are preserved).
- **Cache hardening:** the v3 loader validates path/name syntax, unique paths,
  metadata ranges, fingerprint-slice consistency, unique hash-table keys, and
  acyclic posting chains covering every posting exactly once, so crafted
  2-node cycles or orphans trigger a clean rebuild instead of hanging.
- **Audit fixes:** strict interpreter-token shebang matching (no substring false
  positives such as `swashbuckler`), same-path metadata reuse now requires
  ctime and only carries old shebang language when metadata is unchanged,
  trailing-slash trimming loop, missing-option-value usage errors, and cosine
  score snapping near 1.0 so identical semantic vectors pass `--min-score 1.0`.
- **Short snippet support:** query and file token floors are now **4** tokens;
  partial matches use an adaptive floor `ceil(0.65 * qlen)` for `qlen < 14`
  and `14` for `qlen >= 14`; queries under 14 tokens have zero fingerprints and
  use the full-scan candidate fallback.
- **Deterministic lexical-semantic mode:** `--mode semantic` (and plugin
  `mode`) uses canonical terms, identifier weights `1.0` / keyword weights
  `0.15`, 17 static synonym concepts, cosine similarity, `--min-score` default
  `0.15`, `query_coverage`, sorted `shared_terms`, and `explanation`. It
  live-scans indexed files per query with the v1.4 advisory bloom preflight
  and persists no semantic embeddings in `GPIDX003`.

Current build version output:

```text
gprobe 1.10 (Goose structural retrieval engine: clone search, relational shape patterns, lexical-semantic mode, fix-sibling patch search, explainable drift diff, cross-language role shapes, agent context and receipts, delta index sidecar, headless evidence graph gprobe.graph.v1, advisory bloom prefilter, optional zword bridge)
```

Correctness on the current build: `python3 tests/run_tests.py` reports
**60/60 tests passed** (fresh run on 2026-12-28). Differential checks compare
against `tests/ref_impl.py`, which mirrors the language-aware lexer, adaptive
partial floor, deterministic semantic search, and relational pattern
compilation/matching. HGC/zword contract tests use the deterministic test-only
`tests/zword_contract_double.py`, which mirrors the zword 0.2.7 CLI/JSON
contract; the Phase 4 benchmark (§5.6) is run separately. Live smoke validation
against the official prebuilt `zword 0.2.7` aarch64 binary was also run in this
environment (no Rust toolchain was available, so the official binary was used)
against fresh and prepared-sweep stores, confirming preview fallback, partial
decompile/link/diff behavior and that partial states never become negative
evidence.

Historical benchmark results below (from the pre-upgrade 2026-12-22 `GPIDX001`
build; **not re-measured for this revision**) had 8 exact and 17 renamed
clones planted among 30,000 files (~120 MB). That earlier build returned all
25/25 planted clones with the same path set as an oracle-name ripgrep search:

- `gprobe query` (validated pre-upgrade): **753.7 ms median / 877.0 ms p95**
- `gprobe query --trust` (pre-upgrade snapshot): **53.5 ms median / 62.2 ms p95**
- `rg -l -F -f <oracle names>` (needs oracle names; 25/25): **9,449.7 ms median / 20,531.8 ms p95**
- `rg -l -F computeBackoffWindow` (8/25, exact name only): **8,352.4 ms median / 8,688.1 ms p95**
- `grep -r -l -F -f <oracle names>` (25/25): **22,730.4 ms median / 25,721.6 ms p95**
- `grep -r -l -F computeBackoffWindow` (8/25): **50,187.6 ms median / 67,801.3 ms p95**

Those ratios are medians on one synthetic fixture in one environment and are
not a general performance guarantee. The current `GPIDX003` index stores more
per-directory/file metadata (mtime + ctime) and all per-file fingerprints, so its size and timing may
differ; benchmark authors/evaluators should re-run §5 for current numbers.

The v1.4 comparison on two real GitHub repositories (§5.4) measured median
speedups of **1.64× (Flask) and 1.88× (Django) for pattern mode** and **1.14×
(Flask) and 1.23× (Django) for semantic mode** versus the v1.3 binary on the
same caches, with identical `matches` arrays. `stats.scanned` fell from 4,905
→ 226 (Django pattern) and 4,950 → 1,766 (Django semantic). §5.5 adds the
current v1.8 scaling run on the same pinned commits (Flask `49943b5`, Django
`bb4be85`): no-op index 245.7 ms / 10.07 s, one-file incremental 250.3 ms /
9.89 s, structural query 411.0 ms / 345.8 ms, pattern 196.9 ms / 3.10 s,
semantic 260.2 ms / 4.13 s (medians; run counts and ceilings in §5.5), with
deterministic query matches, no-op byte preservation, and all 36 regression
gates passing. Gains are real but not universal: the semantic prefilter remains conservative for common query
terms and each skipped file still requires a live `lstat` to detect edits.

---

## 2. Ground-truth research and uniqueness

### 2.1 What already exists

| Existing capability | Mechanism | What it cannot do for this problem |
| --- | --- | --- |
| ripgrep (`rg`) | Fast literal/regex line search; file listing; optional trigram index in some modes | Matches bytes/literals, not normalized token shapes. Searching for the query function by name finds 8/25 clones; finding renamed clones requires knowing the new names in advance. No shape score, rename class, or near-clone ranking. |
| GNU `grep` / `find` | Regex/literal line matching; directory traversal | Same literal-only limitation; no persistent structural index. |
| Zoekt (Sourcegraph) | Trigram index for substring/regex/symbol code search | Trigram lookup is over raw bytes for literal/regex patterns; no identifier/number/string abstraction, token-shape winnowing, or shape/exact clone ranking. |
| ast-grep | AST pattern matching with meta-variables, per-language grammar | Requires a language grammar and an AST-shaped pattern; not a language-agnostic, ranked near-clone similarity search with a persistent rare-fingerprint index. Its metavariable pattern capability is established prior art; gprobe pattern mode is a token-shape pattern over a heuristic lexer, not an AST matcher. |
| Comby | Delimiter/comment-aware structural matching with holes | Requires a match template in a supported syntax; produces matches, not ranked partial/near clones across languages. gprobe pattern mode uses token gaps and identifier equality, not Comby's language parsers. |
| Siamese (UCL-CREST) | Research code-clone search engine: Java code normalization, n-grams, query reduction, Elasticsearch backend, Type-1–4 clone search | Closest conceptual prior art: query-by-example clone search. It is a Java/Elasticsearch research system, not a language-agnostic Goose binary with a compact custom rare-fingerprint index or a typed OpenCode tool. |
| `weavatrix-clone`, `dupehound`, `jscpd`, PMD CPD | Rule/token similarity clone detectors | Batch duplicate-code reporting, not an agent-facing typed query tool with persistent validated index and ranked exact/renamed/partial output. |
| Clone detectors (CCFinder, SourcererCC, etc.) | Token/AST normalization and clone reporting in research pipelines | Batch/reporting research systems, not an embedded, query-by-example, typed OpenCode tool with validated persistent cache. |
| Lexical similarity / bag-of-words search | Word tokenization, synonym lists, TF/cosine similarity | General NLP/search techniques; `gprobe`'s semantic mode is a deterministic lexical-term cosine search, not neural embeddings, and adds it alongside structural clone search in one tool. |
| OpenCode native tools | `read`, `edit`, `grep`, shell, etc. | Literal/regex or file operations; no `gprobe` tool or schema exists natively. |

Algorithms such as k-gram fingerprints, winnowing, rare-term filtering, KMP,
longest-common-substring DP, and TF/cosine similarity are individually
established techniques. The uniqueness claim below is about the
**combination, interface, and embedding**, not about inventing those
primitives.

### 2.1b Public uniqueness check (2026-12-22)

A non-exhaustive public search was performed on 2026-12-22 because the built-in
web search tool was unavailable (HTTP 402). Sources checked: GitHub repository
search (API + HTML), Sourcegraph global code search, npm and crates.io
registries. Findings:

- **Prior art exists for the general capability.** Siamese
  (`UCL-CREST/Siamese`) is explicitly a "Code Clone Search Engine" using code
  normalisation, n-grams, and query reduction for Java clones; registries list
  `weavatrix-clone`, `dupehound`, `cpd-finder`, `cpd-semantic`; classic
  CCFinder/NiCad/SourcererCC/Deckard clone detection is well established.
  Deterministic lexical similarity (tokenization, synonyms, TF-IDF/cosine, etc.)
  is also established prior art.
- **No exact public match was found for that deliverable.** Sourcegraph global
  search returned 0 matches for `gprobe.result.v1`, `GPIDX001` (the v1 magic at
  the time), `gprobe_search`, `"structural clone search"`, and `"gprobe"
  "clone detection"`. GitHub repository search returned no repositories for
  `"structural clone search"` or `"query by example" clone detection` (API
  rate-limited after the first query; HTML search used for the rest).
- **Scope note:** that search was not re-run for this revision's
  `GPIDX002`/`GPIDX003` index magic, incremental metadata diff, language-aware
  lexer (including the v1.8 20-profile lexer), short-snippet behavior,
  deterministic semantic mode, the v1.3 relational pattern mode, the v1.4
  bloom sidecar, v1.5–v1.7 patch/drift/cross-language options, or the v1.8
  agent context/receipts, delta sidecar, and MCP wrapper. Pattern matching with
  metavariables and gaps is established prior art (e.g., ast-grep, Comby); no
  freshness claim is made for those capabilities.
- **The name `gprobe` is not unique.** Unrelated public projects use it
  (e.g., NCBI gRPC health-check client, go-ethereum probe CLI; a crates.io
  crate of the same name).
- **What cannot be claimed.** A universal negative ("nobody ever built this")
  cannot be proven from partial searches. The defensible claim is narrower:
  no public implementation of this exact Goose binary, `gprobe.result.v1`
  contract, and OpenCode V2 tool integration was found; the capability as a
  general idea has prior art.

**Definition of "unique" used in this report.** "Unique" is a claim about the
**exact public combination, implementation, and interface** shipped in this
repository — the Goose source, `gprobe.result.v1` JSON contract, validated
`GPIDX003` rare-fingerprint index with incremental metadata reuse and bounded
delta sidecar, 20-profile language-aware heuristic lexer, relational
token-shape pattern mode, deterministic lexical-semantic mode, additive agent
context/receipts, and OpenCode V2 `gprobe_search` tool + thin MCP stdio
wrapper —
not being found in the limited public sources checked. It is **not** a claim
that the name `gprobe`, tokenization, clone detection, pattern matching with
metavariables, lexical similarity, or any individual algorithm is unique or
first-ever, and it is not a universal negative. Prior art for each established
primitive is acknowledged above; the defensible contribution is the combined
implementation and agent-facing interface.

### 2.2 Three-part uniqueness statement

**(a) Existing tools.** Surveyed literal/regex searchers (`rg`, GNU `grep`,
`find`), indexed literal/regex code search (Zoekt), structural template/AST
matchers (ast-grep, Comby), token/AST clone detectors, lexical similarity
tools/NLP techniques, and research code-clone search engines (notably Siamese,
which performs normalized Java clone search over Elasticsearch). The broad
concepts "clone search" and "lexical similarity" are therefore **not** new;
none of the tools surveyed combines *language-aware heuristic* token-shape
normalization, a persistent custom winnowed rare-fingerprint index with
incremental per-file metadata reuse, exact structural verification with
raw-token agreement, a language-agnostic relational token-shape pattern mode
with scope-aware gaps and metavariable captures, a separate deterministic
lexical-semantic mode, and a query-by-example ranked contract as a first-class
typed OpenCode tool.

**(b) What gprobe does differently.** It lexes arbitrary source with a small
language-aware heuristic tokenizer (extension/shebang rules for comments and
strings) and normalizes each token to a **shape** (keywords stay distinct;
other identifiers → `ID`; numbers → `NUM`; strings → `STR`; punctuation per
byte). It sketches normalized token sequences with winnowed 5-gram
fingerprints (window 10), persists rare fingerprints (`df <= 128`) and
per-file metadata (`size`, `mtime_ns`, `ctime_ns`, language, tokens,
fingerprint slice) in a compact `GPIDX003` binary on-disk index with a
directory mtime+ctime manifest and incremental metadata diff/rename reuse,
then verifies candidates by full KMP
containment or LCS DP, scores `0.70·shape + 0.30·exact`, classifies matches as
`exact`, `renamed`, or `partial`, and emits typed JSON (`gprobe.result.v1`).
Queries can be short (≥4 tokens; adaptive partial floor) and optionally use
`--mode pattern` for relational token-shape patterns (literals, `$name`
bindings, `$_`, scope-aware `...` gaps; leftmost/non-greedy; one match per
file; additive `gprobe.result.v1` output with captures and compactness) or
`--mode semantic`, a deterministic canonical-term TF/cosine ranker with a
fixed 17-concept synonym table (explicitly not neural embeddings), which scans
indexed files and emits `score`, `query_coverage`, sorted `shared_terms`, and
`explanation`.

**(c) Why it is not a trivial wrapper.** The hot path contains no call to
`rg`, `fd`, `grep`, `find`, or any external search process. The binary links
only `libc`/`libm`; all walking coordination, language detection, lexing,
normalization, k-gram hashing, winnowing, frequency filtering, hash-table
construction, serialization, manifest validation, incremental reuse, KMP/DP
verification, pattern compilation/scope-aware matching/binding capture,
semantic term extraction/similarity, ranking, and JSON writing are in Goose
(`gprobe.goose`). The only C is a small POSIX adapter (`sys.c`)
for `opendir`/`readdir`/`lstat` because Goose's stdlib lacks typed
directory-entry metadata. It is not "call `rg` and post-process": literal
tools cannot retrieve renamed clones from the query alone, and the delivered
result is a typed OpenCode tool, not a shell command template.

---

## 3. Specification (Phase 2)

### 3.1 CLI input/output contract

```text
gprobe index <root> [--cache <file>] [--incremental] [--delta]
                    [--full] [--refresh]
gprobe query <root> --query <file> [--cache <file>] [--top N]
                    [--min-shape 0.65] [--min-score 0.15]
                    [--mode structural|pattern|semantic]
                    [--explain] [--diff] [--per-file N]
                    [--cross-language] [--context 0..20] [--receipt]
                    [--ansi] [--format json|ansi]
                    [--refresh] [--full] [--incremental] [--trust]
gprobe patch <root> (--diff <file> | --before <file> --after <file>)
                    [--cache <file>] [--top N]
                    [--min-shape 0.65] [--min-score 0.15]
                    [--receipt]
                    [--refresh] [--full] [--incremental] [--trust]
gprobe version
```

| Option | Default | Meaning |
| --- | --- | --- |
| `<root>` | required | Directory tree to index/search. Trailing `/` trimmed (except `/`). Must be a directory. |
| `--query <file>` | required for `query` | Query code file (non-empty, ≤ 4 MiB, not binary-like). Structural/semantic: 4–4000 tokens (<4 → `query_too_short`). Pattern: 1–4000 tokens with ≥1 non-wildcard token (`pattern_empty` / `pattern_too_complex`). Empty / >4 MiB / >4000 tokens → `query_too_large`. |
| `--cache <file>` | `$GPROBE_CACHE_DIR` or `$HOME/.cache/gprobe/gprobe-<16-hex>.gpb` | Index file path. Default directory is created automatically; custom `--cache` parent is not created. Filename hash is derived from `mix64(fnv64(root))`; fallback dir `/tmp/gprobe-cache` if `HOME` unavailable. |
| `--top N` | `20` | Maximum matches emitted (integer 1–1000 for CLI; plugin schema caps 1–100). `stats.returned` reflects the cap; `stats.total_matches` is pre-cap. |
| `--mode structural\|pattern\|semantic` | `structural` | `structural`: token-shape fingerprints; `pattern`: relational token-shape pattern with `$name` captures, `$_`, and scope-aware `...` gaps; `semantic`: deterministic canonical-term lexical cosine over identifiers/keywords (not neural embeddings). Invalid mode → `usage` error. |
| `--min-shape F` | `0.65` | Structural mode only: minimum `matched_tokens / query_tokens` (0.0–1.0). Ignored in pattern and semantic modes. |
| `--min-score F` | `0.15` | Semantic mode only: minimum cosine similarity score for a match (0.0–1.0). Ignored in structural and pattern modes. |
| `--refresh` | off | Force full index rebuild before querying/indexing; alias of `--full` in effect. |
| `--full` | off | Force full index rebuild instead of reusing unchanged files. Same effect as `--refresh`; takes precedence if combined with `--incremental`. |
| `--incremental` | off | Force a per-file metadata diff (path, size, mtime_ns, ctime_ns, language) and reuse unchanged files' tokens/fingerprints even when directory metadata matches. Default behavior for `gprobe index` with compatible cache; on query detects in-place edits, including same-size + same-mtime writes detected via ctime. Conflicts with `--trust`. |
| `--trust` | off | Query only: skip directory-manifest validation and query cached snapshot immediately (fastest, possibly stale). Still validates cache structure/root (including metadata bounds and acyclic posting chains) and rebuilds if missing/corrupt/incompatible. Conflicts with `--incremental`. |
| `--delta` | off | `index` only: with a compatible base cache, write changed records to `cache + ".delta"` (`GPDLT001`) and leave base `GPIDX003` bytes unchanged; conflicts with `--full`/`--refresh`; rejected for query/patch. |
| `--context N` | off | Structural query only: `0..20` context lines; adds `context_lines` to `query` and `span` + `context` lines to each match. Requires JSON output. |
| `--receipt` | off | Query and patch: add deterministic `receipt` (index format/version/snapshot/bytes/files/dirs, prefilter strategy/candidates/verified/skipped, ordering). Requires JSON output; rejected with `index`. |
| `--cross-language` | off | Structural query only: lexical role-shape matching across languages (`token_shape` + `role_shape`); live-verifies every indexed file; not semantic equivalence. |
| `--per-file N` | `1` | Structural query only: maximum non-overlapping matches per file (1–100). |
| `--explain` / bare `--diff` | off | Structural query only: per-match drift/block explanation; bare `--diff` adds unified-style token diff lines. |
| `--format json\|ansi` / `--ansi` | `json` | Structural query only: JSON contract or human-readable ANSI rendering; `--context`/`--receipt` require JSON. |

Flag scope/precedence notes:

- `gprobe` has no `--help`; missing/unknown commands, unknown options, or
  missing values for value-taking options (`--query`, `--cache`, `--top`,
  `--min-shape`, `--min-score`, `--mode`, `--diff`, `--before`, `--after`)
  return a structured `usage` error with exit code 2. `gprobe version` prints
  `gprobe 1.8 (Goose structural retrieval engine: clone search, relational shape patterns, lexical-semantic mode, fix-sibling patch search, explainable drift diff, cross-language role shapes, agent context and receipts, delta index sidecar, MCP stdio, advisory bloom prefilter)`.
- `<root>` trims all trailing `/` characters while retaining `/` itself.
- `--refresh`/`--full` win over `--incremental` when both are passed (no
  conflict error).
- `--incremental` + `--trust` returns `usage` with message
  `--incremental and --trust conflict` and exit code 2.
- The parser accepts the common option set on both subcommands; query-only
  flags (`--query`, `--mode`, `--min-shape`, `--min-score`, `--top`,
  `--trust`) have no effect on `index` (but `--incremental` + `--trust` still
  conflicts). On `index`, `--incremental` behaves like the default. `--delta`
  is rejected for query/patch and conflicts with `--full`/`--refresh`;
  `--context`/`--receipt` with ANSI or `--context` outside structural query,
  and `--receipt` with `index`, return `usage`. Value-taking options include
  `--context` (integer `0..20`).

Output is one JSON object on stdout. Success exits 0. Errors exit 2 with:

```json
{"schema":"gprobe.result.v1","ok":false,
 "error":{"code":"query_too_short","message":"query needs at least 4 tokens"}}
```

Error codes: `usage`, `root_missing`, `query_read_failed`, `query_binary`,
`query_too_large`, `query_too_short`, `cache_write_failed`,
`cache_read_failed`, `cache_corrupt`.

`gprobe index` result (`gprobe.index.v1`) fields:

| Field | Meaning |
| --- | --- |
| `schema` | `"gprobe.index.v1"` |
| `ok` | `true` |
| `root` | Root argument (trailing slashes trimmed) |
| `cache_path` | Index file path written |
| `mode` | `"rebuilt"` | `"updated"` | `"unchanged"` |
| `dirs` | Directory manifest entries (includes root) |
| `files` | Indexed file count |
| `tokens` | Total normalized tokens across indexed files |
| `stored_fingerprints` | Per-file fingerprint entries collected before DF filtering |
| `kept_fingerprints` | Unique hash-table keys with `df <= 128` |
| `postings` | Total postings for kept keys |
| `index_bytes` | Serialized index size |
| `reused_files`, `updated_files`, `added_files`, `removed_files`, `renamed_files` | Incremental/full build accounting |

Example fresh capture from a temporary relative-path demo (current build):

```json
{"schema":"gprobe.index.v1","ok":true,"root":"tree","cache_path":"index.gpb","mode":"rebuilt","dirs":2,"files":5,"tokens":239,"stored_fingerprints":39,"kept_fingerprints":11,"postings":39,"index_bytes":1428,"reused_files":0,"updated_files":0,"added_files":5,"removed_files":0,"renamed_files":0}
```

`gprobe query` result (`gprobe.result.v1`) fields:

- Top level: `schema` (`"gprobe.result.v1"`), `ok`, `mode`
  (`"structural"`/`"pattern"`/`"semantic"`), `query`, `matches`, `stats`; on error
  `{schema, ok:false, error:{code,message}}`.
- `query`: `path` (query path as supplied), `mode`, `language`,
  `tokens`, `fingerprints`; structural adds `min_shape` and, only when
  requested, `explain: true`, `diff: true`, `per_file: N`, `cross_language:
  true`, and `context_lines: N`; pattern adds `pattern_tokens`, `wildcards`,
  `variables`; semantic adds `terms` and `min_score`.
- Gated v1.8 additions: with `--context N`, structural matches add `span:
  {start_line, end_line}` and `context: {start_line, end_line, lines:
  [{line, text, matched}]}` (line text capped ~240 bytes); with `--receipt`,
  results add top-level `receipt: {deterministic, ordering, index: {format,
  version, snapshot, bytes, files, dirs}, prefilter: {strategy, candidates,
  verified, skipped}}`. Receipt `snapshot` is `fnv64:<hex>` of the base cache
  combined with the applied delta hash when active. Default key sets omit all
  of these.
- Structural match: `path` (relative, `/` separators), `mode`
  (`"structural"`), `kind` (`"exact"` | `"renamed"` | `"partial"`),
  `language` (indexed file language), `score`, `shape`, `exact`, `line`
  (1-based line of first matched candidate raw token), `matched_tokens`
  (run length), `query_tokens`; with `--explain`/`--diff` only, adds
  `explanation` and `drift: {block: {kind, start_line, end_line}, summary:
  {rename, literal, insert, delete, gap, move, unchanged}, changes:
  [{op, tokens, query, candidate, query_line, candidate_line}], truncated}`,
  plus `diff: [{tag, op, line, text}]` with `--diff`. Default schemas omit
  these keys.
- Pattern match: `path`, `mode` (`"pattern"`), `kind` (`"pattern"`),
  `language`, `score` (compactness `pattern_tokens / matched_tokens`), `line`
  (1-based first matched token line), `matched_tokens` (span including gap
  tokens), `pattern_tokens`, `captures` (object keyed by variable name without
  `$`), `explanation` (`"structural token-shape pattern match"` plus optional
  capture summary).
- Semantic match: `path`, `mode` (`"semantic"`), `kind` (`"semantic"`),
  `language`, `score`, `query_coverage`, `shared_terms` (sorted canonical
  names), `shared_count`, `explanation` (`"cosine similarity over canonical
  identifier/keyword terms; shared: ..."`).
- `stats`: `root`, `mode`, `index`
  (`"rebuilt"` | `"updated"` | `"loaded"`), `index_bytes`, `files`, `dirs`,
  `reused_files`, `updated_files`, `added_files`, `removed_files`,
  `renamed_files`; structural adds `candidates`, `verified`; pattern and
  semantic add `scanned` (v1.4: files actually re-read/tokenized after the
  advisory bloom preflight, not all indexed files); all add `total_matches`,
  `returned`, `elapsed_ms`.

Scores/ratios `score`, `shape`, `exact`, `query_coverage` are rounded to 4
decimals in JSON; `total_matches` is pre-`--top`, `returned` post-cap.
Fresh captures and full compact examples are in `README.md`.

### 3.2 Algorithm, data structures, index and ranking

1. **Traversal rules.** Non-recursive POSIX `opendir`/`readdir`; skip entries
   starting with `.`; skip symlinks and non-regular files (via `d_type`, with
   `lstat` fallback when `DT_UNKNOWN`); skip invalid-UTF-8 names; depth ≤ 64;
   relative-directory path ≤ 3000 bytes and full path buffer checks ≤ 3900
   bytes (C buffer 4096). Unreadable directories are skipped silently. Files
   are skipped if read fails, empty, > 1 MiB, binary-like (NUL in first 8192
   bytes), < 4 tokens, or > 12,000 tokens. Files with 4–13 tokens are indexed
   with zero fingerprints (they can still be matched by full-scan fallback and
   semantic mode); tokenization stops with a cap signal above 12,000 tokens.
2. **Language detection.** `detect_language(path)` checks the lowercase
   extension after the last `.`:
   - python: `py`, `pyw`, `pyi`
   - c: `c`, `h`
   - cpp: `cc`, `cpp`, `cxx`, `hpp`, `hh`, `hxx`
   - java: `java`
   - typescript: `ts`, `tsx`, `mts`, `cts`
   - javascript: `js`, `jsx`, `mjs`, `cjs`
   - rust: `rs`; go: `go`
   - shell: `sh`, `bash`, `zsh`, `ksh`, `fish`
   - yaml: `yaml`, `yml`; toml: `toml`
   - ruby: `rb`, `rake`, `gemspec`
   - php: `php`, `phtml`; csharp: `cs`, `csx`
   - kotlin: `kt`, `kts`; swift: `swift`
   - sql: `sql`; lua: `lua`
   - dart: `dart`; scala: `scala`, `sc`

   Unknown extension → `unknown` (`0`), then a first-line shebang check
   (`#!` within first 256 bytes) splits whitespace-separated tokens and matches
   the interpreter token basename (not a substring test): `python*`/`pypy*` →
   Python; exact `sh`/`bash`/`zsh`/`dash`/`ksh`/`ash`/`fish` → shell; `ruby*` →
   Ruby; `php*` → PHP; `lua*` → Lua; exact `node`/`nodejs`/`deno`/`bun` →
   JavaScript. If the interpreter is `env`, option tokens (e.g. `-S`) are
   skipped and the next non-option token is used. Leading quotes on the
   interpreter token are stripped so `#!/usr/bin/env "python3"` works.
   Language codes/names stored in the index and JSON: `0 unknown`, `1 python`,
   `2 c`, `3 cpp`, `4 java`, `5 typescript`, `6 javascript`, `7 rust`, `8 go`,
   `9 shell`, `10 yaml`, `11 toml`, `12 ruby`, `13 php`, `14 csharp`,
   `15 kotlin`, `16 swift`, `17 sql`, `18 lua`, `19 dart`, `20 scala`.
3. **Lexing and token shapes.** Whitespace (` `, `\t`, `\n`, `\r`, VT, FF) and
   language-selected comments are skipped:
   - `// ...` and `/* ... */` for C/C++/Java/TS/JS/Rust/Go/C#/Kotlin/Swift/Dart/Scala;
   - PHP adds `#` to the C-style set; SQL uses `--` line and `/* */` block
     comments; Lua uses `--` line and `--[[ ... ]]` block comments;
   - `# ...` to newline for Python/YAML/TOML/Ruby; for shell, `#` starts a
     comment only at start of input or when preceded by whitespace or a shell
     operator (`;`, `|`, `&`, `(`, `)`, `<`, `>`), so `${#items[@]}` and
     `foo#bar` are preserved as tokens;
   - both styles for `unknown` (including plugin `.txt` snippets);
   - Python recognizes one/two-letter string prefixes (`f`, `r`, `b`, `u`,
     combinations) plus `'''...'''` / `"""..."""` as one `STR` token
     (backslash escapes allowed; unclosed consumes EOF); Rust recognizes
     `r"..."`, `r#"..."#`, `br#"..."#` raw strings; Java recognizes
     `"""..."""` text blocks; JS/TS recognizes regex literals after an
     expression-allowing token heuristic;
   - Go backtick raw strings consume to the next backtick without backslash
     escapes; shell single quotes likewise have no escapes; SQL `'...'`/`"..."`
     escape a quote by doubling; Lua `[[ ... ]]` long strings are one `STR`
     token; shell `<<`/`<<-` heredocs consume operator, delimiter, body, and
     closing delimiter line as one `STR` token (fallback to `<` punctuation if
     unclosed); other quoted strings process backslash escapes; JS/TS template
     literals are one `STR` token (no interpolation split).
   - Numbers start with a digit and consume identifier characters and `.`
     → `NUM (2)`; ASCII identifiers `[A-Za-z_$][A-Za-z0-9_$]*` → keyword code
     `100..183` if in the fixed keyword table, else `ID (1)`; all other bytes
     → `512 + byte`. Raw token bytes and byte offsets are retained for
     query/candidate verification, but are **not** stored in the index.
4. **Fingerprints and partial floor.** For a normalized sequence of at least
   `K + W - 1 = 14` tokens, every contiguous 5-token normalized k-gram is
   hashed with FNV-1a over five `u32` codes then splitmix64-mixed. A ring
   buffer of 10 k-gram hashes computes the minimum in each 10-gram window;
   that minimum is emitted whenever it differs from the previously emitted
   value. Queries with 4–13 tokens have zero winnowed fingerprints and invoke
   the zero-matched-fingerprint full-scan fallback. Query maximum is
   `MAX_QUERY_TOKENS = 4000`; file maximum `MAX_FILE_TOKENS = 12000`.
   `MIN_QUERY_TOKENS = 4`, `MIN_FILE_TOKENS = 4`,
   `MIN_PARTIAL_TOKENS = 14`. Partial acceptance floor:
   `14` for `qlen >= 14`; `ceil(0.65 * qlen) = (qlen * 65 + 99) / 100` for
   `qlen < 14` (e.g. 3 at the 4-token floor, 8 at 12 tokens). A partial match
   must also satisfy `shape = run / qlen >= --min-shape`.
5. **Index build and metadata reuse.** `Scan` walks the tree assigning
   directory entries (relative path + `lstat` mtime/ctime in ns) and per-file
   scan records (path, size, mtime_ns, ctime_ns, language from extension).
   `build_from_scan` matches current paths to old file records:
   - Path match: if `size`, `mtime_ns`, and `ctime_ns` all match and the new
     extension-derived language is `unknown`, it carries the old shebang-derived
     language forward; when metadata differs the old language is not adopted so
     shebang detection re-runs on new content. If `size`, `mtime_ns`,
     `ctime_ns`, and `language` all match, the old record is reused (its tokens,
     language, size, mtime, ctime, and raw fingerprint slice are copied)
     without opening/reading the file. Otherwise it is marked updated and
     re-tokenized.
   - Rename heuristic: new paths not matched by path are paired with unused,
     vanished old records having equal `size`, equal `mtime_ns`, and
     compatible language (new `unknown` can adopt old known), and their
     fingerprints/tokens are reused and counted as `renamed_files`. ctime is
     deliberately not required for rename pairing because rename ctime behavior
     varies across platforms.
   - Changed/new files are read, checked (size/binary), tokenized (with
     shebang fallback if extension unknown; 4–12,000 token range), and
     fingerprinted. Old records not reused/renamed/updated count as removed.
   - `changed` is true if any update/add/remove/rename occurred or the
     directory manifest (path/mtime/ctime) differs. When `changed` is false,
     the directory layout matches, and the existing bloom sidecar is valid and
     matches the loaded index entries, the no-op fast path returns the
     unchanged summary without rewriting the index/bloom or recomputing
     DF/postings. Otherwise `finalize_index` counts document frequency per
     unique fingerprint per file, keeps keys with `df <= 128`, builds a
     power-of-two open-address hash table (`(key, head)`, head `-2` empty,
     `-1` none, else posting index) with postings `(file_id, next)` parallel
     arrays, writes the complete `GPIDX003` index atomically, writes the
     advisory bloom sidecar best-effort after a successful index write, and
     returns accounting stats. Thus canonical incremental updates reuse
     tokenization/fingerprint work but still recompute
     DF/filter/hash table/postings and rewrite the whole index.
   - Opt-in `--delta` (index only): when the directory layout is unchanged,
     base hash is available, and bounds permit, `delta_write_update` appends
     changed records to `cache + ".delta"` and returns the summary with
     `index_bytes` equal to the untouched base size and `kept_fingerprints`/
     `postings` recomputed for the effective (delta-applied) state. Sidecar
     format: magic `GPDLT001`, root, `u64` base FNV-1a hash, `u32 ndirs` +
     `ndirs × {i64 mtime_ns, i64 ctime_ns}` full directory overlay, sequential
     ops (`u8 kind=1` upsert with rel path, dir_id/tokens/lang/size/mtime/ctime
     and fingerprint list; `u8 kind=2` delete with rel path), and `u64` FNV-1a
     footer. Limits `DELTA_MAX_OPS=256`, `DELTA_MAX_BYTES=1048576`; layout
     change, overflow, or atomic write failure returns false so
     `build_from_scan` falls back to `finalize_index` and removes the stale
     sidecar. Canonical `finalize_index` also removes any stale sidecar. Delta
     writes skip bloom rewrite; stale bloom entries remain sound because
     queries compare sidecar metadata against the effective index record and
     fall back to live reads on mismatch/absence.
6. **On-disk format (`GPIDX003`).** Header: 8-byte ASCII magic `"GPIDX003"`,
   `u32 version = 3`, `u32 K = 5`, `u32 W = 10`, `u32 DF_CAP = 128`, root
   string, directory manifest `(relative path, mtime_ns, ctime_ns)`, file
   records `(dir_id, name slice, tokens, lang, size, mtime_ns, ctime_ns,
   fp_off, fp_len)`, concatenated per-file fingerprint array `fps_all`, hash
   table (`cap × {u64 key, i32 head}`), postings (`npostings × {i32 fid, i32
   next}`). Directory records are 24 bytes; file records are 52 bytes.
   `stored_fingerprints` is the total per-file fingerprint entries before DF
   filtering; `kept_fingerprints` is unique keys with `df <= 128`. The loader
   bounds-checks lengths/offsets, checks magic/version/K/W/DF_CAP/root exact
   match, validates directory paths (valid relative UTF-8, unique, root
   exactly once, no empty/`.`/`..`/NUL components), file names/slices (valid
   UTF-8, no `/`/NUL, unique full paths), language `0..20`, token counts
   `4..12000`, sizes `1..1 MiB`, fingerprint-slice consistency (`0` for
   `<14` tokens, else `1..tokens-13`), power-of-two capacity, hash-table
   sanity (empty slots carry key `0`, used heads nonnegative, unique keys),
   posting indices, and exact EOF. Every posting must belong to exactly one
   acyclic hash chain (self-loops, 2+-node cycles, cross-links, and orphans
   are rejected), preventing hangs on crafted caches. Old `GPIDX001` and
   `GPIDX002`, corrupt, truncated, mismatched-root, or different-constant
   caches are rejected and rebuilt. (`--trust` still parses/validates the
   cache structurally and rebuilds on parse failure; it only skips
   directory-manifest validation.) **Delta sidecar read path:** after parsing
   the base cache, queries compute its FNV-1a hash (`base_hash`) and attempt
   `load_delta_into(cache + ".delta")`; a sidecar is applied only if magic,
   bounds, operations, root, directory count, base hash, and FNV-1a footer all
   validate. Upsert/delete ops replay sequentially over the loaded records and
   `rebuild_loaded_postings` recomputes DF/hash table/postings in memory.
   Invalid, corrupt, or mismatched sidecars are ignored without failing the
   query. Receipt snapshots combine base and delta hashes when applied.
   **Advisory bloom sidecar (`<cache>.bloom`, magic `GPBLM005`).** Separate
   from `GPIDX003`: `u32 root_len + root`, `u32 nentries`, then per entry
   `u32 rel_len + rel_path`, `i64 size`, `i64 mtime_ns`, `i64 ctime_ns`, and a
   1024-byte bloom (`512` bytes = 4096-bit two-hash raw-token bloom, `512`
   bytes = 4096-bit two-hash canonical-word bloom), followed by a `u64`
   FNV-1a checksum of all preceding bytes. Raw tokens mark every lexer token;
   canonical words mirror `extract_terms` word splitting (ASCII/camelCase,
   lowercase, synonym canonical hash) for identifier/keyword tokens `1` and
   `100..183` only. `finalize_index` copies a matching sidecar entry for reused
   unchanged files, rebuilds renamed/updated/new entries from live content, and
   migrates reused files when the old sidecar is missing/old/mismatched by
   re-reading them (without changing index `mode`/accounting). The loader
   validates magic, length/offsets, UTF-8 paths, root match, entry bounds, and
   checksum; any failure leaves `BloomCache.ok=false` and queries use the live
   fallback. The checksum is for accidental corruption, not authentication.
7. **Cache validation and query index actions.** Default query:
   - If no compatible cache (or `--full`/`--refresh`, or parse fails) → full
     build/rebuild, `stats.index = "rebuilt"`.
   - Else if `--trust` → load snapshot without directory walk,
     `stats.index = "loaded"`, `reused_files = files`.
   - Else if `--incremental` → metadata diff even if directory metadata
     matches; `stats.index = "updated"` if changed else `"loaded"`.
   - Else validate directory manifest by walking directories and comparing
     relative paths/mtime/ctime/count. Valid → `"loaded"` (no per-file stat).
     Invalid → incremental metadata diff; `"updated"` if changed else
     `"loaded"`.
   Default `gprobe index`: with existing compatible cache and no
   `--full`/`--refresh`, runs metadata diff and reports `mode: "unchanged"` or
   `"updated"`; without compatible cache or with full/refresh, full rebuild
   reports `mode: "rebuilt"` (all indexed files count as `added_files`,
   `reused_files = 0`). Directory manifest validation alone cannot detect
   in-place edits (directory mtime/ctime unchanged); `--incremental`, `gprobe
   index`, or `--full`/`--refresh` are needed. Metadata reuse assumes equal
   size+mtime_ns+ctime_ns+language implies unchanged content; ordinary
   same-size/same-mtime writes change ctime and are detected, but edits also
   preserving/restoring ctime (or timestamp granularity/races) can be missed.
   Rename reuse pairs equal-size/mtime/language records heuristically and can
   theoretically mispair collisions. `--incremental` and `--trust` conflict.
   Sidecar errors never fail a query: a missing/unreadable/corrupt/stale
   `.bloom` simply disables bloom skipping for that run, and sidecar metadata
   is checked against both the index record and a live `lstat` before any
   skip.
8. **Structural query.** Tokenize/sketch the query (must be ≥4 tokens). Look
   up each query fingerprint in the table and accumulate posting hits per
   candidate `fid`. If **zero** query fingerprints match the index (e.g., all
   query fingerprints absent/too common with `df > 128`, or query has fewer
   than 14 tokens and thus zero fingerprints) and `n_files > 0`, fall back to
   verifying all indexed files. For each candidate, re-read and re-tokenize
   the file with its indexed language. Full normalized-token containment is
   checked first with KMP; otherwise compute longest common contiguous
   normalized-token run using alternating row-wise DP (`O(q·c)` time,
   `O(c)` memory). Non-full matches require `run >= partial_floor(qlen)` and
   `shape >= min_shape`. Align query/candidate token runs and count
   byte-identical raw tokens: `exact = agree / run`,
   `score = 0.70·shape + 0.30·exact`. Full containment + all raw tokens equal
   → `exact`; full containment + some raw difference → `renamed`; otherwise
   `partial`. `line = 1 + newline count before candidate run start`. Default
   is one match per file (full containment preferred; otherwise first maximum
   DP run). With `--cross-language`, build a per-file role sequence using the
   audited keyword/literal/assignment/call map (language-gated extras only in
   their language; unmatched tokens keep original codes), verify all indexed
   files live (no role postings in `GPIDX003`), run KMP/DP over role sequences,
   report `role_shape = run/qlen` (also `shape` and `--min-shape`) and
   `token_shape = aligned original-shape agreements / qlen`, keep `exact` as
   raw agreement and `kind` as original raw equality, and always emit an
   `explanation` beginning `cross-language structural similarity, not semantic
   equivalence`. Role matching is lexical and heuristic, not AST/semantics. With `--per-file N` (1–100), `run_verify` collects all full-shape
   occurrences plus maximal partial runs per candidate, sorts by
   score/exactness/file id, selects up to N non-overlapping occurrences, then
   globally sorts and applies `--top`. With `--explain`/`--diff`, each match
   additionally computes deterministic token drift against the matched
   occurrence inside the smallest grammar-free enclosing block (`brace`,
   Python `indent`, Ruby/Shell `keyword`, or `none`; blocks are built over
   tokens, not an AST). Drift uses a global edit-distance alignment over
   normalized shape codes with raw-byte equality, classifies `rename`
   (identifier shape, raw change), `literal` (other shape, raw change),
   `insert`, `delete`, `gap` (unbracketed edge query-only tokens on partial
   matches), and `move` (paired equal-length ≥2-token delete/insert runs whose
   shape multisets are reorderings). Context is capped at 320 query / 480
   candidate tokens around the match, changes at 256 entries, setting
   `drift.truncated` when clipped. `--diff` implies `--explain` and adds
   unified-style query/candidate token diff lines; `--format ansi`/`--ansi`
   renders a colored report without changing matching or ranking. With
   `--context N` (0..20), `push_q_match` records the matched token span's line
   range and `collect_match_context` appends live source lines from
   `start_line-N` to `end_line+N` with trailing `\r` stripped, ~240-byte line
   truncation, UTF-8 replacement, and a `matched` flag. `--receipt` emits the
   deterministic ordering/index/prefilter block; receipts compute the base
   snapshot and mix in the delta hash when a delta sidecar is active. Default
   structural JSON keys remain unchanged when these options are absent.
   Sort by `score` desc, `exact` desc, file id asc (then line for multi-match);
   emit up to `top`.
9. **Deterministic semantic query (`--mode semantic`).** Tokenize query with
   the same language rules (≥4 tokens). Extract canonical terms from `ID`
   tokens (weight `1.0`) and keyword tokens `100..183` (weight `0.15`): split
   raw token bytes on non-ASCII-alpha characters and camelCase boundaries,
   lowercase ASCII, drop words <2 or >64 bytes, fold through a fixed
   17-concept synonym table (`compute`, `retry`, `backoff`, `window`, `get`,
   `set`, `create`, `delete`, `size`, `error`, `check`, `find`, `result`,
   `input`, `list`, `start`, `end`), sum weights per canonical term. If query
   vector norm is zero, return no matches (`scanned = 0`). Otherwise for each
   indexed file, consult the advisory sidecar: if its entry metadata equals
   the index and the canonical-word bloom proves no query term can be present
   and a live `lstat` still matches size/mtime/ctime, skip the file. Otherwise
   read the live file, optionally apply the raw-byte alias anchor prefilter
   when no sidecar was usable, tokenize, and extract terms (no semantic index
   postings); compute cosine similarity over term-weight vectors. Keep files
   with shared terms and `score >= --min-score`; compute
   `query_coverage = shared query weight / total query weight`; emit sorted
   canonical `shared_terms`, `shared_count`, top-level/semantic match
   `mode`/`kind`, file `language`, and `explanation`. Sort by score desc, dot
   desc, file id asc; emit up to `top`; `stats.scanned` counts files actually
   re-read/tokenized after preflight (v1.4 semantics change). This prefilter is
   sound because a matching file must share at least one query canonical term
   (even with `--min-score 0`, the implementation requires a shared term) and
   metadata/ctime checks reject stale sidecar entries.
   Semantic mode is deterministic lexical similarity, not neural embeddings.
10. **Relational pattern query (`--mode pattern`).** Tokenize the query with
    its language rules (1–4000 tokens; the 4-token structural floor is
    bypassed). Compile left-to-right:
    - three consecutive `.` tokens become one gap element (`...`);
    - a token of length >1 starting with `$` is `$name` (index in an
      ordered variable table, max 64, same name reuses the index) or `$_`
      (any-one-token wildcard);
    - every other token is a literal element with its shape code and raw
      slice.
    Build maximal contiguous non-gap segments; leading/trailing gaps are
    ignored and consecutive gaps collapse (max 32 effective gaps); at least
    one non-wildcard token is required (`pattern_empty` if none,
    `pattern_too_complex` if limits exceeded). Literal anchors are the
    pattern's literal keyword/identifier/punctuation raw slices (NUM/STR and
    metavariables/wildcards impose no byte anchor), deduplicated by bytes.
    Matching processes indexed files with the advisory bloom preflight:
    reconstruct the path from `Loaded`; skip only if the sidecar entry matches
    index metadata, the raw-token bloom misses at least one anchor, and a live
    `lstat` matches indexed size/mtime/ctime. Otherwise read the live file,
    optionally apply the raw-byte anchor check when no sidecar was usable, skip
    empty/>1 MiB/binary, tokenize with the indexed language, and build a
    delimiter-depth prefix array (`(`/`[`/`{` = +1, `)`/`]`/`}` = −1; other
    tokens 0). Recursively match segments from left to right, trying starts
    from the previous segment end through `n_tokens - remaining_min_tokens`.
    For gaps after the first segment, break out of the start loop once the
    depth prefix at `start` is below the depth at the gap start (scope-aware
    gap), while still allowing the next segment to match at a closing
    delimiter start; also break when the gap would cross out of any
    grammar-free block span strictly containing the gap start (v1.6
    block-aware gaps; v1.8 changed containment to `span.start < from` so a gap
    that starts at a nested block's header token can skip that block). Literal matching: keyword/NUM/STR/punctuation match
    shape code; literal identifier (code `ID`) matches raw bytes; `$name`
    matches one `ID` and either binds its raw token bytes or must equal the
    existing binding (backtracking unbinds newly-created bindings on
    failure); `$_` matches any token. On first success, one match per file:
    `line` from first matched token, `matched_tokens = end - start`,
    `pattern_tokens = non-wildcard count`, `score = pattern_tokens /
    matched_tokens`, captures copied from bound raw token bytes. Sort by
    score desc, `matched_tokens` asc, file id asc; emit up to `top`;
    `stats.scanned` counts files actually re-read/tokenized after preflight
    (v1.4 semantics change). Pattern mode ignores `--min-shape`/`--min-score`
    and does not change `GPIDX003`. Matcher state is lazy: delimiter-depth
    prefixes are built only for multi-segment patterns, ID equality classes
    are built only when a multi-segment pattern contains a repeated
    metavariable, and failed-state memoization is initialized only for
    multi-segment patterns. Repeated metavariables use exact byte equality for
    binding checks and canonical FNV-64 hash-chain class IDs (collisions
    resolved by byte comparison) for memo keys; single-use variables need no
    class pass. Failed states are memoized by `(segment index, search start,
    binding class of every metavariable)`, so repeated wildcard gaps over
    repeated tokens do not backtrack combinatorially. Matching is still
    deterministic recursive backtracking plus a live file scan, so very large
    files, anchor-free patterns, or pathological patterns can remain slower
    than indexed modes.

### 3.3 Goose module map

| File / section | Responsibility |
| --- | --- |
| `gprobe.goose` — imports/externs | `std`, `dictionary`, `os`, `json`, `math`; externs only for `gs_dir_open`, `gs_dir_next`, `gs_dir_close`, `gs_lstat`. |
| `gprobe.goose` — helpers/language | `is_ws`, identifier/number predicates, lower-case helpers, UTF-8 validator, binary check, `detect_language`, `lang_name`, `lang_comment_style`, `detect_shebang_language`, LE readers/writers, hex output. |
| `gprobe.goose` — lexer/sketch | `tokenize` (20-profile language-aware comments/strings, Python prefixes/triple quotes, Rust raw strings, Java text blocks, JS/TS regex, SQL doubled quotes, Lua long forms/comments, shell heredocs), `kgram_hash`, `fingerprints` (winnowing ring buffer). |
| `gprobe.goose` — index build/incremental | `Idx`, `Scan`, `walk_scan`, `build_old_path_map`, `finalize_index` (no-op fast path, DF filter, hash table, postings, `GPIDX003` serialization via `write_file_atomic`, stale-delta removal), `build_from_scan` (path/metadata reuse, rename heuristic, tokenization, delta hook), `build_full`, `update_incremental`, delta sidecar (`delta_sidecar_path`, `delta_layout_same`, `delta_scan_ops`, `load_delta_into`, `delta_existing_ops`, `build_st_path_map`, `delta_emit_upsert`, `delta_emit_delete`, `delta_write_update`, `count_delta_tables`, `rebuild_loaded_postings`). |
| `gprobe.goose` — load/validate | `Loaded`, `valid_rel_path`, `valid_file_name`, `rel_file_hash`, `parse_index` (bounds/schema/root/path/posting-acyclicity validation), `Val`, `walk_validate`, `validate_index`, `dirs_same`. |
| `gprobe.goose` — structural verify/rank | `find_sub` (KMP), `dp_row`, `raw_agreement`, `line_of`, `partial_floor`, `run_verify` (single/multi-match, cross-language role sequences), role constants/`role_of_word`/`build_roles`, grammar-free block builders (`build_blocks`, brace/Python/Ruby/Shell spans), `find_enclosing_block`, `block_gap_crossed`, deterministic drift alignment/classifiers, `push_q_match`, `collect_match_context`, receipt snapshot helpers, `round4`, `kind_name`. |
| `gprobe.goose` — bloom sidecar | `BloomCache`, `bloom_sidecar_path`, `bloom_h2`, `bloom_mark`, `bloom_probe`, `bloom_set_token`, `bloom_set_word`, `bloom_build_file`, `load_bloom_cache` (magic/root/bounds/UTF-8/checksum), `bloom_map_build`, `bloom_tokens_may_match`, `bloom_words_may_match`, `bloom_preflight_skip` (metadata + live `lstat` guard). |
| `gprobe.goose` — pattern | `PatElem`/`PatPlan`/`PatMatch`/`PatOut`, `compile_pattern` (wildcards/segments/limits/var uses), `depth_delta`, `bytes_contains`, `pat_anchors_present`, `pat_elem_matches`, `pat_segment_at`, `pat_try_from` (recursive scope-aware binding matcher with lazy memo and block-crossing guard), `run_pattern` (preflight, live scan, captures, sorting/output support). |
| `gprobe.goose` — semantic | synonym table (`SynTable`, `build_synonyms`, `syn_name`, `syn_put`), `TermBag`, identifier word splitting (`add_sem_word`, `extract_terms`), `sem_anchor_add`, `sem_build_anchors`, `sem_file_has_anchor`, `bag_norm`, `run_semantic` (preflight, live scan, sorting/output). |
| `gprobe.goose` — patch | `PatchMatch`/`PatchOut`, `patch_line_end`, `patch_starts`, `patch_dec`, `patch_hunk_counts`, `patch_find_hunk` (largest changed hunk + `+++` path), `patch_fill_hunk`, `patch_tok_equal`, `patch_norm_equal`, `patch_anchors_present_any`, `best_sub_match`, `patch_shape_occurs`, `run_patch` (live scan, changed-span bloom anchors, fixed-site exclusion, scoring, counters). |
| `gprobe.goose` — CLI | CLI parsing/validation, default cache path, ratio parser, structured JSON error emitter, `main` handling `index`, `query`, `patch`, `version`. |
| `sys.c` | Only POSIX directory/stat adapter (`copy_path` + 4 exported functions). No indexing, hashing, matching, or ranking. |
| `gprobe.build` | `c_sources = ["sys.c"]; output = "gprobe";` |
| `opencode-plugin/index.ts` | OpenCode V2 server plugin registering `gprobe_search` with typed input schema/argv mapping, drift/cross-language/context/receipt interfaces and validation, and `renderMarkdown`. |
| `mcp/gprobe_mcp.py` | Thin stdio MCP JSON-RPC adapter exposing `gprobe_search` (same schema/validation/Markdown) via subprocess argv to the Goose binary. |

`gprobe.goose` is currently about 13,480 lines including the v1.10 HGC graph/zword bridge and binary-lens/diff-impact workflows, v1.8 delta sidecar/context/receipts and 20-profile lexer, v1.7 cross-language role shapes, v1.6 drift/blocks/multi-match, v1.5 patch mode, and the v1.4 bloom sidecar/preflights; `sys.c` is a 512-line POSIX adapter providing locked graph append and the bounded argv-only process adapter (its `gs_lstat` also returns `st_ctim`).

### 3.4 Feasibility against constraints

- **No system-wide deliverable changes.** Only `~/.local/bin/gprobe` and
  `~/.config/opencode/plugins/gprobe.ts` are installed; `/usr/bin`, `/bin`,
  `/etc`, and system configuration are untouched.
- **No hot-path external search commands.** `ldd gprobe` lists only
  `libm.so.6`, `libc.so.6`, and the loader. Goose imports are `std`,
  `dictionary`, `os`, `json`, `math`; the only externs are the four POSIX
  directory/stat functions. No `exec`, `popen`, `system`, `rg`, `fd`, `grep`,
  or `find` invocation exists.
- **No shadowing.** The OpenCode tool is registered under namespace `gprobe`
  as `gprobe_search`; native tools are untouched.
- **No collision.** The tool catalog uses a separate `gprobe` namespace with
  its `search` tool; no native tool has that name.

### 3.5 Limitations (honest)

- **Heuristic lexer, not parser.** Comment/string behavior is selected by
  extension/shebang heuristic tables, not language grammars. C/C++/Java/TS/JS/
  Rust/Go/C#/Kotlin/Swift/Dart/Scala `#` is tokenized (not a comment);
  Python/YAML/TOML/Ruby/PHP `#` is a comment; SQL uses `--`/`/* */`; Lua uses
  `--`/`--[[ ]]`; in shell `#` starts a comment only at start or after
  whitespace/operator (`${#var}`, `foo#bar` preserved); unknown fallback
  treats both styles as comments. Python triple strings and one/two-letter
  prefixes are one `STR`; Rust `r`/`br` raw strings, Java text blocks, JS/TS
  regex literals (previous-token heuristic), SQL doubled quotes, Lua `[[ ]]`
  long strings, and simple shell `<<`/`<<-` heredocs are recognized; Go raw
  backticks and shell single quotes have no escapes; JS/TS template literals
  are one `STR` with interpolation swallowed. PHP/C#/Kotlin/Swift multiline or
  raw/interpolated strings, Lua long-bracket levels, PHP heredocs, nested
  block comments, Rust raw identifiers, and general regex/division ambiguity
  are not grammar-aware. Shebang detection parses the interpreter basename
  token (and `env` options) rather than substring-matching. Shapes unify
  languages, so structural matches mean token-shape similarity, not semantic
  equivalence.
- **Pattern mode is token-shape matching, not AST matching.** Keywords match
  their exact keyword code (`function` does not match `def`); identifiers/
  numbers/strings/punctuation follow the heuristic lexer; gaps are scope-aware
  through `()`/`[]`/`{}` delimiter depth and (v1.6) grammar-free enclosing
  block spans (brace, Python indentation, Ruby/Shell keyword blocks), so
  unbalanced delimiters, unusual indentation, or scopes outside those
  heuristics can still yield false positives/negatives;
  matching is leftmost/non-greedy and reports at most one match per file;
  pattern queries live-scan indexed files (no pattern postings) with the
  advisory bloom prefilter skipping unchanged files proven not to contain any
  literal anchor; anchor-free patterns, bloom candidates, and stale/missing
  sidecars still read/tokenize live. Matching uses recursive backtracking over
  gaps/bindings with failed-state memoization, so repeated wildcard gaps over
  repeated tokens collapse, but scanning very large files or pathological
  patterns can still be slower than indexed modes; `--min-shape`/`--min-score`
  are ignored. Pattern results sort by compactness score desc, span asc, file
  id asc.
- **Semantic mode is deterministic lexical similarity, not neural
  embeddings.** No trained model, embeddings, IDF, or general stemming; fixed
  17-concept synonym table; ASCII word splitting/lowercasing; identifiers
  weight 1.0 and keywords 0.15; unnormalized TF cosine; common keywords or
  shared synonyms can produce low-score false positives; default `min_score`
  0.15 is permissive; queries with no identifier/keyword terms yield no
  matches; every semantic query live-scans indexed files with the advisory
  bloom prefilter skipping unchanged files proven not to share any query term
  (common query terms keep many candidates, and no semantic postings/vectors
  are stored in the index). Raw cosine scores above `0.999999999`
  are snapped to `1.0` so identical vectors pass `--min-score 1.0` and scores
  never exceed `1.0`; ties sort deterministically by score, dot product, fid.
- **Short-query behavior and false positives.** Queries need ≥4 tokens;
  2–3-token queries return `query_too_short`. Files under 4 tokens are skipped.
  Queries under 14 tokens produce zero fingerprints and trigger full-scan
  verification of all indexed files. Tiny shapes can match many files (a
  4-token demo query returned 5/5 indexed files before `--top`). Partial
  matches need ≥14 normalized tokens for `qlen >= 14`, or
  `ceil(0.65 * qlen)` for shorter queries (min 3 at 4 tokens), plus
  `shape >= --min-shape`.
- **Rare-fingerprint recall bound.** Candidate retrieval relies on shared
  fingerprints with `df <= 128`. If at least one query fingerprint matches the
  index, only postings candidates are verified, so a clone sharing only
  fingerprints above the cap can be missed. The zero-matched-fingerprint case
  (including short <14-token queries) falls back to scanning all indexed files.
  Raising `DF_CAP` improves recall at higher index size/build cost and changes
  the index header/format compatibility (requires rebuild).
- **Incremental metadata caveats.** Default validated query checks only
  directory mtime+ctime, so in-place edits of existing files are stale until
  `--incremental`, `gprobe index`, or `--full`/`--refresh`. Metadata reuse
  assumes equal `size + mtime_ns + ctime_ns + language` means unchanged
  content; ordinary same-size + same-mtime writes change ctime and are
  detected, but edits also preserving/restoring ctime (or filesystem timestamp
  granularity/races) can still be missed. Rename reuse pairs vanished/new
  records with equal size/mtime/compatible language heuristically (not ctime)
  and can theoretically mispair collisions. Canonical incremental updates
  rewrite the entire index and recompute DF/hash/postings; they only reuse
  file tokenization/fingerprints. A no-op run with unchanged directories and
  a valid matching bloom sidecar skips the rewrite. Opt-in `--delta` leaves
  the base index untouched and writes a bounded sidecar (`GPDLT001`, ≤256
  ops/1 MiB); it falls back to canonical rewrite on directory-layout changes,
  overflow, or write failure, and queries pay delta parse/overlay/reindex cost.
  A corrupt or mismatched delta is ignored; delta does not rewrite bloom and
  stale bloom entries rely on metadata mismatch or missing-entry live-scan
  fallback for soundness. `--trust` skips directory validation (possibly
  stale) but still structurally validates/rebuilds cache on parse failure
  (including cycles/orphans); conflicts with `--incremental`.
  `--refresh`/`--full` force full re-tokenization and compact away any delta.
- **Coverage caps.** Hidden files/dirs, symlinks (never followed), non-regular
  files, unreadable directories, invalid-UTF-8 names, empty files, files
  >1 MiB, files >12,000 tokens, files <4 tokens, and binary-like files (NUL in
  first 8192 bytes) are skipped. Query max is 4 MiB / 4000 tokens; files with
  4–13 tokens are indexed with zero fingerprints. Depth >64 and path-length
  limits also skip entries.
- **Verification cost.** Index stores fingerprints/metadata, not file tokens;
  candidate files are re-read and re-tokenized per query. DP is
  `O(query_tokens × candidate_tokens)` per non-exact structural candidate;
  pattern/semantic live scans consult the advisory bloom sidecar, but skipped
  files still cost a live `lstat` and candidate files are still read/tokenized.
- **Context/receipts caveats.** `--context` reads live candidate lines after
  verification, strips trailing CR, truncates lines around 240 bytes, replaces
  invalid UTF-8, and does not store snippets in the index; it requires JSON
  output and structural mode. `--receipt` reports deterministic counts and the
  index snapshot (base plus delta hash when applied); it is not a signature and
  inherits the metadata validation caveats above.
- **MCP stdio wrapper caveats.** `mcp/gprobe_mcp.py` is a local thin adapter
  with two tools (`gprobe_search`, `gprobe_graph`), newline-delimited stdio
  JSON-RPC only (no HTTP/SSE, resources, prompts, cancellation handling beyond
  notifications, or server-initiated requests), a 600-second per-call
  subprocess timeout, and no authentication/sandboxing beyond inheriting the
  CLI's local trust model. Graph outputs are capped at 25 nodes, 50 edges and
  16 KiB with explicit truncation markers; export text is truncated to fit the
  cap. Live third-party MCP client interoperability beyond the in-repo stdio
  test is not claimed. Short/common queries with fallback can cost a full scan.
- **Headless graph and cross-domain links are advisory evidence.** Graph JSONL
  logs store receipts and bounded hashes/IDs, not proofs: source byte/symbol
  observations are `observed`, while query matches, clones, and every
  source↔binary `corresponds_to` link are heuristic `candidate`/`inferred`
  evidence and never proven equivalence. FNV-1a hashes detect accidental
  content changes but are not cryptographic authentication. Append-only logs
  are capped (524288 bytes, 1200 events) and compacted by rewriting under an
  advisory lock; concurrent readers/compaction are not a transaction, and
  corrupt/truncated lines are skipped and counted. `no_evidence` is written
  only by explicit complete-analysis calls with existing endpoints, expires by
  TTL, and is never inferred from `preparing`/`partial`/`unsupported`/`failed`/
  `busy` or bounded/incomplete zword sweeps. `gprobe link`, binary lens, and
  binary diff depend on an optional external `zword 0.2.x >= 0.2.6` CLI and
  reject future incompatible contracts; the compiled graph core works without
  it and reports typed `zword_unavailable`. Changes to zword's CLI or JSON
  contract must be verified against the capability/version gate rather than
  silently assumed. Phase 3 contract coverage uses the deterministic test-only
  `tests/zword_contract_double.py` (now modeled on zword 0.2.7), and the
  official prebuilt zword 0.2.7 binary was also smoke-tested live on fresh and
  prepared-sweep stores; broader real-binary integration across other
  platforms/binaries remains a deployment-time verification step.
- **Advisory bloom sidecar caveats.** The sidecar is optional and advisory;
  missing/unreadable/corrupt/old/stale sidecars fall back to live scans. Its
  FNV-1a 64-bit checksum detects accidental corruption only; it is not
  authentication, and a crafted valid sidecar is local cache data under the
  same trust model as the index (rebuild with `--full`/`--refresh` for a clean
  cache). Sidecar generation adds index-build work and roughly 1 KB + path
  overhead per file; `stats.scanned` counts files actually re-read/tokenized
  after preflight, not all indexed files.
- **Explainable drift, blocks, and multi-match are heuristic.** Drift aligns
  tokens over the smallest enclosing block, not statements/AST nodes, with
  query/candidate context caps of 320/480 tokens and at most 256 change
  entries (`truncated` signals clipping). Block spans for Ruby/Shell keywords
  and Python indentation use token-based heuristics (Ruby block-header
  keywords including first-token `if`/`unless`/`while`/`until`/`for`/`do` and
  `end`; shell `if/fi`, `for|while|until/done`, `case/esac`, plus braces);
  unrecognized constructs may produce `none` or imperfect line spans. `move`
  requires equal-length ≥2-token delete/insert runs with reordered shape
  multisets; other reorderings appear as insert/delete and aligned renames are
  never moves. `gap` labels unbracketed edge deletions only for partial
  matches. `--per-file N` selects at most N non-overlapping occurrences per
  file by score ranking; overlapping occurrences can be under-reported.
  `--explain`/`--diff` only affect output on verified matches and do not alter
  matching/ranking. ANSI output is structural-only; `--ansi` alone does not
  enable drift.
- **Tie ordering.** Equal structural scores/exactness, pattern scores/spans,
  or semantic score/dot are ordered by index file id, which follows directory
  traversal order and can change across rebuilds; JSON scores are rounded to 4
  decimals.
- **Output/tooling limits.** CLI `--top` accepts 1–1000; plugin schema caps
  `top` at 100. Plugin does not expose `--cache`; snippet input is written to
  temporary `query.txt` so its language is `unknown` unless it starts with a
  recognized shebang.
- **Platform.** POSIX `d_type`/`lstat`/`st_mtim`/`st_ctim`, 4096-byte C path
  buffer, compiled for Linux aarch64. Not Windows-portable as written.
- **Measurement scope.** The §5.2 synthetic-fixture benchmarks are from the
  earlier `GPIDX001` build in a proot-like aarch64 sandbox and were not
  re-run. §5.4 adds a current v1.4 vs v1.3 comparison on two real GitHub trees
  in the same style of sandbox; absolute timings are environment-specific and
  noisy, and recall on arbitrary real codebases is not exhaustively measured
  (the v1.4 comparison verified exact `matches` parity with v1.3 on the two
  benchmark queries).

---

## 4. Implementation and correctness tests (Phase 3)

- **Compiled artifact:** native aarch64 ELF (`gprobe`), built with
  `goose build gprobe.goose` (Goose v2026.6, runtime `946b329085cc`, gcc
  13.3.0). The test harness and benchmarks execute `./gprobe` directly; none
  use `goose run`.
- **Tests:** `python3 tests/run_tests.py` — **60/60 passed** on 2026-12-28
  (the previous 47 tests, four v1.8 language/lexer/context/receipt/MCP/delta tests, six HGC Phase 1/2 graph/zword-bridge tests, and three Phase 3 cross-domain/MCP-graph tests listed below).
  `tests/ref_impl.py` is an independent brute-force implementation (scans
  directly, no index/winnowing, mirrors language-aware lexer rules, adaptive
  partial floor, deterministic semantic term extraction/cosine, and pattern
  compilation/matching with scope-aware gaps) used as the differential oracle
  for path sets, kinds, matched run lengths, `shape`/`exact`/`score`
  (tolerance 2e-3), semantic `shared_terms`/`score`/`query_coverage`, pattern
  `captures`/`matched_tokens`/`score`, and explanation presence.

| # | Test | What it verifies |
| ---: | --- | --- |
| 1 | `test_empty_dir` | Empty root: okay, 0 files, empty matches, index rebuilt. |
| 2 | `test_no_match` | Unrelated files: 0 matches. |
| 3 | `test_exact_renamed_literal_ranking` | Exact, whitespace/comment-reflowed exact, renamed, literal-changed, partial; exact first; reference agrees. |
| 4 | `test_partial_and_thresholds` | Partial clone kind; `--min-shape 0.95` filters; `--top 1` caps returned while `total_matches` stays 2. |
| 5 | `test_unicode_paths` | Japanese/Greek/emoji dirs and filename round-trip through JSON and reference. |
| 6 | `test_binary_and_query_binary` | NUL-containing file skipped; binary query rejected with `query_binary` exit 2. |
| 7 | `test_symlinks` | Symlinked file, symlinked dir, and broken symlink are all skipped. |
| 8 | `test_permission_denied` | Run as uid/gid 65534 via `setpriv`; unreadable dir skipped, readable clone found. |
| 9 | `test_short_query_and_errors` | `query_too_short`, `query_read_failed`, `usage` return structured errors exit 2. |
| 10 | `test_incremental_add_remove_rename` | Add reuses 4/added 1; remove; rename reuses one vanished record (`renamed_files`). |
| 11 | `test_incremental_inplace_edit_index_cli_and_full` | In-place metadata diff updated 1/reused 2; `gprobe index` `unchanged`/`updated`, `--full` rebuilt/reused 0. |
| 12 | `test_incremental_larger_corpus_reuse` | 40-file corpus: 39 reused, 1 updated, 1 added. |
| 13 | `test_language_python_comments_triple_strings_and_shebang` | Python `#`/triple-string/docstring skipping, `//` floor division preserved, shebang language detection. |
| 14 | `test_language_c_include_not_comment_and_cpp` | C `#include`/`#define` tokenized, `//` comment skipped; C++ extension detected. |
| 15 | `test_language_go_raw_strings_and_js_templates` | Go raw backtick string (no escapes) and TS/JS template literal scanned as `STR`. |
| 16 | `test_language_shell_yaml_toml_ruby_unknown` | Shell/YAML/TOML/Ruby `#` comments and unknown fallback comments+strings. |
| 17 | `test_short_snippets_4_to_14_tokens` | Queries 4..14 tokens indexed/found exact; `<14` tokens have zero fingerprints and fallback. |
| 18 | `test_short_partial_adaptive_floor_and_very_short_errors` | Short partial floor `ceil(0.65q)=8` rejects run 7; 2/3-token junk rejected with `query_too_short`. |
| 19 | `test_short_snippet_txt_fallback_and_plugin_contract` | Short `.txt` plugin-like snippet matched via fallback; plugin source exposes new options/flags. |
| 20 | `test_semantic_reference_and_renamed_identifiers` | Semantic reference agrees; renamed + cross-language concept retrieved; structural mode intact. |
| 21 | `test_semantic_short_snippet_and_min_score` | Short semantic snippet finds renamed concept; `--min-score` and validation errors enforced. |
| 22 | `test_stale_and_refresh` | Add → updated; in-place addition stays loaded until `--incremental`; `--refresh`/`--full` rebuilt; `--trust` snapshot. |
| 23 | `test_duplicate_occurrence_and_line` | Multiple occurrences in one file → one result with correct first-occurrence line (3). |
| 24 | `test_hidden_empty_newline_and_corrupt_cache` | Hidden skipped, empty/blank ignored, newline filename preserved, corrupt cache rebuilt. |
| 25 | `test_noise_free_corpus_reference` | 12-file corpus of 3 exact + 6 renamed + 3 partial matches independent reference exactly. |
| 26 | `test_common_fingerprint_fallback` | 140 identical files push all query fingerprints over `df ≤ 128`; full-scan fallback recovers all 140 (`total_matches=140`, `returned=100` cap). |
| 27 | `test_incremental_full_equivalence_generated_corpus` | 6 mutation stages (same-size+mtime edit, shrink/blank/remove/revive/add-binary, shebang language change, rename/extension change, binary replacement); incremental cache bytes, structural matches, and semantic matches equal a fresh full rebuild at every stage. |
| 28 | `test_same_size_mtime_ctime_invalidation` | Same size+mtime edit detected via `ctime_ns` by `gprobe index`/`--incremental`; default query stays loaded without a metadata diff; reference agrees. |
| 29 | `test_language_shebang_strict_and_shell_hash_edges` | Interpreter-basename shebangs (including `env -S`, pypy, fish, and false-positive names `swashbuckler`/`pwsh`); shell `${#items[@]}`/`foo#bar` preserved; unclosed comments/strings and triple quotes match reference token counts. |
| 30 | `test_corrupt_cache_validation_cycles_and_metadata` | Crafted 2-node posting cycle, orphan postings, duplicate keys, empty-slot key pollution, invalid token/fingerprint/size/language fields, duplicate paths, old `GPIDX002` magic, and truncation boundaries all rebuild cleanly under `--trust` without hanging. |
| 31 | `test_semantic_determinism_normalization_and_exact_threshold` | Semantic reference agreement, repeated-run ordering stability, sorted shared terms/coverage, synonym/camelCase normalization, and identical three-term vector scoring `1.0` and passing `--min-score 1.0`. |
| 32 | `test_cli_edge_validation_and_output_schema` | Structural/semantic/index schema key sets stable, multiple trailing slashes trimmed, missing option values rejected, numeric/mode range errors, and 4000/4001 query-token boundary. |
| 33 | `test_pattern_relational_recursion_and_scope_aware_gaps` | `function $fn ( ... ) { ... $fn ( ... ) ... }` captures `fn=fact` for the recursive function (including one whose body begins with a nested `if` block), while comments/strings and non-recursive helpers are rejected by scope-aware gaps; pattern schema/query fields, compactness score, line, and explanation verified; reference agrees. |
| 34 | `test_pattern_cross_language_and_shape_literals` | Pattern matches Python and shell loops (`for $x in $xs`) and JS brace loop, ignores comments/strings, distinguishes keyword shape (`let` ≠ `const`), matches any `STR`/`NUM`, literal identifier raw bytes; captures/language verified; reference agrees. |
| 35 | `test_pattern_bindings_wildcards_backtracking_and_reference` | Repeated `$fn ( $x , $x )` requires identical tokens across occurrences with backtracking/unbinding; leading/trailing/consecutive `...` normalize; leftmost non-greedy occurrence line; exact captures/score; reference agrees; repeated wildcard gaps over 400 identical tokens fail under a 15s timeout via failed-state memoization. |
| 36 | `test_pattern_errors_schema_and_plugin_contract` | One-token and `$_` any-token patterns allowed; exact pattern key sets; `pattern_empty` for dots-only and `pattern_too_complex` for >64 variables / >32 gaps; invalid mode usage; plugin exposes pattern mode/captures/description. |
| 37 | `test_pattern_live_scan_no_match_and_incremental` | Empty match set; in-place edit with `--trust` still matched from live file scan; added file with `--incremental` updates index; comments/strings ignored; reference agrees. |
| 38 | `test_bloom_sidecar_pattern_live_safety_and_recovery` | Sidecar skips definite pattern misses (`scanned=0`); in-place edit under `--trust` still matches despite stale sidecar; missing and old/corrupt sidecars fall back to live scanning; index rebuild restores `GPBLM005`. |
| 39 | `test_bloom_sidecar_semantic_synonym_and_live_edit` | Canonical semantic bloom respects the synonym table; bloom-negative file gaining query terms in place is still scanned live under `--trust` and matches. |
| 40 | `test_bloom_sidecar_migration_checksum_and_rename` | Trailing checksum flip rejects sidecar; missing sidecar is regenerated for reused unchanged files without marking index updated; renamed file gets rekeyed bloom entry and still skips correctly. |
| 41 | `test_patch_diff_rename_fixed_exclusion_and_schema` | Patch diff derives pre-fix span, excludes diff target and already-fixed copies, returns ranked siblings with stable schema. |
| 42 | `test_patch_literal_bloom_live_scan_and_preflight` | Literal-only changes have no bloom anchors and scan all files; structural anchors enable bloom skips while stale bloom still live-scans edits. |
| 43 | `test_patch_before_after_multilang_and_errors` | Before/after Python works; patch validates usage/read/diff/no-change/short/empty/limit errors; plugin exposes patch inputs. |
| 44 | `test_drift_explain_diff_blocks_and_ansi` | Default structural schema unchanged; gated `--explain`/`--diff` fields, brace block 1–9, rename/literal/insert/delete/move classes and diff lines; ANSI format/`--ansi` gating; invalid option combinations return `usage`. |
| 45 | `test_drift_blocks_python_ruby_shell_and_gap` | Python `indent`, Ruby `keyword`, shell `brace` and nested shell `keyword` block spans; partial-edge `gap` classification; keyword-stack scope bounds. |
| 46 | `test_multimatch_per_file_options_and_plugin_contract` | `--per-file` multi-match lines, top cap, non-overlapping behavior, per-match drift against the matched occurrence, and plugin drift interfaces/validation/Markdown contract. |
| 47 | `test_cross_language_role_shapes_and_conformance` | Cross-language JS/Rust/Go `function`/`fn`/`func` matching with `role_shape=1.0` vs distinct `token_shape`; role-shape `--min-shape`; Python/JS boolean/null literal roles; gated `--explain`/`--diff`/ANSI output and caveat; per-language self-match conformance across all 12 language profiles; rejection of semantic/pattern/patch/index combinations; plugin interfaces and validation contract. |
| 48 | `test_phase4_language_profiles_and_lexer_edges` | Eight new profiles (PHP/C#/Kotlin/Swift/SQL/Lua/Dart/Scala) detection/extensions/shebangs/comments/strings; Python prefixes, Rust raw strings, Java text blocks, JS/TS regex, SQL doubled quotes, Lua long strings/comments, shell heredocs; Kotlin/JS role alignment. |
| 49 | `test_agent_context_span_receipt_and_plugin` | `--context 0..20` span/context/truncation; deterministic receipts across all query modes and patch; snapshot stability and delta hash combination; gating (ANSI, non-structural, index); plugin schema/Markdown contract. |
| 50 | `test_phase4_mcp_stdio_wrapper` | MCP stdio initialize/notifications/tools-list/JSON+Markdown calls/context+receipt/patch receipt/errors; temporary snippet cleanup; offline argv invocation via `GPROBE_BIN`. |
| 51 | `test_phase4_delta_index_sidecar` | Base `GPIDX003` byte preservation with `--delta`; query overlay and receipt snapshot; append/delete updates; directory-layout fallback; corrupt-sidecar recovery; `--delta` gating with `--full`/`--refresh`/query/patch. |
| 52 | `test_phase1_graph_query_ingest_receipts_and_actions` | Opt-in graph mode (`--graph on`, env `GPROBE_GRAPH`/`GPROBE_GRAPH_SPACE`, default schema unchanged); query/patch ingestion of `contained_in`/`matches`/`clone_of` with exact event/receipt/source/binary key sets; `stats`/`entities`/`nodes`/`expand`/`path`/`explain`/`export`/`diff`/`forget` actions; local-first replay. |
| 53 | `test_phase1_graph_connect_negative_staleness_and_contradictions` | Local hit zero-engine replay; missing evidence without binary reports typed `zword_unavailable` and writes no negative evidence; explicit complete `no_evidence` with TTL/expiry, contradiction reporting, and staleness after source edits. |
| 54 | `test_phase1_graph_caps_compaction_corruption_lock_and_forget` | Bounded JSONL caps/compaction, corrupt/truncated line recovery, concurrent append locking, receipt preservation, export formats, and `forget` deletion behavior. |
| 55 | `test_phase2_zword_status_discovery_compat_and_isolation` | `ZWORD_BIN`/PATH discovery, `0.2.x >= 0.2.6` version and capability probing, missing/incompatible/malformed statuses, isolated store path, no store creation on status, status schema flags. |
| 56 | `test_phase2_zword_call_allowlist_store_and_status_mapping` | Read/analysis allowlist forwarding, denial of debugger/patch_write/emulation/execution and caller `--store`, isolated `--store` injection, engine-state mapping (`preparing`/`partial`/`unsupported`/`failed`/`busy`), no graph writes from `zword call`, error codes. |
| 57 | `test_phase2_zword_bounds_timeout_output_and_process_cleanup` | Bounded argv-only proc adapter: timeout process-group kill (including grandchild cleanup), stdout/stderr caps, invalid JSON/command failure/exit 127 mapping, stdin EOF, no shell invocation. |
| 58 | `test_phase3_binary_lens_and_link_workflows` | Query/patch `binary_lens` with bounded/resumable sweeps and complete sweeps, fresh-store preview fallback (`sweep_not_prepared` → partial positive rows; no-preview capability stops typed), candidate source↔binary links and exact receipts, `link --query` and `link --function`, argv allowlist/isolated store, local replay zero calls; default result schema preserved when unflagged. |
| 59 | `test_phase3_graph_connect_binary_diff_replay_staleness_and_contradictions` | `graph connect` cache-miss source-query and function→source retrieval, sweep-only mode, `--cache-dir`/env space handling, analysis-incomplete and uncertain-state negative gating, TTL negative conflict/expiry, binary diff→changed function→source candidate→fix-sibling impact with paging/partial states, and stale source/binary invalidation. |
| 60 | `test_phase3_mcp_graph_tools_caps_and_plugin_contract` | MCP `gprobe_graph` actions (`stats`/`nodes`/`connect`/`diff`/`expand`/`export`/validation), 25-node/50-edge/16 KiB caps with truncation markers and compact Markdown, MCP `gprobe_search` graph/binary options, argv/cache-dir routing, and OpenCode plugin contract needles. |

Reproduce with `python3 tests/run_tests.py` after building; the current run
reported 60 PASS, 0 FAIL. The Phase 4 HGC benchmark (§5.6) has separate gate
checks and uses `tests/zword_contract_double.py` for deterministic offline
contract validation, supplemented by live smoke tests against the official prebuilt zword 0.2.7 binary.

---

## 5. Performance benchmarks (historical synthetic capture + v1.4 and v1.8 real repositories)

**Provenance caveat:** every number in §5.1–§5.3 comes from existing
exports in `bench/results/` captured on 2026-12-22 from the earlier
`GPIDX001` build, before incremental metadata v2, language-aware lexing,
short-snippet support, pattern mode, semantic mode, and the v1.4 bloom
prefilter were added. They are retained as a historical baseline and were
**not re-run** for this revision. The current `GPIDX003` index stores
additional per-directory/file metadata and all per-file fingerprints, so
current index size/timing may differ. §5.4 below is a separate, current v1.4
vs v1.3 comparison on two real repositories, and §5.5 is the current v1.8
scaling/regression-gate run on the same pinned commits.

### 5.1 Fixture and method (pre-upgrade capture)

- **Fixture:** `/tmp/bench-fixture-30k`, generated by `bench/gen_fixture.py`:
  30,000 files, 601 directories, ~120 MB, 5,291,227 normalized tokens across
  `.ts/.py/.go/.rs/.java/.c` files; 8 exact copies of `TARGET_EXACT` and 17
  copies of `TARGET_RENAMED` planted among procedurally generated code.
- **Query:** `bench/query.ts` (60 tokens, 10 winnowed fingerprints).
- **Index:** `/tmp/big.idx`, 1,102,026 bytes; 30,000 files; 874,691 per-file
  fingerprint entries collected before filtering (`stored_fingerprints`); 9
  kept hash-table keys; 194 postings. Build measured ~35.8 s.
- **Tool:** hyperfine `/bin/hyperfine`, warm cache, stdout to `/dev/null`.
  `gprobe` default/`--trust`, `rg --files`, `find`, and exact `rg -l` used
  10 runs after warmup; the three slow searches (`rg -l` oracle, `grep -r -l`)
  used 5 runs due to multi-second runtime. Median and p95 are computed from
  hyperfine `times`; p95 uses linear interpolation at rank `0.95·(n−1)`.
- **Environment:** aarch64 Linux in a proot-like sandbox with high syscall
  overhead; comparisons are within the same fixture/host. Ripgrep was v16.0.0;
  the saved hyperfine exports in `bench/results/` normalize local tool paths to
  `rg`, `/bin/grep`, `/bin/find`, and `./gprobe`.
- **Oracle caveat:** `bench/oracle_names.txt` contains both planted identifier
  names (`computeBackoffWindow`, `calculateRetryWindow`) so literal `rg`/`grep`
  can retrieve all 25 clones. `gprobe` is given only `bench/query.ts`; the
  oracle names are used solely to measure a best-case literal-search baseline.

### 5.2 Results (pre-upgrade 2026-12-22 capture)

| Command | runs | median (ms) | p95 (ms) | min (ms) | max (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| gprobe query (default directory validation) | 10 | 753.7 | 877.0 | 706.8 | 891.1 |
| gprobe query --trust (snapshot cache) | 10 | 53.5 | 62.2 | 46.8 | 62.6 |
| rg -l -F -f <oracle names> (25/25 planted names) | 5 | 9449.7 | 20531.8 | 8598.8 | 22206.5 |
| rg -l -F computeBackoffWindow (8/25, exact only) | 5 | 8352.4 | 8688.1 | 8318.0 | 8748.4 |
| grep -r -l -F -f <oracle names> (25/25) | 5 | 22,730.4 | 25,721.6 | 21,393.2 | 26,383.5 |
| grep -r -l -F computeBackoffWindow (8/25) | 5 | 50187.6 | 67801.3 | 34680.4 | 72129.1 |
| rg --files (listing only, no matching) | 10 | 454.8 | 517.3 | 365.8 | 537.5 |
| find -type f (listing only, no matching) | 10 | 1518.3 | 2687.7 | 1310.6 | 3168.9 |

Raw exports are in `bench/results/res-*.json`; `python3 bench/summarize.py`
reproduces the table.

### 5.3 Gate evaluation (historical, pre-upgrade)

**Defined workload:** given a source block, find all exact and identifier-renamed
structural clones across the tree, ranked with typed results.

- **Speed (pre-upgrade capture):** gprobe validated median 753.7 ms and trusted
  median 53.5 ms versus `rg -l` oracle 9,449.7 ms, `rg -l` exact 8,352.4 ms,
  `grep -r -l` oracle 22,730.4 ms, `grep -r -l` exact 50,187.6 ms. gprobe was
  faster than every matching baseline in that capture.
- **Quality/recall (pre-upgrade capture):** gprobe returned 25/25 planted
  clones; literal `rg -l` with the query's exact identifier returned only 8/25,
  and the 25/25 literal baselines required being given both names out of band.
- **Listing-only baselines:** `rg --files` (454.8 ms) and `find` (1518.3 ms)
  only enumerate paths and perform no query matching; reported for context, not
  equivalent matching tools.
- **Gate result: PASS on the historical capture.** The current revision passed
  the 60/60 correctness suite, the v1.8 scaling regression gates in §5.5,
  and the HGC invariant/benchmark gates in §5.6;
  the historical synthetic performance gate was not re-run, so it should not
  be assumed unchanged without re-running §5.1. The v1.4 comparison in §5.4
  measures relative speedups over v1.3 on real repositories, and the v1.8
  benchmark in §5.5 measures scaling/RSS ceilings on pinned real repositories,
  not absolute gates versus `rg`/`grep`.

### 5.4 v1.4 real-repository comparison (2026-12-24)

Two public GitHub repositories were cloned at pinned commits, indexed fresh
with the v1.4 binary (`GPIDX003` + `GPBLM005` sidecar), and queried with both
v1.3 (`14cedb7`, ignores sidecar) and v1.4 against the same cache using
`--trust --top 1`. The pattern query was `isinstance ( $x , str )`; the
semantic query was `retry_request(session, timeout, verify_certificate, proxy)`
preceded by a comment. Output `matches` arrays (paths, scores, lines, captures,
semantic terms) were checked equal between v1.3 and v1.4; fresh benchmark
caches started from a full index with sidecar present. Workloads:

- Flask `49943b5` (203 indexed files, ~3.5 MB; v1.4 index 494,704 bytes,
  sidecar 219,233 bytes): pattern 3 matches, semantic 19 matches.
- Django `bb4be85` (4,950 indexed files, ~85 MB; v1.4 index 6,450,050 bytes,
  sidecar 5,419,926 bytes): pattern 116 matches, semantic 441 matches.

| Repo | Mode | Runs (warmup) | v1.3 median | v1.4 median | Speedup | v1.3 → v1.4 `scanned` |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Flask | pattern | 15 (4) | 305.5 ms | 185.8 ms | 1.64× | 200 → 21 |
| Flask | semantic | 15 (4) | 310.7 ms | 272.7 ms | 1.14× | 203 → 125 |
| Django | pattern | 5 (2) | 7,060.5 ms | 3,760.7 ms | 1.88× | 4,905 → 226 |
| Django | semantic | 5 (2) | 6,975.3 ms | 5,676.7 ms | 1.23× | 4,950 → 1,766 |

Method/caveats: hyperfine warmup/runs as shown; medians reported because the
sandbox filesystem is noisy (Flask individual runs varied by hundreds of
milliseconds, Django by seconds). The sandbox is Linux aarch64 with high
per-syscall overhead; absolute numbers are environment-specific and these
speedups are not a general guarantee. v1.4's pattern gain comes from the bloom
prefilter plus lazy depth/equality-class/memo setup; semantic gain is smaller
because common query terms (`request`, `check`, etc.) keep many files as bloom
candidates and skipped files still require a live `lstat` to detect in-place
edits. Fresh Django full rebuild took 20.7 s with v1.4 vs 22.0 s with v1.3
(one run each, sidecar included, noisy). `stats.scanned` is not directly
comparable across versions because v1.4 intentionally counts only files
actually re-read/tokenized after preflight.

Reproduce the comparison on pinned clones with `bench/real_repo_bench.sh`, using
the committed queries `bench/real_repo_pattern.txt` and
`bench/real_repo_semantic.py`:

```sh
git clone https://github.com/pallets/flask /tmp/gprobe-flask
git -C /tmp/gprobe-flask checkout 49943b5
git clone https://github.com/django/django /tmp/gprobe-django
git -C /tmp/gprobe-django checkout bb4be85

git worktree add --detach /tmp/gprobe-v1.3 v1.3.0
(cd /tmp/gprobe-v1.3 && goose build gprobe.goose)

bash bench/real_repo_bench.sh \
  --baseline /tmp/gprobe-v1.3/gprobe \
  /tmp/gprobe-flask /tmp/gprobe-django
```

The script creates a fresh cache per repository with the candidate binary,
checks `matches` parity against the baseline, runs hyperfine for both binaries
on the same cache with `--trust --top 1`, and emits a Markdown summary plus
hyperfine/query JSON into a new temporary output directory (or `--out DIR`).
Defaults are 5 runs with 2 warmup runs; the Flask row above used 15 runs/4
warmup and the Django row used 5 runs/2 warmup. Raw JSON exports from the
original measurement are intentionally not committed because the results are
environment-specific and noisy.

### 5.5 v1.8 pinned-repository scaling and regression gates (2026-12-24)

`bench/scaling_bench.py` was run with the v1.8 binary on the same pinned Flask
(`49943b5a94413a530761350f04e896f76e8d620e`, 203 files, 48 dirs) and Django
(`bb4be85f88aa6535bcebf2cf2f7ea5661d8b45b5`, 4,948 files, 3,271 dirs)
checkouts, with `--runs 3 --warmup 1` and `--gates bench/scaling_gates.json`.
For each repository it measures one fresh full index build, unchanged
incremental/no-op index runs (requiring `mode: "unchanged"` plus byte-identical
`GPIDX003` and `GPBLM005`), one-file incremental updates (inserting a probe
file, re-indexing, removing it, and resetting the cache), and warm-cache
structural/pattern/semantic queries. Queries use the committed `bench/query.ts`,
`bench/real_repo_pattern.txt`, and `bench/real_repo_semantic.py` with
`--trust --top 5`. The final run is below (full build is one sample; p95 with
three samples is the maximum sample):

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

Index/bloom sizes were 494,156 / 219,245 bytes for Flask and 6,407,934 /
5,417,698 bytes for Django. The no-op runs left both cache files byte-identical
and reported `unchanged`; query `matches` were deterministic across runs and
the incremental probe was restored in every run. All **36/36 gate checks**
passed (18 per repository: size, RSS, median/p95, and invariant checks). As in
§5.4, these are sandbox-specific timings, not portable guarantees. The
`runs=3` p95 is the maximum sample: in an earlier v1.8 pass, a Django no-op I/O
stall produced a 75.6 s p95 (median 24.5 s); after widening that no-op p95
ceiling from 40 s to 90 s in `bench/scaling_gates.json`, the final run above
passed with normal variance. The gate ceilings are regression guardrails for
this environment, not performance targets.

Reproduce with:

```sh
python3 bench/scaling_bench.py --gprobe ./gprobe \
  --repo flask=/tmp/gprobe-flask --repo django=/tmp/gprobe-django \
  --gates bench/scaling_gates.json --runs 3 --warmup 1 \
  --report-out /tmp/gprobe-scaling.md
```

### 5.6 HGC flat retrieval vs graph replay and evidence gates (2026-12-29)

`bench/hgc_bench.py` measures repeated flat source+binary retrieval
(`gprobe query --binary`, which invokes the external binary engine on every
call) against local-first graph replay (`gprobe graph connect` over an
already-ingested evidence space). It also checks receipt/schema invariants,
source-edit staleness, TTL-expiring negative evidence and contradiction expiry,
and binary-diff → changed function → source candidate → fix-sibling impact.
The final local run used `--runs 5 --warmup 1 --space bench` with
`tests/zword_contract_double.py` as the engine (the deterministic test-only
zword 0.2.7 CLI contract double, now matching the real 0.2.7 response shapes;
these numbers validate the gprobe workflows and gates, not zword's own runtime
performance):

| Path | Median (ms) | p95 (ms) | Engine calls/call | zword processes/call |
| --- | ---: | ---: | ---: | ---: |
| Flat `query --binary` | 3,096.036 | 3,628.199 | 5 | 7 |
| Graph `connect` replay | 49.095 | 55.157 | 0 | 0 |

Graph ingestion recorded 6 events / 2 candidate links in 2,513.906 ms. Graph
replay was local-first, returned `evidence_found`, and made zero engine calls
and zero zword process invocations, for a median speedup of **63.062×** on
this fixture. Evidence invariants all passed: receipt completeness **1.0**
(6/6 events; 4 observed `contained_in`, 2 inferred `corresponds_to`), stale
edges after editing `src/a.ts` went **0 → 2 / 6** (0.3333), a TTL=1
`no_evidence` record produced 1 contradiction before expiry and 0 after, with
1 expired / 0 active, and binary diff found 2 changed functions, 5 source
candidates and 5 fix siblings in 3,783.234 ms with `complete: true`. All
**6/6 gates** in `bench/hgc_gates.json` passed (`receipt_completeness`,
`zero_engine_calls_on_replay`, `replay_faster_than_flat`, `stale_detection`,
`negative_ttl_conflict_expiry`, `diff_impact`). As with §5.4–§5.5, timings are
sandbox-specific and are regression guardrails, not portable guarantees.

Reproduce with:

```sh
python3 bench/hgc_bench.py --gprobe ./gprobe \
  --zword-bin tests/zword_contract_double.py \
  --runs 5 --warmup 1 --space bench --out /tmp/hgc-bench-final
```

---

## 6. OpenCode integration (Phase 4)

### 6.1 Embedding used

OpenCode v2.6.6 server plugin (the task brief's `.opencode/tools/` + `tool()` +
Zod pattern is V1 legacy; V2 uses `Plugin.define` + `ctx.tool.transform`):

- Source: `opencode-plugin/index.ts`
- Installed: `~/.config/opencode/plugins/gprobe.ts` (auto-discovered global
  plugin file; no `opencode.jsonc` edit needed).
- Registers namespace `gprobe` with tools `search` → effective tool name
  **`gprobe_search`** and `graph` → **`gprobe_graph`**, options
  `{ namespace: "gprobe", codemode: true }`; `gprobe_search` also carries the
  Phase 3 binary/graph options (`binary_path`, `graph`, `graph_space`,
  `bounded_engine`, `max_functions`, `offset`).
- Binary resolution: plugin option `binary` (passed via `ctx.options`, e.g.
  `{ "binary": "/path/to/gprobe" }`), else env `GPROBE_BIN`, else
  `~/.local/bin/gprobe`.
- Input schema (JSON Schema, `additionalProperties: false`):
  `root` (string, optional directory, defaults to project location),
  `query_path` (string, path relative to root/project or absolute),
  `snippet` (string, inline code written to temp `query.txt` and cleaned up),
  patch inputs `diff_path` / `before_path` / `after_path`,
  `mode` (`"structural" | "pattern" | "semantic"`), `refresh` (boolean),
  `full` (boolean), `incremental` (boolean), `trust_index` (boolean),
  `top` (integer 1–100; default 20), `min_shape` (number 0–1, structural),
  `min_score` (number 0–1, semantic), structural `explain`/`diff`/`per_file`/
  `cross_language`/`context` (0–20), query/patch `receipt` (boolean), and
  `format` (`"json" | "markdown"`), plus Phase 3 `binary_path`, `graph`,
  `graph_space`, `bounded_engine`, `max_functions`, and `offset`.
  `gprobe_graph` accepts graph actions (`stats`, `entities`/`nodes`, `expand`,
  `path`, `connect`, `explain`, `contradictions`, `diff`, `export`, `forget`)
  with their space/root/query/snippet/binary/cache/node/edge/filter/paging/
  negative-evidence/export arguments and `format` (`json`|`markdown`). Exactly
  one of `query_path`/`snippet` is required for query modes; patch inputs
  require `diff_path` or both `before_path`+`after_path`. Graph outputs are
  capped at 25 nodes, 50 edges and 16 KiB with `caps`, truncation flags and
  compact Markdown.
- Executor validates query input exclusivity, mode enum, and
  `incremental`/`trust_index` conflict and structural-only option gates;
  builds structured argv array (no shell): `["query", root, "--query",
  queryFile, optional "--mode", "--refresh", "--full", "--incremental",
  "--trust", "--top", "--min-shape", "--min-score", "--explain", "--diff",
  "--per-file", "--cross-language", "--context", "--receipt"]` (patch inputs
  map to `gprobe patch --diff` or `--before/--after`); runs `gprobe` via
  `execFile` with `context.signal`; parses stdout as typed
  `GprobeResult`; checks `schema === "gprobe.result.v1"` / boolean `ok` / matches
  array; returns typed JSON content or renders Markdown (including span/context
  and receipt). Failures return structured
  `{schema, ok:false, error:{code,message}}` JSON (`missing_query`,
  `ambiguous_query`, `invalid_mode`, `invalid_options`, `empty_snippet`,
  `gprobe_unavailable`, `gprobe_output_invalid`, `gprobe_invocation_failed`).
  The plugin does not pass `--cache`, so the binary's default cache location is
  used (including `$GPROBE_CACHE_DIR` if present in the server environment).
- Description states structural/search guidance, relational pattern mode
  (metavariables/captures, `$_`, scope-aware `...` gaps, recursive-function
  example, live scan with advisory bloom prefilter), semantic mode caveat
  (deterministic canonical-term cosine, **not** neural embeddings, live scan
  with advisory prefilter), short snippet floor ≥4 tokens (pattern ≥1
  non-wildcard token), incremental/full/refresh/trust behavior, and contrast
  with native grep/regex.
- Tool description says the index persists in `~/.cache/gprobe` and updates
  incrementally when directory metadata changes; both the tool description and
  the `incremental` input schema describe a per-file `size/mtime_ns/ctime_ns/
  language` metadata diff; `full`/`refresh` force rebuild; `trust_index` skips
  validation. Plugin
  option names agree with CLI flag mappings (`mode`, `full`, `refresh`,
  `incremental`, `trust_index` → `--trust`, `min_shape`, `min_score`, `snippet`,
  `query_path`, `top`, `root`). The only contract difference is intentional
  capping of plugin `top` at 100 vs CLI 1–1000 and plugin not exposing
  `--cache`.

Verification history:

- Earlier revision live verification with OpenCode v2.6.6 recorded loading
  `~/.config/opencode/plugins/gprobe.ts` as a server plugin, adding namespace
  `gprobe` ("Query-by-example structural clone search powered by the Goose
  binary gprobe"), and live calls returning `gprobe.result.v1` for
  `query_path` and inline `snippet`, plus structured `missing_query` errors.
  Those calls predated the new plugin options and v2 field additions; the live
  OpenCode server was **not** re-tested in this revision.
- Current test coverage includes the plugin-contract checks in
  `test_short_snippet_txt_fallback_and_plugin_contract`,
  `test_pattern_errors_schema_and_plugin_contract`,
  `test_drift_explain_diff_blocks_and_ansi`,
  `test_multimatch_per_file_options_and_plugin_contract`,
  `test_cross_language_role_shapes_and_conformance`,
  `test_agent_context_span_receipt_and_plugin`, and
  `test_phase3_mcp_graph_tools_caps_and_plugin_contract`, covering the plugin
  source's options, structural-only gates, argv forwarding, interfaces,
  drift/patch handling, context/receipt fields, graph/binary fields and
  `gprobe_graph` contract, caps, and Markdown renderers. A live OpenCode
  server was not re-tested for this revision.

### 6.2 MCP stdio wrapper (v1.11.0)

`mcp/gprobe_mcp.py` is a standard-library-only Python 3 newline-delimited
JSON-RPC 2.0 adapter over stdio. It is deliberately thin: indexing, tokenizing,
matching, ranking, and JSON/Markdown formatting stay in the Goose binary. It
implements `initialize` (echoes `protocolVersion`, advertises `capabilities.tools`
and `serverInfo: {name: "gprobe-mcp", version: "1.11.0"}`), ignores
`notifications/initialized`, answers `ping`, lists `gprobe_search` and
`gprobe_graph` with the plugin's input schemas, and handles `tools/call` by
mapping arguments to a structured `gprobe` argv invocation (no shell, no
network). Binary resolution is `GPROBE_BIN` else `~/.local/bin/gprobe`; `root`
defaults to the wrapper's working directory, relative query/patch paths are
resolved against root then cwd, and inline snippets use a temporary file
cleaned up after the call. The MCP schemas mirror the OpenCode plugin:
`gprobe_search` includes `mode`, `refresh`/`full`/`incremental`/`trust_index`,
`top` 1–100, structural `explain`/`diff`/`per_file`/`cross_language`/`context`
0–20, `receipt`, `format`, plus Phase 3 `binary_path`, `graph`, `graph_space`,
`bounded_engine`, `max_functions`, and `offset`; `gprobe_graph` accepts graph
actions (`stats`, `entities`/`nodes`, `expand`, `path`, `connect`, `explain`,
`contradictions`, `diff`, `export`, `forget`) and their graph/binary/cache
arguments. Both avoid `--cache` for source search (graph/binary use
`cache_dir`/`GPROBE_CACHE_DIR` when needed and never expose `--delta`). Agent
graph outputs are capped at 25 nodes, 50 edges and 16384 bytes with explicit
`caps`/`truncated`/`output_truncated` markers and compact Markdown rendering.
CLI `ok:false` results become structured JSON content with `isError: true`;
unknown tools/methods return JSON-RPC errors. It is covered offline by
`test_phase4_mcp_stdio_wrapper` and
`test_phase3_mcp_graph_tools_caps_and_plugin_contract` (initialize/notification,
list, JSON and Markdown calls, graph actions/caps/truncation, binary search,
errors, temporary snippet cleanup, and argv invocation).

### 6.3 Integration paths (chosen and alternatives)

- **Chosen:** global auto-discovered plugin file
  `~/.config/opencode/plugins/gprobe.ts` + binary `~/.local/bin/gprobe`
  (plus repository-local `mcp/gprobe_mcp.py` for MCP clients).
- **Project-scoped:** copy `index.ts` to `<repo>/.opencode/plugins/gprobe.ts`;
  plugin then loads in that project tree. Not exercised by this test suite.
- **Local packaged plugin:** package a plugin directory with `package.json`
  pointing at `index.ts` and list it in `~/.config/opencode/opencode.jsonc`
  under `plugins`; options can pass `{ "binary": "/path/to/gprobe" }`.
  Check OpenCode's current plugin docs for the exact package schema. Not
  exercised by this test suite.
- **MCP wrapper:** `mcp/gprobe_mcp.py` implements the thin stdio MCP
  alternative exposing `gprobe_search` and `gprobe_graph` with the plugin's
  schemas, validation, JSON/Markdown rendering, agent caps, and
  `initialize`/`ping`/`tools/list`/`tools/call` handling. It is intended for
  cross-client reuse and is covered by `test_phase4_mcp_stdio_wrapper` and
  `test_phase3_mcp_graph_tools_caps_and_plugin_contract`; the V2 plugin remains
  the primary OpenCode integration because it embeds the tools directly without
  a second process/protocol layer. Configure an MCP client to run
  `python3 /path/to/mcp/gprobe_mcp.py` (optionally with `GPROBE_BIN`).

### 6.4 Rollback

```sh
rm -f ~/.config/opencode/plugins/gprobe.ts ~/.local/bin/gprobe
rm -rf ~/.cache/gprobe
```

Removing the plugin file unloads the `gprobe` namespace/tool; no system-wide
configuration was changed. The repository checkout may then be removed if
desired.

---

## 7. Constraints checklist

| Constraint | Status |
| --- | --- |
| Novel mechanism, interface, embedding; not literal-search repackaging | Satisfied as stated in §2.2 (combination/interface/embedding; primitives and lexical similarity acknowledged as established). |
| No modification of `/usr/bin`, `/bin`, `/etc`, or system configuration for deliverable | Satisfied; only `~/.local/bin`, `~/.config/opencode/plugins`, `~/.cache` used. |
| Do not shadow GNU/OpenCode tools | Satisfied; tool is `gprobe_search` in separate `gprobe` namespace. |
| Hot path must not call `rg`, `fd`, `grep`, `find` | Satisfied; verified by source imports/externs and `ldd` (libc/libm only). |
| Correctness ≥ 10 tests incl. empty, Unicode, binary, symlinks, permission-denied, reference comparison | Satisfied; 60/60 pass on current v1.10 build (plus incremental, 20-profile language/lexer edges, short-snippet, pattern, semantic, patch, drift/block/multi-match, cross-language role shapes/conformance, context/receipts, MCP stdio, delta/bloom sidecars, HGC graph/zword-bridge/cross-domain graph/MCP graph tools, corruption, schema tests). |
| Benchmark 10k–100k files, warm cache median + p95 vs listed tools | Historical pre-upgrade 30k-file capture exists (hyperfine exports/summary table); not re-run for current build. §5.4 reports the v1.4 vs v1.3 real-repository comparison and §5.5 the v1.8 pinned-repository scaling/RSS/no-op/delta-oriented benchmark with regression gates. |
| Ship only if faster than closest existing tool on defined workload | Historical pre-upgrade gate PASS (§5.3); v1.4 improves pattern/semantic live scans over v1.3 on two real repositories (§5.4); v1.8 passes all pinned scaling/regression gates (§5.5). |
| First-class typed OpenCode tool calling Goose binary with structured args and parsed typed JSON; no name collision | Satisfied in source and contract test; prior live test predates new options; no live server re-test this revision. |
| No unfounded uniqueness claims; honest limitations; rollback | Satisfied; §2, §3.5, §6.4. |

## 8. Artifacts

- `gprobe.goose` — implementation (13,481 lines of Goose)
- `sys.c` — POSIX adapter, locked graph append, bounded argv-only process adapter (512 lines)
- `gprobe.build` — build manifest
- `tests/run_tests.py` — 60-test suite (4,806 lines)
- `tests/ref_impl.py` — independent structural + pattern + semantic reference (617 lines)
- `tests/zword_contract_double.py` — deterministic test-only zword 0.2.7 CLI contract double (482 lines)
- `opencode-plugin/index.ts` — OpenCode V2 plugin with `gprobe_search` and `gprobe_graph` (1,203 lines)
- `mcp/gprobe_mcp.py` — thin MCP stdio JSON-RPC wrapper (973 lines)
- `bench/gen_fixture.py`, `query.ts`, `query_renamed.ts`, `oracle_names.txt`, `run_bench.sh`, `summarize.py`, `bench/results/res-*.json` (pre-upgrade benchmark captures)
- `bench/real_repo_bench.sh`, `bench/real_repo_pattern.txt`, `bench/real_repo_semantic.py` (v1.4 real-repository comparison script and queries)
- `bench/scaling_bench.py`, `bench/scaling_gates.json` (v1.8 pinned-repository scaling/RSS/no-op benchmark and regression gates; 450 and 46 lines)
- `bench/hgc_bench.py`, `bench/hgc_gates.json` (Phase 4 HGC flat-vs-replay, receipt/stale/negative/diff benchmark and gates; 569 and 9 lines)
- `README.md`, `LICENSE` (MIT for the original source), `THIRD_PARTY_NOTICES.md`
- `docs/REPORT.md` — this report
- Installed: `~/.local/bin/gprobe`, `~/.config/opencode/plugins/gprobe.ts`

## 9. References consulted

- ripgrep: https://github.com/BurntSushi/ripgrep
- Zoekt: https://github.com/sourcegraph/zoekt
- ast-grep: https://ast-grep.github.io/
- Comby: https://comby.dev/
- Siamese code clone search: https://github.com/UCL-CREST/Siamese
- Winnowing: S. Schleimer, D. S. Wilkerson, A. Aiken, "Winnowing: Local
  Algorithms for Document Fingerprinting", SIGMOD 2003.
- Token clone detection: T. Kamiya et al., CCFinder, IEEE TSE 2002;
  H. Sajnani et al., SourcererCC, ICSE 2016.
- OpenCode V2 plugins/server/tools docs: https://opencode.ai/docs/build/plugins/server/
- Goose v2026.6 source and language docs (`docs/reference.md`, `docs/stdlib.md`,
  `docs/tutorial.md`, `docs/command_line.md`): https://github.com/aardappel/goose
