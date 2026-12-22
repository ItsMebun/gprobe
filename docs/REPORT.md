# gprobe — Query-by-Example Structural Clone Search

**Deliverable:** native Goose tool + persistent index + OpenCode V2 typed tool
**Date:** 2026-12-22
**Source tree:** repository root (this report is `docs/REPORT.md`)
**Installed artifacts:** `~/.local/bin/gprobe`, `~/.config/opencode/plugins/gprobe.ts`
**Verdict:** **SHIP** — correctness gate 14/14, performance gate passed on the defined clone-search workload.

---

## 1. Executive summary

`gprobe` takes a code block as a query and finds files containing the same
**token structure** — exact copies, identifier/literal-renamed copies, or close
partial clones — ranked by a shape/exactness score. It is implemented almost
entirely in the Goose programming language (v2026.6), compiled to a native
aarch64 ELF binary, and exposed to OpenCode v2.6.6 as a first-class typed tool
`gprobe_search` in the `gprobe` namespace.

On a synthetic 30,000-file / ~120 MB corpus with 8 exact and 17 renamed clones
planted, `gprobe query` returns all 25/25 planted clones (the same path set as
a ripgrep search that is *given both identifier names ahead of time*):

- `gprobe query` (validated cache): **753.7 ms median / 877.0 ms p95**
- `gprobe query --trust` (snapshot cache): **53.5 ms median / 62.2 ms p95**
- `rg -l -F -f <oracle names>` (needs oracle names; 25/25): **9,449.7 ms median / 20,531.8 ms p95**
- `rg -l -F computeBackoffWindow` (8/25, exact name only): **8,352.4 ms median / 8,688.1 ms p95**
- `grep -r -l -F -f <oracle names>` (25/25): **22,730.4 ms median / 25,721.6 ms p95**
- `grep -r -l -F computeBackoffWindow` (8/25): **50,187.6 ms median / 67,801.3 ms p95**

`gprobe` therefore has a **~12.5× lower median** (validated) and **~176× lower
median** (trusted snapshot) than the oracle-name ripgrep, while producing a
result class those tools cannot compute from the query alone (renamed clones
with no shared identifier names). These ratios are medians on this one fixture,
not a general performance guarantee.

---

## 2. Ground-truth research and uniqueness

### 2.1 What already exists

| Existing capability | Mechanism | What it cannot do for this problem |
| --- | --- | --- |
| ripgrep (`rg`) | Fast literal/regex line search; file listing; optional trigram index in some modes | Matches bytes/literals, not normalized token shapes. Searching for the query function by name finds 8/25 clones; finding renamed clones requires knowing the new names in advance. No shape score, rename class, or near-clone ranking. |
| GNU `grep` / `find` | Regex/literal line matching; directory traversal | Same literal-only limitation; no persistent structural index. |
| Zoekt (Sourcegraph) | Trigram index for substring/regex/symbol code search | Trigram lookup is over raw bytes for literal/regex patterns; no identifier/number/string abstraction, token-shape winnowing, or shape/exact clone ranking. |
| ast-grep | AST pattern matching with meta-variables, per-language grammar | Requires a language grammar and an AST-shaped pattern; not a language-agnostic, ranked near-clone similarity search with a persistent rare-fingerprint index. |
| Comby | Delimiter/comment-aware structural matching with holes | Requires a match template in a supported syntax; produces matches, not ranked partial/near clones across languages. |
| Siamese (UCL-CREST) | Research code-clone search engine: Java code normalization, n-grams, query reduction, Elasticsearch backend, Type-1–4 clone search | Closest conceptual prior art: query-by-example clone search. It is a Java/Elasticsearch research system, not a language-agnostic Goose binary with a compact custom rare-fingerprint index or a typed OpenCode tool. |
| `weavatrix-clone`, `dupehound`, `jscpd`, PMD CPD | Rule/token similarity clone detectors | Batch duplicate-code reporting, not an agent-facing typed query tool with persistent validated index and ranked exact/renamed/partial output. |
| Clone detectors (CCFinder, SourcererCC, etc.) | Token/AST normalization and clone reporting in research pipelines | Batch/reporting research systems, not an embedded, query-by-example, typed OpenCode tool with validated persistent cache. |
| OpenCode native tools | `read`, `edit`, `grep`, shell, etc. | Literal/regex or file operations; no `gprobe` tool or schema exists natively. |

Algorithms such as k-gram fingerprints, winnowing, rare-term filtering, KMP,
and longest-common-substring DP are individually established techniques.
The uniqueness claim below is about the **combination, interface, and
embedding**, not about inventing those primitives.

### 2.1b Public uniqueness check (2026-12-22)

A non-exhaustive public search was performed because the built-in web search
tool was unavailable (HTTP 402). Sources checked: GitHub repository search
(API + HTML), Sourcegraph global code search, npm and crates.io registries.
Findings:

- **Prior art exists for the general capability.** Siamese
  (`UCL-CREST/Siamese`) is explicitly a "Code Clone Search Engine" using code
  normalisation, n-grams, and query reduction for Java clones; registries list
  `weavatrix-clone`, `dupehound`, `cpd-finder`, `cpd-semantic`; classic
  CCFinder/NiCad/SourcererCC/Deckard clone detection is well established.
- **No exact public match was found for this deliverable.** Sourcegraph global
  search returned 0 matches for `gprobe.result.v1`, `GPIDX001`, `gprobe_search`,
  `"structural clone search"`, and `"gprobe" "clone detection"`. GitHub
  repository search returned no repositories for `"structural clone search"`
  or `"query by example" clone detection` (API rate-limited after the first
  query; HTML search used for the rest).
- **The name `gprobe` is not unique.** Unrelated public projects use it
  (e.g., NCBI gRPC health-check client, go-ethereum probe CLI; a crates.io
  crate of the same name).
- **What cannot be claimed.** A universal negative ("nobody ever built this")
  cannot be proven from partial searches. The defensible claim is narrower:
  no public implementation of this exact Goose binary, `gprobe.result.v1`
  contract, and OpenCode V2 tool integration was found; the capability as a
  general idea has prior art.

### 2.2 Three-part uniqueness statement

**(a) Existing tools.** Surveyed literal/regex searchers (`rg`, GNU `grep`,
`find`), indexed literal/regex code search (Zoekt), structural template/AST
matchers (ast-grep, Comby), token/AST clone detectors, and research code-clone
search engines (notably Siamese, which performs normalized Java clone search
over Elasticsearch). The broad concept "clone search" is therefore **not**
new; none of the tools surveyed combines *language-agnostic* token-shape
normalization, a persistent custom winnowed rare-fingerprint index, exact
structural verification with raw-token agreement, and a query-by-example
ranked contract as a first-class typed OpenCode tool.

**(b) What gprobe does differently.** It lexes arbitrary source with a small
language-agnostic tokenizer and normalizes each token to a **shape** (keywords
stay distinct; other identifiers → `ID`; numbers → `NUM`; strings → `STR`;
punctuation per byte). It sketches normalized token sequences with winnowed
5-gram fingerprints (window 10), persists only rare fingerprints (`df ≤ 128`)
in a compact binary on-disk index with a directory-mtime manifest, then
verifies candidates by full KMP containment or LCS DP, scores
`0.70·shape + 0.30·exact`, classifies matches as `exact`, `renamed`, or
`partial`, and emits typed JSON (`gprobe.result.v1`).

**(c) Why it is not a trivial wrapper.** The hot path contains no call to
`rg`, `fd`, `grep`, `find`, or any external search process. The binary links
only `libc`/`libm`; all walking coordination, lexing, normalization, k-gram
hashing, winnowing, frequency filtering, hash-table construction, serialization,
manifest validation, KMP/DP verification, ranking, and JSON writing are in
Goose (`gprobe.goose`). The only C is a ~80-line POSIX adapter (`sys.c`) for
`opendir`/`readdir`/`lstat` because Goose's stdlib lacks typed directory-entry
metadata. It is not "call `rg` and post-process": literal tools cannot even
retrieve the 17 renamed clones from the query alone, and the delivered result
is a typed OpenCode tool, not a shell command template.

---

## 3. Specification (Phase 2)

### 3.1 CLI input/output contract

```text
gprobe index <root> [--cache <file>]
gprobe query <root> --query <file> [--cache <file>] [--top N]
                              [--min-shape 0.65] [--refresh] [--trust]
gprobe version
```

| Option | Default | Meaning |
| --- | --- | --- |
| `<root>` | required | Directory tree to index/search. Trailing `/` trimmed. |
| `--query <file>` | required for `query` | Query code file (non-empty, ≤ 4 MiB, not binary, 14–4000 tokens). |
| `--cache <file>` | `$GPROBE_CACHE_DIR` or `$HOME/.cache/gprobe/gprobe-<hash>.gpb` | Index file path. Parent directory is created only for the default location. |
| `--top N` | 20 | Maximum matches emitted (1–1000). `stats.returned` reflects the cap. |
| `--min-shape F` | 0.65 | Minimum `matched_tokens / query_tokens` (0.0–1.0). |
| `--refresh` | off | Force full rebuild before querying. |
| `--trust` | off | Skip directory-manifest validation; query cached snapshot immediately. |

Output is one JSON object on stdout. Success exits 0. Errors exit 2 with:

```json
{"schema":"gprobe.result.v1","ok":false,
 "error":{"code":"query_too_short","message":"query needs at least 14 tokens"}}
```

Error codes: `usage`, `root_missing`, `query_read_failed`, `query_binary`,
`query_too_large`, `query_too_short`, `cache_write_failed`,
`cache_read_failed`, `cache_corrupt`.

`gprobe index` result (`gprobe.index.v1`):

```json
{"schema":"gprobe.index.v1","ok":true,"root":"/tmp/bench-fixture-30k",
 "cache_path":"/tmp/big.idx","dirs":601,"files":30000,"tokens":5291227,
 "stored_fingerprints":874691,"kept_fingerprints":9,"postings":194,
 "index_bytes":1102026}
```

`gprobe query` result (`gprobe.result.v1`), abbreviated:

```json
{"schema":"gprobe.result.v1","ok":true,
 "query":{"path":"bench/query.ts","tokens":60,"fingerprints":10,"min_shape":0.65},
 "matches":[
   {"path":"pkg008/mod08/unit00819.rs","kind":"exact","score":1,"shape":1,"exact":1,
    "line":34,"matched_tokens":60,"query_tokens":60},
   {"path":"pkg045/mod11/unit04572.ts","kind":"renamed","score":0.935,"shape":1,"exact":0.7833,
    "line":24,"matched_tokens":60,"query_tokens":60}
 ],
 "stats":{"root":"/tmp/bench-fixture-30k","index":"loaded","index_bytes":1102026,
   "files":30000,"dirs":601,"candidates":25,"verified":25,"total_matches":25,
   "returned":20,"elapsed_ms":1501.621538}}
```

Match fields: `path` (relative, `/` separators), `kind`
(`exact` | `renamed` | `partial`), `score`, `shape`, `exact`, `line` (1-based
start line of matched raw token run), `matched_tokens`, `query_tokens`.
`stats.index` is `loaded` or `rebuilt`.

### 3.2 Algorithm, data structures, index and ranking

1. **Traversal rules.** Non-recursive POSIX `opendir`/`readdir`; skip entries
   starting with `.`; skip symlinks and non-regular files (via `d_type`, with
   `lstat` fallback when `DT_UNKNOWN`); skip invalid-UTF-8 names; depth ≤ 64;
   path lengths bounded (`sys.c` buffer 4096). Unreadable directories are
   skipped silently. Files are skipped if empty, > 1 MiB, binary-like (NUL in
   first 8192 bytes), < 14 tokens, > 12,000 tokens; only files with at least
   one winnowed fingerprint are indexed.
2. **Token shapes.** Whitespace and comments (`//…`, `/*…*/`, `#…`) are
   skipped. Strings (`"`, `'`, `` ` ``) including backslash escapes → `STR (3)`;
   numbers → `NUM (2)`; identifiers/keywords: ASCII `[A-Za-z_$][A-Za-z0-9_$]*`,
   non-keyword → `ID (1)`, keywords mapped to distinct codes `100..183`;
   other bytes → `512 + byte`. Raw token bytes and byte offsets are retained
   for query/candidate verification, but are **not** stored in the index.
3. **Fingerprints.** For a token sequence of at least 14 elements, every
   contiguous 5-token normalized k-gram is hashed with FNV-1a over five `u32`
   codes then splitmix64-mixed. A ring buffer of 10 k-gram hashes computes the
   minimum in each 10-gram window; that minimum is emitted whenever it differs
   from the previously emitted value. The query fingerprint list is not
   deduplicated; during build, fingerprints are deduplicated per file before
   document-frequency counting and postings. `MIN_QUERY_TOKENS = 14 = KGRAM +
   WINNOW - 1` guarantees a query of minimum length contains at least one full
   window. `MIN_PARTIAL_TOKENS = 14` aligns the partial-match acceptance floor
   with the same guarantee.
4. **Build.** For each file, unique per-file fingerprints increment a
   document-frequency dictionary `df[fp]`. The `stored_fingerprints` statistic
   is the number of per-file fingerprint entries collected before filtering.
   Keys with `df ≤ DF_CAP = 128` are kept as hash-table keys and postings. A linear-probing open-address hash table of power-of-two capacity
   ≥ `2·kept+1` stores `(key, head)` with `head = -2` empty, `-1` none, else a
   posting index. Postings are parallel `i32` arrays `(fid, next)`; one posting
   per unique `(fingerprint, file)`. Per-file metadata stores directory id,
   name slice, and token count; directory manifest stores relative path and
   `lstat` mtime in ns. The index is written atomically.
5. **On-disk format (`GPIDX001`).** Header (magic, version, K, W, DF cap,
   root path), directory manifest + relative-path blob, file records + name
   blob, open-address table (`cap × {u64 key, i32 head}`), postings
   (`npostings × {i32 fid, i32 next}`). Loader bounds-checks all lengths and
   offsets, validates postings pointers, and requires exact EOF; any mismatch
   causes a rebuild.
6. **Cache validation.** Default query re-walks directories, compares each
   directory's relative path/mtime to the manifest and checks the seen
   directory count. Any add/remove/rename changes a directory mtime and
   triggers a full rebuild. In-place edits of existing files do **not** change
   directory mtime: use `--refresh` (or `gprobe index`) to see them; `--trust`
   skips validation and queries the loaded snapshot.
7. **Query.** Tokenize/sketch the query; look up each query fingerprint in the
   table and accumulate posting hits per candidate `fid`. If **no** query
   fingerprint is in the table (e.g., every query fingerprint has `df > 128`),
   fall back to verifying all indexed files so common boilerplate queries do
   not silently return zero. For each candidate, re-read/tokenize the file.
8. **Verification.** Full normalized-token containment is checked first with
   KMP (prefix function). Otherwise compute the longest common contiguous
   normalized-token run with row-wise DP (`O(q·c)` time, `O(c)` memory,
   zero row initialized once). Require `run ≥ 14` for partial matches and
   `shape = run / qlen ≥ min_shape`. Align the query and candidate token runs
   and count byte-identical raw tokens: `exact = agree / run`,
   `score = 0.70·shape + 0.30·exact`.
9. **Classification and ordering.** Full containment + all raw tokens equal →
   `exact`; full containment + some raw token differs (renamed identifiers,
   changed literals) → `renamed`; otherwise `partial`. One match per file (full
   containment preferred; otherwise the first maximum LCS run). `line` is
   1 + `\n` count before the matched raw token offset. Sort by `score` desc,
   then `exact` desc, then file id asc; emit up to `top`.

### 3.3 Goose module map

| File / section | Responsibility |
| --- | --- |
| `gprobe.goose` — externs | `gs_dir_open`, `gs_dir_next`, `gs_dir_close`, `gs_lstat` declarations only. |
| `gprobe.goose` — helpers | `is_ws`, identifier/number predicates, `mix64`, `fnv64`, UTF-8 validator, binary check, LE readers/writers, hex. |
| `gprobe.goose` — lexer/sketch | `tokenize`, `kgram_hash`, `fingerprints` (winnowing ring buffer). |
| `gprobe.goose` — build | `Idx` root struct, recursive `walk_build`, `build_index` (df filter, hash table, postings, serialization via `write_file_atomic`). |
| `gprobe.goose` — load/validate | `Loaded` root struct, `parse_index`, `Val` root struct, recursive `walk_validate`, `validate_index`, `cache_is_usable`. |
| `gprobe.goose` — verify/rank | `find_sub` (KMP), `dp_row`, `raw_agreement`, `line_of`, `run_verify`, `round4`, `kind_name`. |
| `gprobe.goose` — CLI | default cache path, ratio parser, structured JSON error emitter, `main`. |
| `sys.c` | Only POSIX directory/stat adapter (`copy_path` + 4 exported functions). No indexing, hashing, matching, or ranking. |
| `gprobe.build` | `c_sources = ["sys.c"]; output = "gprobe";` |
| `opencode-plugin/index.ts` | OpenCode V2 server plugin registering `gprobe_search`. |

### 3.4 Feasibility against constraints

- **No system-wide deliverable changes.** Only `~/.local/bin/gprobe` and
  `~/.config/opencode/plugins/gprobe.ts` are installed; `/usr/bin`, `/bin`,
  `/etc`, and system configuration are untouched. The source tree is the
  repository checkout described in §8. It also exists in the author's local
  working directory at `~/.local/src/goose-search-tool/`.
- **No hot-path external search commands.** `ldd gprobe` lists only
  `libm.so.6`, `libc.so.6`, and the loader. The Goose source imports only
  `std`, `dictionary`, `os`, `json`; the only externs are the four POSIX
  directory/stat functions. No `exec`, `popen`, `system`, `rg`, `fd`, `grep`,
  or `find` invocation exists.
- **No shadowing.** The OpenCode tool is registered under namespace `gprobe`
  as `gprobe_search`; native tools are untouched.
- **No collision.** The tool catalog showed a separate `gprobe` namespace with
  its `search` tool; no native tool has that name.

### 3.5 Limitations (honest)

- **Heuristic lexer, not a parser.** `#` starts a line comment anywhere
  (simplifies Python/shell but misreads C preprocessor lines and JS private
  fields); regex literals in JS are not recognized as strings; template
  interpolation is swallowed inside one `STR`. Shapes unify languages, so a
  match means token-shape similarity, not semantic equivalence.
- **Partial recall bound.** Retrieval uses shared rare fingerprints. Winnowing
  guarantees a shared fingerprint only for contiguous normalized runs of at
  least `K + W - 1 = 14` tokens; partial clones shorter than 14 normalized
  tokens are intentionally not reported. Even for longer runs, a candidate is
  retrieved only if at least one shared query fingerprint has `df ≤ 128`; if a
  query has some indexed rare fingerprints, a clone whose only shared
  fingerprints are all above the cap could be missed. The full-scan fallback
  covers the zero-indexed-query-fingerprint case. Raising `DF_CAP` improves
  recall at higher index size/build cost and requires rebuilding.
- **Snapshot cache semantics.** Directory mtimes detect entries added,
  removed, or renamed, but not in-place edits to existing files. Run
  `--refresh`/`gprobe index` after edits, or accept stale results with
  `--trust`. Filesystem timestamp granularity/races and moving a cache file
  directly inside the indexed root can also cause invalidation or staleness.
- **No incremental update.** Any manifest mismatch rebuilds the entire index.
  Building the 30k-file fixture took ~35.8 s in this sandbox.
- **Coverage caps.** Hidden files/dirs, symlinks (never followed), non-regular
  files, unreadable directories, invalid-UTF-8 names, empty files, files
  > 1 MiB, files > 12,000 tokens, and files < 14 tokens are skipped. Binary
  detection is only "NUL in first 8192 bytes". Query max is 4 MiB / 4000 tokens.
- **Verification cost.** Index stores fingerprints and metadata, not file
  tokens; candidate files are re-read and tokenized per query. DP is
  `O(query_tokens × candidate_tokens)` per non-exact candidate, which can grow
  expensive if a query hits many large candidates.
- **Tie ordering.** Equal `score` and `exact` matches are ordered by index file
  id, not path; file ids depend on directory traversal order across rebuilds.
- **Platform.** POSIX `d_type`/`lstat`/`st_mtim`, 4096-byte C path buffer,
  compiled for Linux aarch64. Not Windows-portable as written.
- **Measurement scope.** Benchmarks are on one synthetic fixture in a
  proot-like aarch64 sandbox where syscall costs are high; absolute timings are
  environment-specific and recall on real codebases is not measured here.

---

## 4. Implementation and correctness tests (Phase 3)

- **Compiled artifact:** native aarch64 ELF (`gprobe`), built with
  `goose build gprobe.goose` (Goose v2026.6, runtime `946b329085cc`, gcc
  13.3.0). The test harness and benchmarks execute `./gprobe` directly; none
  use `goose run`.
- **Tests:** `python3 tests/run_tests.py` — **14/14 passed**.
  `tests/ref_impl.py` is an independent brute-force implementation (scans
  directly, no index/winnowing, sorted-keyword code mapping with the same
  equivalence classes) used as the differential oracle for path sets, kinds,
  matched run lengths, and `shape`/`exact`/`score` (tolerance 2e-3).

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
| 9 | `test_short_query_and_errors` | `query_too_short`, `query_read_failed`, `usage` all return structured errors exit 2. |
| 10 | `test_stale_and_refresh` | Add file changes dir mtime → rebuild; in-place edit stays stale on load; `--refresh` picks it up; `--trust` skips validation. |
| 11 | `test_duplicate_occurrence_and_line` | Multiple occurrences in one file → one result with correct first-occurrence line (3). |
| 12 | `test_hidden_empty_newline_and_corrupt_cache` | Hidden file/dir skipped, empty/blank ignored, newline-in-filename preserved, corrupt cache rebuilt. |
| 13 | `test_noise_free_corpus_reference` | 12-file corpus of 3 exact + 6 renamed + 3 partial matches independent reference exactly. |
| 14 | `test_common_fingerprint_fallback` | 140 identical files push all query fingerprints over `df ≤ 128`; full-scan fallback recovers all 140 (`total_matches=140`, `returned=100` cap). |

Reproduce with `python3 tests/run_tests.py` after building; the final run in the reference environment reported 14 PASS, 0 FAIL.

On the benchmark fixture, both `bench/query.ts` and
`bench/query_renamed.ts` return 25/25 planted files; sorted paths equal
`rg -l -F -f bench/oracle_names.txt` exactly. `query.ts` is 8 exact + 17
renamed; `query_renamed.ts` is 17 exact + 8 renamed.

---

## 5. Performance benchmarks

### 5.1 Fixture and method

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
  overhead; comparisons are within the same fixture/host. Ripgrep was the
  OpenCode-managed v16.0.0 binary; the raw hyperfine exports in
  `bench/results/` record the exact command strings used.
- **Oracle caveat:** `bench/oracle_names.txt` contains both planted identifier
  names (`computeBackoffWindow`, `calculateRetryWindow`) so literal `rg`/`grep`
  can retrieve all 25 clones. `gprobe` is given only `bench/query.ts`; the
  oracle names are used solely to measure a best-case literal-search baseline.

### 5.2 Results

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

### 5.3 Gate evaluation

**Defined workload:** given a source block, find all exact and identifier-renamed
structural clones across the tree, ranked with typed results.

- **Speed:** gprobe validated median 753.7 ms and trusted median 53.5 ms versus
  closest matching tools `rg -l` oracle 9,449.7 ms, `rg -l` exact 8,352.4 ms,
  `grep -r -l` oracle 22,730.4 ms, `grep -r -l` exact 50,187.6 ms.
  gprobe is faster than every matching baseline.
- **Quality/recall:** gprobe returns 25/25 planted clones; literal `rg -l` with
  the query's exact identifier returns only 8/25, and the 25/25 literal baselines
  require being given both names out of band.
- **Listing-only baselines:** `rg --files` (454.8 ms) and `find` (1518.3 ms)
  only enumerate paths and perform no query matching; they are reported for
  context and are not equivalent matching tools. Trusted gprobe is still faster
  than both, while default gprobe pays ~0.7 s for directory validation and
  still runs in less than the `find` median.
- **Gate result: PASS.** Ship.

---

## 6. OpenCode integration (Phase 4)

### 6.1 Embedding used

OpenCode v2.6.6 server plugin (the task brief's `.opencode/tools/` + `tool()` +
Zod pattern is V1 legacy; V2 uses `Plugin.define` + `ctx.tool.transform`):

- Source: `opencode-plugin/index.ts`
- Installed: `~/.config/opencode/plugins/gprobe.ts` (auto-discovered global
  plugin file; no `opencode.jsonc` edit needed).
- Registers namespace `gprobe` with tool `search` → effective tool name
  **`gprobe_search`**, options `{ namespace: "gprobe", codemode: true }`.
- Input schema (JSON Schema, `additionalProperties: false`):
  `root` (optional directory, defaults to project location), `query_path`
  (file path relative to root or project), `snippet` (inline code; written to
  a temporary query file and cleaned up), `refresh` (boolean), `trust_index`
  (boolean), `top` (integer 1–100), `min_shape` (number 0–1).
- Executor validates exactly one of `query_path`/`snippet` is supplied, builds
  a structured argv array (no shell), runs `gprobe` via `execFile` with
  `context.signal` cancellation, parses stdout as typed `GprobeResult`
  (`schema`, `ok`, `query`, `GprobeMatch[]`, `stats`), checks the schema tag,
  and returns the typed JSON content. Failures are returned as structured
  `{schema, ok:false, error:{code,message}}` JSON (`missing_query`,
  `ambiguous_query`, `empty_snippet`, `gprobe_unavailable`,
  `gprobe_output_invalid`, `gprobe_invocation_failed`).
- Description states when to use it: query-by-example structural clone search
  for exact/renamed/near-duplicate implementations, explicitly contrasting it
  with native grep/regex search.

Verification in the running OpenCode server (OpenCode v2.6.6, reference environment):

- Server log: `msg="loading plugin" id=~/.config/opencode/plugins/gprobe.ts ... role=server`.
- Tool catalog gained namespace `gprobe` ("Query-by-example structural clone
  search powered by the Goose binary gprobe").
- Live call with `{root:"/tmp/gtest", query_path:"/tmp/gtest/q.ts", top:5, trust_index:true}`
  returned `gprobe.result.v1` with `src/a.ts` exact, `q.ts` exact, and
  `src/vendor/b.ts` renamed (`score 0.935`).
- Live call with inline `snippet` returned the same three matches; omitting both
  query inputs returned `{"ok":false,"error":{"code":"missing_query",...}}`.

### 6.2 Integration paths (chosen and alternatives)

- **Chosen:** global auto-discovered plugin file
  `~/.config/opencode/plugins/gprobe.ts` + binary `~/.local/bin/gprobe`.
- **Project-scoped:** copy `index.ts` to `<repo>/.opencode/plugins/gprobe.ts`;
  plugin then loads in that project tree. Not exercised by this test run.
- **Local packaged plugin:** package a plugin directory with `package.json`
  pointing at `index.ts` and list it in `~/.config/opencode/opencode.jsonc`
  under `plugins`; options can pass `{ "binary": "/path/to/gprobe" }`.
  Check OpenCode's current plugin docs for the exact package schema. Not
  exercised by this test run.
- **MCP alternative:** a stdio MCP server exposing one `gprobe_search` tool
  with the same JSON schema/result and configured under `mcp` in
  `opencode.jsonc`. Not chosen for the deliverable because it adds a second
  process/protocol layer and the V2 plugin already embeds the tool directly.
  MCP remains a better path if the tool must be shared with other MCP clients.
  Not implemented or tested here.

### 6.3 Rollback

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
| Novel mechanism, interface, embedding; not literal-search repackaging | Satisfied as stated in §2.2 (combination/interface/embedding; primitives acknowledged as established). |
| No modification of `/usr/bin`, `/bin`, `/etc`, or system configuration for deliverable | Satisfied; only `~/.local/bin`, `~/.config/opencode/plugins`, `~/.local/src`, `~/.cache` used. |
| Do not shadow GNU/OpenCode tools | Satisfied; tool is `gprobe_search` in separate `gprobe` namespace. |
| Hot path must not call `rg`, `fd`, `grep`, `find` | Satisfied; verified by source imports/externs and `ldd`. |
| Correctness ≥ 10 tests incl. empty, Unicode, binary, symlinks, permission-denied, reference comparison | Satisfied; 14/14 pass. |
| Benchmark 10k–100k files, warm cache median + p95 vs listed tools | Satisfied; 30k files, hyperfine exports and summary table. |
| Ship only if faster than closest existing tool on defined workload | Satisfied; gate PASS (§5.3). |
| First-class typed OpenCode tool calling Goose binary with structured args and parsed typed JSON; no name collision | Satisfied; live-verified `Plugin.define` tool. |
| No unfounded uniqueness claims; honest limitations; rollback | Satisfied; §2, §3.5, §6.3. |

## 8. Artifacts

- `gprobe.goose` — implementation (1,222 lines of Goose)
- `sys.c` — POSIX adapter
- `gprobe.build` — build manifest
- `tests/run_tests.py` — 14-test suite
- `tests/ref_impl.py` — independent reference
- `bench/gen_fixture.py`, `query.ts`, `query_renamed.ts`, `oracle_names.txt`, `run_bench.sh`, `summarize.py`, `bench/results/res-*.json`
- `opencode-plugin/index.ts`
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
