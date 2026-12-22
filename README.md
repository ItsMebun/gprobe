# gprobe

**Query-by-example structural clone search, built in Goose and embedded as a typed OpenCode tool.**

`gprobe` takes a code block and finds files with the same **token structure** — exact copies, renamed copies, and close partial clones — ranked by shape and literal similarity. It is language-agnostic, uses its own persistent fingerprint index, and exposes the result through the first-class OpenCode tool `gprobe_search`.

Example output from the synthetic 30,000-file benchmark fixture (see [Benchmarks](#benchmarks); `elapsed_ms` varies per run):

```sh
$ gprobe query /tmp/bench-fixture-30k --query bench/query.ts --cache /tmp/big.idx --top 2
{"schema":"gprobe.result.v1","ok":true,"query":{"path":"bench/query.ts","tokens":60,"fingerprints":10,"min_shape":0.65},"matches":[{"path":"pkg008/mod08/unit00819.rs","kind":"exact","score":1.0,"shape":1.0,"exact":1.0,"line":34,"matched_tokens":60,"query_tokens":60},{"path":"pkg008/mod08/unit00869.c","kind":"exact","score":1.0,"shape":1.0,"exact":1.0,"line":19,"matched_tokens":60,"query_tokens":60}],"stats":{"root":"/tmp/bench-fixture-30k","index":"loaded","index_bytes":1102026,"files":30000,"dirs":601,"candidates":25,"verified":25,"total_matches":25,"returned":2,"elapsed_ms":1172.187693}}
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
- [OpenCode integration](#opencode-integration)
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
| `grep`, `ripgrep`, `fd`, `grep-like tools` | Literal/regex text search and file listing | Different approach; `gprobe` does structural token-shape clone search |

If you are looking for gRPC health checking or go-ethereum data probing, this is not that project. If you are looking for **“find code shaped like this example, including renamed copies, from Goose/OpenCode”**, this is the right repository.

---

## Why gprobe

Normal text search (`grep`, `ripgrep`) finds **literal strings**. If a function is copied and renamed, literal search misses the copy unless you already know the new name.

`gprobe` searches by **shape**. It keeps keywords and punctuation, replaces ordinary identifiers with `ID`, numbers with `NUM`, and strings with `STR`, then indexes winnowed fingerprints of those normalized token sequences.

| Tool | What it does | What it does not do |
| --- | --- | --- |
| `ripgrep`, GNU `grep` | Literal/regex text search | Cannot find renamed copies from the original function alone |
| Zoekt | Indexed substring/regex/symbol search | No token-shape clone ranking |
| ast-grep, Comby | AST/delimiter template matching | Requires a pattern/template and language grammar; not ranked near-clone search |
| Siamese | Research code-clone search over normalized Java + Elasticsearch | Not a language-agnostic, self-contained Goose binary or typed OpenCode tool |
| **gprobe** | Language-agnostic query-by-example structural clone search with persistent index | Not a semantic analyzer; compares token structure, not program meaning |

See [Prior art and scope](#prior-art-and-scope) for an honest discussion of what is novel here.

---

## Features

- **Query by example** — pass a file or inline code snippet.
- **Three match classes** — `exact`, `renamed`, and `partial`.
- **Language-agnostic heuristic lexer** — one tokenizer handles C-like and scripting syntax without per-language parsers. The benchmark fixture exercises `.ts`, `.py`, `.go`, `.rs`, `.java`, and `.c` files; it is a tokenizer, not a grammar-aware parser.
- **Persistent fingerprint index** — warm queries avoid rescanning every file.
- **Rare-fingerprint filtering** — only fingerprints appearing in at most 128 files are kept as index keys.
- **Exact verification** — KMP full containment and longest-common-substring DP over normalized tokens; raw-token agreement contributes to score and classification.
- **Ranked output** — `score = 0.70 * shape + 0.30 * exact`.
- **Structured JSON** with a stable schema (`gprobe.result.v1`).
- **Cache validation** — directory manifest detects added, removed, and renamed entries.
- **No external search process** — the hot path never invokes `rg`, `fd`, `grep`, or `find`. Only a small POSIX adapter for directory traversal/stat is written in C.
- **OpenCode V2 plugin** — registers the typed tool `gprobe_search` in the `gprobe` namespace.

---

## How it works

### Pipeline

```text
INDEXING (once per tree)
  walk directories (skip hidden, symlinks, binary, >1 MiB, <14 tokens, ...)
      │
      ▼
  tokenize + normalize to shapes  (ID / NUM / STR / keywords / punctuation)
      │
      ▼
  5-token k-gram hashes + winnowing (window 10)
      │
      ▼
  count document frequency per fingerprint
      │
      ▼
  keep fingerprints with df <= 128
      │
      ▼
  write GPIDX001 binary index atomically
  (directory manifest + file records + hash table + postings)

QUERY
  tokenize + normalize + fingerprint the query
      │
      ▼
  look up query fingerprints in the open-address hash table
      │
      ▼
  collect candidate files from postings
  (if no query fingerprint is indexed, fall back to scanning all indexed files)
      │
      ▼
  verify each candidate:
      ├─ KMP full normalized containment, else
      ├─ DP longest common contiguous normalized run (>= 14 tokens)
      ├─ shape = run / query_tokens, check --min-shape
      └─ exact = byte-identical raw tokens / run
      │
      ▼
  score = 0.70 * shape + 0.30 * exact
  kind  = exact | renamed | partial
      │
      ▼
  sort by score, exactness, file id; emit top N as JSON
```

### Token-shape normalization

Whitespace and comments (`//`, `/* */`, `#`) are skipped. Every remaining token becomes a numeric shape code:

| Source token | Shape code |
| --- | --- |
| keyword (`function`, `let`, `for`, `if`, `return`, `def`, `fn`, ...) | distinct keyword code |
| ordinary identifier | `ID` |
| number | `NUM` |
| string (`"..."`, `'...'`, `` `...` ``) | `STR` |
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

The second file matches as **`renamed`** because the shape is identical while some raw tokens differ.

### Winnowed fingerprints

- For a normalized sequence of at least 14 tokens, every contiguous 5-token k-gram is hashed (FNV-1a then splitmix64).
- A sliding window of 10 k-grams computes the minimum hash; that minimum is emitted whenever it differs from the previously emitted value.
- Any contiguous normalized run of at least `k + w - 1 = 14` tokens contributes at least one fingerprint, which is why the minimum query length is 14 tokens.
- During indexing, each file's fingerprint list is deduplicated for counting; only fingerprints appearing in at most 128 indexed files (`df <= 128`) become hash-table keys and postings.

### Verification and scoring

For each candidate file, `gprobe` re-reads and tokenizes the file (raw tokens are not stored in the index):

1. **Full containment** is checked with KMP on normalized token sequences.
2. Otherwise, a row-wise DP computes the longest common contiguous normalized-token run (`O(query_tokens × file_tokens)` time, `O(file_tokens)` memory).
3. `partial` matches require `run >= 14` tokens and `shape >= --min-shape` (default `0.65`).
4. The aligned query and candidate runs are compared byte-for-byte to compute `exact = identical_raw_tokens / run`.
5. `score = 0.70 * shape + 0.30 * exact`.
6. Classification:
   - full containment and all raw tokens equal → `exact`
   - full containment but some raw token differs → `renamed`
   - no full containment → `partial`

Each file yields at most one result. Results are emitted as `gprobe.result.v1` JSON.

### Cache validation

The index stores each indexed directory's relative path and `mtime`. On a normal query:

- `gprobe` walks directories and compares the manifest; any added, removed, or renamed entry changes a directory mtime and triggers a full rebuild.
- In-place edits of existing files do **not** change directory mtimes. Run `gprobe index` or `gprobe query --refresh` after editing files.
- `--trust` skips validation and uses the cached snapshot immediately (fastest, possibly stale).

---

## Requirements

- **OS:** POSIX/Linux (uses `opendir`, `readdir`, `lstat`, `st_mtim`). Developed and tested on Linux aarch64.
- **Goose compiler:** v2026.6 tested on `PATH` (`goose --version`). Newer releases may work but were not tested here.
- **C compiler:** `gcc` or `clang` (used by `goose build` for the small `sys.c` adapter).
- **Python 3:** for the test suite and benchmark helper scripts.
- **OpenCode:** v2.6.6 tested for the V2 plugin. Optional.
- **Benchmarking (optional):** `hyperfine`, `ripgrep`.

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

`gprobe` only uses Goose's core imports (`std`, `dictionary`, `os`, `json`), so optional graphics/audio/physics packages are not needed.

### 2. Build gprobe

```sh
git clone https://github.com/ItsMebun/gprobe
cd gprobe
goose check gprobe.goose
goose build gprobe.goose
./gprobe version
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
gprobe index <root> [--cache <file>]
gprobe query <root> --query <file> [--cache <file>] [--top N]
                              [--min-shape 0.65] [--refresh] [--trust]
gprobe version
```

| Option | Default | Description |
| --- | --- | --- |
| `<root>` | required | Directory to index or search |
| `--query <file>` | required for `query` | Query code file (non-empty, ≤ 4 MiB, non-binary, 14–4000 tokens) |
| `--cache <file>` | `$GPROBE_CACHE_DIR` or `$HOME/.cache/gprobe/gprobe-<hash>.gpb` | Index file path |
| `--top N` | `20` | Maximum matches returned (1–1000) |
| `--min-shape F` | `0.65` | Minimum `matched_tokens / query_tokens` |
| `--refresh` | off | Force a full index rebuild |
| `--trust` | off | Skip directory-mtime validation |

### Examples

```sh
# Build an index
gprobe index ./repo --cache /tmp/repo.gpb

# Search using an example file
gprobe query ./repo --query examples/retry.ts --cache /tmp/repo.gpb --top 10

# Allow lower-similarity partial clones
gprobe query ./repo --query examples/retry.ts --cache /tmp/repo.gpb --min-shape 0.50

# Refresh after in-place edits
gprobe query ./repo --query examples/retry.ts --cache /tmp/repo.gpb --refresh

# Fast snapshot query (no validation)
gprobe query ./repo --query examples/retry.ts --cache /tmp/repo.gpb --trust
```

### Query result

Pretty-printed form of a real `--top 2` run on the 30,000-file benchmark fixture (the JSON values are unchanged; `elapsed_ms` varies per run):

```json
{
  "schema": "gprobe.result.v1",
  "ok": true,
  "query": {
    "path": "bench/query.ts",
    "tokens": 60,
    "fingerprints": 10,
    "min_shape": 0.65
  },
  "matches": [
    {
      "path": "pkg008/mod08/unit00819.rs",
      "kind": "exact",
      "score": 1.0,
      "shape": 1.0,
      "exact": 1.0,
      "line": 34,
      "matched_tokens": 60,
      "query_tokens": 60
    },
    {
      "path": "pkg008/mod08/unit00869.c",
      "kind": "exact",
      "score": 1.0,
      "shape": 1.0,
      "exact": 1.0,
      "line": 19,
      "matched_tokens": 60,
      "query_tokens": 60
    }
  ],
  "stats": {
    "root": "/tmp/bench-fixture-30k",
    "index": "loaded",
    "index_bytes": 1102026,
    "files": 30000,
    "dirs": 601,
    "candidates": 25,
    "verified": 25,
    "total_matches": 25,
    "returned": 2,
    "elapsed_ms": 1172.187693
  }
}
```

Errors exit with code `2` and return:

```json
{
  "schema": "gprobe.result.v1",
  "ok": false,
  "error": {
    "code": "query_too_short",
    "message": "query needs at least 14 tokens"
  }
}
```

Error codes: `usage`, `root_missing`, `query_read_failed`, `query_binary`, `query_too_large`, `query_too_short`, `cache_write_failed`, `cache_read_failed`, `cache_corrupt`.

---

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

### Input schema

| Field | Type | Description |
| --- | --- | --- |
| `root` | string | Directory to search; defaults to the project directory |
| `query_path` | string | Query file path, relative to root/project or absolute |
| `snippet` | string | Inline code used as the query instead of `query_path` |
| `refresh` | boolean | Rebuild the index before searching |
| `trust_index` | boolean | Skip directory validation (fastest snapshot query) |
| `top` | integer 1–100 | Maximum matches returned (default 20) |
| `min_shape` | number 0–1 | Minimum shape coverage (default 0.65) |

Provide exactly one of `query_path` or `snippet`. The executor runs the compiled `gprobe` binary with structured arguments (`execFile`, no shell), parses the JSON response, checks the `gprobe.result.v1` schema tag and `matches` array, and returns the result. Set `GPROBE_BIN` or plugin option `binary` to override the binary path.

The single-file global install at `~/.config/opencode/plugins/gprobe.ts` was tested with OpenCode v2.6.6. The project-scoped, packaged-plugin-directory, and MCP options below are documented integration paths and were not exercised by the test suite.

### When the agent should use it

- Use `gprobe_search` when you have a function or code block and want to find exact, renamed, or near-duplicate implementations.
- Use normal `grep`/regex for short phrases, exact identifiers, logs, and error messages.

### Alternative integration paths

- **Project plugin:** copy `opencode-plugin/index.ts` to `<repo>/.opencode/plugins/gprobe.ts`.
- **Packaged local plugin:** place a `package.json` + `index.ts` in `~/.config/opencode/plugins/gprobe-package/` and list it under `plugins` in `opencode.jsonc`, optionally passing `{ "binary": "/path/to/gprobe" }`.
- **MCP server:** wrap the CLI in a stdio MCP server exposing `gprobe_search` if cross-client reuse is needed. The V2 plugin is preferred for OpenCode because it registers the typed tool directly.

---

## Tests

```sh
goose build gprobe.goose
python3 tests/run_tests.py
```

The suite has 14 tests and compares output with `tests/ref_impl.py`, an independent brute-force Python implementation of the query semantics.

Coverage includes:

- empty trees and no-match queries
- exact / renamed / literal-changed / whitespace-reformatted / partial clones
- score ranking, `--min-shape`, and `--top`
- Unicode directory and file names
- binary file skipping and binary query rejection
- symlink skipping (file, directory, broken link)
- permission-denied directories (executed as uid/gid `65534` via `setpriv`)
- short/missing query and usage errors
- stale cache, `--refresh`, and `--trust`
- duplicate occurrences and line numbers
- hidden files, empty files, newline in filename, corrupt cache recovery
- common-fingerprint fallback (140 identical files with all fingerprints above `df <= 128`)

The permission-denied test requires `setpriv` and a readable copy of the binary; it passes when run as root or as a user allowed to use `setpriv`.

---

## Benchmarks

Precomputed results are in `bench/results/` and summarized by `python3 bench/summarize.py`.

### Fixture

- 30,000 synthetic source files (~120 MB) across 601 directories (`.ts`, `.py`, `.go`, `.rs`, `.java`, `.c`)
- 8 exact copies and 17 renamed copies of a planted target function
- query: `bench/query.ts` (60 tokens, 10 winnowed fingerprints)
- index: 1,102,026 bytes; 30,000 files; 9 kept hash-table keys; 194 postings; the build reported 874,691 per-file fingerprint entries before the `df <= 128` filter (`stored_fingerprints` in `gprobe.index.v1`)
- index build: ~35.8 s in the benchmark environment (one-time)

### Results (warm cache, hyperfine)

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

The oracle baselines are given both planted identifier names ahead of time (`computeBackoffWindow` and `calculateRetryWindow`). `gprobe` is given only the query file and finds all 25 planted clones.

Timings are from a proot-like Linux aarch64 sandbox with high syscall overhead; absolute numbers are environment-specific. The raw JSON files under `bench/results/` keep the exact commands from that environment, including its local ripgrep path. Reproduce with:

```sh
# Build fixture and index
python3 bench/gen_fixture.py --out /tmp/bench-fixture-30k
./gprobe index /tmp/bench-fixture-30k --cache /tmp/gprobe-bench.idx

# Run hyperfine comparisons (requires hyperfine and ripgrep)
RG=/path/to/rg bench/run_bench.sh

# Print summary table
python3 bench/summarize.py
```

An extended design/evaluation report is in [`docs/REPORT.md`](docs/REPORT.md).

---

## Index format

Cache file magic: `GPIDX001`. All integers are little-endian.

```text
magic "GPIDX001"
u32 version, K=5, W=10, DF_CAP=128
u32 root_len + root bytes
u32 ndirs
  ndirs × { i64 mtime_ns, u32 rel_off, u32 rel_len }
u32 relbuf_len + relbuf bytes
u32 nfiles
  nfiles × { i32 dir_id, u32 name_off, u32 name_len, i32 tokens,
             u32 fp_off, u32 fp_len }
u32 nameblob_len + nameblob bytes
u32 table_cap (power of two)
  table_cap × { u64 key, i32 head }   head: -2 empty, -1 none, else posting index
u32 npostings
  npostings × { i32 file_id, i32 next }   next: -1 end
```

The loader bounds-checks every length and offset, validates posting links, and requires the file to end exactly after the postings. Corrupt or mismatched caches trigger a rebuild.

---

## Limitations

- **Heuristic lexer, not a parser** — `#` starts a line comment anywhere; regex literals and template interpolation are simplified. Cross-language matches mean token-shape similarity, not semantic equivalence.
- **Minimum query size** — queries need at least 14 tokens; partial matches need at least 14 contiguous normalized tokens. Short phrases like `cat my ass` are rejected with `query_too_short`.
- **Rare-fingerprint recall bound** — candidate retrieval relies on shared fingerprints with `df <= 128`. If a query has some rare fingerprints, a clone sharing only fingerprints above the cap could be missed. The zero-indexed-fingerprint case falls back to scanning all indexed files.
- **Snapshot cache semantics** — directory changes (add/remove/rename) are detected; in-place edits of existing files require `--refresh` or `gprobe index`.
- **No incremental update** — any manifest mismatch rebuilds the whole index.
- **Skipped entries** — hidden entries, symlinks, non-regular files, unreadable dirs, invalid-UTF-8 names, files >1 MiB, files >12,000 tokens, files <14 tokens, and binary-like files (NUL in first 8192 bytes).
- **Verification cost** — candidate files are re-tokenized per query; DP is quadratic in query/candidate token counts for non-exact candidates.
- **Platform** — POSIX-only adapter with a 4096-byte path buffer; compiled for Linux aarch64 in the reference environment.
- **Tie ordering** — matches with equal score and exactness are ordered by index file id, which follows directory traversal order.

---

## Prior art and scope

Clone detection and code-clone search are established research areas. In particular:

- **Siamese** (`UCL-CREST/Siamese`) is a research code-clone search engine using normalization, n-grams, and query reduction for Java over Elasticsearch.
- Classic clone detectors include CCFinder, NiCad, SourcererCC, and Deckard; contemporary duplicate-code tools include PMD CPD, `jscpd`, `dupehound`, and `weavatrix-clone`.
- Structural search tools include ast-grep, Comby, Semgrep, and Zoekt.

A non-exhaustive public search on 2026-12-22 (GitHub repository search, Sourcegraph global code search, npm, crates.io) did not find this exact package — the Goose implementation, `gprobe.result.v1` contract, and OpenCode V2 `gprobe_search` integration. The general capability has prior art, and the name `gprobe` is used by unrelated projects. The defensible contribution is the **combination and embedding**: a language-agnostic, self-contained Goose binary with a custom compact rare-fingerprint index and a typed OpenCode tool. This is not a claim of being first or unique in the world. Details are in [`docs/REPORT.md`](docs/REPORT.md#21b-public-uniqueness-check-2026-12-22).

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
├── sys.c                     # Minimal POSIX directory/stat adapter
├── gprobe.build              # Goose build manifest
├── opencode-plugin/
│   └── index.ts              # OpenCode V2 typed `gprobe_search` tool
├── tests/
│   ├── run_tests.py          # 14 correctness tests
│   └── ref_impl.py           # Independent brute-force reference
├── bench/
│   ├── gen_fixture.py        # Synthetic 30k-file corpus generator
│   ├── query.ts              # Exact query example
│   ├── query_renamed.ts      # Renamed query example
│   ├── oracle_names.txt      # Identifier oracle for literal baselines
│   ├── run_bench.sh          # Hyperfine benchmark script
│   ├── summarize.py          # Median/p95 table generator
│   └── results/              # Saved hyperfine JSON exports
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

The original source in this repository — `gprobe.goose`, `sys.c`, `opencode-plugin/index.ts`, tests, benchmark scripts, and documentation — is released under the **MIT License**; see [LICENSE](LICENSE).

- **Goose** (`aardappel/goose`, Apache License 2.0) is a separate project and programming language. It is required to build `gprobe` but is not included in this repository. If you redistribute a compiled `gprobe` binary, review Goose's license and notices for its runtime.
- **OpenCode** is a separate project; this repository contains a plugin for its V2 plugin API (`@opencode/plugin`) but does not include OpenCode itself.
- Other tools named in the documentation (`ripgrep`, GNU `grep`, `find`, Zoekt, ast-grep, Comby, Siamese, etc.) are mentioned only for comparison; no code from them is included.
- This project is independent and is not affiliated with or endorsed by Goose, OpenCode, or the cited tools. Their names are used only to identify them.

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the full notice.

`gprobe` runs locally and makes no network requests. Its index stores the root path, relative paths, directory mtimes, token counts, and 64-bit token-shape fingerprints; it does not store file contents or raw tokens.
