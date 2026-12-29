# Third-party notices

`gprobe` is an independent project. The MIT license in [`LICENSE`](LICENSE)
applies to the original source in this repository: `gprobe.goose`, `sys.c`,
`gprobe.build`, `opencode-plugin/index.ts`, `tests/`, `bench/`, and the
documentation.

The following third-party projects are required or referenced but are **not**
vendored in this repository:

## Goose

- Project: Goose programming language and compiler
- Source: https://github.com/aardappel/goose
- License: Apache License 2.0 (see the `LICENSE` file in the Goose source tree)
- Relationship: `gprobe.goose` is written in Goose and compiled with
  `goose build`. The Goose compiler and runtime are installed separately.
  Compiled output may include Goose runtime components; redistribute compiled
  binaries only in compliance with Goose's Apache-2.0 license and notices.

## OpenCode

- Relationship: `opencode-plugin/index.ts` is a plugin written against the
  OpenCode V2 plugin API (`@opencode/plugin`). OpenCode is installed and
  licensed separately and is not included in this repository.
- The plugin's import of `@opencode/plugin` does not redistribute OpenCode.

## zword (optional external engine)

- Project: zword (`https://github.com/sai2fast/zword`)
- License: Apache License 2.0 (see the zword repository's `LICENSE` file)
- Relationship: zword is an optional, external reverse-engineering CLI that
  `gprobe zword` may discover through `ZWORD_BIN` or `PATH`. It is **not**
  vendored, linked, or distributed with gprobe, and no zword source code is
  included in this repository. gprobe invokes it only through an argv-only
  read/analysis command allowlist with an isolated store and bounded process
  adapter; gprobe's source index/query/patch/graph features work without it.
  If you install or redistribute zword, follow zword's own Apache-2.0 license
  and notices.

## zword contract test double (test-only)

- File: `tests/zword_contract_double.py`
- Relationship: a deterministic, in-repository executable test double that
  implements the documented zword CLI contract (version/help probing, candidate
  read/analysis commands, uncertainty modes, and optional `source-*` commands)
  so contract and regression tests can run offline without a live zword binary
  or reverse-engineering engine. It is not zword, does not contain zword source
  code, is not installed, and is never used by the compiled `gprobe` binary at
  runtime. It exists only to validate argv, capability, parsing, paging, and
  failure-handling behavior against the declared contract.

## Tools and systems cited for comparison

`ripgrep`, GNU `grep`, `find`, Zoekt, ast-grep, Comby, Siamese, PMD CPD,
`jscpd`, `dupehound`, `weavatrix-clone`, CCFinder, NiCad, SourcererCC, and
Deckard are mentioned only for comparison and background. No source code from
them is included here. Their names and licenses belong to their respective
owners.

## Benchmarks

The benchmark fixture is generated locally by `bench/gen_fixture.py`. The saved
files under `bench/results/` are hyperfine JSON exports from the author's test
environment; they contain the command strings and timings from those runs.

## No affiliation or endorsement

This project is not affiliated with, sponsored by, or endorsed by Goose,
OpenCode, or any tool or project named in the documentation. Names are used
only to identify those projects.
