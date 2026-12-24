#!/usr/bin/env bash
# Reproduce the v1.4 real-repository live-scan comparison (v1.3 vs v1.4).
#
# For each given repository path, this script:
#   1. builds a fresh index + advisory bloom sidecar with the candidate binary;
#   2. runs the pattern and semantic queries with the candidate and optional
#      baseline binary against that same cache (--trust --top N);
#   3. checks that the `matches` arrays are identical between binaries;
#   4. benchmarks both binaries with hyperfine and prints a Markdown summary.
#
# Usage:
#   bash bench/real_repo_bench.sh --baseline /path/to/v1.3-gprobe REPO [REPO...]
#
# Options:
#   -b, --baseline BIN   Baseline binary (e.g. built from tag v1.3.0); optional
#   -g, --gprobe BIN     Candidate binary (default: ./gprobe)
#   -o, --out DIR        Directory for hyperfine JSON + query JSON outputs
#                        (default: a new mktemp directory; kept for inspection)
#   -w, --workdir DIR    Directory for fresh caches (default: a new mktemp dir,
#                        removed on exit unless supplied explicitly)
#       --runs N         Hyperfine runs per command (default: 5)
#       --warmup N       Hyperfine warmup runs (default: 2)
#       --top N          gprobe --top value (default: 1)
#   -h, --help           Show this help
#
# Environment overrides:
#   PYTHON          Python interpreter (default: python3)
#   PATTERN_QUERY   Pattern query file (default: bench/real_repo_pattern.txt)
#   SEMANTIC_QUERY  Semantic query file (default: bench/real_repo_semantic.py)
#
# Prerequisites: ./gprobe (or --gprobe), hyperfine, python3. The baseline
# binary should be a v1.3 build (before the bloom sidecar); it ignores the
# sidecar and queries the same GPIDX003 cache.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-python3}"
BASE=""
G="${GPROBE:-./gprobe}"
OUT=""
WORK=""
WORK_CREATED=0
RUNS=5
WARMUP=2
TOP=1
PATTERN_QUERY="${PATTERN_QUERY:-bench/real_repo_pattern.txt}"
SEMANTIC_QUERY="${SEMANTIC_QUERY:-bench/real_repo_semantic.py}"

usage() {
  sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  echo "error: $*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -b|--baseline)
      [ "$#" -ge 2 ] || die "$1 requires a path"
      BASE="$2"
      shift 2
      ;;
    -g|--gprobe)
      [ "$#" -ge 2 ] || die "$1 requires a path"
      G="$2"
      shift 2
      ;;
    -o|--out)
      [ "$#" -ge 2 ] || die "$1 requires a directory"
      OUT="$2"
      shift 2
      ;;
    -w|--workdir)
      [ "$#" -ge 2 ] || die "$1 requires a directory"
      WORK="$2"
      shift 2
      ;;
    --runs)
      [ "$#" -ge 2 ] || die "$1 requires a number"
      RUNS="$2"
      shift 2
      ;;
    --warmup)
      [ "$#" -ge 2 ] || die "$1 requires a number"
      WARMUP="$2"
      shift 2
      ;;
    --top)
      [ "$#" -ge 2 ] || die "$1 requires a number"
      TOP="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      die "unknown option: $1 (try --help)"
      ;;
    *)
      break
      ;;
  esac
done

[ "$#" -gt 0 ] || { usage >&2; exit 2; }
for n in "$RUNS" "$WARMUP" "$TOP"; do
  case "$n" in
    ''|*[!0-9]*) die "runs/warmup/top must be non-negative integers" ;;
  esac
done
[ "$RUNS" -ge 1 ] || die "--runs must be >= 1"

command -v hyperfine >/dev/null 2>&1 || die "hyperfine not found in PATH"
command -v "$PY" >/dev/null 2>&1 || die "python interpreter not found: $PY"

resolve_bin() {
  local p="$1"
  if [ -x "$p" ]; then
    (cd "$(dirname "$p")" && printf '%s/%s\n' "$(pwd)" "$(basename "$p")")
  else
    p=$(command -v "$p" 2>/dev/null || true)
    [ -n "$p" ] || die "executable not found: $1"
    (cd "$(dirname "$p")" && printf '%s/%s\n' "$(pwd)" "$(basename "$p")")
  fi
}

resolve_file() {
  local p="$1"
  [ -f "$p" ] || die "file not found: $p"
  (cd "$(dirname "$p")" && printf '%s/%s\n' "$(pwd)" "$(basename "$p")")
}

G=$(resolve_bin "$G")
[ -n "$BASE" ] && BASE=$(resolve_bin "$BASE")
PATTERN_QUERY=$(resolve_file "$PATTERN_QUERY")
SEMANTIC_QUERY=$(resolve_file "$SEMANTIC_QUERY")

if [ -z "$OUT" ]; then
  OUT=$(mktemp -d "${TMPDIR:-/tmp}/gprobe-real-out.XXXXXX")
fi
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
if [ -z "$WORK" ]; then
  WORK=$(mktemp -d "${TMPDIR:-/tmp}/gprobe-real-work.XXXXXX")
  WORK_CREATED=1
fi
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)

cleanup() {
  if [ "$WORK_CREATED" = "1" ]; then
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

# Single-quote a value for a POSIX shell command line (hyperfine uses sh -c).
sq() {
  printf "'%s'" "${1//\'/\'\\\'\'}"
}

REPOS=()
for r in "$@"; do
  [ -d "$r" ] || die "repository directory not found: $r"
  REPOS+=("$(cd "$r" && pwd)")
done

MANIFEST="$OUT/manifest.tsv"
: > "$MANIFEST"
SUMMARY="$OUT/summary.md"

echo "candidate: $G"
if [ -n "$BASE" ]; then
  echo "baseline:  $BASE"
else
  echo "baseline:  (none; candidate-only timings)"
fi
echo "output:    $OUT"

idx=0
for repo in "${REPOS[@]}"; do
  idx=$((idx + 1))
  name=$(basename "$repo")
  safe=$(printf '%s' "$name" | tr -c 'A-Za-z0-9_.-' '_')
  cache="$WORK/$idx-$safe.gpb"
  mkdir -p "$WORK/$idx"

  echo
  echo "== $name ($repo) =="
  t0=$(date +%s%N)
  "$G" index "$repo" --cache "$cache" > "$OUT/$safe-index.json"
  t1=$(date +%s%N)
  index_ms=$(( (t1 - t0) / 1000000 ))
  echo "fresh index: $cache (${index_ms} ms)"
  if [ -f "$cache.bloom" ]; then
    index_bytes=$(wc -c < "$cache")
    bloom_bytes=$(wc -c < "$cache.bloom")
    echo "index/sidecar: ${index_bytes} / ${bloom_bytes} bytes"
  else
    echo "warning: no bloom sidecar produced at $cache.bloom" >&2
  fi

  for mode in pattern semantic; do
    if [ "$mode" = "pattern" ]; then
      query="$PATTERN_QUERY"
    else
      query="$SEMANTIC_QUERY"
    fi

    cand_q="$OUT/$safe-$mode-candidate.json"
    "$G" query "$repo" --query "$query" --cache "$cache" --mode "$mode" \
      --top "$TOP" --trust > "$cand_q"

    if [ -n "$BASE" ]; then
      base_q="$OUT/$safe-$mode-baseline.json"
      "$BASE" query "$repo" --query "$query" --cache "$cache" --mode "$mode" \
        --top "$TOP" --trust > "$base_q"
      parity=$("$PY" - "$base_q" "$cand_q" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    old = json.load(f)
with open(sys.argv[2]) as f:
    new = json.load(f)
print("equal" if old.get("matches") == new.get("matches") else "DIFFER")
PY
)
      if [ "$parity" != "equal" ]; then
        echo "warning: $mode matches differ between baseline and candidate ($name)" >&2
      fi
    else
      base_q="-"
      parity="n/a"
    fi

    cand_hf="$OUT/$safe-$mode-candidate-hyperfine.json"
    cand_cmd="$(sq "$G") query $(sq "$repo") --query $(sq "$query") --cache $(sq "$cache") --mode $mode --top $TOP --trust > /dev/null"
    hyperfine --warmup "$WARMUP" --runs "$RUNS" --export-json "$cand_hf" \
      "$cand_cmd" > /dev/null

    if [ -n "$BASE" ]; then
      base_hf="$OUT/$safe-$mode-baseline-hyperfine.json"
      base_cmd="$(sq "$BASE") query $(sq "$repo") --query $(sq "$query") --cache $(sq "$cache") --mode $mode --top $TOP --trust > /dev/null"
      hyperfine --warmup "$WARMUP" --runs "$RUNS" --export-json "$base_hf" \
        "$base_cmd" > /dev/null
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$name" "$mode" "$safe" "$cand_q" "$base_q" "$cand_hf" "$base_hf" "$parity" \
        >> "$MANIFEST"
    else
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$name" "$mode" "$safe" "$cand_q" "-" "$cand_hf" "-" "$parity" \
        >> "$MANIFEST"
    fi
  done
done

"$PY" - "$MANIFEST" "$RUNS" "$WARMUP" "$OUT" <<'PY' | tee "$SUMMARY"
import json
import statistics
import sys

manifest, runs, warmup, out = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
rows = []
with open(manifest) as f:
    for line in f:
        if line.strip():
            rows.append(line.rstrip("\n").split("\t"))

def load(path):
    with open(path) as f:
        return json.load(f)

with_base = any(r[5] != "-" and r[6] != "-" for r in rows)
print()
if with_base:
    print("| Repo | Mode | Files | Runs (warmup) | Baseline median | Candidate median | Speedup | Baseline → Candidate `scanned` | Matches |")
    print("| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |")
else:
    print("| Repo | Mode | Files | Runs (warmup) | Candidate median | Candidate `scanned` | Matches |")
    print("| --- | --- | ---: | --- | ---: | ---: | --- |")

for name, mode, safe, cand_q, base_q, cand_hf, base_hf, parity in rows:
    cand = load(cand_q)
    cfiles = cand.get("stats", {}).get("files", "?")
    cscan = cand.get("stats", {}).get("scanned", "?")
    ctimes = load(cand_hf)["results"][0]["times"]
    cmed = statistics.median(ctimes) * 1000.0
    cmatches = cand.get("stats", {}).get("total_matches", "?")
    if base_q != "-":
        base = load(base_q)
        bscan = base.get("stats", {}).get("scanned", "?")
        btimes = load(base_hf)["results"][0]["times"]
        bmed = statistics.median(btimes) * 1000.0
        speedup = (bmed / cmed) if cmed > 0 else 0.0
        print(
            f"| {name} | {mode} | {cfiles} | {runs} ({warmup}) | "
            f"{bmed:.1f} ms | {cmed:.1f} ms | {speedup:.2f}× | "
            f"{bscan} → {cscan} | {parity} |"
        )
    else:
        print(
            f"| {name} | {mode} | {cfiles} | {runs} ({warmup}) | "
            f"{cmed:.1f} ms | {cscan} | {cmatches} |"
        )

print()
print(f"Raw hyperfine and query JSON outputs: {out}")
PY
