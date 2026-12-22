#!/usr/bin/env bash
# Warm-cache benchmark on a 30,000-file / ~120 MB synthetic source fixture.
#
# Prerequisites:
#   ./gprobe built in repo root (goose build gprobe.goose)
#   hyperfine, rg (ripgrep), grep, find
#   fixture at $BENCH_ROOT (default /tmp/bench-fixture-30k)
#   index at $BENCH_INDEX (default /tmp/gprobe-bench.idx)
#
# Override paths with environment variables:
#   BENCH_ROOT=/path bash bench/run_bench.sh
#   BENCH_INDEX=/path/idX bash bench/run_bench.sh
#   RG=/path/to/rg bash bench/run_bench.sh
set -euo pipefail
cd "$(dirname "$0")/.."

G="${GPROBE:-./gprobe}"
R="${BENCH_ROOT:-/tmp/bench-fixture-30k}"
C="${BENCH_INDEX:-/tmp/gprobe-bench.idx}"
Q="bench/query.ts"
RG="${RG:-rg}"
GREP="${GREP:-grep}"
FIND="${FIND:-find}"

if [ ! -d "$R" ]; then
  echo "fixture not found: $R" >&2
  echo "generate it with: python3 bench/gen_fixture.py --out $R" >&2
  exit 1
fi
if [ ! -f "$C" ]; then
  echo "building index at $C ..."
  "$G" index "$R" --cache "$C"
fi

mkdir -p bench/results

hyperfine --warmup 1 --runs 10 --export-json bench/results/res-gprobe-validated.json \
  "$G query $R --query $Q --cache $C > /dev/null"
hyperfine --warmup 2 --runs 10 --export-json bench/results/res-gprobe-trust.json \
  "$G query $R --query $Q --cache $C --trust > /dev/null"
hyperfine --warmup 2 --runs 10 --export-json bench/results/res-rg-files.json \
  "$RG --files $R > /dev/null"
hyperfine --warmup 2 --runs 10 --export-json bench/results/res-find.json \
  "$FIND $R -type f > /dev/null"
hyperfine --warmup 1 --runs 5 --export-json bench/results/res-rg-l-exact.json \
  "$RG -l -F computeBackoffWindow $R > /dev/null"
hyperfine --warmup 1 --runs 5 --export-json bench/results/res-rg-l-oracle.json \
  "$RG -l -F -f bench/oracle_names.txt $R > /dev/null"
hyperfine --warmup 1 --runs 5 --export-json bench/results/res-grep-r-l.json \
  "$GREP -r -l -F computeBackoffWindow $R > /dev/null"
hyperfine --warmup 1 --runs 5 --export-json bench/results/res-grep-r-oracle.json \
  "$GREP -r -l -F -f bench/oracle_names.txt $R > /dev/null"
echo "ALL_BENCH_DONE"
