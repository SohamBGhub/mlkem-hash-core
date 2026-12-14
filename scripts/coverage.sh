#!/usr/bin/env bash
# Code coverage: run both cocotb suites on Verilator with line and toggle
# coverage, merge the results, and write a summary plus annotated sources.
#
# Outputs (build/coverage/):
#   summary.txt     line and toggle percentages for the RTL
#   annotated/      RTL sources with per-line hit counts ('%' marks misses)
#   coverage.info   lcov format, for genhtml or CI coverage services
set -eu
cd "$(dirname "$0")/.."
ROOT=$PWD
OUT=$ROOT/build/coverage
rm -rf "$OUT"; mkdir -p "$OUT"

for top in keccak_f1600 mlkem_hash; do
    (cd tb && rm -f coverage.dat results.xml \
        && make SIM=verilator CODE_COVERAGE=1 TOP=$top > "$OUT/run_$top.log" 2>&1) || true
    grep -E 'TESTS=' "$OUT/run_$top.log" | sed 's/^ *//'
    if ! grep -q 'TESTS=.*FAIL=0' "$OUT/run_$top.log" || [ ! -f tb/coverage.dat ]; then
        echo "FAILED: $top under Verilator (see $OUT/run_$top.log)"; exit 1
    fi
    mv tb/coverage.dat "$OUT/$top.dat"
done

verilator_coverage --write "$OUT/merged.dat" "$OUT/keccak_f1600.dat" "$OUT/mlkem_hash.dat"
verilator_coverage --write-info "$OUT/coverage.info" "$OUT/merged.dat"

# --annotate-min 1: a point counts as covered if it was hit at least once.
# --annotate-all writes every source (with hit counts), even fully covered ones
verilator_coverage --annotate "$OUT/annotated" --annotate-all --annotate-min 1 --annotate-points \
    "$OUT/merged.dat" > "$OUT/verilator_coverage.txt" 2>&1
grep -E '^ +(line|toggle) +:' "$OUT/verilator_coverage.txt" | sed 's/^ *//' | tee "$OUT/summary.txt"
ls "$OUT"/annotated/*.v > /dev/null   # fail loudly if annotation produced nothing

# Every coverage point that was never hit, one per line (empty file = none)
grep -hE '^ *-?%?0+ +point:' "$OUT"/annotated/*.v | sed -E 's/^ *-?%?0+ +point: //' \
    > "$OUT/uncovered_points.txt" || true
n_uncovered=$(wc -l < "$OUT/uncovered_points.txt")
echo "uncovered points: $n_uncovered (see build/coverage/uncovered_points.txt)"
echo "annotated sources: build/coverage/annotated/"
# Every remaining gap must be closed by a test or waived in the RTL with a
# written reason (/* verilator coverage_off */), so any uncovered point fails.
[ "$n_uncovered" -eq 0 ] || { echo "FAILED: code coverage below 100%"; exit 1; }
