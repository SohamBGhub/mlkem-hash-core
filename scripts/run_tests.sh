#!/usr/bin/env bash
# Run every cocotb test suite and fail if any test fails.
# Usage: bash scripts/run_tests.sh [icarus|verilator]
set -u
cd "$(dirname "$0")/../tb"
SIM=${1:-icarus}

python3 keccak_ref.py || exit 1

status=0
for top in keccak_f1600 mlkem_hash; do
    rm -f results.xml
    make SIM="$SIM" TOP="$top" > "run_$top.log" 2>&1
    grep -E '\*\* (test_|TESTS=)' "run_$top.log" | sed 's/^ *//'
    # Judge by results.xml, not make's exit code: some Icarus builds crash
    # on exit after all tests have finished and been recorded.
    if [ ! -f results.xml ] || grep -q '<failure' results.xml \
       || ! grep -q "TESTS=.*FAIL=0" "run_$top.log"; then
        echo "FAILED: $top (see tb/run_$top.log)"
        status=1
    fi
done
exit $status
