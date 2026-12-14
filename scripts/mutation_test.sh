#!/usr/bin/env bash
# Mutation testing: inject known bugs into a copy of the RTL and check that the
# test suite catches every one. A testbench that still passes on broken RTL is
# not checking anything.
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
MUT=$(mktemp -d)
trap 'rm -rf "$MUT" "$ROOT/tb/sim_build/mutant"' EXIT

missed=0
mutate () {   # $1 = sed expression, $2 = file, $3 = description
    rm -f "$MUT"/*.v; cp rtl/*.v "$MUT/"
    sed -i "$1" "$MUT/$2"
    if cmp -s "rtl/$2" "$MUT/$2"; then echo "SKIP (sed did not match): $3"; return; fi
    (cd tb && make TOP=mlkem_hash RTL_DIR="$MUT" SIM_BUILD=sim_build/mutant > "$MUT/log" 2>&1)
    res=$(grep -o 'TESTS=[0-9]* PASS=[0-9]* FAIL=[0-9]*' "$MUT/log" | tail -1)
    if echo "$res" | grep -q 'FAIL=0'; then echo "MISSED : $3 ($res)"; missed=1
    else echo "caught : $3 ($res)"; fi
}

mutate "s/8'h06; end/8'h01; end/"            mlkem_hash.v   "SHA3 suffix 0x06 -> 0x01 (pre-standard Keccak padding)"
mutate "s/\^ 8'h80;/^ 8'h00;/"               mlkem_hash.v   "final pad10*1 bit dropped"
mutate "s/5'd21; suffix/5'd17; suffix/"      mlkem_hash.v   "SHAKE128 rate 168 -> 136 bytes"
mutate "s/5'd9;  suffix/5'd17; suffix/"      mlkem_hash.v   "SHA3-512 rate 72 -> 136 bytes"
mutate "s/(n >= 4'd8)/(n >= 4'd7)/"          mlkem_hash.v   "byte mask off by one"
mutate "s/64'h8000000080008008;/64'h0;/"     keccak_round.v "last round constant corrupted"
mutate "s/6'd14, 6'd56/6'd56, 6'd14/"        keccak_round.v "two rho offsets swapped"
mutate "s/(in_nbytes > 4'd8) ? 4'd8 : in_nbytes/in_nbytes/" mlkem_hash.v "in_nbytes clamp removed"
mutate "s/out_words + 14'd1/out_words + 14'd2/" mlkem_hash.v "output word counter steps by 2"
mutate "s/out_bytes + 17'd8 >= len_ext/out_bytes + 17'd16 >= len_ext/" mlkem_hash.v "out_last one word early"

exit $missed
