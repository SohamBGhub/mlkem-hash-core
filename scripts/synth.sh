#!/usr/bin/env bash
# Synthesize mlkem_hash to the SkyWater SKY130 high-density standard cells
# with Yosys + ABC, at the typical and slow corners.
#
# Reports (in build/): cell area, cell/flip-flop counts, and ABC's estimate of
# the longest register-to-register combinational path. That delay excludes
# clock-to-Q, setup time and wire parasitics, so treat it as a pre-layout
# estimate; full STA needs place-and-route (e.g. OpenROAD / LibreLane).
#
# Usage: PDK_ROOT=/path/to/pdk bash scripts/synth.sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build

if [ -z "${PDK_ROOT:-}" ]; then
    PDK_ROOT=$(ls -d ~/.ciel/ciel/sky130/versions/* 2>/dev/null | head -1)
fi
LIBDIR="$PDK_ROOT/sky130A/libs.ref/sky130_fd_sc_hd/lib"
[ -d "$LIBDIR" ] || { echo "SKY130 liberty files not found under PDK_ROOT=$PDK_ROOT"; exit 1; }

TARGET_PS=${TARGET_PS:-10000}   # ABC delay target: 10 ns = 100 MHz

for corner in tt_025C_1v80 ss_100C_1v60; do
    LIB="$LIBDIR/sky130_fd_sc_hd__${corner}.lib"
    LOG="build/synth_${corner}.log"
    yosys -q -l "$LOG" -p "
        read_verilog -sv rtl/keccak_round.v rtl/mlkem_hash.v
        synth -top mlkem_hash -flatten
        dfflibmap -liberty $LIB
        abc -D $TARGET_PS -liberty $LIB -script +strash;&get,-n;&fraig,-x;&put;scorr;dc2;dretime;strash;&get,-n;&dch,-f;&nf,{D};&put;buffer;upsize,{D};dnsize,{D};stime,-p
        opt_clean
        tee -o build/stat_${corner}.txt stat -liberty $LIB
        write_verilog -noattr build/mlkem_hash_${corner}.v
    " > /dev/null
    area=$(grep -oE 'Chip area for (top )?module .*: [0-9.]+' "build/stat_${corner}.txt" | grep -oE '[0-9.]+$' | tail -1)
    # "N <area> cells" (newer Yosys) or "Number of cells: N" (older); minus the $scopeinfo marker
    cells=$(awk '/ cells$/ {print $1; exit} /Number of cells:/ {print $NF; exit}' "build/stat_${corner}.txt")
    cells=$((cells - $(grep -c '\$scopeinfo' "build/stat_${corner}.txt" || true)))
    ffs=$(grep -E 'sky130_fd_sc_hd__(df|ed|sdf)' "build/stat_${corner}.txt" | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+$/){s+=$i; break}} END{print s+0}')
    delay=$(grep -oE 'Delay *= *[0-9.]+ ps' "$LOG" | tail -1 | grep -oE '[0-9.]+')
    echo "$corner: cells=$cells flip_flops=$ffs area_um2=$area comb_path_ps=$delay"
done | tee build/synth_summary.txt
