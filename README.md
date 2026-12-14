# ML-KEM Hash Core: Keccak / SHA-3 / SHAKE in Verilog

A single hardware core that computes every hash function used by
**ML-KEM** (FIPS 203, the NIST post-quantum key-encapsulation standard derived
from Kyber). One shared Keccak-f[1600] datapath serves all four modes:

| `mode` | Function | ML-KEM use            | Rate (bytes) | Suffix | Output        |
|:------:|----------|-----------------------|-------------:|:------:|---------------|
| 0      | SHA3-256 | **H**: hash of ek, m  | 136          | `0x06` | 32 bytes      |
| 1      | SHA3-512 | **G**: (d‖k) → (ρ, σ) | 72           | `0x06` | 64 bytes      |
| 2      | SHAKE128 | **XOF**: sample matrix A | 168       | `0x1F` | `out_len` bytes |
| 3      | SHAKE256 | **J**, **PRF**: noise, implicit reject | 136 | `0x1F` | `out_len` bytes |

## Architecture

```
            in_data[63:0] (valid/ready)                out_data[63:0] (valid/ready)
                   │                                          ▲
                   ▼                                          │
   ┌──────────── XOR into rate lane ──────────┐     lane select mux
   │                                          │               │
   │        1600-bit state register  ◄────────┴── keccak_round (θ ρ π χ ι)
   │               │      ▲                         one round per cycle
   └───────────────┴──────┘                         24 cycles / permutation
        FSM: IDLE → ABSORB ⇄ PERM → PAD → PERM → SQUEEZE ⇄ PERM → DONE
```

* `rtl/keccak_round.v`: one combinational Keccak-f[1600] round.
* `rtl/keccak_f1600.v`: standalone 24-cycle permutation (unit-tested on its own).
* `rtl/mlkem_hash.v`: the sponge: absorb, pad10\*1 with domain suffix,
  squeeze (with extra permutations for long SHAKE outputs), valid/ready on
  both sides, and an asynchronous active-low reset.

Message words are 64-bit little-endian (byte 0 in bits [7:0]), the same byte
order FIPS 202 uses, so no byte swapping is needed. The last word carries
`in_nbytes` (0–8); an empty message is a single word with `in_last=1,
in_nbytes=0`.

**Latency per block:** rate/8 cycles to absorb + 24 cycles to permute. For
example, SHAKE128 squeezes 168 bytes every 45 cycles, which is about 3.0 Gbit/s at 100 MHz.

## Verification

All expected values come from **Python `hashlib`**, an independent FIPS 202
implementation. None of them are taken from the RTL's own output.

| Suite | What it checks |
|---|---|
| `test_keccak_f1600` | Published known answer for Keccak-f(0); 40 random states and 10 chained permutations against an independent Python model; latency is exactly 24 cycles |
| `test_known_answers` | `""` and `"abc"` in all four modes |
| `test_rate_boundaries` | Message lengths 0, 1, 7, 8, 9, r−9 … 2r+7 per mode (where padding bugs live) |
| `test_long_shake_output` | SHAKE outputs up to 1000 bytes (several squeeze permutations) |
| `test_random_with_backpressure` | 60 random messages/modes/lengths with 30% random stalls on both handshakes |
| `test_mlkem768_calls` | The real ML-KEM-768 calls: H(ek) on 1184 B, G on 33 B, XOF → 840 B, PRF → 128 B, J on 1120 B |
| `test_zero_output_length` | SHAKE with `out_len = 0` terminates cleanly |
| `test_reset_mid_hash` | Reset during absorb and during a permutation, then a correct hash |

**Mutation testing** (`scripts/mutation_test.sh`) injects 7 realistic bugs
(wrong suffix, dropped pad bit, wrong rates, off-by-one byte mask, bad round
constant, swapped rho offsets). The suite catches all 7.

RTL is lint-clean under `verilator --lint-only -Wall`.

## Synthesis (Yosys + ABC → SkyWater SKY130 `sky130_fd_sc_hd`)

| Corner | Cells | Flip-flops | Cell area | Longest reg→reg logic path* |
|---|---:|---:|---:|---:|
| tt, 25 °C, 1.80 V  | 20,774 | 1,656 | 0.158 mm² | 3.38 ns |
| ss, 100 °C, 1.60 V | 20,777 | 1,656 | 0.158 mm² | 6.81 ns |

\*ABC's pre-layout estimate. It excludes clock-to-Q, setup and wire
parasitics, so treat it as a guide: a 100 MHz (10 ns) target leaves margin even
at the slow corner. Sign-off timing needs place-and-route (OpenROAD/LibreLane).

## Running it

Requires [OSS CAD Suite](https://github.com/YosysHQ/oss-cad-suite-build)
(Yosys, Icarus Verilog, Verilator, cocotb).

```bash
bash scripts/run_tests.sh          # all cocotb suites (Icarus)
bash scripts/mutation_test.sh      # prove the tests catch injected bugs
bash scripts/synth.sh              # SKY130 synthesis (needs the PDK, e.g. via ciel)
```

## History

This began as a Digital System Design course project. In the original version
the Keccak permutation computed theta over rows instead of columns, so every
digest was wrong, and the testbench still passed because its expected values
had been copied from the design's own output. This version is a full rewrite
that fixes the core, adds correct SHA-3/SHAKE padding and the SHAKE256 mode
that ML-KEM needs, and verifies everything against an independent reference.
