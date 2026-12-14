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
`in_nbytes` (0–8; values 9–15 are treated as 8); an empty message is a single
word with `in_last=1, in_nbytes=0`.

**Latency per block:** rate/8 cycles to absorb + 24 cycles to permute. For
example, SHAKE128 squeezes 168 bytes every 45 cycles, which is about 3.0 Gbit/s at 100 MHz.

## Verification

Four independent layers, each one checking what the others cannot.

| Layer | Result |
|---|---|
| Simulation vs. `hashlib` (cocotb, 15 tests) | all pass, on both Icarus Verilog and Verilator |
| Functional coverage | **44 / 44 bins (100%)** |
| Code coverage (Verilator) | **100% line (92/92), 100% toggle (614/614)** |
| Formal (SymbiYosys) | 9 property groups **proved for all reachable states** (k-induction); BMC clean to 60 cycles; **7 / 7** covers reached |
| Mutation testing | **10 / 10** injected bugs caught |
| Lint | clean under `verilator --lint-only -Wall` |

### 1. Simulation against an independent reference

All expected values come from **Python `hashlib`**, an independent FIPS 202
implementation. None of them are taken from the RTL's own output.

| Test | What it checks |
|---|---|
| `test_keccak_f1600` (3 tests) | Published known answer for Keccak-f(0); 40 random states and 10 chained permutations against an independent Python model; latency is exactly 24 cycles |
| `test_known_answers` | `""` and `"abc"` in all four modes |
| `test_rate_boundaries` | Message lengths 0, 1, 7, 8, 9, r−9 … 2r+7 per mode (where padding bugs live) |
| `test_long_shake_output` | SHAKE outputs up to 1000 bytes (several squeeze permutations) |
| `test_max_output_length` | `out_len = 65535`, the port maximum (8192 words, 391 output blocks) |
| `test_random_with_backpressure` | 60 random messages/modes/lengths with 30% random stalls on both handshakes |
| `test_mlkem768_calls` | The real ML-KEM-768 calls: H(ek) on 1184 B, G on 33 B, XOF → 840 B, PRF → 128 B, J on 1120 B |
| `test_zero_output_length` | SHAKE with `out_len = 0` terminates cleanly |
| `test_start_while_busy` | A second `start` mid-hash (different mode and length) is ignored |
| `test_illegal_nbytes_is_full_word` | `in_nbytes` = 9..15 behaves exactly like 8 |
| `test_reset_mid_hash` | Reset during absorb and during a permutation, then a correct hash |
| `test_coverage_closure` | Directed stimulus for every functional-coverage bin, with stalls |
| `test_functional_coverage_report` | Writes the coverage report; fails on any empty bin |

### 2. Functional coverage (`tb/func_coverage.py`)

Measures which *scenarios* were exercised, not just which lines ran. 44 bins:

* **mode × message-length class** (24 bins): empty, partial word, within one
  block, *suffix and 0x80 sharing a byte* (len ≡ rate−1), *last word exactly
  filling the block* (len ≡ 0 mod rate), multi-block
* **SHAKE mode × output-length class** (6): zero, within one rate, multi-squeeze
* **mode × backpressure on both handshakes** (4), each mode on its own (4)
* **events** (6): input stall, output stall, partial last output word,
  start while busy, reset during absorb, reset during permutation

A hash is only sampled after its digest has matched `hashlib`. Random tests
hit most bins and `test_coverage_closure` closes the rest deterministically.
The last test fails if any bin is empty, so coverage cannot silently drop.

### 3. Code coverage (`scripts/coverage.sh`)

Line and toggle coverage from Verilator, merged across both test suites.
The script fails on any uncovered point. Everything is either hit by a test or
**waived in the RTL with a written reason** (`/* verilator coverage_off */`):

* round-constant bits that FIPS 202 fixes at 0 (57 of the 64 bits never toggle)
* fixed bits of the per-mode rate, suffix and last-rate-byte constants
* constant zero padding bits of two width-extension wires
* `default:` branches that formal proves unreachable (F1 and F7 below)

Coverage closure found real gaps. The output-length logic above 1 KB was never
exercised (fixed by `test_max_output_length`). It also found 4 register bits
that could never change: a byte counter whose low 3 bits were always 0, and the
top bit of a length register. The RTL now counts words and uses the exact
width. Synthesis had already been removing those bits as constants, so the
area is unchanged, but the RTL now describes the real hardware.

### 4. Formal verification (`formal/`)

SymbiYosys checks properties over **every possible input sequence**, not just
the ones a test happens to drive. The Keccak round is replaced by an
unconstrained abstraction (`formal/keccak_round_abstract.v`), so the solver
focuses on the control logic. This is sound: any property that holds for an
arbitrary round output also holds for the real one.

| Property | Meaning |
|---|---|
| F1 | State register only holds defined states |
| F2 | Never `in_ready` and `out_valid` together; idle core drives nothing |
| F3 | `out_data`/`out_last` held stable while `out_valid && !out_ready` |
| F4 | `done` is a 1-cycle pulse, followed by idle |
| F5 | `start` while busy cannot change the latched mode or length |
| F6 | SHA3-256/512 always produce exactly 32/64 bytes |
| F7 | Lane, padding-byte and round indices never go out of range |
| F8 | Every permutation is exactly 24 rounds (enters at 0, +1 per cycle, exits after 23) |
| F9 | Exactly ⌈out_len / 8⌉ output words per hash |

Seven cover statements prove the properties are not vacuous: each mode
completes, multi-block squeeze, zero-length output, backpressure, the shared
padding byte and the full-final-block path.

### 5. Mutation testing (`scripts/mutation_test.sh`)

Injects 10 realistic bugs into a copy of the RTL and checks that the suite
fails on each one: wrong domain suffix, dropped pad bit, wrong SHAKE128 and
SHA3-512 rates, off-by-one byte mask, corrupted round constant, swapped rho
offsets, removed `in_nbytes` clamp, output counter stepping by 2, and
`out_last` one word early. All 10 are caught.

## Synthesis (Yosys + ABC → SkyWater SKY130 `sky130_fd_sc_hd`)

| Corner | Cells | Flip-flops | Cell area | Longest reg→reg logic path* |
|---|---:|---:|---:|---:|
| tt, 25 °C, 1.80 V  | 20,571 | 1,656 | 0.158 mm² | 3.26 ns |
| ss, 100 °C, 1.60 V | 20,575 | 1,656 | 0.158 mm² | 6.44 ns |

\*ABC's pre-layout estimate. It excludes clock-to-Q, setup and wire
parasitics, so treat it as a guide: a 100 MHz (10 ns) target leaves margin even
at the slow corner. Sign-off timing needs place-and-route (OpenROAD/LibreLane).

## Running it

Requires [OSS CAD Suite](https://github.com/YosysHQ/oss-cad-suite-build)
(Yosys, SymbiYosys, Icarus Verilog, Verilator, cocotb).

```bash
bash scripts/run_tests.sh             # all cocotb tests (Icarus) + functional coverage
bash scripts/run_tests.sh verilator   # same tests on Verilator
bash scripts/coverage.sh              # line + toggle code coverage (Verilator)
(cd formal && sby -f mlkem_hash.sby)  # formal: bmc, prove, cover
bash scripts/mutation_test.sh         # check the tests catch injected bugs
bash scripts/synth.sh                 # SKY130 synthesis (needs the PDK, e.g. via ciel)
```

Reports land in `tb/functional_coverage.txt` and `build/coverage/`. Lint,
both simulators, functional and code coverage, all three formal tasks and
mutation testing run in GitHub Actions on every push; the coverage reports
are uploaded as build artifacts.

## History

This began as a Digital System Design course project. In the original version
the Keccak permutation computed theta over rows instead of columns, so every
digest was wrong, and the testbench still passed because its expected values
had been copied from the design's own output. This version is a full rewrite
that fixes the core, adds correct SHA-3/SHAKE padding and the SHAKE256 mode
that ML-KEM needs, and verifies everything against an independent reference.
