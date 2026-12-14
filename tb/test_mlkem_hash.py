"""cocotb tests for mlkem_hash, checked against Python's hashlib.

Every expected value comes from hashlib (an independent implementation of
FIPS 202); nothing is copied from the RTL's own output.

Functional coverage (func_coverage.py) is sampled after every passing check. The
last test, test_functional_coverage_report, writes the report and fails if any
bin was never hit, so it is only meaningful when the whole suite runs.
"""

import hashlib
import pathlib
import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, ReadOnly, RisingEdge

from func_coverage import COV

SHA3_256, SHA3_512, SHAKE128, SHAKE256 = 0, 1, 2, 3
NAMES = {SHA3_256: "SHA3-256", SHA3_512: "SHA3-512", SHAKE128: "SHAKE128", SHAKE256: "SHAKE256"}
RATE = {SHA3_256: 136, SHA3_512: 72, SHAKE128: 168, SHAKE256: 136}


def reference(mode, msg, out_len):
    if mode == SHA3_256:
        return hashlib.sha3_256(msg).digest()
    if mode == SHA3_512:
        return hashlib.sha3_512(msg).digest()
    if mode == SHAKE128:
        return hashlib.shake_128(msg).digest(out_len)
    return hashlib.shake_256(msg).digest(out_len)


def effective_out_len(mode, out_len):
    return {SHA3_256: 32, SHA3_512: 64}.get(mode, out_len)


async def setup(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    for sig in (dut.start, dut.mode, dut.out_len, dut.in_valid, dut.in_data,
                dut.in_nbytes, dut.in_last, dut.out_ready):
        sig.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 3)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


async def run_hash(dut, mode, msg, out_len=32, rng=None, stall=0.0, glitch_start=False,
                   last_nbytes=None):
    """Drive one message through the core and collect the digest.

    `stall` is the probability of idling in_valid / out_ready on a given
    cycle, to exercise the valid/ready handshakes under backpressure.
    `glitch_start` pulses start again (with a different mode and length)
    while the core is busy; the core must ignore it.
    `last_nbytes` overrides in_nbytes on the final word (to drive illegal values).

    Returns (digest, in_stalled, out_stalled): whether backpressure really
    happened on each side, for functional coverage.
    """
    rng = rng or random.Random(0)
    out_len = effective_out_len(mode, out_len)
    in_stalled = out_stalled = False

    dut.mode.value = mode
    dut.out_len.value = out_len
    dut.start.value = 1
    await RisingEdge(dut.clk)
    dut.start.value = 0

    # Split into 8-byte little-endian words; empty message = one word, 0 bytes.
    words = [msg[i:i + 8] for i in range(0, len(msg), 8)] or [b""]
    i = 0
    first_cycle = True
    while i < len(words):
        if glitch_start and first_cycle:
            dut.start.value = 1                      # core is busy: must be ignored
            dut.mode.value = (mode + 1) % 4
            dut.out_len.value = (out_len + 13) & 0xFFFF
        else:
            dut.start.value = 0
        first_cycle = False
        if rng.random() < stall:
            dut.in_valid.value = 0
            in_stalled = True
        else:
            w = words[i]
            dut.in_valid.value = 1
            dut.in_data.value = int.from_bytes(w.ljust(8, b"\xA5"), "little")  # junk in unused bytes
            is_last_word = i == len(words) - 1
            use_override = is_last_word and last_nbytes is not None
            dut.in_nbytes.value = last_nbytes if use_override else len(w)
            dut.in_last.value = int(is_last_word)
        await ReadOnly()
        fire = int(dut.in_valid.value) and int(dut.in_ready.value)
        await RisingEdge(dut.clk)
        if fire:
            i += 1
    dut.start.value = 0
    dut.in_valid.value = 0
    dut.in_last.value = 0

    out = bytearray()
    for _ in range(100000):
        ready = int(rng.random() >= stall)
        dut.out_ready.value = ready
        await ReadOnly()
        if int(dut.done.value):          # out_len == 0: no words, straight to done
            await RisingEdge(dut.clk)
            break
        last = False
        if int(dut.out_valid.value):
            if ready:
                out += int(dut.out_data.value).to_bytes(8, "little")
                last = bool(int(dut.out_last.value))
            else:
                out_stalled = True
        await RisingEdge(dut.clk)
        if last:
            dut.out_ready.value = 0
            await ReadOnly()
            assert int(dut.done.value), "done did not pulse after out_last"
            await RisingEdge(dut.clk)
            break
    else:
        raise AssertionError("hash never completed")
    dut.out_ready.value = 0
    await ReadOnly()
    assert not int(dut.busy.value), "core still busy after done"
    await RisingEdge(dut.clk)
    assert len(out) == -(-out_len // 8) * 8, f"got {len(out)} output bytes for out_len={out_len}"
    return bytes(out[:out_len]), in_stalled, out_stalled


async def check(dut, mode, msg, out_len=32, rng=None, stall=0.0, glitch_start=False,
                last_nbytes=None):
    got, in_stalled, out_stalled = await run_hash(dut, mode, msg, out_len, rng, stall, glitch_start,
                                                  last_nbytes)
    out_len = effective_out_len(mode, out_len)
    exp = reference(mode, msg, out_len)
    assert got == exp, (f"{NAMES[mode]} len(msg)={len(msg)} out_len={out_len}\n"
                        f"  expected {exp.hex()}\n  got      {got.hex()}")
    COV.sample_hash(NAMES[mode], len(msg), out_len, in_stalled, out_stalled)
    if glitch_start:
        COV.sample_event("start_while_busy")


@cocotb.test()
async def test_known_answers(dut):
    """Empty string and "abc" in all four modes (standard NIST examples)."""
    await setup(dut)
    for mode in NAMES:
        for msg in (b"", b"abc"):
            await check(dut, mode, msg, out_len=64)


@cocotb.test()
async def test_rate_boundaries(dut):
    """Message lengths around the block size, where padding is easiest to get wrong."""
    await setup(dut)
    rng = random.Random(7)
    for mode, r in RATE.items():
        for n in (0, 1, 7, 8, 9, r - 9, r - 8, r - 2, r - 1, r, r + 1, 2 * r - 1, 2 * r, 2 * r + 7):
            await check(dut, mode, rng.randbytes(n), out_len=32)


@cocotb.test()
async def test_long_shake_output(dut):
    """SHAKE outputs longer than one block (needs extra permutations while squeezing)."""
    await setup(dut)
    rng = random.Random(11)
    for mode in (SHAKE128, SHAKE256):
        r = RATE[mode]
        for out_len in (1, 5, r - 1, r, r + 1, 3 * r + 13, 1000):
            await check(dut, mode, rng.randbytes(40), out_len=out_len)


@cocotb.test()
async def test_max_output_length(dut):
    """out_len = 65535, the largest value the 16-bit port allows (8192 output words, 391 blocks)."""
    await setup(dut)
    rng = random.Random(65535)
    await check(dut, SHAKE128, rng.randbytes(34), out_len=65535)
    await check(dut, SHAKE256, rng.randbytes(64), out_len=40000)


@cocotb.test()
async def test_random_with_backpressure(dut):
    """Random messages and output lengths with 30% random stalls on both handshakes."""
    await setup(dut)
    rng = random.Random(2025)
    for _ in range(60):
        mode = rng.choice(list(NAMES))
        await check(dut, mode, rng.randbytes(rng.randrange(0, 400)),
                    out_len=rng.randrange(1, 600), rng=rng, stall=0.3)


@cocotb.test()
async def test_mlkem768_calls(dut):
    """The hash calls ML-KEM-768 actually makes (FIPS 203), with their real sizes."""
    await setup(dut)
    rng = random.Random(203)
    ek = rng.randbytes(1184)        # ML-KEM-768 encapsulation key
    c = rng.randbytes(1088)         # ML-KEM-768 ciphertext
    await check(dut, SHA3_256, ek)                                       # H(ek)
    await check(dut, SHA3_512, rng.randbytes(33))                        # G(d || k)
    await check(dut, SHAKE128, rng.randbytes(34), out_len=840)           # XOF(rho || j || i)
    await check(dut, SHAKE256, rng.randbytes(33), out_len=128)           # PRF_eta2(s, b)
    await check(dut, SHAKE256, rng.randbytes(32) + c, out_len=32)        # J(z || c)


@cocotb.test()
async def test_zero_output_length(dut):
    """SHAKE with out_len = 0 produces no output words and still finishes."""
    await setup(dut)
    for mode in (SHAKE128, SHAKE256):
        await check(dut, mode, b"hello", out_len=0)
        await check(dut, mode, b"hello", out_len=16)   # core still usable afterwards


@cocotb.test()
async def test_start_while_busy(dut):
    """A second start pulse mid-hash (different mode/length) is ignored."""
    await setup(dut)
    rng = random.Random(99)
    for mode in NAMES:
        await check(dut, mode, rng.randbytes(100), out_len=50, glitch_start=True)


@cocotb.test()
async def test_illegal_nbytes_is_full_word(dut):
    """in_nbytes = 9..15 on the last word behaves exactly like 8 (documented clamp)."""
    await setup(dut)
    rng = random.Random(15)
    for mode, r in RATE.items():
        for n_words in (1, 3, r // 8):          # r // 8 words = exactly one full block
            for nb in (9, 12, 15):
                await check(dut, mode, rng.randbytes(8 * n_words), out_len=40, last_nbytes=nb)


@cocotb.test()
async def test_reset_mid_hash(dut):
    """Reset during absorb and during a permutation; the next hash is still correct."""
    await setup(dut)
    rng = random.Random(5)
    for cycles_before_reset in (3, 20, 40):
        dut.mode.value = SHA3_256
        dut.start.value = 1
        await RisingEdge(dut.clk)
        dut.start.value = 0
        dut.in_valid.value = 1
        dut.in_data.value = rng.getrandbits(64)
        dut.in_nbytes.value = 8
        dut.in_last.value = 0
        await ClockCycles(dut.clk, cycles_before_reset)
        await ReadOnly()
        assert int(dut.busy.value), "core should still be mid-hash here"
        phase = "reset_during_absorb" if int(dut.in_ready.value) else "reset_during_permute"
        await RisingEdge(dut.clk)
        dut.in_valid.value = 0
        dut.rst_n.value = 0
        await ClockCycles(dut.clk, 2)
        dut.rst_n.value = 1
        await RisingEdge(dut.clk)
        await ReadOnly()
        assert not int(dut.busy.value), "core not idle after reset"
        await RisingEdge(dut.clk)
        await check(dut, rng.choice(list(NAMES)), rng.randbytes(150), out_len=48)
        COV.sample_event(phase)


@cocotb.test()
async def test_coverage_closure(dut):
    """Directed stimulus for every mode x length class x output class, with stalls.

    Random tests reach most bins; this test guarantees the rest deterministically.
    """
    await setup(dut)
    rng = random.Random(31)
    for mode, r in RATE.items():
        lengths = (0, 5, 50, r - 1, r, 2 * r - 1, 2 * r, r + 10, 3 * r + 3)
        outs = (0, 37, 3 * r + 5) if mode in (SHAKE128, SHAKE256) else (32,)
        for n in lengths:
            for o in outs:
                await check(dut, mode, rng.randbytes(n), out_len=o, rng=rng, stall=0.3)


@cocotb.test()
async def test_functional_coverage_report(dut):
    """Write the functional coverage report; fail if any bin was never hit."""
    report = COV.report()
    out = pathlib.Path(__file__).resolve().parent / "functional_coverage.txt"
    out.write_text(report + "\n")
    dut._log.info("\n" + report)
    holes = COV.holes()
    assert not holes, f"functional coverage holes: {holes}"
