"""cocotb tests for mlkem_hash, checked against Python's hashlib.

Every expected value comes from hashlib (an independent implementation of
FIPS 202); nothing is copied from the RTL's own output.
"""

import hashlib
import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, ReadOnly, RisingEdge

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


async def setup(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    for sig in (dut.start, dut.mode, dut.out_len, dut.in_valid, dut.in_data,
                dut.in_nbytes, dut.in_last, dut.out_ready):
        sig.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 3)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


async def run_hash(dut, mode, msg, out_len=32, rng=None, stall=0.0):
    """Drive one message through the core and collect the digest.

    `stall` is the probability of idling in_valid / out_ready on a given
    cycle, to exercise the valid/ready handshakes under backpressure.
    """
    rng = rng or random.Random(0)
    if mode == SHA3_256:
        out_len = 32
    elif mode == SHA3_512:
        out_len = 64

    dut.mode.value = mode
    dut.out_len.value = out_len
    dut.start.value = 1
    await RisingEdge(dut.clk)
    dut.start.value = 0

    # Split into 8-byte little-endian words; empty message = one word, 0 bytes.
    words = [msg[i:i + 8] for i in range(0, len(msg), 8)] or [b""]
    i = 0
    while i < len(words):
        if rng.random() < stall:
            dut.in_valid.value = 0
        else:
            w = words[i]
            dut.in_valid.value = 1
            dut.in_data.value = int.from_bytes(w.ljust(8, b"\xA5"), "little")  # junk in unused bytes
            dut.in_nbytes.value = len(w)
            dut.in_last.value = int(i == len(words) - 1)
        await ReadOnly()
        fire = int(dut.in_valid.value) and int(dut.in_ready.value)
        await RisingEdge(dut.clk)
        if fire:
            i += 1
    dut.in_valid.value = 0
    dut.in_last.value = 0

    out = bytearray()
    for _ in range(20000):
        ready = int(rng.random() >= stall)
        dut.out_ready.value = ready
        await ReadOnly()
        if int(dut.done.value):          # out_len == 0: no words, straight to done
            await RisingEdge(dut.clk)
            break
        last = False
        if int(dut.out_valid.value) and ready:
            out += int(dut.out_data.value).to_bytes(8, "little")
            last = bool(int(dut.out_last.value))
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
    return bytes(out[:out_len])


async def check(dut, mode, msg, out_len=32, rng=None, stall=0.0):
    got = await run_hash(dut, mode, msg, out_len, rng, stall)
    exp = reference(mode, msg, out_len)
    assert got == exp, (f"{NAMES[mode]} len(msg)={len(msg)} out_len={out_len}\n"
                        f"  expected {exp.hex()}\n  got      {got.hex()}")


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
    got = await run_hash(dut, SHAKE128, b"hello", out_len=0)
    assert got == b""
    await check(dut, SHAKE128, b"hello", out_len=16)   # core still usable afterwards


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
        dut.in_valid.value = 0
        dut.rst_n.value = 0
        await ClockCycles(dut.clk, 2)
        dut.rst_n.value = 1
        await RisingEdge(dut.clk)
        await ReadOnly()
        assert not int(dut.busy.value), "core not idle after reset"
        await RisingEdge(dut.clk)
        await check(dut, rng.choice(list(NAMES)), rng.randbytes(150), out_len=48)
