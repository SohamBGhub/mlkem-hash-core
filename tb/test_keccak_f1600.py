"""cocotb tests for keccak_f1600: the bare permutation."""

import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, ReadOnly, RisingEdge

from keccak_ref import keccak_f1600

ZERO_STATE_LANE0 = 0xF1258F7940E1DDE7   # published Keccak-f[1600](0), lane 0


async def reset(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    dut.start.value = 0
    dut.state_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 3)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


async def permute(dut, state):
    """Run one permutation; return (result, cycles from start to done)."""
    dut.state_in.value = state
    dut.start.value = 1
    await RisingEdge(dut.clk)
    dut.start.value = 0
    cycles = 0
    while True:
        await ReadOnly()
        if int(dut.done.value):
            return int(dut.state_out.value), cycles
        await RisingEdge(dut.clk)
        cycles += 1
        assert cycles < 100, "permutation never finished"


@cocotb.test()
async def test_zero_state_known_answer(dut):
    """Keccak-f[1600] of the all-zero state matches the published value."""
    await reset(dut)
    out, cycles = await permute(dut, 0)
    assert out & ((1 << 64) - 1) == ZERO_STATE_LANE0, f"lane0 = {out & ((1 << 64) - 1):016x}"
    assert out == keccak_f1600(0)
    assert cycles == 24, f"expected 24 cycles (one round per cycle), got {cycles}"


@cocotb.test()
async def test_random_states(dut):
    """Random 1600-bit states match the Python reference model."""
    await reset(dut)
    rng = random.Random(1203)
    for n in range(40):
        s = rng.getrandbits(1600)
        out, _ = await permute(dut, s)
        await RisingEdge(dut.clk)
        assert out == keccak_f1600(s), f"mismatch on random state #{n}"


@cocotb.test()
async def test_chained_permutations(dut):
    """Feeding the output back in 10 times matches 10 reference permutations."""
    await reset(dut)
    s = expected = 0
    for _ in range(10):
        s, _ = await permute(dut, s)
        await RisingEdge(dut.clk)
        expected = keccak_f1600(expected)
        assert s == expected
