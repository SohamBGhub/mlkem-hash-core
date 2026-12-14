"""Independent Python reference for Keccak-f[1600] (FIPS 202, section 3).

Used only to check the RTL permutation on arbitrary states. The full hash
modes are checked against Python's own hashlib (sha3_*, shake_*), which is a
separate, widely used implementation.
"""

MASK64 = (1 << 64) - 1

RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

# rho offsets r[x][y]
RHO = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rotl(v, n):
    n %= 64
    return ((v << n) | (v >> (64 - n))) & MASK64 if n else v


def keccak_f1600(state: int) -> int:
    """Permute a 1600-bit state given as an int (lane x+5y at bits 64*(x+5y))."""
    a = [[(state >> (64 * (x + 5 * y))) & MASK64 for y in range(5)] for x in range(5)]
    for rnd in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl(a[x][y], RHO[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y] & MASK64)
              for y in range(5)] for x in range(5)]
        a[0][0] ^= RC[rnd]
    out = 0
    for x in range(5):
        for y in range(5):
            out |= a[x][y] << (64 * (x + 5 * y))
    return out


if __name__ == "__main__":
    # Known answer: Keccak-f[1600] applied once to the all-zero state.
    z = keccak_f1600(0)
    assert z & MASK64 == 0xF1258F7940E1DDE7, hex(z & MASK64)
    print("keccak_ref self-check OK")
