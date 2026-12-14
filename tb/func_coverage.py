"""Functional coverage model for mlkem_hash.

Every bin is declared up front, so a scenario that never happened shows up as
0 hits instead of silently not existing. A hash is only sampled after its
digest has been checked against hashlib, so coverage counts passing checks.
"""

MODES = ("SHA3-256", "SHA3-512", "SHAKE128", "SHAKE256")
RATE = {"SHA3-256": 136, "SHA3-512": 72, "SHAKE128": 168, "SHAKE256": 136}
SHAKE_MODES = ("SHAKE128", "SHAKE256")

# Message length classes. Each one drives a different path through absorb/pad.
LEN_CLASSES = (
    "empty",              # 0 bytes: one word with in_nbytes = 0
    "partial_word",       # 1..7 bytes: single partial word
    "within_block",       # fits in one block, padding on a later byte
    "pad_byte_shared",    # len % rate == rate-1: suffix and 0x80 share a byte
    "exact_block_multiple",  # len % rate == 0: last word fills the block,
                             # so the core permutes and pads a fresh block
    "multi_block",        # spans more than one block (other remainders)
)

# SHAKE output length classes.
OUT_CLASSES = (
    "zero",               # out_len = 0: no output words
    "within_rate",        # 1..rate bytes: squeeze without extra permutation
    "multi_squeeze",      # > rate bytes: extra permutations while squeezing
)

EVENTS = (
    "in_backpressure",    # source idled in_valid mid-message
    "out_backpressure",   # sink held out_ready low while out_valid was high
    "partial_last_out_word",  # out_len not a multiple of 8
    "start_while_busy",   # extra start pulse mid-hash (must be ignored)
    "reset_during_absorb",
    "reset_during_permute",
)


def len_class(mode, n):
    r = RATE[mode]
    if n == 0:
        return "empty"
    if n % r == r - 1:
        return "pad_byte_shared"
    if n % r == 0:
        return "exact_block_multiple"
    if n < 8:
        return "partial_word"
    if n < r:
        return "within_block"
    return "multi_block"


def out_class(mode, out_len):
    if out_len == 0:
        return "zero"
    return "within_rate" if out_len <= RATE[mode] else "multi_squeeze"


class FunctionalCoverage:
    def __init__(self):
        self.bins = {}
        for m in MODES:
            self.bins[("mode", m)] = 0
            for c in LEN_CLASSES:
                self.bins[("mode x msg_len", m, c)] = 0
            self.bins[("mode x backpressure(in+out)", m)] = 0
        for m in SHAKE_MODES:
            for c in OUT_CLASSES:
                self.bins[("shake mode x out_len", m, c)] = 0
        for e in EVENTS:
            self.bins[("event", e)] = 0

    def sample_hash(self, mode, msg_len, out_len, in_stalled, out_stalled):
        self.bins[("mode", mode)] += 1
        self.bins[("mode x msg_len", mode, len_class(mode, msg_len))] += 1
        if in_stalled and out_stalled:
            self.bins[("mode x backpressure(in+out)", mode)] += 1
        if mode in SHAKE_MODES:
            self.bins[("shake mode x out_len", mode, out_class(mode, out_len))] += 1
        if in_stalled:
            self.bins[("event", "in_backpressure")] += 1
        if out_stalled:
            self.bins[("event", "out_backpressure")] += 1
        if out_len % 8:
            self.bins[("event", "partial_last_out_word")] += 1

    def sample_event(self, name):
        self.bins[("event", name)] += 1

    def holes(self):
        return [k for k, v in self.bins.items() if v == 0]

    def report(self):
        hit = sum(1 for v in self.bins.values() if v)
        total = len(self.bins)
        lines = [f"Functional coverage: {hit}/{total} bins hit ({100.0 * hit / total:.1f}%)", ""]
        groups = list(dict.fromkeys(k[0] for k in self.bins))   # first-seen order
        for group in groups:
            lines.append(f"[{group}]")
            for k, v in self.bins.items():
                if k[0] == group:
                    label = " / ".join(k[1:])
                    lines.append(f"  {label:<40} {v:>5}{'   <-- HOLE' if v == 0 else ''}")
        return "\n".join(lines)


COV = FunctionalCoverage()   # shared across all tests in one regression
