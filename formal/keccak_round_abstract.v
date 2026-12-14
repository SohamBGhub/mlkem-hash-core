///////////////////////////////////////////////////////////////////////////////
// keccak_round_abstract.v  (formal only)
// Drop-in replacement for keccak_round with the same ports, whose output is a
// fresh unconstrained value every cycle. The solver then reasons about the
// control logic without bit-blasting 24 Keccak rounds.
//
// This is a sound over-approximation: the real round function produces one
// of the values this stub can produce, so any property proved with the stub
// also holds for the real design. (It can only cause false failures, never
// false passes.)
///////////////////////////////////////////////////////////////////////////////

module keccak_round (
    input  wire [1599:0] state_in,
    input  wire [4:0]    round_idx,
    output wire [1599:0] state_out
);
    (* anyseq *) wire [1599:0] f_any;
    assign state_out = f_any;

    wire _unused = &{1'b0, state_in, round_idx};
endmodule
