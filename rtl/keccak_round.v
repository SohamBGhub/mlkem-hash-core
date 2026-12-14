///////////////////////////////////////////////////////////////////////////////
// keccak_round.v
// One round of the Keccak-f[1600] permutation (FIPS 202, section 3.3),
// purely combinational: theta -> rho -> pi -> chi -> iota.
//
// State layout (matches FIPS 202 byte order, so it lines up with hashlib):
//   lane (x, y) = state[64*(x + 5*y) +: 64]
//   byte i of the message/state = state[8*i +: 8]   (little-endian lanes)
///////////////////////////////////////////////////////////////////////////////

module keccak_round (
    input  wire [1599:0] state_in,
    input  wire [4:0]    round_idx,   // 0..23, selects the iota round constant
    output wire [1599:0] state_out
);

    // rho rotation offsets, indexed by lane number x + 5*y (lane 0 in the LSBs)
    localparam [149:0] RHO = {
        6'd14, 6'd56, 6'd61, 6'd2,  6'd18,   // y = 4 : x = 4..0
        6'd8,  6'd21, 6'd15, 6'd45, 6'd41,   // y = 3
        6'd39, 6'd25, 6'd43, 6'd10, 6'd3,    // y = 2
        6'd20, 6'd55, 6'd6,  6'd44, 6'd36,   // y = 1
        6'd27, 6'd28, 6'd62, 6'd1,  6'd0     // y = 0
    };

    wire [63:0] a  [0:24];   // input lanes
    wire [63:0] c  [0:4];    // theta: column parities
    wire [63:0] d  [0:4];    // theta: per-column mix
    wire [63:0] at [0:24];   // after theta
    wire [63:0] b  [0:24];   // after rho + pi
    wire [63:0] x  [0:24];   // after chi

    // Code-coverage waiver: by FIPS 202 only bits 0, 1, 3, 7, 15, 31 and 63
    // of a round constant can ever be 1, so the other 57 bits of rc never
    // toggle. Every one of the 24 constants is still exercised.
    /* verilator coverage_off */
    reg  [63:0] rc;
    /* verilator coverage_on */

    genvar i;
    generate
        for (i = 0; i < 25; i = i + 1) begin : g_unpack
            assign a[i] = state_in[64*i +: 64];
        end

        // theta
        for (i = 0; i < 5; i = i + 1) begin : g_theta_cd
            assign c[i] = a[i] ^ a[i+5] ^ a[i+10] ^ a[i+15] ^ a[i+20];
        end
        for (i = 0; i < 5; i = i + 1) begin : g_theta_d
            // D[x] = C[x-1] ^ rotl(C[x+1], 1)
            assign d[i] = c[(i+4)%5] ^ {c[(i+1)%5][62:0], c[(i+1)%5][63]};
        end
        for (i = 0; i < 25; i = i + 1) begin : g_theta_apply
            assign at[i] = a[i] ^ d[i%5];
        end

        // rho + pi:  B[y, 2x+3y] = rotl(A[x, y], r[x, y])
        for (i = 0; i < 25; i = i + 1) begin : g_rho_pi
            localparam integer X   = i % 5;
            localparam integer Y   = i / 5;
            localparam integer R   = {26'd0, RHO[6*i +: 6]};
            localparam integer DST = Y + 5 * ((2*X + 3*Y) % 5);
            if (R == 0) begin : g_norot
                assign b[DST] = at[i];
            end else begin : g_rot
                assign b[DST] = {at[i][63-R:0], at[i][63:64-R]};
            end
        end

        // chi:  A[x, y] = B[x, y] ^ (~B[x+1, y] & B[x+2, y])
        for (i = 0; i < 25; i = i + 1) begin : g_chi
            localparam integer X = i % 5;
            localparam integer Y = i / 5;
            assign x[i] = b[i] ^ (~b[(X+1)%5 + 5*Y] & b[(X+2)%5 + 5*Y]);
        end

        // iota acts on lane 0 only; pack the rest straight through
        assign state_out[63:0] = x[0] ^ rc;
        for (i = 1; i < 25; i = i + 1) begin : g_pack
            assign state_out[64*i +: 64] = x[i];
        end
    endgenerate

    // iota round constants (FIPS 202, Table/Algorithm 5). A case statement
    // synthesizes to plain logic, unlike an `initial`-loaded ROM.
    always @(*) begin
        case (round_idx)
            5'd0:  rc = 64'h0000000000000001;
            5'd1:  rc = 64'h0000000000008082;
            5'd2:  rc = 64'h800000000000808A;
            5'd3:  rc = 64'h8000000080008000;
            5'd4:  rc = 64'h000000000000808B;
            5'd5:  rc = 64'h0000000080000001;
            5'd6:  rc = 64'h8000000080008081;
            5'd7:  rc = 64'h8000000000008009;
            5'd8:  rc = 64'h000000000000008A;
            5'd9:  rc = 64'h0000000000000088;
            5'd10: rc = 64'h0000000080008009;
            5'd11: rc = 64'h000000008000000A;
            5'd12: rc = 64'h000000008000808B;
            5'd13: rc = 64'h800000000000008B;
            5'd14: rc = 64'h8000000000008089;
            5'd15: rc = 64'h8000000000008003;
            5'd16: rc = 64'h8000000000008002;
            5'd17: rc = 64'h8000000000000080;
            5'd18: rc = 64'h000000000000800A;
            5'd19: rc = 64'h800000008000000A;
            5'd20: rc = 64'h8000000080008081;
            5'd21: rc = 64'h8000000000008080;
            5'd22: rc = 64'h0000000080000001;
            5'd23: rc = 64'h8000000080008008;
            // round_idx 24..31 never occurs (formal property F7 proves
            // round_idx <= 23), so this line is waived from code coverage
            /* verilator coverage_off */
            default: rc = 64'h0;
            /* verilator coverage_on */
        endcase
    end

endmodule
