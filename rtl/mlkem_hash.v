///////////////////////////////////////////////////////////////////////////////
// mlkem_hash.v
// Multi-mode Keccak sponge covering every hash function used by ML-KEM
// (FIPS 203): SHA3-256 (H), SHA3-512 (G), SHAKE128 (XOF), SHAKE256 (J, PRF).
// One shared 1600-bit state register and one keccak_round instance serve all
// four modes; the mode only changes the rate, the domain-separation suffix and
// the output length.
//
//  mode | function | rate (bytes / lanes) | suffix | output length
//  -----+----------+----------------------+--------+------------------
//   0   | SHA3-256 |  136 / 17            |  0x06  | 32 bytes
//   1   | SHA3-512 |   72 /  9            |  0x06  | 64 bytes
//   2   | SHAKE128 |  168 / 21            |  0x1F  | out_len bytes
//   3   | SHAKE256 |  136 / 17            |  0x1F  | out_len bytes
//
// Interfaces (valid/ready, 64-bit little-endian words; byte 0 = bits [7:0]):
//   start     : 1-cycle pulse in IDLE; latches mode and out_len, clears state.
//   in_*      : message words. in_nbytes (0..8) is only used on the word with
//               in_last = 1; earlier words are always 8 full bytes.
//               Values 9..15 are treated as 8 (a full word).
//               An empty message is one word with in_last = 1, in_nbytes = 0.
//   out_*     : digest words; out_last marks the final word, whose unused
//               high bytes (out_len not a multiple of 8) must be ignored.
//
// Cycle cost per block: rate_lanes cycles to absorb + 24 cycles to permute.
///////////////////////////////////////////////////////////////////////////////

module mlkem_hash (
    input  wire        clk,
    input  wire        rst_n,        // active-low asynchronous reset

    input  wire        start,
    input  wire [1:0]  mode,
    input  wire [15:0] out_len,      // output bytes for SHAKE modes

    input  wire        in_valid,
    output wire        in_ready,
    input  wire [63:0] in_data,
    input  wire [3:0]  in_nbytes,
    input  wire        in_last,

    output wire        out_valid,
    input  wire        out_ready,
    output wire [63:0] out_data,
    output wire        out_last,

    output wire        busy,
    output wire        done          // 1-cycle pulse after the last output word
);

    localparam [1:0] M_SHA3_256 = 2'd0,
                     M_SHA3_512 = 2'd1,
                     M_SHAKE128 = 2'd2,
                     M_SHAKE256 = 2'd3;

    localparam [2:0] S_IDLE    = 3'd0,
                     S_ABSORB  = 3'd1,
                     S_PAD     = 3'd2,
                     S_PERM    = 3'd3,
                     S_SQUEEZE = 3'd4,
                     S_DONE    = 3'd5;

    reg  [2:0]    state;
    reg  [2:0]    ret_state;     // where S_PERM goes when the 24 rounds finish
    reg  [1:0]    mode_r;
    reg  [15:0]   len_r;         // requested output bytes
    reg  [13:0]   out_words;     // output words already delivered (<= 8192)
    reg  [1599:0] st;            // sponge state
    reg  [4:0]    lane;          // current rate lane (absorb or squeeze)
    reg  [7:0]    pad_pos;       // byte index of the first padding byte
    reg  [4:0]    round_idx;

    // 17-bit views for the length comparisons. Code-coverage waiver: their
    // padding bits (out_bytes[2:0], len_ext[16]) are constant 0 by
    // construction; every register bit behind them is toggle-covered.
    /* verilator coverage_off */
    wire [16:0] out_bytes = {out_words, 3'b000};   // bytes delivered so far
    wire [16:0] len_ext   = {1'b0, len_r};
    /* verilator coverage_on */

    // ---------------------------------------------------------------- mode
    // Code-coverage waiver: these signals only take the fixed FIPS 202 values
    // below, so several of their bits are constant (e.g. suffix[7:5] is
    // always 0) and can never toggle. The decode itself is fully exercised.
    /* verilator coverage_off */
    reg  [4:0] rate_lanes;
    reg  [7:0] suffix;
    always @(*) begin
        case (mode_r)                // all four values listed: no default needed
            M_SHA3_256: begin rate_lanes = 5'd17; suffix = 8'h06; end
            M_SHA3_512: begin rate_lanes = 5'd9;  suffix = 8'h06; end
            M_SHAKE128: begin rate_lanes = 5'd21; suffix = 8'h1F; end
            M_SHAKE256: begin rate_lanes = 5'd17; suffix = 8'h1F; end
        endcase
    end
    wire [7:0] last_rate_byte = {rate_lanes, 3'b000} - 8'd1;
    /* verilator coverage_on */
    wire       last_lane      = (lane == rate_lanes - 5'd1);

    // ------------------------------------------------------------ datapath
    wire [1599:0] round_out;
    keccak_round u_round (
        .state_in  (st),
        .round_idx (round_idx),
        .state_out (round_out)
    );

    function [63:0] byte_mask;
        input [3:0] n;
        begin
            if (n >= 4'd8) byte_mask = {64{1'b1}};
            else           byte_mask = (64'h1 << {n, 3'b000}) - 64'h1;
        end
    endfunction

    // in_nbytes above 8 is clamped to 8, so the byte mask and the padding
    // position always agree on how many bytes the last word carried
    wire [3:0]  in_nb     = (in_nbytes > 4'd8) ? 4'd8 : in_nbytes;
    wire [63:0] in_masked = in_data & (in_last ? byte_mask(in_nb) : {64{1'b1}});

    assign in_ready  = (state == S_ABSORB);
    assign out_valid = (state == S_SQUEEZE) && (out_bytes < len_ext);
    assign out_data  = st[{lane, 6'b000000} +: 64];
    assign out_last  = out_valid && (out_bytes + 17'd8 >= len_ext);
    assign busy      = (state != S_IDLE);
    assign done      = (state == S_DONE);

    // pad10*1 with domain suffix, as one XOR mask over the state. If the
    // suffix and the final 0x80 land on the same byte they combine by XOR
    // (0x86 for SHA3, 0x9F for SHAKE), exactly as FIPS 202 requires.
    reg [1599:0] pad_mask;
    always @(*) begin
        pad_mask = 1600'b0;
        pad_mask[{pad_pos, 3'b000} +: 8]        = suffix;
        pad_mask[{last_rate_byte, 3'b000} +: 8] = pad_mask[{last_rate_byte, 3'b000} +: 8] ^ 8'h80;
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state     <= S_IDLE;
            ret_state <= S_IDLE;
            mode_r    <= 2'd0;
            len_r     <= 16'd0;
            out_words <= 14'd0;
            st        <= 1600'b0;
            lane      <= 5'd0;
            pad_pos   <= 8'd0;
            round_idx <= 5'd0;
        end else begin
            case (state)
                S_IDLE: begin
                    if (start) begin
                        mode_r  <= mode;
                        case (mode)
                            M_SHA3_256: len_r <= 16'd32;
                            M_SHA3_512: len_r <= 16'd64;
                            default:    len_r <= out_len;
                        endcase
                        out_words <= 14'd0;
                        st      <= 1600'b0;
                        lane    <= 5'd0;
                        state   <= S_ABSORB;
                    end
                end

                S_ABSORB: begin
                    if (in_valid) begin
                        st[{lane, 6'b000000} +: 64] <= st[{lane, 6'b000000} +: 64] ^ in_masked;
                        if (!in_last) begin
                            if (last_lane) begin
                                lane      <= 5'd0;
                                round_idx <= 5'd0;
                                ret_state <= S_ABSORB;
                                state     <= S_PERM;
                            end else begin
                                lane <= lane + 5'd1;
                            end
                        end else if (last_lane && in_nb == 4'd8) begin
                            // final word exactly filled the block: permute,
                            // then pad a fresh block starting at byte 0
                            lane      <= 5'd0;
                            pad_pos   <= 8'd0;
                            round_idx <= 5'd0;
                            ret_state <= S_PAD;
                            state     <= S_PERM;
                        end else begin
                            pad_pos <= {lane, 3'b000} + {4'd0, in_nb};
                            state   <= S_PAD;
                        end
                    end
                end

                S_PAD: begin
                    st        <= st ^ pad_mask;
                    lane      <= 5'd0;
                    round_idx <= 5'd0;
                    ret_state <= S_SQUEEZE;
                    state     <= S_PERM;
                end

                S_PERM: begin
                    st <= round_out;
                    if (round_idx == 5'd23) begin
                        state <= ret_state;
                    end else begin
                        round_idx <= round_idx + 5'd1;
                    end
                end

                S_SQUEEZE: begin
                    if (!out_valid) begin
                        state <= S_DONE;                // out_len == 0
                    end else if (out_ready) begin
                        out_words <= out_words + 14'd1;
                        if (out_last) begin
                            state <= S_DONE;
                        end else if (last_lane) begin
                            lane      <= 5'd0;          // rate exhausted:
                            round_idx <= 5'd0;          // permute for more output
                            ret_state <= S_SQUEEZE;
                            state     <= S_PERM;
                        end else begin
                            lane <= lane + 5'd1;
                        end
                    end
                end

                S_DONE: begin
                    state <= S_IDLE;
                end

                // Recovery from an illegal state encoding (e.g. after an
                // upset). Unreachable in normal operation; formal property
                // F1 proves it, so it is waived from code coverage.
                /* verilator coverage_off */
                default: state <= S_IDLE;
                /* verilator coverage_on */
            endcase
        end
    end

`ifdef FORMAL
    // -----------------------------------------------------------------------
    // Formal properties (SymbiYosys, see formal/). Compiled only when FORMAL
    // is defined, so simulation and synthesis never see them. These check
    // the control logic and interfaces; hash correctness is checked in
    // simulation against hashlib.
    // -----------------------------------------------------------------------
    reg f_past_valid = 1'b0;
    reg f_prev_rst_n = 1'b0;
    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        f_prev_rst_n <= rst_n;
    end

    initial assume (!rst_n);                       // every trace starts in reset
    // out of reset now and on the previous clock, so $past() values are real
    wire f_live = f_past_valid && rst_n && f_prev_rst_n;

    // F1: the state register only holds defined states
    always @(*) assert (state <= S_DONE);

    // F2: interface sanity: never accept input and offer output together;
    //     an idle core drives nothing; out_last only accompanies out_valid
    always @(*) begin
        assert (!(in_ready && out_valid));
        if (!busy) assert (!in_ready && !out_valid && !done);
        if (done)  assert (!in_ready && !out_valid);
        if (out_last) assert (out_valid);
    end

    // F3: output held stable under backpressure (valid/ready rule)
    always @(posedge clk)
        if (f_live && $past(out_valid && !out_ready)) begin
            assert (out_valid);
            assert (out_data == $past(out_data));
            assert (out_last == $past(out_last));
        end

    // F4: done is a single-cycle pulse, followed by idle
    always @(posedge clk)
        if (f_live && $past(done)) begin
            assert (!done);
            assert (!busy);
        end

    // F5: a start pulse while busy is ignored (mode and length stay latched)
    always @(posedge clk)
        if (f_live && $past(busy)) begin
            assert (mode_r == $past(mode_r));
            assert (len_r  == $past(len_r));
        end

    // F6: SHA3 modes always produce their fixed digest length
    always @(*)
        if (busy) begin
            if (mode_r == M_SHA3_256) assert (len_r == 16'd32);
            if (mode_r == M_SHA3_512) assert (len_r == 16'd64);
        end

    // F7: every index stays in range (no out-of-bounds lane/byte select)
    always @(*) begin
        assert (lane < rate_lanes);
        if (state == S_PAD) assert (pad_pos <= last_rate_byte);
        assert (round_idx <= 5'd23);
    end

    // F8: every permutation is exactly 24 rounds: enters at round 0,
    //     advances by one each cycle, leaves only after round 23
    always @(posedge clk)
        if (f_live) begin
            if (state == S_PERM && $past(state) != S_PERM) assert (round_idx == 5'd0);
            if (state == S_PERM && $past(state) == S_PERM) assert (round_idx == $past(round_idx) + 5'd1);
            if (state != S_PERM && $past(state) == S_PERM) assert ($past(round_idx) == 5'd23);
        end

    // F9: output accounting: never a word past the requested length, and
    //     done only after at least out_len bytes were delivered (so exactly
    //     ceil(out_len / 8) words per hash)
    always @(*) begin
        assert (out_bytes < len_ext + 17'd8);
        if (done) assert (out_bytes >= len_ext);
        if (state == S_ABSORB || state == S_PAD) assert (out_words == 14'd0);
        if (state == S_PERM) assert (ret_state == S_ABSORB || ret_state == S_PAD
                                     || ret_state == S_SQUEEZE);
    end

    // Reachability: show the properties are not passing vacuously
    always @(*) begin
        cover (done && mode_r == M_SHA3_256);
        cover (done && mode_r == M_SHA3_512);
        cover (done && mode_r == M_SHAKE128 && len_r > 16'd168);  // multi-block squeeze
        cover (done && mode_r == M_SHAKE256 && len_r == 16'd0);   // zero-length output
        cover (out_valid && !out_ready);                           // backpressure
        cover (state == S_PAD && pad_pos == last_rate_byte);       // suffix and 0x80 share a byte
        cover (state == S_PERM && ret_state == S_PAD);             // last word filled the block
    end
`endif

endmodule
