///////////////////////////////////////////////////////////////////////////////
// keccak_f1600.v
// Iterative Keccak-f[1600] permutation: one round per clock, 24 cycles.
// Standalone block used for unit testing the permutation against known
// answers; mlkem_hash.v instantiates keccak_round directly so the sponge and
// the permutation share a single 1600-bit state register.
///////////////////////////////////////////////////////////////////////////////

module keccak_f1600 (
    input  wire          clk,
    input  wire          rst_n,      // active-low asynchronous reset
    input  wire          start,      // pulse: load state_in and begin
    input  wire [1599:0] state_in,
    output reg  [1599:0] state_out,
    output wire          busy,
    output reg           done        // 1-cycle pulse when state_out is valid
);

    reg        running;
    reg  [4:0] round_idx;
    wire [1599:0] round_out;

    keccak_round u_round (
        .state_in  (state_out),
        .round_idx (round_idx),
        .state_out (round_out)
    );

    assign busy = running;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            running   <= 1'b0;
            round_idx <= 5'd0;
            state_out <= 1600'b0;
            done      <= 1'b0;
        end else begin
            done <= 1'b0;
            if (!running) begin
                if (start) begin
                    state_out <= state_in;
                    round_idx <= 5'd0;
                    running   <= 1'b1;
                end
            end else begin
                state_out <= round_out;
                if (round_idx == 5'd23) begin
                    running <= 1'b0;
                    done    <= 1'b1;
                end else begin
                    round_idx <= round_idx + 5'd1;
                end
            end
        end
    end

endmodule
