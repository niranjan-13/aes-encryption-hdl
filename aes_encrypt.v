// ---------------------------------------------------------------
// AES-128 Encryption Core (iterative, 1 round per clock)
//   - SubBytes, ShiftRows, MixColumns, AddRoundKey
//   - On-the-fly key expansion
//   - Latency: 11 clock cycles after start (1 initial AddRoundKey + 10 rounds)
//
// Byte order (FIPS-197): block[127:120] = byte0 ... block[7:0] = byte15
// State is column-major: byte index i = 4*col + row
// ---------------------------------------------------------------
module aes_encrypt (
    input              clk,
    input              rst,        // synchronous, active high
    input              start,      // pulse 1 cycle to begin
    input      [127:0] key,
    input      [127:0] plaintext,
    output reg [127:0] ciphertext,
    output reg         done        // 1-cycle pulse when ciphertext is valid
);

    // ---------------- FSM ----------------
    localparam IDLE = 1'b0, BUSY = 1'b1;
    reg        st;
    reg [3:0]  round;              // 1..10
    reg [127:0] state_r;           // current state
    reg [127:0] key_r;             // current round key

    // ---------------- Round constant ----------------
    reg [7:0] rcon;
    always @(*) begin
        case (round)
            4'd1:  rcon = 8'h01;
            4'd2:  rcon = 8'h02;
            4'd3:  rcon = 8'h04;
            4'd4:  rcon = 8'h08;
            4'd5:  rcon = 8'h10;
            4'd6:  rcon = 8'h20;
            4'd7:  rcon = 8'h40;
            4'd8:  rcon = 8'h80;
            4'd9:  rcon = 8'h1b;
            4'd10: rcon = 8'h36;
            default: rcon = 8'h00;
        endcase
    end

    // ---------------- Key expansion (next round key) ----------------
    wire [31:0] w0 = key_r[127:96];
    wire [31:0] w1 = key_r[95:64];
    wire [31:0] w2 = key_r[63:32];
    wire [31:0] w3 = key_r[31:0];

    wire [31:0] rot_w3 = {w3[23:0], w3[31:24]};   // RotWord
    wire [31:0] sub_w3;                            // SubWord
    aes_sbox ks0 (.in(rot_w3[31:24]), .out(sub_w3[31:24]));
    aes_sbox ks1 (.in(rot_w3[23:16]), .out(sub_w3[23:16]));
    aes_sbox ks2 (.in(rot_w3[15:8]),  .out(sub_w3[15:8]));
    aes_sbox ks3 (.in(rot_w3[7:0]),   .out(sub_w3[7:0]));

    wire [31:0] nw0 = w0 ^ {sub_w3[31:24] ^ rcon, sub_w3[23:0]};
    wire [31:0] nw1 = w1 ^ nw0;
    wire [31:0] nw2 = w2 ^ nw1;
    wire [31:0] nw3 = w3 ^ nw2;
    wire [127:0] next_key = {nw0, nw1, nw2, nw3};

    // ---------------- SubBytes ----------------
    wire [127:0] sub_out;
    genvar i;
    generate
        for (i = 0; i < 16; i = i + 1) begin : SUB
            aes_sbox sb (.in(state_r[127-8*i -: 8]), .out(sub_out[127-8*i -: 8]));
        end
    endgenerate

    // ---------------- ShiftRows ----------------
    // new(row r, col c) = old(row r, col (c+r) mod 4); index = 4*col + row
    wire [127:0] shift_out;
    generate
        for (i = 0; i < 16; i = i + 1) begin : SHR
            localparam integer R = i % 4;
            localparam integer C = i / 4;
            localparam integer SRC = 4*((C + R) % 4) + R;
            assign shift_out[127-8*i -: 8] = sub_out[127-8*SRC -: 8];
        end
    endgenerate

    // ---------------- MixColumns ----------------
    function [7:0] xtime;
        input [7:0] b;
        begin
            xtime = {b[6:0], 1'b0} ^ (8'h1b & {8{b[7]}});
        end
    endfunction

    function [31:0] mix_col;
        input [31:0] c;
        reg [7:0] a0, a1, a2, a3, t;
        begin
            a0 = c[31:24]; a1 = c[23:16]; a2 = c[15:8]; a3 = c[7:0];
            t  = a0 ^ a1 ^ a2 ^ a3;
            mix_col[31:24] = a0 ^ t ^ xtime(a0 ^ a1);
            mix_col[23:16] = a1 ^ t ^ xtime(a1 ^ a2);
            mix_col[15:8]  = a2 ^ t ^ xtime(a2 ^ a3);
            mix_col[7:0]   = a3 ^ t ^ xtime(a3 ^ a0);
        end
    endfunction

    wire [127:0] mix_out = { mix_col(shift_out[127:96]),
                             mix_col(shift_out[95:64]),
                             mix_col(shift_out[63:32]),
                             mix_col(shift_out[31:0]) };

    // Last round skips MixColumns
    wire [127:0] round_out = (round == 4'd10) ? shift_out : mix_out;

    // ---------------- AddRoundKey + control ----------------
    always @(posedge clk) begin
        if (rst) begin
            st         <= IDLE;
            round      <= 4'd0;
            state_r    <= 128'd0;
            key_r      <= 128'd0;
            ciphertext <= 128'd0;
            done       <= 1'b0;
        end else begin
            done <= 1'b0;
            case (st)
                IDLE: begin
                    if (start) begin
                        state_r <= plaintext ^ key;   // initial AddRoundKey
                        key_r   <= key;
                        round   <= 4'd1;
                        st      <= BUSY;
                    end
                end
                BUSY: begin
                    state_r <= round_out ^ next_key;  // AddRoundKey
                    key_r   <= next_key;
                    if (round == 4'd10) begin
                        ciphertext <= round_out ^ next_key;
                        done       <= 1'b1;
                        st         <= IDLE;
                    end else begin
                        round <= round + 4'd1;
                    end
                end
            endcase
        end
    end

endmodule
