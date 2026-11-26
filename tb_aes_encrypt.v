`timescale 1ns / 1ps
// ---------------------------------------------------------------
// Self-checking testbench for aes_encrypt (AES-128)
// Test vectors: FIPS-197 Appendix B, Appendix C.1, and all-zero
// ---------------------------------------------------------------
module tb_aes_encrypt;

    reg          clk;
    reg          rst;
    reg          start;
    reg  [127:0] key;
    reg  [127:0] plaintext;
    wire [127:0] ciphertext;
    wire         done;

    integer errors;
    integer tests;

    aes_encrypt dut (
        .clk(clk), .rst(rst), .start(start),
        .key(key), .plaintext(plaintext),
        .ciphertext(ciphertext), .done(done)
    );

    // 100 MHz clock
    initial clk = 1'b0;
    always #5 clk = ~clk;

    task run_test;
        input [127:0] k;
        input [127:0] pt;
        input [127:0] expected;
        begin
            @(negedge clk);
            key       = k;
            plaintext = pt;
            start     = 1'b1;
            @(negedge clk);
            start     = 1'b0;
            @(posedge done);
            @(negedge clk);
            tests = tests + 1;
            if (ciphertext === expected) begin
                $display("[PASS] key=%h pt=%h ct=%h", k, pt, ciphertext);
            end else begin
                $display("[FAIL] key=%h pt=%h", k, pt);
                $display("       got      = %h", ciphertext);
                $display("       expected = %h", expected);
                errors = errors + 1;
            end
        end
    endtask

    initial begin
        errors = 0; tests = 0;
        rst = 1'b1; start = 1'b0; key = 128'd0; plaintext = 128'd0;
        repeat (3) @(posedge clk);
        rst = 1'b0;
        repeat (2) @(posedge clk);

        // FIPS-197 Appendix C.1
        run_test(128'h000102030405060708090a0b0c0d0e0f,
                 128'h00112233445566778899aabbccddeeff,
                 128'h69c4e0d86a7b0430d8cdb78070b4c55a);

        // FIPS-197 Appendix B
        run_test(128'h2b7e151628aed2a6abf7158809cf4f3c,
                 128'h3243f6a8885a308d313198a2e0370734,
                 128'h3925841d02dc09fbdc118597196a0b32);

        // All-zero key and plaintext
        run_test(128'h00000000000000000000000000000000,
                 128'h00000000000000000000000000000000,
                 128'h66e94bd4ef8a2c3b884cfa59ca342b2e);

        $display("--------------------------------------------");
        $display("Tests run: %0d   Errors: %0d", tests, errors);
        if (errors == 0) $display("ALL TESTS PASSED");
        else             $display("SOME TESTS FAILED");
        $display("--------------------------------------------");
        $finish;
    end

    // Safety timeout
    initial begin
        #100000;
        $display("TIMEOUT");
        $finish;
    end

endmodule
