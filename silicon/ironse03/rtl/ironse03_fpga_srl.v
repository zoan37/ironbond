// ============================================================================
// IronSE-03 FPGA BSRAM Storage Primitives (Wave 14H, portable Verilog)
// ============================================================================
// Pure-Verilog BSRAM macros used ONLY when `ifdef FPGA_TARGET is enabled.
// On Gowin GW2A-18C (Tang Nano 20K), Yosys infers SDPX9B Block SRAMs (46
// available on-chip) with zero external output DFFRs and zero RW-bypass FFs,
// eliminating ~4,500 DFFs + ~4,500 LUT/passthrough_lut$ sites while keeping
// exact 0-cycle cycle-for-cycle equivalence and 1-cycle synchronous tamper
// zeroization (via valid bitmap + output gate).
// ASIC synthesis never compiles or instantiates these modules.
// ============================================================================
`timescale 1ns/1ps
`default_nettype none

// ----------------------------------------------------------------------------
// 1. fpga_srl32: Cycle-Exact 32-Bit Circular BSRAM Shift Register (1 SDPX9B)
// ----------------------------------------------------------------------------
module fpga_srl32 #(
    parameter integer DEPTH     = 8,
    parameter integer AB        = 3,
    parameter integer USE_VALID = 1
) (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        zero,
    input  wire        sh_en,
    input  wire [31:0] din,
    output wire [31:0] head_out,
    output wire        any_valid
);
    (* ram_style = "block", no_rw_check *) reg [31:0] mem [0:DEPTH-1];
    reg [AB-1:0]    ptr;
    reg [DEPTH-1:0] valid;
    reg [31:0]      do_q;

    wire [AB-1:0] nxt_ptr = (ptr == DEPTH - 1) ? {AB{1'b0}} : (ptr + 1'b1);
    wire [AB-1:0] rd_addr = sh_en ? nxt_ptr : ptr;

    // Separate write & reset-free read blocks -> absorbed cleanly into SDPX9B!
    always @(posedge clk) begin
        if (sh_en) mem[ptr] <= din;
    end
    always @(posedge clk) begin
        do_q <= mem[rd_addr];
    end

    always @(posedge clk) begin
        if (!rst_n || zero) begin
            ptr   <= {AB{1'b0}};
            valid <= {DEPTH{1'b0}};
        end else if (sh_en) begin
            valid[ptr] <= 1'b1;
            ptr        <= nxt_ptr;
        end
    end

    assign head_out  = USE_VALID ? (valid[ptr] ? do_q : 32'd0) : do_q;
    assign any_valid = |valid;
endmodule

// ----------------------------------------------------------------------------
// 2. fpga_inner32: Cycle-Exact 8x32 BSRAM Digest Buffer for HMAC inner_a/b/c
// ----------------------------------------------------------------------------
module fpga_inner32 (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        zero,
    input  wire        fin_we,
    input  wire [2:0]  fin_idx,
    input  wire [31:0] fin_din,
    input  wire [1:0]  op,       // 0=HOLD, 2=SHL32_0, 3=ROT32
    output wire [31:0] head_out
);
    (* ram_style = "block", no_rw_check *) reg [31:0] mem [0:7];
    reg [2:0]  rptr;
    reg [7:0]  valid;
    reg [31:0] do_q;

    wire [2:0] waddr    = 3'd7 - fin_idx;
    wire [2:0] nxt_rptr = rptr + 3'd1;
    wire [2:0] raddr    = (op == 2'd2 || op == 2'd3) ? nxt_rptr : rptr;

    always @(posedge clk) begin
        if (fin_we) mem[waddr] <= fin_din;
    end
    always @(posedge clk) begin
        do_q <= mem[raddr];
    end

    always @(posedge clk) begin
        if (!rst_n || zero) begin
            rptr  <= 3'd0;
            valid <= 8'd0;
        end else if (fin_we) begin
            valid[waddr] <= 1'b1;
            if (fin_idx == 3'd7) rptr <= 3'd0;
        end else if (op == 2'd2) begin
            valid[rptr] <= 1'b0;
            rptr        <= nxt_rptr;
        end else if (op == 2'd3) begin
            rptr        <= nxt_rptr;
        end
    end

    assign head_out = valid[rptr] ? do_q : 32'd0;
endmodule

// ----------------------------------------------------------------------------
// 3. fpga_dm1024: Cycle-Exact 1,024-Bit BSRAM Shift/Word Store (4 SDPX9Bs)
// ----------------------------------------------------------------------------
// Drop-in replacement for dark_mask[1023:0] = {sess_enc_a/b, sess_mac_a/b} on
// GW2A-18C: uses 2-bit valid_banks (0=empty, 1=16+ words, 2=32 words) and
// reset-free SDPX9B reads -> ~200 LUTs & 0 passthrough_lut$s!
// ----------------------------------------------------------------------------
module fpga_dm1024 (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        zero,
    input  wire        sh_en,
    input  wire        din_bit,
    input  wire [2:0]  rd_w3,      // Next-cycle word index 0..7 (prefetched 1 cycle ahead)
    output wire        dm_msb,     // dark_mask[1023]
    output wire [31:0] w_senc_a,
    output wire [31:0] w_senc_b,
    output wire [31:0] w_smac_a,
    output wire [31:0] w_smac_b,
    output wire        any_valid
);
    (* ram_style = "block", no_rw_check *) reg [31:0] mem0 [0:31];
    (* ram_style = "block", no_rw_check *) reg [31:0] mem1 [0:31];
    (* ram_style = "block", no_rw_check *) reg [31:0] mem2 [0:31];
    (* ram_style = "block", no_rw_check *) reg [31:0] mem3 [0:31];

    reg [31:0] do0, do1, do2, do3;
    reg [31:0] head_word, tail_word;
    reg [4:0]  wr_ptr, bit_cnt;
    reg [1:0]  valid_banks; // 0=empty, 1=16 words (smac valid), 2=32 words (all 4 valid)
    reg        touched_q;

    wire        we_word       = sh_en && (bit_cnt == 5'd31);
    wire [31:0] new_tail      = {tail_word[30:0], din_bit};
    wire [4:0]  nxt_ptr       = wr_ptr + 5'd1;
    wire [4:0]  base_ptr      = we_word ? nxt_ptr : wr_ptr;
    wire        prefetch_head = (bit_cnt == 5'd30 && sh_en) || (bit_cnt == 5'd31 && !sh_en);

    wire [4:0]  ra0 = prefetch_head ? nxt_ptr : (base_ptr + {2'd0, rd_w3});
    wire [4:0]  ra1 = base_ptr + {2'd1, rd_w3};
    wire [4:0]  ra2 = base_ptr + {2'd2, rd_w3};
    wire [4:0]  ra3 = base_ptr + {2'd3, rd_w3};

    always @(posedge clk) begin
        if (we_word) begin
            mem0[wr_ptr] <= new_tail;
            mem1[wr_ptr] <= new_tail;
            mem2[wr_ptr] <= new_tail;
            mem3[wr_ptr] <= new_tail;
        end
    end
    always @(posedge clk) begin
        do0 <= mem0[ra0];
        do1 <= mem1[ra1];
        do2 <= mem2[ra2];
        do3 <= mem3[ra3];
    end

    always @(posedge clk) begin
        if (!rst_n || zero) begin
            wr_ptr      <= 5'd0;
            bit_cnt     <= 5'd0;
            valid_banks <= 2'd0;
            touched_q   <= 1'b0;
            head_word   <= 32'd0;
            tail_word   <= 32'd0;
        end else if (sh_en) begin
            touched_q <= 1'b1;
            if (bit_cnt == 5'd31) begin
                if (wr_ptr == 5'd31)
                    valid_banks <= 2'd2;
                else if (wr_ptr == 5'd15 && valid_banks == 2'd0)
                    valid_banks <= 2'd1;
                wr_ptr    <= nxt_ptr;
                bit_cnt   <= 5'd0;
                head_word <= (valid_banks == 2'd2 || wr_ptr == 5'd31) ? do0 : 32'd0;
            end else begin
                tail_word <= {tail_word[30:0], din_bit};
                head_word <= {head_word[30:0], 1'b0};
                bit_cnt   <= bit_cnt + 5'd1;
            end
        end
    end

    wire v_hi = (valid_banks == 2'd2);
    wire v_lo = (valid_banks != 2'd0);

    assign dm_msb    = head_word[31];
    assign w_senc_a  = v_hi ? do0 : 32'd0;
    assign w_senc_b  = v_hi ? do1 : 32'd0;
    assign w_smac_a  = v_lo ? do2 : 32'd0;
    assign w_smac_b  = v_lo ? do3 : 32'd0;
    assign any_valid = touched_q;
endmodule

// ----------------------------------------------------------------------------
// 4. fpga_bch_srl8: Cycle-Exact 19x8 BSRAM Cyclic Shift Register (1 SDPX9B)
// ----------------------------------------------------------------------------
// Drop-in replacement for BCH Berlekamp-Massey C[0:18] (INIT_IDX=0) and
// B[0:18] (INIT_IDX=1) on GW2A-18C: frees 304 DFFs + 272 passthrough_lut$s
// + ~300 LUTs with 0-cycle head_out, 1-cycle init, and 1-cycle zeroize!
// ----------------------------------------------------------------------------
module fpga_bch_srl8 #(
    parameter integer DEPTH    = 19,
    parameter integer INIT_IDX = 0
) (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       zero,
    input  wire       init,
    input  wire       sh_en,
    input  wire [7:0] din,
    output wire [7:0] head_out
);
    (* ram_style = "block", no_rw_check *) reg [7:0] mem [0:DEPTH-1];
    reg [4:0]         ptr;
    reg [DEPTH-1:0]   valid;
    reg               init_q;
    reg [7:0]         do_q;

    wire [4:0] nxt_ptr = (ptr == DEPTH - 1) ? 5'd0 : (ptr + 5'd1);
    wire [4:0] rd_addr = sh_en ? nxt_ptr : ptr;

    always @(posedge clk) begin
        if (sh_en) mem[ptr] <= din;
    end
    always @(posedge clk) begin
        do_q <= mem[rd_addr];
    end

    always @(posedge clk) begin
        if (!rst_n || zero) begin
            ptr    <= 5'd0;
            valid  <= {DEPTH{1'b0}};
            init_q <= 1'b0;
        end else if (init) begin
            ptr    <= 5'd0;
            valid  <= {DEPTH{1'b0}};
            init_q <= 1'b1;
        end else if (sh_en) begin
            valid[ptr] <= 1'b1;
            if (ptr == INIT_IDX[4:0]) init_q <= 1'b0;
            ptr <= nxt_ptr;
        end
    end

    assign head_out = valid[ptr] ? do_q :
                      (init_q && (ptr == INIT_IDX[4:0])) ? 8'd1 : 8'd0;
endmodule

`default_nettype wire
