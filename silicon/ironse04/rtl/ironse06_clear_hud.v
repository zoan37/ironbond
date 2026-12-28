// ============================================================================
// IronSE-06 `IronClear-HUD`: Zero-CPU WYSIWYS Hardware Clear-Signing &
//                            Direct ST7789V RGB565 SPI Display Engine!
// ============================================================================
// Kills the "Evil-MCU / Blind-Signing" attack in pure hardware gates (ZERO
// CPU, ZERO firmware, ZERO OS!):
//   1. Holds the canonical 64-byte (`512`-bit) `tx_frame_q` register protected
//      by hardware write-lock (`tx_lock_m / tx_lock_s_n`) + live `fold16`
//      integrity checksum (`tx_frame_cq`).
//   2. Any host write to `tx_frame` after render start is physically blocked
//      AND triggers immediate `tamper_alarm`!
//   3. Converts `amount_u64` & `fee_u32` in hardware via Double-Dabble BCD
//      (Lean-4-proved `ironse06_bcd_nibbles_valid`) and streams a crisp
//      `240 x 160` RGB565 HUD directly over dedicated `disp_sck/mosi/dc/cs_n`
//      SPI pins to an ST7789V IPS TFT display using a compact 5x7 font ROM!
//   4. Automatically switches banner/footer to Crimson DANGER mode and
//      enforces 3x physical hold time (`ironse06_danger_mode_3x_hold`) on
//      `tx_type == 8'h03` (`DANGER_GRANT`).
//   5. Asserts dual-rail `wysiwys_ok_m / wysiwys_ok_s_n` ONLY after all
//      38,400 pixels have shifted out AND the dedicated physical `btn_confirm_n`
//      tactile switch has been held continuously for the full hold period!
// ============================================================================
`timescale 1ns / 1ps

module ironse06_clear_hud #(
    parameter integer BASE_HOLD_CYCLES = 16,  // Small in sim; e.g. 25_000_000 (1s @ 25MHz) on board
    parameter [7:0]   PIX_MAX_X        = 8'd239,
    parameter [7:0]   PIX_MAX_Y        = 8'd159
) (
    input  wire         clk,
    input  wire         rst_n,

    // Untrusted Host/MCU Interface (strictly write-locked once render starts!)
    input  wire         host_tx_we,       // Write 32-bit word into tx_frame[word_idx]
    input  wire [3:0]   host_tx_widx,     // Word index 0..15 (16 x 32b = 512b)
    input  wire [31:0]  host_tx_wdata,
    input  wire         cmd_display,      // Lock tx_frame & render WYSIWYS screen!
    input  wire         cmd_clear,        // Cancel / return to IDLE (unlocks & wipes!)
    input  wire [15:0]  leaf_idx_in,      // Current ReRAM PQ leaf index (shown on HUD!)
    input  wire         ext_chain_en,     // 1 = Multi-Vendor SE Chain active (shown on HUD!)

    // Dedicated Physical Tactile Button (NOT reachable by MCU!)
    input  wire         btn_confirm_n,    // Active-low physical confirm button
    input  wire         btn_cancel_n,     // Active-low physical cancel button

    // Direct ST7789V SPI TFT Output Pins (driven ONLY by SE gates!)
    output reg          disp_sck,
    output reg          disp_mosi,
    output reg          disp_dc,          // 0 = command, 1 = pixel data
    output reg          disp_cs_n,

    // Hardware-Bound WYSIWYS Outputs to `IronSign-256-CA v3`
    output wire [511:0] locked_tx_frame,
    output reg          tx_lock_m,
    output reg          tx_lock_s_n,
    output reg          disp_done_m,
    output reg          disp_done_s_n,
    output reg          wysiwys_ok_m,
    output reg          wysiwys_ok_s_n,
    output wire         busy,
    output reg          tamper_alarm
);
    // Exact Lean-4-proved [6,3,3] HD>=3 7-state FSM (`IronSE06WysiwysTheorems.lean`)
    localparam [5:0] HUD_IDLE    = 6'b000000;
    localparam [5:0] HUD_LOCKED  = 6'b001011; // Convert amount/fee via Double-Dabble BCD
    localparam [5:0] HUD_DRAWING = 6'b010101; // Shift 240x160 RGB565 SPI stream to ST7789V
    localparam [5:0] HUD_WAITBTN = 6'b100110; // Wait for physical BTN_CONFIRM hold
    localparam [5:0] HUD_HASHING = 6'b011110; // Confirmed! Signer hashes exact locked_tx_frame
    localparam [5:0] HUD_TAMPER  = 6'b110011;

    (* keep = "true" *) reg [5:0]  st, st_inv;
    reg [511:0] tx_frame_q;
    (* keep = "true" *) reg [15:0] tx_frame_cq;
    reg [15:0]  leaf_q;
    reg         chain_q;

    assign locked_tx_frame = tx_frame_q;
    assign busy = (st != HUD_IDLE) && (st != HUD_TAMPER);

    // Unpack canonical 64-byte transaction frame
    wire [7:0]   tx_type   = tx_frame_q[511:504];
    wire [15:0]  chain_id  = tx_frame_q[503:488];
    wire [7:0]   asset_id  = tx_frame_q[487:480];
    wire [31:0]  tx_nonce  = tx_frame_q[479:448];
    wire [63:0]  tx_amount = tx_frame_q[447:384];
    wire [31:0]  tx_fee    = tx_frame_q[383:352];
    wire [255:0] tx_to     = tx_frame_q[351:96];
    wire [95:0]  tx_memo   = tx_frame_q[95:0];
    wire         is_danger = (tx_type == 8'h03);

    function [15:0] fold16_512;
        input [511:0] v;
        integer k;
        reg [15:0] a;
        begin
            a = 16'd0;
            for (k = 0; k < 32; k = k + 1) a = a ^ v[k*16 +: 16];
            fold16_512 = a;
        end
    endfunction

    // Dual-rail + FSM + checksum fault monitor
    wire st_valid = (st == HUD_IDLE) || (st == HUD_LOCKED) || (st == HUD_DRAWING) ||
                    (st == HUD_WAITBTN) || (st == HUD_HASHING) || (st == HUD_TAMPER);
    wire rail_fault = (st != ~st_inv) || !st_valid ||
                      (tx_lock_m == tx_lock_s_n) ||
                      (disp_done_m == disp_done_s_n) ||
                      (wysiwys_ok_m == wysiwys_ok_s_n) ||
                      (tx_lock_m && (fold16_512(tx_frame_q) != tx_frame_cq));

    // Evil-MCU mid-render frame-swap detector!
    wire evil_mcu_swap = host_tx_we && (tx_lock_m || !tx_lock_s_n || st != HUD_IDLE);

    // ------------------------------------------------------------------------
    // Hardware Double-Dabble Binary-to-BCD Engine (64-bit -> 16 BCD digits!)
    // Also converts 32-bit fee -> 10 BCD digits!
    // ------------------------------------------------------------------------
    reg [6:0]  bcd_step;
    reg [63:0] bcd_bin_a;
    reg [63:0] bcd_amt; // 16 BCD nibbles (8 integer + 8 fractional)
    reg [31:0] bcd_bin_f;
    reg [39:0] bcd_fee; // 10 BCD nibbles (2 integer + 8 fractional)

    function [63:0] dd_add3_64;
        input [63:0] b;
        integer i;
        reg [3:0] nib;
        begin
            dd_add3_64 = b;
            for (i = 0; i < 16; i = i + 1) begin
                nib = b[i*4 +: 4];
                dd_add3_64[i*4 +: 4] = (nib >= 4'd5) ? (nib + 4'd3) : nib;
            end
        end
    endfunction

    function [39:0] dd_add3_40;
        input [39:0] b;
        integer i;
        reg [3:0] nib;
        begin
            dd_add3_40 = b;
            for (i = 0; i < 10; i = i + 1) begin
                nib = b[i*4 +: 4];
                dd_add3_40[i*4 +: 4] = (nib >= 4'd5) ? (nib + 4'd3) : nib;
            end
        end
    endfunction

    wire [63:0] bcd_amt_adj = dd_add3_64(bcd_amt);
    wire [39:0] bcd_fee_adj = dd_add3_40(bcd_fee);

    // ------------------------------------------------------------------------
    // Compact Zero-CPU 5x7 ASCII Font ROM (Pure Combinational LUT!)
    // Returns 5-bit row pattern for glyph `ch` at glyph-row `gy` (0..6)
    // ------------------------------------------------------------------------
    function [4:0] font5x7;
        input [7:0] ch;
        input [2:0] gy;
        begin
            font5x7 = 5'b00000;
            case (ch)
                "0": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b10011; 3:font5x7=5'b10101; 4:font5x7=5'b11001; 5:font5x7=5'b10001; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "1": case (gy) 0:font5x7=5'b00100; 1:font5x7=5'b01100; 2:font5x7=5'b00100; 3:font5x7=5'b00100; 4:font5x7=5'b00100; 5:font5x7=5'b00100; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "2": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b00001; 3:font5x7=5'b00110; 4:font5x7=5'b01000; 5:font5x7=5'b10000; 6:font5x7=5'b11111; default:font5x7=0; endcase
                "3": case (gy) 0:font5x7=5'b11110; 1:font5x7=5'b00001; 2:font5x7=5'b00001; 3:font5x7=5'b01110; 4:font5x7=5'b00001; 5:font5x7=5'b00001; 6:font5x7=5'b11110; default:font5x7=0; endcase
                "4": case (gy) 0:font5x7=5'b00010; 1:font5x7=5'b00110; 2:font5x7=5'b01010; 3:font5x7=5'b10010; 4:font5x7=5'b11111; 5:font5x7=5'b00010; 6:font5x7=5'b00010; default:font5x7=0; endcase
                "5": case (gy) 0:font5x7=5'b11111; 1:font5x7=5'b10000; 2:font5x7=5'b11110; 3:font5x7=5'b00001; 4:font5x7=5'b00001; 5:font5x7=5'b10001; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "6": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10000; 2:font5x7=5'b11110; 3:font5x7=5'b10001; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "7": case (gy) 0:font5x7=5'b11111; 1:font5x7=5'b00001; 2:font5x7=5'b00010; 3:font5x7=5'b00100; 4:font5x7=5'b01000; 5:font5x7=5'b01000; 6:font5x7=5'b01000; default:font5x7=0; endcase
                "8": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b01110; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "9": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b01111; 4:font5x7=5'b00001; 5:font5x7=5'b00010; 6:font5x7=5'b01100; default:font5x7=0; endcase
                "A": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b11111; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b10001; default:font5x7=0; endcase
                "B": case (gy) 0:font5x7=5'b11110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b11110; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b11110; default:font5x7=0; endcase
                "C": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b10000; 3:font5x7=5'b10000; 4:font5x7=5'b10000; 5:font5x7=5'b10001; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "D": case (gy) 0:font5x7=5'b11110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b10001; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b11110; default:font5x7=0; endcase
                "E": case (gy) 0:font5x7=5'b11111; 1:font5x7=5'b10000; 2:font5x7=5'b10000; 3:font5x7=5'b11110; 4:font5x7=5'b10000; 5:font5x7=5'b10000; 6:font5x7=5'b11111; default:font5x7=0; endcase
                "F": case (gy) 0:font5x7=5'b11111; 1:font5x7=5'b10000; 2:font5x7=5'b10000; 3:font5x7=5'b11110; 4:font5x7=5'b10000; 5:font5x7=5'b10000; 6:font5x7=5'b10000; default:font5x7=0; endcase
                "G": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b10000; 3:font5x7=5'b10111; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "H": case (gy) 0:font5x7=5'b10001; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b11111; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b10001; default:font5x7=0; endcase
                "I": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b00100; 2:font5x7=5'b00100; 3:font5x7=5'b00100; 4:font5x7=5'b00100; 5:font5x7=5'b00100; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "L": case (gy) 0:font5x7=5'b10000; 1:font5x7=5'b10000; 2:font5x7=5'b10000; 3:font5x7=5'b10000; 4:font5x7=5'b10000; 5:font5x7=5'b10000; 6:font5x7=5'b11111; default:font5x7=0; endcase
                "M": case (gy) 0:font5x7=5'b10001; 1:font5x7=5'b11011; 2:font5x7=5'b10101; 3:font5x7=5'b10101; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b10001; default:font5x7=0; endcase
                "N": case (gy) 0:font5x7=5'b10001; 1:font5x7=5'b11001; 2:font5x7=5'b10101; 3:font5x7=5'b10011; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b10001; default:font5x7=0; endcase
                "O": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b10001; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "P": case (gy) 0:font5x7=5'b11110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b11110; 4:font5x7=5'b10000; 5:font5x7=5'b10000; 6:font5x7=5'b10000; default:font5x7=0; endcase
                "Q": case (gy) 0:font5x7=5'b01110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b10001; 4:font5x7=5'b10101; 5:font5x7=5'b10010; 6:font5x7=5'b01101; default:font5x7=0; endcase
                "R": case (gy) 0:font5x7=5'b11110; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b11110; 4:font5x7=5'b10100; 5:font5x7=5'b10010; 6:font5x7=5'b10001; default:font5x7=0; endcase
                "S": case (gy) 0:font5x7=5'b01111; 1:font5x7=5'b10000; 2:font5x7=5'b10000; 3:font5x7=5'b01110; 4:font5x7=5'b00001; 5:font5x7=5'b00001; 6:font5x7=5'b11110; default:font5x7=0; endcase
                "T": case (gy) 0:font5x7=5'b11111; 1:font5x7=5'b00100; 2:font5x7=5'b00100; 3:font5x7=5'b00100; 4:font5x7=5'b00100; 5:font5x7=5'b00100; 6:font5x7=5'b00100; default:font5x7=0; endcase
                "U": case (gy) 0:font5x7=5'b10001; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b10001; 4:font5x7=5'b10001; 5:font5x7=5'b10001; 6:font5x7=5'b01110; default:font5x7=0; endcase
                "V": case (gy) 0:font5x7=5'b10001; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b10001; 4:font5x7=5'b10001; 5:font5x7=5'b01010; 6:font5x7=5'b00100; default:font5x7=0; endcase
                "W": case (gy) 0:font5x7=5'b10001; 1:font5x7=5'b10001; 2:font5x7=5'b10001; 3:font5x7=5'b10101; 4:font5x7=5'b10101; 5:font5x7=5'b11011; 6:font5x7=5'b10001; default:font5x7=0; endcase
                "X": case (gy) 0:font5x7=5'b10001; 1:font5x7=5'b10001; 2:font5x7=5'b01010; 3:font5x7=5'b00100; 4:font5x7=5'b01010; 5:font5x7=5'b10001; 6:font5x7=5'b10001; default:font5x7=0; endcase
                "Y": case (gy) 0:font5x7=5'b10001; 1:font5x7=5'b10001; 2:font5x7=5'b01010; 3:font5x7=5'b00100; 4:font5x7=5'b00100; 5:font5x7=5'b00100; 6:font5x7=5'b00100; default:font5x7=0; endcase
                "Z": case (gy) 0:font5x7=5'b11111; 1:font5x7=5'b00001; 2:font5x7=5'b00010; 3:font5x7=5'b00100; 4:font5x7=5'b01000; 5:font5x7=5'b10000; 6:font5x7=5'b11111; default:font5x7=0; endcase
                ":": case (gy) 1:font5x7=5'b00100; 2:font5x7=5'b00100; 4:font5x7=5'b00100; 5:font5x7=5'b00100; default:font5x7=0; endcase
                ".": case (gy) 5:font5x7=5'b00100; 6:font5x7=5'b00100; default:font5x7=0; endcase
                "-": case (gy) 3:font5x7=5'b11111; default:font5x7=0; endcase
                "!": case (gy) 0:font5x7=5'b00100; 1:font5x7=5'b00100; 2:font5x7=5'b00100; 3:font5x7=5'b00100; 4:font5x7=5'b00100; 6:font5x7=5'b00100; default:font5x7=0; endcase
                default: font5x7 = 5'b00000;
            endcase
        end
    endfunction

    function [7:0] hex_char;
        input [3:0] n;
        begin
            hex_char = (n < 4'd10) ? (8'd48 + {4'd0, n}) : (8'd55 + {4'd0, n});
        end
    endfunction

    // ------------------------------------------------------------------------
    // Pure-Combinational 20x10 Character Grid Generator (Zero Framebuffer RAM!)
    // Pixel (px, py) in [0..239] x [0..159] -> char cell (col = px/12, row = py/16)
    // ------------------------------------------------------------------------
    reg [7:0]  px; // 0..239
    reg [7:0]  py; // 0..159
    reg [4:0]  char_col; // 0..19 (tracks px/12 without hardware division!)
    reg [3:0]  cell_x;   // 0..11
    wire [3:0] char_row = py[7:4]; // py / 16 (0..9)
    wire [3:0] cell_y   = py[3:0]; // py % 16 (0..15)

    // Decode chain & asset 4-char labels purely in gates
    wire [31:0] chain_str = (chain_id == 16'h0001) ? "BTC " :
                            (chain_id == 16'h003C) ? "ETH " :
                            (chain_id == 16'h0539) ? "HYPE" :
                            (chain_id == 16'h01F5) ? "SOL " :
                            (chain_id == 16'h4952) ? "IRON" : "UNKN";
    wire [31:0] asset_str = (asset_id == 8'h01) ? "BTC " :
                            (asset_id == 8'h02) ? "ETH " :
                            (asset_id == 8'h03) ? "USDC" :
                            (asset_id == 8'h04) ? "HYPE" :
                            (asset_id == 8'h05) ? "IRON" : "UNKN";

    // Select ASCII char at (char_row, char_col) directly from locked_tx_frame & BCD regs!
    reg [7:0] cur_ch;
    always @(*) begin
        cur_ch = " ";
        case (char_row)
            4'd0: begin // Top Banner
                if (is_danger) begin
                    case (char_col)
                        1:cur_ch="!"; 2:cur_ch="!"; 4:cur_ch="D"; 5:cur_ch="A"; 6:cur_ch="N"; 7:cur_ch="G";
                        8:cur_ch="E"; 9:cur_ch="R"; 11:cur_ch="G"; 12:cur_ch="R"; 13:cur_ch="A"; 14:cur_ch="N";
                        15:cur_ch="T"; 17:cur_ch="!"; 18:cur_ch="!"; default: cur_ch=" ";
                    endcase
                end else begin
                    case (char_col)
                        1:cur_ch="I"; 2:cur_ch="R"; 3:cur_ch="O"; 4:cur_ch="N"; 5:cur_ch="S"; 6:cur_ch="E";
                        7:cur_ch="-"; 8:cur_ch="0"; 9:cur_ch="6"; 11:cur_ch="W"; 12:cur_ch="Y"; 13:cur_ch="S";
                        14:cur_ch="I"; 15:cur_ch="W"; 16:cur_ch="Y"; 17:cur_ch="S"; default: cur_ch=" ";
                    endcase
                end
            end
            4'd1: begin // TYPE & SE-CHAIN mode row
                case (char_col)
                    0:cur_ch="T"; 1:cur_ch="Y"; 2:cur_ch="P"; 3:cur_ch=":";
                    4:  cur_ch = (tx_type==8'h01)?"S":(tx_type==8'h02)?"P":"D";
                    5:  cur_ch = (tx_type==8'h01)?"E":(tx_type==8'h02)?"Q":"A";
                    6:  cur_ch = (tx_type==8'h01)?"N":(tx_type==8'h02)?" ":"N";
                    7:  cur_ch = (tx_type==8'h01)?"D":(tx_type==8'h02)?"V":"G";
                    8:  cur_ch = (tx_type==8'h02)?"A":(tx_type==8'h03)?"E":" ";
                    9:  cur_ch = (tx_type==8'h02)?"U":(tx_type==8'h03)?"R":" ";
                    10: cur_ch = (tx_type==8'h02)?"L":" ";
                    11: cur_ch = (tx_type==8'h02)?"T":" ";
                    13: cur_ch = "S"; 14: cur_ch = "E"; 15: cur_ch = ":";
                    16: cur_ch = chain_q ? "M" : "S";
                    17: cur_ch = chain_q ? "U" : "O";
                    18: cur_ch = chain_q ? "L" : "L";
                    19: cur_ch = chain_q ? "T" : "O";
                    default: cur_ch=" ";
                endcase
            end
            4'd2: begin // CHAIN & ASSET row
                case (char_col)
                    0:cur_ch="C"; 1:cur_ch="H"; 2:cur_ch=":";
                    3:cur_ch=chain_str[31:24]; 4:cur_ch=chain_str[23:16]; 5:cur_ch=chain_str[15:8]; 6:cur_ch=chain_str[7:0];
                    9:cur_ch="A"; 10:cur_ch="S"; 11:cur_ch=":";
                    12:cur_ch=asset_str[31:24]; 13:cur_ch=asset_str[23:16]; 14:cur_ch=asset_str[15:8]; 15:cur_ch=asset_str[7:0];
                    default: cur_ch=" ";
                endcase
            end
            4'd3: begin // AMT: XXXXXX.XXXXXXXX (6 int + dot + 8 frac digits from bcd_amt!)
                case (char_col)
                    0:cur_ch="A"; 1:cur_ch="M"; 2:cur_ch="T"; 3:cur_ch=":";
                    5:cur_ch=hex_char(bcd_amt[55:52]);  6:cur_ch=hex_char(bcd_amt[51:48]);
                    7:cur_ch=hex_char(bcd_amt[47:44]);  8:cur_ch=hex_char(bcd_amt[43:40]);
                    9:cur_ch=hex_char(bcd_amt[39:36]);  10:cur_ch=hex_char(bcd_amt[35:32]);
                    11:cur_ch=".";
                    12:cur_ch=hex_char(bcd_amt[31:28]); 13:cur_ch=hex_char(bcd_amt[27:24]);
                    14:cur_ch=hex_char(bcd_amt[23:20]); 15:cur_ch=hex_char(bcd_amt[19:16]);
                    16:cur_ch=hex_char(bcd_amt[15:12]); 17:cur_ch=hex_char(bcd_amt[11:8]);
                    18:cur_ch=hex_char(bcd_amt[7:4]);   19:cur_ch=hex_char(bcd_amt[3:0]);
                    default: cur_ch=" ";
                endcase
            end
            4'd4: begin // FEE: XX.XXXXXXXX
                case (char_col)
                    0:cur_ch="F"; 1:cur_ch="E"; 2:cur_ch="E"; 3:cur_ch=":";
                    9:cur_ch=hex_char(bcd_fee[39:36]);  10:cur_ch=hex_char(bcd_fee[35:32]);
                    11:cur_ch=".";
                    12:cur_ch=hex_char(bcd_fee[31:28]); 13:cur_ch=hex_char(bcd_fee[27:24]);
                    14:cur_ch=hex_char(bcd_fee[23:20]); 15:cur_ch=hex_char(bcd_fee[19:16]);
                    16:cur_ch=hex_char(bcd_fee[15:12]); 17:cur_ch=hex_char(bcd_fee[11:8]);
                    18:cur_ch=hex_char(bcd_fee[7:4]);   19:cur_ch=hex_char(bcd_fee[3:0]);
                    default: cur_ch=" ";
                endcase
            end
            4'd5: begin // TO: upper 64 bits (16 hex chars)
                case (char_col)
                    0:cur_ch="T"; 1:cur_ch="O"; 2:cur_ch=":";
                    default: if (char_col >= 5'd4 && char_col <= 5'd19)
                        cur_ch = hex_char(tx_to[255 - (char_col - 5'd4)*4 -: 4]);
                endcase
            end
            4'd6: begin // TO: next 64 bits (16 hex chars)
                if (char_col >= 5'd4 && char_col <= 5'd19)
                    cur_ch = hex_char(tx_to[191 - (char_col - 5'd4)*4 -: 4]);
            end
            4'd7: begin // NONCE: XXXXXXXX L:XXXX
                case (char_col)
                    0:cur_ch="N"; 1:cur_ch=":";
                    2:cur_ch=hex_char(tx_nonce[31:28]); 3:cur_ch=hex_char(tx_nonce[27:24]);
                    4:cur_ch=hex_char(tx_nonce[23:20]); 5:cur_ch=hex_char(tx_nonce[19:16]);
                    6:cur_ch=hex_char(tx_nonce[15:12]); 7:cur_ch=hex_char(tx_nonce[11:8]);
                    8:cur_ch=hex_char(tx_nonce[7:4]);   9:cur_ch=hex_char(tx_nonce[3:0]);
                    12:cur_ch="L"; 13:cur_ch="F"; 14:cur_ch=":";
                    15:cur_ch=hex_char(leaf_q[15:12]);  16:cur_ch=hex_char(leaf_q[11:8]);
                    17:cur_ch=hex_char(leaf_q[7:4]);    18:cur_ch=hex_char(leaf_q[3:0]);
                    default: cur_ch=" ";
                endcase
            end
            4'd8: begin // MEMO: upper 48 bits (12 hex chars)
                case (char_col)
                    0:cur_ch="M"; 1:cur_ch="E"; 2:cur_ch="M"; 3:cur_ch=":";
                    default: if (char_col >= 5'd5 && char_col <= 5'd16)
                        cur_ch = hex_char(tx_memo[95 - (char_col - 5'd5)*4 -: 4]);
                endcase
            end
            4'd9: begin // Bottom Confirm Bar
                if (is_danger) begin
                    case (char_col)
                        1:cur_ch="H"; 2:cur_ch="O"; 3:cur_ch="L"; 4:cur_ch="D"; 6:cur_ch="3"; 7:cur_ch="X";
                        9:cur_ch="B"; 10:cur_ch="T"; 11:cur_ch="N"; 13:cur_ch="D"; 14:cur_ch="A"; 15:cur_ch="N";
                        16:cur_ch="G"; 17:cur_ch="E"; 18:cur_ch="R"; default: cur_ch=" ";
                    endcase
                end else begin
                    case (char_col)
                        0:cur_ch="H"; 1:cur_ch="O"; 2:cur_ch="L"; 3:cur_ch="D"; 5:cur_ch="H"; 6:cur_ch="W";
                        8:cur_ch="B"; 9:cur_ch="T"; 10:cur_ch="N"; 12:cur_ch="T"; 13:cur_ch="O";
                        15:cur_ch="S"; 16:cur_ch="I"; 17:cur_ch="G"; 18:cur_ch="N"; default: cur_ch=" ";
                    endcase
                end
            end
            default: cur_ch = " ";
        endcase
    end

    // 2x integer pixel scaling of 5x7 glyph inside 12x16 character box:
    //   gx = (cell_x - 1) >> 1 (valid for cell_x in 1..10 -> gx in 0..4)
    //   gy = (cell_y - 1) >> 1 (valid for cell_y in 1..14 -> gy in 0..6)
    wire in_glyph = (cell_x >= 4'd1 && cell_x <= 4'd10) && (cell_y >= 4'd1 && cell_y <= 4'd14);
    wire [2:0] gx = (cell_x - 4'd1) >> 1;
    wire [2:0] gy = (cell_y - 4'd1) >> 1;
    wire [4:0] glyph_row = font5x7(cur_ch, gy);
    wire       fg_on = in_glyph && glyph_row[3'd4 - gx];

    // RGB565 Obsidian / Emerald / Gold / Crimson Palette!
    localparam [15:0] COL_BG       = 16'h0841; // Deep Obsidian (#080808)
    localparam [15:0] COL_EMERALD  = 16'h0734; // Ironbond Emerald (#00E5A0)
    localparam [15:0] COL_CRIMSON  = 16'hF94A; // Danger Crimson (#FF2A55)
    localparam [15:0] COL_GOLD     = 16'hFDC0; // Accent Gold (#FFB800)
    localparam [15:0] COL_CYAN     = 16'h367F; // Bright Cyan (#38CEFF)
    localparam [15:0] COL_WHITE    = 16'hFFFF; // Crisp White

    wire [15:0] bg_col = (char_row == 4'd0) ? (is_danger ? COL_CRIMSON : COL_EMERALD) :
                         (char_row == 4'd9) ? (is_danger ? COL_CRIMSON : COL_GOLD)    : COL_BG;
    wire [15:0] fg_col = (char_row == 4'd0 || char_row == 4'd9) ? COL_BG :
                         (char_row == 4'd3) ? COL_EMERALD :
                         (char_row == 4'd5 || char_row == 4'd6) ? COL_CYAN : COL_WHITE;
    wire [15:0] cur_rgb565 = fg_on ? fg_col : bg_col;

    // ------------------------------------------------------------------------
    // ST7789V SPI Bit-Shifter (1-byte RAMWR 0x2C command + 38,400 RGB565 pixels!)
    // ------------------------------------------------------------------------
    reg        spi_hdr_done;
    reg        spi_load;   // 1-cycle clean pixel setup after (px, py) advances (zero 1-px shift!)
    reg        spi_finish; // 1-cycle clean CS_N deassert AFTER last bit's rising SCK edge!
    reg [15:0] spi_shreg;
    reg [4:0]  spi_bits;  // 8 bits for cmd, 16 bits per RGB565 pixel
    reg        spi_phase; // 0 = drive MOSI + SCK=0, 1 = raise SCK=1

    // Physical Button Hold Counter (requires 3x hold time on DANGER_GRANT!)
    reg [25:0] hold_cnt;
    wire [25:0] hold_target = is_danger ? (BASE_HOLD_CYCLES * 3) : BASE_HOLD_CYCLES;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= HUD_IDLE; st_inv <= ~HUD_IDLE;
            tx_frame_q <= 512'd0; tx_frame_cq <= 16'd0; leaf_q <= 16'd0; chain_q <= 1'b0;
            tx_lock_m <= 1'b0; tx_lock_s_n <= 1'b1;
            disp_done_m <= 1'b0; disp_done_s_n <= 1'b1;
            wysiwys_ok_m <= 1'b0; wysiwys_ok_s_n <= 1'b1;
            tamper_alarm <= 1'b0;
            disp_sck <= 1'b0; disp_mosi <= 1'b0; disp_dc <= 1'b0; disp_cs_n <= 1'b1;
            bcd_step <= 7'd0; bcd_bin_a <= 64'd0; bcd_amt <= 64'd0; bcd_bin_f <= 32'd0; bcd_fee <= 40'd0;
            px <= 8'd0; py <= 8'd0; char_col <= 5'd0; cell_x <= 4'd0;
            spi_hdr_done <= 1'b0; spi_load <= 1'b0; spi_finish <= 1'b0; spi_shreg <= 16'd0; spi_bits <= 5'd0; spi_phase <= 1'b0;
            hold_cnt <= 26'd0;
        end else if (tamper_alarm || rail_fault || evil_mcu_swap) begin
            tamper_alarm <= 1'b1;
            st <= HUD_TAMPER; st_inv <= ~HUD_TAMPER;
            tx_lock_m <= 1'b0; tx_lock_s_n <= 1'b1;
            disp_done_m <= 1'b0; disp_done_s_n <= 1'b1;
            wysiwys_ok_m <= 1'b0; wysiwys_ok_s_n <= 1'b1;
            tx_frame_q <= 512'd0; tx_frame_cq <= 16'd0;
            disp_sck <= 1'b0; disp_cs_n <= 1'b1;
        end else begin
            case (st)
                HUD_IDLE: begin
                    disp_sck <= 1'b0; disp_cs_n <= 1'b1;
                    tx_lock_m <= 1'b0; tx_lock_s_n <= 1'b1;
                    disp_done_m <= 1'b0; disp_done_s_n <= 1'b1;
                    wysiwys_ok_m <= 1'b0; wysiwys_ok_s_n <= 1'b1;
                    hold_cnt <= 26'd0;
                    if (host_tx_we) begin
                        tx_frame_q[host_tx_widx * 32 +: 32] <= host_tx_wdata;
                    end else if (cmd_display) begin
                        // Atomically lock tx_frame + snapshot fold16 integrity checksum BEFORE pixel 0!
                        tx_lock_m   <= 1'b1;
                        tx_lock_s_n <= 1'b0;
                        tx_frame_cq <= fold16_512(tx_frame_q);
                        leaf_q      <= leaf_idx_in;
                        chain_q     <= ext_chain_en;
                        bcd_bin_a   <= tx_amount;
                        bcd_amt     <= 64'd0;
                        bcd_bin_f   <= tx_fee;
                        bcd_fee     <= 40'd0;
                        bcd_step    <= 7'd0;
                        st <= HUD_LOCKED; st_inv <= ~HUD_LOCKED;
                    end
                end

                HUD_LOCKED: begin
                    // 64 cycles Double-Dabble hardware Binary -> BCD conversion
                    bcd_amt   <= {bcd_amt_adj[62:0], bcd_bin_a[63]};
                    bcd_bin_a <= {bcd_bin_a[62:0], 1'b0};
                    if (bcd_step < 7'd32) begin
                        bcd_fee   <= {bcd_fee_adj[38:0], bcd_bin_f[31]};
                        bcd_bin_f <= {bcd_bin_f[30:0], 1'b0};
                    end
                    if (bcd_step == 7'd63) begin
                        // Start ST7789V RAMWR (0x2C) SPI command + 240x160 pixel stream!
                        px <= 8'd0; py <= 8'd0; char_col <= 5'd0; cell_x <= 4'd0;
                        disp_cs_n    <= 1'b0;
                        disp_dc      <= 1'b0; // Command mode for 0x2C (RAMWR)
                        spi_hdr_done <= 1'b0;
                        spi_load     <= 1'b0;
                        spi_finish   <= 1'b0;
                        spi_shreg    <= 16'h2C00;
                        spi_bits     <= 5'd8;
                        spi_phase    <= 1'b0;
                        st <= HUD_DRAWING; st_inv <= ~HUD_DRAWING;
                    end else begin
                        bcd_step <= bcd_step + 7'd1;
                    end
                end

                HUD_DRAWING: begin
                    if (spi_finish) begin
                        // Last bit's rising SCK edge completed -> cleanly drop SCK & raise CS_N!
                        disp_sck      <= 1'b0;
                        disp_cs_n     <= 1'b1;
                        disp_done_m   <= 1'b1;
                        disp_done_s_n <= 1'b0;
                        hold_cnt      <= 26'd0;
                        spi_finish    <= 1'b0;
                        st <= HUD_WAITBTN; st_inv <= ~HUD_WAITBTN;
                    end else if (spi_load) begin
                        // 1-cycle clean setup: cur_rgb565 reflects updated (px, py) with ZERO off-by-one!
                        // Also transitions disp_dc 0->1 safely while disp_sck==0 (exact ST7789V spec!)
                        disp_sck  <= 1'b0;
                        disp_dc   <= 1'b1;
                        spi_shreg <= cur_rgb565;
                        spi_bits  <= 5'd16;
                        spi_phase <= 1'b0;
                        spi_load  <= 1'b0;
                    end else if (!spi_phase) begin
                        disp_sck  <= 1'b0;
                        disp_mosi <= spi_shreg[15];
                        spi_phase <= 1'b1;
                    end else begin
                        disp_sck  <= 1'b1;
                        spi_phase <= 1'b0;
                        if (spi_bits > 5'd1) begin
                            spi_shreg <= {spi_shreg[14:0], 1'b0};
                            spi_bits  <= spi_bits - 5'd1;
                        end else if (!spi_hdr_done) begin
                            // Keep disp_dc=0 through 8th rising edge of 0x2C; switch on next spi_load cycle!
                            spi_hdr_done <= 1'b1;
                            spi_load     <= 1'b1;
                        end else begin
                            // Finished current pixel -> advance (px, py) across 240 x 160!
                            if (px == PIX_MAX_X && py == PIX_MAX_Y) begin
                                spi_finish <= 1'b1;
                            end else begin
                                if (px == PIX_MAX_X) begin
                                    px <= 8'd0; char_col <= 5'd0; cell_x <= 4'd0;
                                    py <= py + 8'd1;
                                end else begin
                                    px <= px + 8'd1;
                                    if (cell_x == 4'd11) begin
                                        cell_x   <= 4'd0;
                                        char_col <= char_col + 5'd1;
                                    end else begin
                                        cell_x <= cell_x + 4'd1;
                                    end
                                end
                                spi_load <= 1'b1;
                            end
                        end
                    end
                end

                HUD_WAITBTN: begin
                    disp_sck <= 1'b0; disp_cs_n <= 1'b1;
                    if (!btn_cancel_n || cmd_clear) begin
                        tx_lock_m <= 1'b0; tx_lock_s_n <= 1'b1;
                        disp_done_m <= 1'b0; disp_done_s_n <= 1'b1;
                        tx_frame_q <= 512'd0; tx_frame_cq <= 16'd0;
                        st <= HUD_IDLE; st_inv <= ~HUD_IDLE;
                    end else if (!btn_confirm_n) begin
                        if (hold_cnt + 26'd1 >= hold_target) begin
                            wysiwys_ok_m   <= 1'b1;
                            wysiwys_ok_s_n <= 1'b0;
                            st <= HUD_HASHING; st_inv <= ~HUD_HASHING;
                        end else begin
                            hold_cnt <= hold_cnt + 26'd1;
                        end
                    end else begin
                        hold_cnt <= 26'd0; // Continuous press required!
                    end
                end

                HUD_HASHING: begin
                    // Stay locked & confirmed while IronSign-256-CA v3 hashes & signs tx_frame_q!
                    if (cmd_clear) begin
                        tx_lock_m <= 1'b0; tx_lock_s_n <= 1'b1;
                        disp_done_m <= 1'b0; disp_done_s_n <= 1'b1;
                        wysiwys_ok_m <= 1'b0; wysiwys_ok_s_n <= 1'b1;
                        tx_frame_q <= 512'd0; tx_frame_cq <= 16'd0;
                        st <= HUD_IDLE; st_inv <= ~HUD_IDLE;
                    end
                end

                default: begin
                    tamper_alarm <= 1'b1;
                    st <= HUD_TAMPER; st_inv <= ~HUD_TAMPER;
                end
            endcase
        end
    end

`ifdef FORMAL
    // Unbounded Formal Proofs (SymbiYosys + Z3 k-induction, t = 0..infinity!)
    reg        f_past_valid = 1'b0;
    reg [7:0]  f_confirm_streak = 8'd0;

    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!f_past_valid) assume(!rst_n);

        if (!rst_n || tamper_alarm || !disp_done_m || btn_confirm_n || !btn_cancel_n || cmd_clear || st != HUD_WAITBTN) begin
            f_confirm_streak <= 8'd0;
        end else if (f_confirm_streak < 8'hFF) begin
            f_confirm_streak <= f_confirm_streak + 8'd1;
        end

        if (f_past_valid && rst_n && $past(rst_n)) begin
            // Inductive invariants of FSM & dual-rail tokens
            assert(st == ~st_inv);
            assert(st_valid);
            assert(tx_lock_m != tx_lock_s_n);
            assert(disp_done_m != disp_done_s_n);
            assert(wysiwys_ok_m != wysiwys_ok_s_n);
            if (st == HUD_IDLE) begin
                assert(!tx_lock_m && !disp_done_m && !wysiwys_ok_m && !tamper_alarm);
            end
            if (st == HUD_LOCKED || st == HUD_DRAWING) begin
                assert(tx_lock_m && !disp_done_m && !wysiwys_ok_m && !tamper_alarm);
                assert(fold16_512(tx_frame_q) == tx_frame_cq);
            end
            if (st == HUD_WAITBTN) begin
                assert(tx_lock_m && disp_done_m && !wysiwys_ok_m && !tamper_alarm);
                assert(fold16_512(tx_frame_q) == tx_frame_cq);
                assert(hold_cnt == {18'd0, f_confirm_streak});
                assert(hold_cnt < hold_target);
            end
            if (st == HUD_HASHING) begin
                assert(tx_lock_m && disp_done_m && wysiwys_ok_m && !tamper_alarm);
                assert(fold16_512(tx_frame_q) == tx_frame_cq);
            end
            if (st == HUD_TAMPER) begin
                assert(tamper_alarm && !tx_lock_m && !disp_done_m && !wysiwys_ok_m);
                assert(tx_frame_q == 512'd0);
            end

            // P3: NEVER confirm WYSIWYS without active tx_lock AND completed display!
            if (wysiwys_ok_m) begin
                assert(tx_lock_m && !tx_lock_s_n);
                assert(disp_done_m && !disp_done_s_n);
                assert(!tamper_alarm);
            end

            // P1: While locked (and staying locked without tamper/clear), locked_tx_frame is IMMUTABLE!
            if ($past(tx_lock_m) && tx_lock_m && !tamper_alarm) begin
                assert(locked_tx_frame == $past(locked_tx_frame));
            end

            // P2: Evil-MCU host_tx_we while locked ALWAYS trips tamper_alarm & kills wysiwys_ok!
            if ($past(tx_lock_m) && $past(host_tx_we)) begin
                assert(tamper_alarm);
                assert(!wysiwys_ok_m && wysiwys_ok_s_n);
                assert(locked_tx_frame == 512'd0);
            end

            // P4: DANGER_GRANT (tx_type == 8'h03) requires 3x continuous physical hold!
            if (wysiwys_ok_m && !$past(wysiwys_ok_m)) begin
                if (locked_tx_frame[511:504] == 8'h03) begin
                    assert($past(f_confirm_streak) >= (BASE_HOLD_CYCLES * 3 - 1));
                end else begin
                    assert($past(f_confirm_streak) >= (BASE_HOLD_CYCLES - 1));
                end
            end

            // P6: Tamper alarm is strictly fail-closed & sticky until reset!
            if ($past(tamper_alarm)) begin
                assert(tamper_alarm && !wysiwys_ok_m && !tx_lock_m);
            end
        end
    end
`endif
endmodule
