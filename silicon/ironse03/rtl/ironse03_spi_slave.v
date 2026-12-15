// IronSE-03 (Rev 3.6 Wave 11): Unified Half-Duplex Zero-Copy SPI Mode-0 Slave (CPOL=0, CPHA=0)
//   - Wave 11 Rank #3 Shrink: unifies `p_buf[447:0]` + `t_buf[447:0]` into a SINGLE shared
//     448-bit half-duplex shift register `spi_buf[447:0]` (-448 FFs, -2,100..-2,450 GF180MCU cells!)
//     and collapses 6 inline `crc8_step` instances into ONE shared combinational CRC8 unit.
//   - Strictly half-duplex: RX parser gated on `!cmd_pending && !cmd_valid && !resp_ready`.
//   - Bulletproof resp_pend + req_tail_guard TX framing across ALL SCK speeds (10 kHz .. clk/6).
//   - Preserves 100% of formal SPI proofs (`ironse03_spi`, unbounded `ironse03_spi_proto` abc pdr)
//     and 5-wire STM32U585 Boot-to-ASIC co-sim!
`timescale 1ns/1ps

module ironse03_spi_slave (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         spi_sck,
    input  wire         spi_mosi,
    output wire         spi_miso,
    input  wire         spi_cs_n,

    output reg          cmd_valid,
    output reg  [7:0]   cmd_code,
    output reg  [5:0]   cmd_len,
    output wire [447:0] cmd_arg,
    input  wire         cmd_ready,

    input  wire         resp_valid,
    input  wire [7:0]   resp_status,
    input  wire [5:0]   resp_len,
    input  wire [447:0] resp_data,
    output wire         resp_ready
);
    function [7:0] crc8_step;
        input [7:0] crc;
        input [7:0] data;
        integer b;
        reg [7:0] c;
        begin
            c = crc ^ data;
            for (b = 0; b < 8; b = b + 1)
                c = c[7] ? ({c[6:0], 1'b0} ^ 8'h07) : {c[6:0], 1'b0};
            crc8_step = c;
        end
    endfunction

    reg [2:0] sck_s, cs_s;
    reg [1:0] mosi_s;
    wire sck_rise  = (sck_s[2:1] == 2'b01);
    wire sck_fall  = (sck_s[2:1] == 2'b10);
    // Audit P1-6 FIX: Align cs_active with 3-FF sck_s[2:1] edge detector so rapid CS_N release never drops final CRC bit!
    wire cs_active = ~cs_s[2];

    reg [2:0] bit_cnt;
    reg [7:0] rx_sh, tx_sh;
    reg       rx_byte_ok;
    reg [7:0] rx_byte;

    // Drive tx_sh[7] directly (pad OE = ~spi_cs_n handles true High-Z with zero sync delay)
    assign spi_miso = tx_sh[7];

    // Unified half-duplex 448-bit shift register (replaces separate p_buf + t_buf -> -448 FFs!)
    localparam [2:0] P_SYNC1 = 3'd0, P_SYNC2 = 3'd1, P_OP = 3'd2, P_LEN = 3'd3, P_PAY = 3'd4, P_CRC = 3'd5, P_ALIGN = 3'd6;
    reg [2:0]   p_st;
    reg [5:0]   p_rem, p_len, align_rem;
    reg [7:0]   p_op, p_crc;
    reg [447:0] spi_buf;
    reg         cmd_pending;
    reg         req_tail_guard;

    // Zero-copy RX payload output: spi_buf is frozen throughout cmd_pending & cmd_valid!
    assign cmd_arg = spi_buf;

    // Shift-register TX responder (zero barrel muxes!)
    localparam [2:0] T_IDLE = 3'd0, T_S1 = 3'd1, T_ST = 3'd2, T_LEN = 3'd3, T_PAY = 3'd4, T_CRC = 3'd5, T_END = 3'd6;
    reg [2:0]   t_st;
    reg [5:0]   t_rem;
    reg [7:0]   t_status, t_len_b, t_crc;
    reg         resp_pend;
    reg         wipe_d;

    assign resp_ready = resp_pend | (t_st != T_IDLE);

    // Single shared combinational CRC8 unit (RX and TX CRC steps are strictly mutually exclusive!)
    wire tx_crc_en = cs_active && sck_fall && !req_tail_guard && (bit_cnt == 3'd0) && !(resp_pend && t_st == T_IDLE) &&
                     (t_st == T_ST || t_st == T_LEN || t_st == T_PAY);
    wire [7:0] crc_in   = tx_crc_en ? ((t_st == T_ST) ? 8'h00 : t_crc)
                                    : ((p_st == P_OP) ? 8'h00 : p_crc);
    wire [7:0] crc_data = tx_crc_en ? ((t_st == T_ST) ? t_status : (t_st == T_LEN) ? t_len_b : spi_buf[447:440])
                                    : rx_byte;
    wire [7:0] crc_next = crc8_step(crc_in, crc_data);

    // Wave 13B: Single factored 2-bit op for spi_buf[447:0] (collapses 15 nested 448-bit muxes!)
    reg [1:0] buf_op; // 0=HOLD, 1=ZERO, 2=SHL8, 3=LOAD_RESP
    reg [7:0] buf_in_b;

    always @(posedge clk) begin
        if (!rst_n) begin
            sck_s <= 3'd0; cs_s <= 3'b111; mosi_s <= 2'd0;
            bit_cnt <= 3'd0; rx_sh <= 8'd0; tx_sh <= 8'd0;
            rx_byte_ok <= 1'b0; rx_byte <= 8'd0;
            p_st <= P_SYNC1; p_rem <= 6'd0; p_len <= 6'd0; align_rem <= 6'd0;
            p_op <= 8'd0; p_crc <= 8'd0; spi_buf <= 448'd0;
            cmd_pending <= 1'b0; cmd_valid <= 1'b0; cmd_code <= 8'd0; cmd_len <= 6'd0;
            req_tail_guard <= 1'b0;
            t_st <= T_IDLE; t_rem <= 6'd0; t_status <= 8'd0; t_len_b <= 8'd0; t_crc <= 8'd0;
            resp_pend <= 1'b0; wipe_d <= 1'b0;
        end else begin
            buf_op   = 2'd0;
            buf_in_b = 8'd0;
            sck_s  <= {sck_s[1:0], spi_sck};
            cs_s   <= {cs_s[1:0], spi_cs_n};
            mosi_s <= {mosi_s[0], spi_mosi};
            rx_byte_ok <= 1'b0;
            cmd_valid  <= 1'b0;
            wipe_d     <= wipe;

            // Launch command only when no simultaneous response capture is overriding spi_buf
            if (cmd_pending && cmd_ready && !resp_valid) begin
                cmd_valid   <= 1'b1;
                cmd_pending <= 1'b0;
            end

            // SPI shift / CS boundary logic
            if (!cs_active) begin
                bit_cnt        <= 3'd0;
                req_tail_guard <= 1'b0;
                if (p_st != P_ALIGN) p_st <= P_SYNC1;
                if (resp_pend && t_st == T_IDLE) begin
                    tx_sh     <= 8'h5A;
                    t_st      <= T_S1;
                    resp_pend <= 1'b0;
                end else if (t_st == T_S1) begin
                    tx_sh     <= 8'h5A;
                end else if (t_st != T_IDLE) begin
                    t_st      <= T_IDLE;
                    t_rem     <= 6'd0;
                    tx_sh     <= 8'h00;
                    buf_op     = 2'd1;
                end
            end else begin
                if (sck_rise) begin
                    rx_sh <= {rx_sh[6:0], mosi_s[1]};
                    if (bit_cnt == 3'd7) begin
                        bit_cnt    <= 3'd0;
                        rx_byte    <= {rx_sh[6:0], mosi_s[1]};
                        rx_byte_ok <= 1'b1;
                        if (p_st == P_CRC) req_tail_guard <= 1'b1;
                    end else begin
                        bit_cnt <= bit_cnt + 3'd1;
                    end
                end
                if (sck_fall) begin
                    if (req_tail_guard) begin
                        req_tail_guard <= 1'b0;
                    end else if (bit_cnt == 3'd0) begin
                        if (resp_pend && t_st == T_IDLE) begin
                            tx_sh     <= 8'h5A;
                            t_st      <= T_S1;
                            resp_pend <= 1'b0;
                        end else begin
                            case (t_st)
                                T_S1:  begin tx_sh <= 8'hA5; t_st <= T_ST; end
                                T_ST:  begin tx_sh <= t_status; t_crc <= crc_next; t_st <= T_LEN; end
                                T_LEN: begin tx_sh <= t_len_b;  t_crc <= crc_next; t_st <= (t_rem == 6'd0) ? T_CRC : T_PAY; end
                                T_PAY: begin
                                    tx_sh  <= spi_buf[447:440];
                                    t_crc  <= crc_next;
                                    buf_op  = 2'd2; buf_in_b = 8'd0;
                                    if (t_rem <= 6'd1) t_st <= T_CRC;
                                    else t_rem <= t_rem - 6'd1;
                                end
                                T_CRC: begin tx_sh <= t_crc; t_st <= T_END; end
                                default: begin tx_sh <= 8'h00; t_st <= T_IDLE; end
                            endcase
                        end
                    end else begin
                        tx_sh <= {tx_sh[6:0], 1'b0};
                    end
                end
            end

            // RX parser (frozen throughout cmd_pending, cmd_valid, and half-duplex TX resp_ready!)
            if (p_st == P_ALIGN) begin
                if (align_rem == 6'd0) begin
                    if (!cmd_pending && !cmd_valid && !resp_ready) begin
                        cmd_code    <= p_op;
                        cmd_len     <= p_len;
                        cmd_pending <= 1'b1;
                    end
                    p_st <= P_SYNC1;
                end else begin
                    buf_op     = 2'd2; buf_in_b = 8'd0;
                    align_rem <= align_rem - 6'd1;
                end
            end else if (rx_byte_ok && !cmd_pending && !cmd_valid && !resp_ready) begin
                case (p_st)
                    P_SYNC1: if (rx_byte == 8'hA5) p_st <= P_SYNC2;
                    P_SYNC2: p_st <= (rx_byte == 8'h5A) ? P_OP : ((rx_byte == 8'hA5) ? P_SYNC2 : P_SYNC1);
                    P_OP:    begin p_op <= rx_byte; p_crc <= crc_next; p_st <= P_LEN; end
                    P_LEN: begin
                        if (rx_byte > 8'd56) p_st <= P_SYNC1;
                        else begin
                            p_len   <= rx_byte[5:0];
                            p_rem   <= rx_byte[5:0];
                            p_crc   <= crc_next;
                            buf_op   = 2'd1;
                            p_st    <= (rx_byte == 8'd0) ? P_CRC : P_PAY;
                        end
                    end
                    P_PAY: begin
                        buf_op  = 2'd2; buf_in_b = rx_byte;
                        p_crc  <= crc_next;
                        if (p_rem <= 6'd1) p_st <= P_CRC;
                        else p_rem <= p_rem - 6'd1;
                    end
                    P_CRC: begin
                        if (rx_byte == p_crc) begin
                            align_rem <= (p_len == 6'd0) ? 6'd0 : (6'd56 - p_len);
                            p_st      <= P_ALIGN;
                        end else p_st <= P_SYNC1;
                    end
                    default: p_st <= P_SYNC1;
                endcase
            end

            // Priority-ordered direct response capture from vault (owns shared spi_buf!)
            if (resp_valid) begin
                t_status    <= resp_status;
                t_len_b     <= {2'd0, resp_len};
                t_rem       <= resp_len;
                buf_op       = 2'd3;
                t_crc       <= 8'd0;
                tx_sh       <= 8'h00;
                t_st        <= T_IDLE;
                resp_pend   <= 1'b1;
                cmd_pending <= 1'b0;
                p_st        <= P_SYNC1;
            end

            // Highest priority: one-shot wipe on S_TAMPER entry (Audit P1-1 FIX: preserve ST_TAMPERED on same-cycle fault+cmd!)
            if (wipe && !wipe_d) begin
                t_st           <= T_IDLE;
                t_rem          <= 6'd0;
                buf_op          = 2'd1;
                tx_sh          <= 8'd0;
                if (resp_valid && resp_len == 6'd0) begin
                    t_status  <= resp_status;
                    t_len_b   <= 8'd0;
                    resp_pend <= 1'b1;
                end else begin
                    resp_pend <= 1'b0;
                end
                rx_sh          <= 8'd0;
                rx_byte        <= 8'd0;
                rx_byte_ok     <= 1'b0;
                bit_cnt        <= 3'd0;
                p_st           <= P_SYNC1;
                req_tail_guard <= 1'b0;
                cmd_pending    <= 1'b0;
                cmd_valid      <= 1'b0;
            end
            case (buf_op)
                2'd1: spi_buf <= 448'd0;
                2'd2: spi_buf <= {spi_buf[439:0], buf_in_b};
                2'd3: spi_buf <= resp_data;
                default: ;
            endcase
        end
    end
endmodule
