// IronSE-02: Zero-Mux Shift-Register 115200 8N1 Framed UART Bridge (up to 56B payload, CRC-8)
// Host -> Device: 0xA5 0x5A [opcode:1B] [len:1B (0..56)] [payload:len B] [crc8:1B]
// Device -> Host: 0x5A 0xA5 [status:1B] [len:1B (0..56)] [payload:len B] [crc8:1B]
`timescale 1ns/1ps

module ironse02_uart #(
    parameter integer CLKS_PER_BIT = 234
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         rx,
    output reg          tx,

    output reg          cmd_valid,
    output wire [7:0]   cmd_code,
    output wire [5:0]   cmd_len,
    output wire [447:0] cmd_arg,
    input  wire         cmd_ready,

    input  wire         resp_valid,
    input  wire [7:0]   resp_status,
    input  wire [5:0]   resp_len,
    input  wire [447:0] resp_data
);
    localparam [8:0] HALF_BIT = CLKS_PER_BIT >> 1;
    localparam [8:0] FULL_BIT = CLKS_PER_BIT - 1;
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

    // UART RX
    reg rx_s1, rx_s2;
    reg [1:0] rx_st;
    reg [8:0] rx_cnt;
    reg [2:0] rx_bit;
    reg [7:0] rx_sh;
    reg       rx_valid;
    reg [7:0] rx_byte;

    always @(posedge clk) begin
        if (!rst_n) begin
            rx_s1 <= 1'b1; rx_s2 <= 1'b1;
            rx_st <= 2'd0; rx_cnt <= 9'd0; rx_bit <= 3'd0;
            rx_sh <= 8'd0; rx_valid <= 1'b0; rx_byte <= 8'd0;
        end else begin
            rx_s1 <= rx; rx_s2 <= rx_s1;
            rx_valid <= 1'b0;
            case (rx_st)
                2'd0: if (!rx_s2) begin rx_cnt <= HALF_BIT; rx_st <= 2'd1; end
                2'd1: if (rx_cnt == 9'd0) begin
                          if (!rx_s2) begin rx_cnt <= FULL_BIT; rx_bit <= 3'd0; rx_st <= 2'd2; end
                          else rx_st <= 2'd0;
                      end else rx_cnt <= rx_cnt - 9'd1;
                2'd2: if (rx_cnt == 9'd0) begin
                          rx_sh[rx_bit] <= rx_s2;
                          rx_cnt <= FULL_BIT;
                          if (rx_bit == 3'd7) rx_st <= 2'd3;
                          else rx_bit <= rx_bit + 3'd1;
                      end else rx_cnt <= rx_cnt - 9'd1;
                2'd3: if (rx_cnt == 9'd0) begin
                          rx_byte <= rx_sh; rx_valid <= 1'b1; rx_st <= 2'd0;
                      end else rx_cnt <= rx_cnt - 9'd1;
            endcase
        end
    end

    // UART TX (stop-bit idle-HIGH)
    reg        tx_busy;
    reg [8:0]  tx_cnt;
    reg [3:0]  tx_bit;
    reg [9:0]  tx_sh;
    reg        tx_go;
    reg [7:0]  tx_data_in;

    always @(posedge clk) begin
        if (!rst_n) begin
            tx <= 1'b1; tx_busy <= 1'b0; tx_cnt <= 9'd0; tx_bit <= 4'd0; tx_sh <= 10'h3FF;
        end else if (!tx_busy) begin
            tx <= 1'b1;
            if (tx_go) begin
                tx_busy <= 1'b1; tx_sh <= {1'b1, tx_data_in, 1'b0};
                tx <= 1'b0; tx_cnt <= FULL_BIT; tx_bit <= 4'd0;
            end
        end else if (tx_cnt == 9'd0) begin
            tx_cnt <= FULL_BIT;
            if (tx_bit == 4'd9) begin tx <= 1'b1; tx_busy <= 1'b0; end
            else begin tx_bit <= tx_bit + 4'd1; tx_sh <= {1'b1, tx_sh[9:1]}; tx <= tx_sh[1]; end
        end else begin
            tx_cnt <= tx_cnt - 9'd1;
        end
    end

    // Shared single-buffer shift-register RX parser & TX serializer (half-duplex: 1x 448b reg, 0 barrel muxes!)
    localparam [2:0] P_SYNC1 = 3'd0, P_SYNC2 = 3'd1, P_OP = 3'd2, P_LEN = 3'd3, P_PAY = 3'd4, P_CRC = 3'd5, P_ALIGN = 3'd6;
    reg [2:0]   p_st;
    reg [5:0]   p_rem, p_len, align_rem;
    reg [7:0]   p_op, p_crc;
    reg [447:0] u_buf;
    reg         cmd_pending;

    assign cmd_code = p_op;
    assign cmd_len  = p_len;
    assign cmd_arg  = u_buf;

    localparam [2:0] T_IDLE = 3'd0, T_S0 = 3'd1, T_S1 = 3'd2, T_ST = 3'd3, T_LEN = 3'd4, T_PAY = 3'd5, T_CRC = 3'd6;
    reg [2:0]   t_st;
    reg [5:0]   t_rem;
    reg [7:0]   t_status, t_len_b, t_crc;
    reg [1:0]   ubuf_op;   // 0=HOLD, 1=ZERO, 2=SHL8, 3=LOAD_RESP
    reg [7:0]   ubuf_in_b;

    always @(posedge clk) begin
        if (!rst_n) begin
            p_st <= P_SYNC1; p_rem <= 6'd0; p_len <= 6'd0; align_rem <= 6'd0;
            p_op <= 8'd0; p_crc <= 8'd0; u_buf <= 448'd0;
            cmd_pending <= 1'b0; cmd_valid <= 1'b0;
            t_st <= T_IDLE; t_rem <= 6'd0; t_status <= 8'd0; t_len_b <= 8'd0; t_crc <= 8'd0;
            tx_go <= 1'b0; tx_data_in <= 8'd0;
        end else begin
            ubuf_op   = 2'd0;
            ubuf_in_b = 8'd0;
            cmd_valid <= 1'b0;
            tx_go     <= 1'b0;

            if (cmd_pending && cmd_ready) begin
                cmd_valid   <= 1'b1;
                cmd_pending <= 1'b0;
            end

            if (p_st == P_ALIGN) begin
                if (align_rem == 6'd0) begin
                    cmd_pending <= 1'b1;
                    p_st        <= P_SYNC1;
                end else begin
                    ubuf_op   = 2'd2;
                    ubuf_in_b = 8'd0;
                    align_rem <= align_rem - 6'd1;
                end
            end else if (rx_valid && !cmd_pending && !cmd_valid && t_st == T_IDLE) begin
                case (p_st)
                    P_SYNC1: if (rx_byte == 8'hA5) p_st <= P_SYNC2;
                    P_SYNC2: p_st <= (rx_byte == 8'h5A) ? P_OP : ((rx_byte == 8'hA5) ? P_SYNC2 : P_SYNC1);
                    P_OP:    begin p_op <= rx_byte; p_crc <= crc8_step(8'h00, rx_byte); p_st <= P_LEN; end
                    P_LEN: begin
                        if (rx_byte > 8'd56) p_st <= P_SYNC1;
                        else begin
                            p_len   <= rx_byte[5:0];
                            p_rem   <= rx_byte[5:0];
                            p_crc   <= crc8_step(p_crc, rx_byte);
                            p_st    <= (rx_byte == 8'd0) ? P_CRC : P_PAY;
                        end
                    end
                    P_PAY: begin
                        ubuf_op   = 2'd2;
                        ubuf_in_b = rx_byte;
                        p_crc    <= crc8_step(p_crc, rx_byte);
                        if (p_rem <= 6'd1) p_st <= P_CRC;
                        else p_rem <= p_rem - 6'd1;
                    end
                    P_CRC: begin
                        if (rx_byte == p_crc) begin
                            align_rem <= 6'd56 - p_len;
                            p_st      <= P_ALIGN;
                        end else begin
                            p_st <= P_SYNC1;
                        end
                    end
                    default: p_st <= P_SYNC1;
                endcase
            end

            if (wipe) begin
                t_st <= T_IDLE; t_rem <= 6'd0; ubuf_op = 2'd1;
            end else if (resp_valid && t_st == T_IDLE) begin
                t_status <= resp_status;
                t_len_b  <= {2'd0, resp_len};
                t_rem    <= resp_len;
                ubuf_op   = 2'd3;
                t_crc    <= 8'd0;
                t_st     <= T_S0;
            end

            if (!tx_busy && !tx_go) begin
                case (t_st)
                    T_S0:  begin tx_data_in <= 8'h5A; tx_go <= 1'b1; t_st <= T_S1; end
                    T_S1:  begin tx_data_in <= 8'hA5; tx_go <= 1'b1; t_st <= T_ST; end
                    T_ST:  begin tx_data_in <= t_status; t_crc <= crc8_step(8'h00, t_status); tx_go <= 1'b1; t_st <= T_LEN; end
                    T_LEN: begin tx_data_in <= t_len_b; t_crc <= crc8_step(t_crc, t_len_b); tx_go <= 1'b1; t_st <= (t_rem == 6'd0) ? T_CRC : T_PAY; end
                    T_PAY: begin
                        tx_data_in <= u_buf[447:440];
                        t_crc      <= crc8_step(t_crc, u_buf[447:440]);
                        ubuf_op     = 2'd2;
                        ubuf_in_b   = 8'd0;
                        tx_go      <= 1'b1;
                        if (t_rem <= 6'd1) t_st <= T_CRC;
                        else t_rem <= t_rem - 6'd1;
                    end
                    T_CRC: begin tx_data_in <= t_crc; tx_go <= 1'b1; t_st <= T_IDLE; end
                    default: ;
                endcase
            end

            if (ubuf_op == 2'd1)
                u_buf <= 448'd0;
            else if (ubuf_op != 2'd0)
                u_buf <= (ubuf_op == 2'd3) ? resp_data : {u_buf[439:0], ubuf_in_b};
        end
    end
endmodule
