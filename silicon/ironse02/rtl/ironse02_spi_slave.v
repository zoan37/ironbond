// IronSE-02: Zero-Mux Shift-Register Hardware SPI Mode-0 Slave (CPOL=0, CPHA=0)
// Same framed CRC-8 protocol as UART; ready for direct 5-wire STM32U585 SPI2 hookup.
`timescale 1ns/1ps

module ironse02_spi_slave (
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
    output reg  [447:0] cmd_arg,
    input  wire         cmd_ready,

    input  wire         resp_valid,
    input  wire [7:0]   resp_status,
    input  wire [5:0]   resp_len,
    input  wire [447:0] resp_data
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
    wire cs_active = ~cs_s[1];

    reg [2:0] bit_cnt;
    reg [7:0] rx_sh, tx_sh;
    reg       rx_byte_ok;
    reg [7:0] rx_byte;

    assign spi_miso = cs_active ? tx_sh[7] : 1'b0;

    // Shift-register RX parser + MSB left-aligner (zero barrel muxes!)
    localparam [2:0] P_SYNC1 = 3'd0, P_SYNC2 = 3'd1, P_OP = 3'd2, P_LEN = 3'd3, P_PAY = 3'd4, P_CRC = 3'd5, P_ALIGN = 3'd6;
    reg [2:0]   p_st;
    reg [5:0]   p_rem, p_len, align_rem;
    reg [7:0]   p_op, p_crc;
    reg [447:0] p_buf;
    reg         cmd_pending;

    // Shift-register TX responder (zero barrel muxes!)
    localparam [2:0] T_IDLE = 3'd0, T_S1 = 3'd1, T_ST = 3'd2, T_LEN = 3'd3, T_PAY = 3'd4, T_CRC = 3'd5, T_END = 3'd6;
    reg [2:0]   t_st;
    reg [5:0]   t_rem;
    reg [7:0]   t_status, t_len_b, t_crc;
    reg [447:0] t_buf;

    always @(posedge clk) begin
        if (!rst_n) begin
            sck_s <= 3'd0; cs_s <= 3'b111; mosi_s <= 2'd0;
            bit_cnt <= 3'd0; rx_sh <= 8'd0; tx_sh <= 8'd0;
            rx_byte_ok <= 1'b0; rx_byte <= 8'd0;
            p_st <= P_SYNC1; p_rem <= 6'd0; p_len <= 6'd0; align_rem <= 6'd0;
            p_op <= 8'd0; p_crc <= 8'd0; p_buf <= 448'd0;
            cmd_pending <= 1'b0; cmd_valid <= 1'b0; cmd_code <= 8'd0; cmd_len <= 6'd0; cmd_arg <= 448'd0;
            t_st <= T_IDLE; t_rem <= 6'd0; t_status <= 8'd0; t_len_b <= 8'd0; t_crc <= 8'd0; t_buf <= 448'd0;
        end else begin
            sck_s  <= {sck_s[1:0], spi_sck};
            cs_s   <= {cs_s[1:0], spi_cs_n};
            mosi_s <= {mosi_s[0], spi_mosi};
            rx_byte_ok <= 1'b0;
            cmd_valid  <= 1'b0;

            if (cmd_pending && cmd_ready) begin
                cmd_valid   <= 1'b1;
                cmd_pending <= 1'b0;
            end

            if (wipe) begin
                t_st <= T_IDLE; t_rem <= 6'd0; t_buf <= 448'd0; tx_sh <= 8'd0;
            end else if (resp_valid && t_st == T_IDLE) begin
                t_status <= resp_status;
                t_len_b  <= {2'd0, resp_len};
                t_rem    <= resp_len;
                t_buf    <= resp_data;
                t_crc    <= 8'd0;
                tx_sh    <= 8'h5A;
                t_st     <= T_S1;
            end

            if (!cs_active) begin
                bit_cnt <= 3'd0;
                if (p_st != P_ALIGN) p_st <= P_SYNC1;
            end else begin
                if (sck_rise) begin
                    rx_sh <= {rx_sh[6:0], mosi_s[1]};
                    if (bit_cnt == 3'd7) begin
                        bit_cnt    <= 3'd0;
                        rx_byte    <= {rx_sh[6:0], mosi_s[1]};
                        rx_byte_ok <= 1'b1;
                    end else begin
                        bit_cnt <= bit_cnt + 3'd1;
                    end
                end
                if (sck_fall) begin
                    if (bit_cnt == 3'd0) begin
                        case (t_st)
                            T_S1:  begin tx_sh <= 8'hA5; t_st <= T_ST; end
                            T_ST:  begin tx_sh <= t_status; t_crc <= crc8_step(8'h00, t_status); t_st <= T_LEN; end
                            T_LEN: begin tx_sh <= t_len_b; t_crc <= crc8_step(t_crc, t_len_b); t_st <= (t_rem == 6'd0) ? T_CRC : T_PAY; end
                            T_PAY: begin
                                tx_sh <= t_buf[447:440];
                                t_crc <= crc8_step(t_crc, t_buf[447:440]);
                                t_buf <= {t_buf[439:0], 8'd0};
                                if (t_rem <= 6'd1) t_st <= T_CRC;
                                else t_rem <= t_rem - 6'd1;
                            end
                            T_CRC: begin tx_sh <= t_crc; t_st <= T_END; end
                            default: begin tx_sh <= 8'h00; t_st <= T_IDLE; end
                        endcase
                    end else begin
                        tx_sh <= {tx_sh[6:0], 1'b0};
                    end
                end
            end

            if (p_st == P_ALIGN) begin
                if (align_rem == 6'd0) begin
                    if (!cmd_pending) begin
                        cmd_code    <= p_op;
                        cmd_len     <= p_len;
                        cmd_arg     <= p_buf;
                        cmd_pending <= 1'b1;
                    end
                    p_st <= P_SYNC1;
                end else begin
                    p_buf     <= {p_buf[439:0], 8'd0};
                    align_rem <= align_rem - 6'd1;
                end
            end else if (rx_byte_ok && !cmd_pending) begin
                case (p_st)
                    P_SYNC1: if (rx_byte == 8'hA5) p_st <= P_SYNC2;
                    P_SYNC2: p_st <= (rx_byte == 8'h5A) ? P_OP : ((rx_byte == 8'hA5) ? P_SYNC2 : P_SYNC1);
                    P_OP:    begin p_op <= rx_byte; p_crc <= crc8_step(8'h00, rx_byte); p_st <= P_LEN; end
                    P_LEN: begin
                        if (rx_byte > 8'd56) p_st <= P_SYNC1;
                        else begin
                            p_len <= rx_byte[5:0];
                            p_rem <= rx_byte[5:0];
                            p_crc <= crc8_step(p_crc, rx_byte);
                            p_buf <= 448'd0;
                            p_st  <= (rx_byte == 8'd0) ? P_CRC : P_PAY;
                        end
                    end
                    P_PAY: begin
                        p_buf <= {p_buf[439:0], rx_byte};
                        p_crc <= crc8_step(p_crc, rx_byte);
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
        end
    end
endmodule
