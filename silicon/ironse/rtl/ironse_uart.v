// IronSE-01: 115200 8N1 Framed UART Bridge (27 MHz clock -> 234 cycles/bit)
// Request frame  (host -> chip): 0xA5 | 0x5A | cmd (1B) | len (1B: 0 or 32) | payload[len] | crc8 (1B)
// Response frame (chip -> host): 0x5A | 0xA5 | status (1B) | len (1B: 32) | data[32] | crc8 (1B)
// CRC-8 polynomial: x^8 + x^2 + x + 1 (0x07) over [cmd/status, len, payload...].
`timescale 1ns/1ps

module ironse_uart #(
    parameter integer CLKS_PER_BIT = 234  // 27,000,000 / 115,200 = 234.375
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         rx,
    output reg          tx,

    // To vault
    output reg          cmd_valid,
    output reg  [7:0]   cmd_code,
    output reg  [255:0] cmd_arg,
    input  wire         cmd_ready,

    // From vault
    input  wire         resp_valid,
    input  wire [7:0]   resp_status,
    input  wire [255:0] resp_data
);
    // CRC-8 (poly 0x07) update function
    function [7:0] crc8_step;
        input [7:0] crc;
        input [7:0] d;
        integer i;
        reg [7:0] c;
        begin
            c = crc ^ d;
            for (i = 0; i < 8; i = i + 1)
                c = c[7] ? ((c << 1) ^ 8'h07) : (c << 1);
            crc8_step = c;
        end
    endfunction

    // ---- UART Receiver (8N1) ----
    reg [2:0]  rx_sync;
    reg [1:0]  rx_st;
    reg [15:0] rx_cnt;
    reg [2:0]  rx_bit;
    reg [7:0]  rx_shift;
    reg        rx_byte_valid;
    reg [7:0]  rx_byte;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            rx_sync       <= 3'b111;
            rx_st         <= 2'd0;
            rx_cnt        <= 16'd0;
            rx_bit        <= 3'd0;
            rx_shift      <= 8'd0;
            rx_byte_valid <= 1'b0;
            rx_byte       <= 8'd0;
        end else begin
            rx_sync       <= {rx_sync[1:0], rx};
            rx_byte_valid <= 1'b0;
            case (rx_st)
                2'd0: begin  // IDLE: wait for start bit (falling edge)
                    if (!rx_sync[2]) begin
                        rx_st  <= 2'd1;
                        rx_cnt <= CLKS_PER_BIT[15:0] >> 1;  // sample mid-bit
                    end
                end
                2'd1: begin  // START bit verify
                    if (rx_cnt == 16'd0) begin
                        if (!rx_sync[2]) begin
                            rx_st  <= 2'd2;
                            rx_cnt <= CLKS_PER_BIT[15:0] - 16'd1;
                            rx_bit <= 3'd0;
                        end else begin
                            rx_st <= 2'd0;  // glitch
                        end
                    end else begin
                        rx_cnt <= rx_cnt - 16'd1;
                    end
                end
                2'd2: begin  // DATA bits (LSB first)
                    if (rx_cnt == 16'd0) begin
                        rx_shift <= {rx_sync[2], rx_shift[7:1]};
                        rx_cnt   <= CLKS_PER_BIT[15:0] - 16'd1;
                        if (rx_bit == 3'd7)
                            rx_st <= 2'd3;
                        else
                            rx_bit <= rx_bit + 3'd1;
                    end else begin
                        rx_cnt <= rx_cnt - 16'd1;
                    end
                end
                2'd3: begin  // STOP bit
                    if (rx_cnt == 16'd0) begin
                        if (rx_sync[2]) begin
                            rx_byte       <= rx_shift;
                            rx_byte_valid <= 1'b1;
                        end
                        rx_st <= 2'd0;
                    end else begin
                        rx_cnt <= rx_cnt - 16'd1;
                    end
                end
            endcase
        end
    end

    // ---- Frame Parser ----
    localparam [2:0]
        F_SYNC1 = 3'd0,
        F_SYNC2 = 3'd1,
        F_CMD   = 3'd2,
        F_LEN   = 3'd3,
        F_DATA  = 3'd4,
        F_CRC   = 3'd5;

    reg [2:0]  f_st;
    reg [7:0]  f_cmd;
    reg [7:0]  f_len;
    reg [5:0]  f_idx;
    reg [7:0]  f_crc;
    reg [255:0] f_buf;
    reg [19:0] f_timeout;

    // ---- UART Transmitter (8N1) ----
    reg        tx_busy;
    reg [15:0] tx_cnt;
    reg [3:0]  tx_bit;
    reg [9:0]  tx_shift;

    // Response framer (37 bytes: 0x5A, 0xA5, status, len=32, data[32], crc8)
    reg         resp_sending;
    reg [5:0]   resp_idx;
    reg [7:0]   resp_st_lat;
    reg [255:0] resp_data_lat;
    reg [7:0]   resp_crc;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            f_st          <= F_SYNC1;
            f_cmd         <= 8'd0;
            f_len         <= 8'd0;
            f_idx         <= 6'd0;
            f_crc         <= 8'd0;
            f_buf         <= 256'd0;
            f_timeout     <= 20'd0;
            cmd_valid     <= 1'b0;
            cmd_code      <= 8'd0;
            cmd_arg       <= 256'd0;
            tx            <= 1'b1;
            tx_busy       <= 1'b0;
            tx_cnt        <= 16'd0;
            tx_bit        <= 4'd0;
            tx_shift      <= 10'h3FF;
            resp_sending  <= 1'b0;
            resp_idx      <= 6'd0;
            resp_st_lat   <= 8'd0;
            resp_data_lat <= 256'd0;
            resp_crc      <= 8'd0;
        end else begin
            cmd_valid <= 1'b0;

            // Inter-byte frame timeout (~38 ms at 27 MHz) so partial frames never wedge parser
            if (f_st != F_SYNC1) begin
                if (rx_byte_valid)
                    f_timeout <= 20'd0;
                else if (f_timeout == 20'hFFFFF)
                    f_st <= F_SYNC1;
                else
                    f_timeout <= f_timeout + 20'd1;
            end

            if (rx_byte_valid) begin
                case (f_st)
                    F_SYNC1: begin
                        if (rx_byte == 8'hA5) begin
                            f_st      <= F_SYNC2;
                            f_timeout <= 20'd0;
                        end
                    end
                    F_SYNC2: begin
                        if (rx_byte == 8'h5A)
                            f_st <= F_CMD;
                        else if (rx_byte != 8'hA5)
                            f_st <= F_SYNC1;
                    end
                    F_CMD: begin
                        f_cmd <= rx_byte;
                        f_crc <= crc8_step(8'h00, rx_byte);
                        f_st  <= F_LEN;
                    end
                    F_LEN: begin
                        f_len <= rx_byte;
                        f_crc <= crc8_step(f_crc, rx_byte);
                        f_buf <= 256'd0;
                        f_idx <= 6'd0;
                        if (rx_byte == 8'd0)
                            f_st <= F_CRC;
                        else if (rx_byte == 8'd32)
                            f_st <= F_DATA;
                        else
                            f_st <= F_SYNC1;  // invalid length
                    end
                    F_DATA: begin
                        f_buf <= {f_buf[247:0], rx_byte};
                        f_crc <= crc8_step(f_crc, rx_byte);
                        if (f_idx == 6'd31)
                            f_st <= F_CRC;
                        else
                            f_idx <= f_idx + 6'd1;
                    end
                    F_CRC: begin
                        if (rx_byte == f_crc && cmd_ready && !resp_sending) begin
                            cmd_valid <= 1'b1;
                            cmd_code  <= f_cmd;
                            cmd_arg   <= f_buf;
                        end
                        f_st <= F_SYNC1;
                    end
                    default: f_st <= F_SYNC1;
                endcase
            end

            // Capture vault response
            if (resp_valid) begin
                resp_sending  <= 1'b1;
                resp_idx      <= 6'd0;
                resp_st_lat   <= resp_status;
                resp_data_lat <= resp_data;
                resp_crc      <= 8'h00;
            end

            // UART TX byte shifter
            if (tx_busy) begin
                if (tx_cnt == 16'd0) begin
                    tx       <= tx_shift[0];
                    tx_shift <= {1'b1, tx_shift[9:1]};
                    tx_cnt   <= CLKS_PER_BIT[15:0] - 16'd1;
                    if (tx_bit == 4'd9)
                        tx_busy <= 1'b0;
                    else
                        tx_bit <= tx_bit + 4'd1;
                end else begin
                    tx_cnt <= tx_cnt - 16'd1;
                end
            end else if (resp_sending) begin
                tx_busy <= 1'b1;
                tx_cnt  <= CLKS_PER_BIT[15:0] - 16'd1;
                tx_bit  <= 4'd0;
                case (resp_idx)
                    6'd0: begin
                        tx       <= 1'b0;
                        tx_shift <= {2'b11, 8'h5A};
                        resp_idx <= 6'd1;
                    end
                    6'd1: begin
                        tx       <= 1'b0;
                        tx_shift <= {2'b11, 8'hA5};
                        resp_idx <= 6'd2;
                    end
                    6'd2: begin
                        tx       <= 1'b0;
                        tx_shift <= {2'b11, resp_st_lat};
                        resp_crc <= crc8_step(8'h00, resp_st_lat);
                        resp_idx <= 6'd3;
                    end
                    6'd3: begin
                        tx       <= 1'b0;
                        tx_shift <= {2'b11, 8'd32};
                        resp_crc <= crc8_step(resp_crc, 8'd32);
                        resp_idx <= 6'd4;
                    end
                    6'd36: begin
                        tx            <= 1'b0;
                        tx_shift      <= {2'b11, resp_crc};
                        resp_sending  <= 1'b0;
                        resp_data_lat <= 256'd0;
                    end
                    default: begin  // bytes 4..35 -> resp_data_lat[255:248] MSB first
                        tx            <= 1'b0;
                        tx_shift      <= {2'b11, resp_data_lat[255:248]};
                        resp_crc      <= crc8_step(resp_crc, resp_data_lat[255:248]);
                        resp_data_lat <= {resp_data_lat[247:0], 8'd0};
                        resp_idx      <= resp_idx + 6'd1;
                    end
                endcase
            end
        end
    end
endmodule
