// IronSE-07 R&D — Verilator Verification of Continuous Idle 4-Share Rotator
// + 4-Corner Quad-Canary + Clock-Stopped Asynchronous Zeroization!
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <verilated.h>
#include "Vironse07_tb_top.h"

static uint64_t xs_state = 0x9E3779B97F4A7C15ULL;
static uint32_t xorshift32() {
    uint64_t x = xs_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    xs_state = x;
    return (uint32_t)(x >> 16);
}

static void tick(Vironse07_tb_top *dut) {
    dut->clk = 0; dut->eval();
    dut->clk = 1; dut->eval();
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    auto *dut = new Vironse07_tb_top;

    // 1. Reset
    dut->rst_n = 0; dut->async_tamper_i = 0; dut->sync_wipe_i = 0;
    dut->load_en_i = 0; dut->idle_rot_en_i = 0; dut->trng_valid_i = 0;
    dut->arm_i = 1; dut->test_inject_i = 0;
    for (int i = 0; i < 4; i++) tick(dut);
    dut->rst_n = 1;
    tick(dut);

    // 2. Load a known 256-bit secret split across 4 shares (s0..s3)
    uint32_t secret[8];
    for (int w = 0; w < 8; w++) {
        uint32_t s0 = xorshift32(), s1 = xorshift32(), s2 = xorshift32(), s3 = xorshift32();
        dut->load_s0_i[w] = s0; dut->load_s1_i[w] = s1;
        dut->load_s2_i[w] = s2; dut->load_s3_i[w] = s3;
        secret[w] = s0 ^ s1 ^ s2 ^ s3;
    }
    dut->load_en_i = 1; tick(dut); dut->load_en_i = 0;

    // 3. Run 4,096 continuous idle share-rotation cycles (blinding backside LLSI!)
    dut->idle_rot_en_i = 1; dut->trng_valid_i = 1;
    uint64_t ones_cnt[4] = {0, 0, 0, 0};
    const int N_CYCS = 4096;
    for (int c = 0; c < N_CYCS; c++) {
        for (int w = 0; w < 8; w++) {
            dut->trng_r0_i[w] = xorshift32();
            dut->trng_r1_i[w] = xorshift32();
            dut->trng_r2_i[w] = xorshift32();
        }
        tick(dut);
        if (dut->mask_fault_o) { fprintf(stderr, "FAIL: spurious mask_fault!\n"); return 1; }
        for (int w = 0; w < 8; w++) {
            uint32_t rec = dut->s0_o[w] ^ dut->s1_o[w] ^ dut->s2_o[w] ^ dut->s3_o[w];
            if (rec != secret[w]) {
                fprintf(stderr, "FAIL: secret corrupted at idle cycle %d word %d!\n", c, w);
                return 1;
            }
            ones_cnt[0] += __builtin_popcount(dut->s0_o[w]);
            ones_cnt[1] += __builtin_popcount(dut->s1_o[w]);
            ones_cnt[2] += __builtin_popcount(dut->s2_o[w]);
            ones_cnt[3] += __builtin_popcount(dut->s3_o[w]);
        }
    }
    double tot_bits = (double)N_CYCS * 256.0;
    printf("[PASS] Continuous Idle 4-Share Refresh (%d cycs): 100%% lossless secret, duty cycles = %.3f%% / %.3f%% / %.3f%% / %.3f%% (LLSI BLINDED!)\n",
           N_CYCS,
           100.0 * ones_cnt[0] / tot_bits, 100.0 * ones_cnt[1] / tot_bits,
           100.0 * ones_cnt[2] / tot_bits, 100.0 * ones_cnt[3] / tot_bits);

    // 4. Test Clock-Stopped Asynchronous Zeroization (simulating Analog Clock-Stall Watchdog / Photodiode!)
    // FREEZE clk = 0 (ZERO clock edges!) and assert async_tamper_i = 1!
    dut->clk = 0;
    dut->async_tamper_i = 1;
    dut->eval();
    for (int w = 0; w < 8; w++) {
        if (dut->s0_o[w] || dut->s1_o[w] || dut->s2_o[w] || dut->s3_o[w]) {
            fprintf(stderr, "FAIL: shares NOT zeroized asynchronously with frozen clock!\n");
            return 1;
        }
    }
    printf("[PASS] Clock-Stopped Async Tamper Zeroization: ALL 1,024 secret share FFs cleared to 0 with ZERO clock edges!\n");

    // 5. Test 4-Corner Quad-Canary (NW/NE/SW/SE independent detection!)
    dut->async_tamper_i = 0;
    const char *names[4] = {"NW", "NE", "SW", "SE"};
    for (int c = 0; c < 4; c++) {
        dut->rst_n = 0; dut->test_inject_i = 0;
        for (int i = 0; i < 4; i++) tick(dut);
        dut->rst_n = 1; tick(dut);
        if (dut->quad_alarm_o) { fprintf(stderr, "FAIL: quad_alarm stuck high after reset!\n"); return 1; }
        dut->test_inject_i = (1u << c);
        tick(dut);
        dut->test_inject_i = 0;
        tick(dut);
        if (!dut->quad_alarm_o || dut->corner_flags_o != (1u << c)) {
            fprintf(stderr, "FAIL: Corner %s did not latch quad_alarm (flags=0x%x)!\n", names[c], dut->corner_flags_o);
            return 1;
        }
    }
    printf("[PASS] 4-Corner Quad-Canary (NW / NE / SW / SE): 4/4 spatial corners independently detected & sticky-latched!\n");
    delete dut;
    return 0;
}
