// ============================================================================
// C-ABI Verilator Shared Library Bridge for Full STM32U585 ARM Cortex-M33 Co-Sim
// ============================================================================
#include "Vironse03_top.h"
#include "verilated.h"
#include <cstdint>

struct VSimState {
    VerilatedContext ctx;
    Vironse03_top    dut;
    uint64_t         cycles = 0;
    uint64_t         spi_bytes = 0;
    uint64_t         miso_hiz_checks = 0;
    uint64_t         miso_hiz_violations = 0;
    uint32_t         sck_half_clks = 4;
    uint32_t         cs_hi_clks = 0;

    VSimState() : dut(&ctx) {
        dut.clk = 0; dut.rst_n = 0; dut.vbat_rst_n = 0;
        dut.spi_sck = 0; dut.spi_mosi = 0; dut.spi_cs_n = 1;
        dut.tamper_in = 0; dut.fault_inject = 0; dut.m5_shield_rx = 0;
        dut.ee_test_en = 0; dut.ee_test_addr = 0;
        dut.sim_puf_noise_mask = 0; dut.sim_puf_flip_cnt = 0;
        dut.sim_nvm_clear = 0; dut.sim_efuse_dud = 0; dut.sim_efuse_soft_blow = 0;
        dut.sim_laser_hit = 0; dut.sim_canary_bad = 0;
        dut.sim_ee_clear = 0; dut.sim_ee_leak_all = 0; dut.sim_ee_stuck_1 = 0;
        dut.sim_af_clear = 0; dut.sim_af_dud = 0; dut.sim_af_weak_bd = 0;
        tick(16);
        dut.vbat_rst_n = 1;
        dut.rst_n = 1;
        tick(14000);
    }

    void advance_ps(uint64_t delta_ps) {
        uint64_t target = ctx.time() + delta_ps;
        while (ctx.time() < target) {
            uint64_t next = dut.eventsPending() ? dut.nextTimeSlot() : target;
            if (next > target) next = target;
            ctx.time(next);
            dut.m5_shield_rx = dut.m5_shield_tx;
            dut.eval();
        }
    }

    void tick(uint32_t n) {
        for (uint32_t i = 0; i < n; i++) {
            dut.m5_shield_rx = dut.m5_shield_tx;
            dut.clk = 0;
            dut.eval();
            advance_ps(5000);
            if (dut.spi_cs_n) cs_hi_clks++;
            else              cs_hi_clks = 0;
            if (cs_hi_clks >= 4 || !dut.rst_n || dut.tamper_alarm) {
                miso_hiz_checks++;
                if (dut.spi_miso != 0) miso_hiz_violations++;
            }
            dut.m5_shield_rx = dut.m5_shield_tx;
            dut.clk = 1;
            dut.eval();
            advance_ps(5000);
            cycles++;
        }
    }
};

extern "C" {

void *vsim_create(void) { return new VSimState(); }
void  vsim_destroy(void *p) { delete static_cast<VSimState *>(p); }

void vsim_cs_set(void *p, int cs_n_high) {
    auto *s = static_cast<VSimState *>(p);
    s->dut.spi_cs_n = cs_n_high ? 1 : 0;
    s->dut.spi_sck  = 0;
    s->tick(s->sck_half_clks + 2);
}

uint8_t vsim_spi_byte(void *p, uint8_t tx) {
    auto *s = static_cast<VSimState *>(p);
    uint8_t rx = 0;
    for (int b = 7; b >= 0; b--) {
        s->dut.spi_mosi = (tx >> b) & 1u;
        s->tick(s->sck_half_clks);
        s->dut.spi_sck = 1;
        s->dut.eval();
        rx |= (uint8_t)((s->dut.spi_miso & 1u) << b);
        s->tick(s->sck_half_clks);
        s->dut.spi_sck = 0;
    }
    s->spi_bytes++;
    return rx;
}

int vsim_irq_ready(void *p) {
    auto *s = static_cast<VSimState *>(p);
    s->tick(8);
    return s->dut.irq_resp_ready ? 1 : 0;
}

void vsim_stats(void *p, uint64_t *cycles, uint64_t *bytes, uint64_t *hiz_chk, uint64_t *hiz_vio) {
    auto *s = static_cast<VSimState *>(p);
    if (cycles)  *cycles  = s->cycles;
    if (bytes)   *bytes   = s->spi_bytes;
    if (hiz_chk) *hiz_chk = s->miso_hiz_checks;
    if (hiz_vio) *hiz_vio = s->miso_hiz_violations;
}

} // extern "C"
