// ============================================================================
// IronSE-06 End-to-End Verilator Testbench + Live ST7789V SPI TFT Capture
// + Independent C99 `IronCA-640 v3` PQ Signature Verification + Red-Team Suite
// ============================================================================
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <string>
#include "Vironse06_top.h"
#include "verilated.h"
#include "../sw/ironca640_v3.h"

#ifndef TB_L_CHAINS
#define TB_L_CHAINS 4
#endif
#ifndef TB_TARGET_SUM
#define TB_TARGET_SUM 16
#endif
#ifndef TB_NUM_ROUNDS
#define TB_NUM_ROUNDS 16
#endif
#ifndef TB_BASE_HOLD
#define TB_BASE_HOLD 16
#endif

// ----------------------------------------------------------------------------
// Independent C99 `IronCA-640 v3` 128-Bit Sponge Reference (matches RTL 100%)
// ----------------------------------------------------------------------------
static void sponge_init(ironca640_v2_state_t *st) {
    memset(st, 0, sizeof(*st));
}

static void sponge_absorb128(ironca640_v2_state_t *st, const uint8_t b[16], unsigned rounds) {
    for (unsigned r = 0; r < 8; r++) {
        for (unsigned c = 0; c < 16; c++) {
            unsigned idx = r * 16 + c;
            uint8_t bit = (b[idx >> 3] >> (idx & 7)) & 1u;
            st->cell[r][c] ^= bit;
        }
    }
    ironca640_v3_permute(st, rounds);
}

static void sponge_squeeze128(const ironca640_v2_state_t *st, uint8_t out[16]) {
    memset(out, 0, 16);
    for (unsigned r = 0; r < 8; r++) {
        for (unsigned c = 0; c < 16; c++) {
            unsigned idx = r * 16 + c;
            if (st->cell[r][c] & 1u) out[idx >> 3] |= (uint8_t)(1u << (idx & 7));
        }
    }
}

static void sponge_squeeze256(ironca640_v2_state_t *st, uint8_t out[32], unsigned rounds) {
    sponge_squeeze128(st, out);
    ironca640_v3_permute(st, rounds);
    sponge_squeeze128(st, out + 16);
}

static void put_u16_le(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void ref_tx_hash(const uint8_t tx_frame[64], uint16_t leaf, uint8_t out[32], unsigned rounds) {
    ironca640_v2_state_t st;
    sponge_init(&st);
    uint8_t hdr[16] = {0};
    put_u16_le(hdr + 0, leaf);
    hdr[3] = 0x44; // DOM_TX
    sponge_absorb128(&st, hdr, rounds);
    for (int i = 0; i < 4; i++) sponge_absorb128(&st, tx_frame + i * 16, rounds);
    sponge_squeeze256(&st, out, rounds);
}

static void ref_gen_salt(const uint8_t eff_sk[32], const uint8_t tx_dig[32], uint16_t leaf, uint8_t out[32], unsigned rounds) {
    ironca640_v2_state_t st;
    sponge_init(&st);
    uint8_t hdr[16] = {0};
    put_u16_le(hdr + 0, leaf);
    hdr[3] = 0x66; // DOM_SALT
    sponge_absorb128(&st, hdr, rounds);
    sponge_absorb128(&st, eff_sk + 0, rounds);
    sponge_absorb128(&st, eff_sk + 16, rounds);
    sponge_absorb128(&st, tx_dig + 0, rounds);
    sponge_absorb128(&st, tx_dig + 16, rounds);
    sponge_squeeze256(&st, out, rounds);
}

static void ref_gen_digits(const uint8_t pub_seed[32], const uint8_t tx_dig[32], const uint8_t salt[32],
                           uint16_t leaf, uint32_t ctr, uint8_t out[34], unsigned rounds) {
    ironca640_v2_state_t st;
    sponge_init(&st);
    uint8_t hdr[16] = {0};
    put_u16_le(hdr + 0, leaf);
    hdr[3] = 0x55; // DOM_MSG
    put_u32_le(hdr + 4, ctr);
    sponge_absorb128(&st, hdr, rounds);
    sponge_absorb128(&st, pub_seed + 0, rounds);
    sponge_absorb128(&st, pub_seed + 16, rounds);
    sponge_absorb128(&st, tx_dig + 0, rounds);
    sponge_absorb128(&st, tx_dig + 16, rounds);
    sponge_absorb128(&st, salt + 0, rounds);
    sponge_absorb128(&st, salt + 16, rounds);
    sponge_squeeze128(&st, out + 0);
    ironca640_v3_permute(&st, rounds);
    sponge_squeeze128(&st, out + 16);
    ironca640_v3_permute(&st, rounds);
    uint8_t tail[16];
    sponge_squeeze128(&st, tail);
    out[32] = tail[0];
    out[33] = tail[1];
}

static void ref_prf_chain(const uint8_t eff_sk[32], const uint8_t pub_seed[32], uint16_t leaf,
                          uint8_t chain_c, uint8_t out[32], unsigned rounds) {
    ironca640_v2_state_t st;
    sponge_init(&st);
    uint8_t hdr[16] = {0};
    put_u16_le(hdr + 0, leaf);
    hdr[3] = 0x11; // DOM_PRF
    hdr[4] = chain_c & 0x3Fu;
    sponge_absorb128(&st, hdr, rounds);
    sponge_absorb128(&st, eff_sk + 0, rounds);
    sponge_absorb128(&st, eff_sk + 16, rounds);
    sponge_absorb128(&st, pub_seed + 0, rounds);
    sponge_absorb128(&st, pub_seed + 16, rounds);
    sponge_squeeze256(&st, out, rounds);
}

static void ref_chain_step(const uint8_t in_node[32], const uint8_t pub_seed[32], uint16_t leaf,
                           uint8_t chain_c, uint8_t step_s, uint8_t out[32], unsigned rounds) {
    ironca640_v2_state_t st;
    sponge_init(&st);
    uint8_t hdr_lo[16], hdr_hi[16];
    put_u16_le(hdr_lo + 0, leaf);
    hdr_lo[2] = 0;
    hdr_lo[3] = 0x22; // DOM_CHAIN
    hdr_lo[4] = chain_c & 0x3Fu;
    hdr_lo[5] = step_s;
    memcpy(hdr_lo + 6, pub_seed + 6, 10);
    memcpy(hdr_hi, pub_seed + 16, 16);
    for (int i = 0; i < 6; i++) hdr_hi[i] ^= pub_seed[i];

    sponge_absorb128(&st, hdr_lo, rounds);
    sponge_absorb128(&st, hdr_hi, rounds);
    sponge_absorb128(&st, in_node + 0, rounds);
    sponge_absorb128(&st, in_node + 16, rounds);
    sponge_squeeze256(&st, out, rounds);
}

// ----------------------------------------------------------------------------
// Verilator Wire Helpers & Live ST7789V SPI Bitstream Decoder
// ----------------------------------------------------------------------------
static void set_w256(VlWide<8> &dst, const uint8_t b[32]) {
    for (int w = 0; w < 8; w++) {
        uint32_t v = (uint32_t)b[w*4] | ((uint32_t)b[w*4+1] << 8) |
                     ((uint32_t)b[w*4+2] << 16) | ((uint32_t)b[w*4+3] << 24);
        dst[w] = v;
    }
}

static void get_w256(const VlWide<8> &src, uint8_t b[32]) {
    for (int w = 0; w < 8; w++) {
        uint32_t v = src[w];
        b[w*4+0] = (uint8_t)(v & 0xFF);
        b[w*4+1] = (uint8_t)((v >> 8) & 0xFF);
        b[w*4+2] = (uint8_t)((v >> 16) & 0xFF);
        b[w*4+3] = (uint8_t)((v >> 24) & 0xFF);
    }
}

struct St7789Capture {
    int prev_sck = 0;
    uint16_t cur_word = 0;
    int bit_cnt = 0;
    bool got_ramwr = false;
    std::vector<uint16_t> pixels;

    void reset() {
        prev_sck = 0; cur_word = 0; bit_cnt = 0; got_ramwr = false; pixels.clear();
    }

    void sample(int cs_n, int sck, int mosi, int dc) {
        if (cs_n) { prev_sck = sck; bit_cnt = 0; return; }
        if (!prev_sck && sck) { // Rising edge of SPI SCK (Mode-0!)
            cur_word = (uint16_t)((cur_word << 1) | (mosi & 1));
            bit_cnt++;
            if (!dc) {
                if (bit_cnt == 8) {
                    if ((cur_word & 0xFF) == 0x2C) got_ramwr = true;
                    bit_cnt = 0; cur_word = 0;
                }
            } else {
                if (bit_cnt == 16) {
                    pixels.push_back(cur_word);
                    bit_cnt = 0; cur_word = 0;
                }
            }
        }
        prev_sck = sck;
    }

    bool write_ppm(const char *path) const {
        if (pixels.size() != 240u * 160u) return false;
        FILE *f = fopen(path, "wb");
        if (!f) return false;
        fprintf(f, "P6\n240 160\n255\n");
        for (uint16_t p : pixels) {
            uint8_t r = (uint8_t)(((p >> 11) & 0x1F) * 255 / 31);
            uint8_t g = (uint8_t)(((p >> 5)  & 0x3F) * 255 / 63);
            uint8_t b = (uint8_t)((p & 0x1F) * 255 / 31);
            fputc(r, f); fputc(g, f); fputc(b, f);
        }
        fclose(f);
        return true;
    }
};

struct Harness {
    Vironse06_top *dut;
    St7789Capture tft;
    uint64_t cyc = 0;

    explicit Harness(Vironse06_top *d) : dut(d) {}

    void step() {
        // Loopback active Metal5 shield cleanly!
        dut->shield_rx = dut->shield_tx;
        dut->clk = 0; dut->eval();
        dut->clk = 1; dut->eval();
        tft.sample(dut->disp_cs_n, dut->disp_sck, dut->disp_mosi, dut->disp_dc);
        cyc++;
    }

    void reset() {
        dut->rst_n = 0;
        dut->host_tx_we = 0; dut->host_tx_widx = 0; dut->host_tx_wdata = 0;
        dut->cmd_display = 0; dut->cmd_clear = 0; dut->cmd_burn_leaf = 0;
        dut->cmd_salt = 0; dut->cmd_sign = 0;
        dut->leaf_idx_in = 0; dut->ctr_in = 0;
        dut->ext_chain_en = 0; dut->ext_sk_we = 0; dut->ext_sk_widx = 0;
        dut->ext_sk_wdata = 0; dut->ext_sk_clear = 0;
        dut->btn_confirm_n = 1; dut->btn_cancel_n = 1;
        dut->tamper_in = 0;
        for (int i = 0; i < 6; i++) step();
        dut->rst_n = 1;
        for (int i = 0; i < 10; i++) step(); // Warm up 6-cycle TRNG history!
    }

    void load_tx_frame(const uint8_t frame[64]) {
        for (int w = 0; w < 16; w++) {
            uint32_t v = (uint32_t)frame[w*4] | ((uint32_t)frame[w*4+1] << 8) |
                         ((uint32_t)frame[w*4+2] << 16) | ((uint32_t)frame[w*4+3] << 24);
            dut->host_tx_we = 1;
            dut->host_tx_widx = w;
            dut->host_tx_wdata = v;
            step();
        }
        dut->host_tx_we = 0;
    }

    void load_ext_sk(const uint8_t ext_sk[32]) {
        for (int w = 0; w < 8; w++) {
            uint32_t v = (uint32_t)ext_sk[w*4] | ((uint32_t)ext_sk[w*4+1] << 8) |
                         ((uint32_t)ext_sk[w*4+2] << 16) | ((uint32_t)ext_sk[w*4+3] << 24);
            dut->ext_sk_we = 1;
            dut->ext_sk_widx = w;
            dut->ext_sk_wdata = v;
            step();
        }
        dut->ext_sk_we = 0;
    }

    void burn_leaf(uint16_t leaf) {
        dut->leaf_idx_in = leaf;
        dut->cmd_burn_leaf = 1; step();
        dut->cmd_burn_leaf = 0; step();
    }
};

// Pack canonical 64-byte tx_frame (exact bit layout of ironse06_clear_hud.v!)
static void build_tx_frame(uint8_t frame[64], uint8_t tx_type, uint16_t chain_id, uint8_t asset_id,
                           uint32_t nonce, uint64_t amount, uint32_t fee,
                           const uint8_t to[32], const uint8_t memo[12]) {
    memset(frame, 0, 64);
    // memo [95:0] -> bytes 0..11
    memcpy(frame + 0, memo, 12);
    // to [351:96] -> bytes 12..43
    memcpy(frame + 12, to, 32);
    // fee [383:352] -> bytes 44..47
    put_u32_le(frame + 44, fee);
    // amount [447:384] -> bytes 48..55
    put_u32_le(frame + 48, (uint32_t)(amount & 0xFFFFFFFFu));
    put_u32_le(frame + 52, (uint32_t)(amount >> 32));
    // nonce [479:448] -> bytes 56..59
    put_u32_le(frame + 56, nonce);
    // asset_id [487:480] -> byte 60
    frame[60] = asset_id;
    // chain_id [503:488] -> bytes 61..62
    put_u16_le(frame + 61, chain_id);
    // tx_type [511:504] -> byte 63
    frame[63] = tx_type;
}

static uint32_t grind_ctr(const uint8_t pub_seed[32], const uint8_t tx_dig[32], const uint8_t salt[32],
                          uint16_t leaf, unsigned L, unsigned target_sum, unsigned rounds, uint8_t out_digs[34]) {
    for (uint32_t ctr = 0; ctr < 20000000u; ctr++) {
        ref_gen_digits(pub_seed, tx_dig, salt, leaf, ctr, out_digs, rounds);
        unsigned s = 0;
        for (unsigned i = 0; i < L; i++) s += out_digs[i];
        if (s == target_sum) return ctr;
    }
    fprintf(stderr, "FATAL: failed to grind ctr!\n");
    exit(1);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    Verilated::commandArgs(argc, argv);
    Vironse06_top *dut = new Vironse06_top;
    Harness h(dut);

    // 4-share masked internal root secret `sk` (sk_s0 ^ sk_s1 ^ sk_s2 ^ sk_s3 == sk)
    uint8_t sk[32], sk_s0[32], sk_s1[32], sk_s2[32], sk_s3[32];
    uint8_t ext_sk[32], eff_sk[32], pub_seed[32];
    for (int i = 0; i < 32; i++) {
        sk[i]       = (uint8_t)(0xA1u + i * 7u);
        sk_s1[i]    = (uint8_t)(0x3Cu ^ (i * 13u));
        sk_s2[i]    = (uint8_t)(0x77u + i * 5u);
        sk_s3[i]    = (uint8_t)(0xE5u ^ (i * 19u));
        sk_s0[i]    = sk[i] ^ sk_s1[i] ^ sk_s2[i] ^ sk_s3[i];
        ext_sk[i]   = (uint8_t)(0x5Du + i * 11u); // Chained TROPIC01 ^ OPTIGA ^ ATECC608B!
        eff_sk[i]   = sk[i] ^ ext_sk[i];
        pub_seed[i] = (uint8_t)(0x19u + i * 3u);
    }
    set_w256(dut->sk_s0, sk_s0);
    set_w256(dut->sk_s1, sk_s1);
    set_w256(dut->sk_s2, sk_s2);
    set_w256(dut->sk_s3, sk_s3);
    set_w256(dut->pub_seed_in, pub_seed);

    printf("========================================================================\n");
    printf("IronSE-06 E2E Verification (L=%d, TARGET_SUM=%d, ROUNDS=%d, HOLD=%d)\n",
           TB_L_CHAINS, TB_TARGET_SUM, TB_NUM_ROUNDS, TB_BASE_HOLD);
    printf("========================================================================\n");

    // ========================================================================
    // TEST 1: Normal `PQ VAULT` ETH Transfer + Multi-Vendor SE Chain (`SE:MULT`)
    // ========================================================================
    h.reset();
    dut->ext_chain_en = 1;
    h.load_ext_sk(ext_sk);
    h.burn_leaf(0x0007);

    uint8_t to1[32] = {0};
    // Big-endian high bytes are at to1[31..16] since tx_to[255 -: 4] reads MSB first!
    const uint8_t to_hex[16] = {0xDE,0xAD,0xBE,0xEF,0xCA,0xFE,0x13,0x37,0x99,0x88,0x77,0x66,0x55,0x44,0x33,0x22};
    for (int i = 0; i < 16; i++) to1[31 - i] = to_hex[i];
    uint8_t memo1[12] = {0};
    const uint8_t memo_hex[6] = {0x49,0x52,0x4F,0x4E,0x30,0x36}; // "IRON06"
    for (int i = 0; i < 6; i++) memo1[11 - i] = memo_hex[i];

    uint8_t tx1[64];
    build_tx_frame(tx1, 0x02 /* PQ VAULT */, 0x003C /* ETH */, 0x02 /* ETH */,
                   0x00000042u, 125000000ULL /* 1.25000000 ETH */, 210000u /* 0.00210000 */, to1, memo1);
    h.load_tx_frame(tx1);

    // Attack B1: Try cmd_salt BEFORE display -> must be REFUSED!
    dut->cmd_salt = 1; h.step(); dut->cmd_salt = 0;
    if (!dut->err_policy || dut->signer_busy) {
        fprintf(stderr, "FAIL: Attack B1 (cmd_salt before display) was not rejected!\n");
        return 1;
    }
    printf("[PASS] Attack B1: Skip-Display blind-signing attempt REFUSED (err_policy=1)\n");

    // Render live ST7789V SPI TFT frame directly from RTL gates!
    h.tft.reset();
    dut->cmd_display = 1; h.step(); dut->cmd_display = 0;
    uint64_t disp_start = h.cyc;
    while (!dut->disp_cs_n || h.tft.pixels.size() < 240u * 160u) {
        h.step();
        if (h.cyc - disp_start > 2500000ULL) {
            fprintf(stderr, "FAIL: ST7789V display scanout timed out! pixels=%zu\n", h.tft.pixels.size());
            return 1;
        }
    }
    if (!h.tft.got_ramwr || h.tft.pixels.size() != 38400u) {
        fprintf(stderr, "FAIL: ST7789V SPI stream mismatch (ramwr=%d, pixels=%zu)\n",
                h.tft.got_ramwr, h.tft.pixels.size());
        return 1;
    }
    if (!h.tft.write_ppm("ironse06_hud_vault.ppm")) {
        fprintf(stderr, "FAIL: could not write ironse06_hud_vault.ppm\n"); return 1;
    }
    printf("[PASS] ST7789V Live Gate-Driven SPI TFT Capture #1: RAMWR 0x2C + %zu RGB565 pixels -> ironse06_hud_vault.ppm (%llu cyc)\n",
           h.tft.pixels.size(), (unsigned long long)(h.cyc - disp_start));

    // Attack B2: Try cmd_salt AFTER display but BEFORE physical button hold -> must be REFUSED!
    dut->cmd_salt = 1; h.step(); dut->cmd_salt = 0;
    if (!dut->err_policy || dut->signer_busy) {
        fprintf(stderr, "FAIL: Attack B2 (cmd_salt before physical button) was not rejected!\n");
        return 1;
    }
    printf("[PASS] Attack B2: Skip-Physical-Button attempt REFUSED (err_policy=1)\n");

    // Hold physical BTN_CONFIRM for exact BASE_HOLD_CYCLES
    dut->btn_confirm_n = 0;
    for (int i = 0; i < TB_BASE_HOLD; i++) h.step();
    dut->btn_confirm_n = 1;
    h.step();
    if (!dut->wysiwys_confirmed) {
        fprintf(stderr, "FAIL: wysiwys_confirmed did not assert after physical hold!\n");
        return 1;
    }
    printf("[PASS] Physical BTN_CONFIRM hold verified -> dual-rail wysiwys_confirmed=1!\n");

    // Phase 1: cmd_salt -> hashes EXACT locked_tx_frame & derives salt with Multi-Vendor eff_sk!
    dut->cmd_salt = 1; h.step(); dut->cmd_salt = 0;
    while (!dut->salt_done) {
        h.step();
        if (dut->tamper_alarm) { fprintf(stderr, "FAIL: unexpected tamper_alarm during cmd_salt!\n"); return 1; }
    }
    uint8_t rtl_tx_dig[32], rtl_salt[32], ref_tx_dig[32], ref_salt[32], ref_salt_solo[32];
    get_w256(dut->tx_digest_out, rtl_tx_dig);
    get_w256(dut->salt_out, rtl_salt);
    ref_tx_hash(tx1, 0x0007, ref_tx_dig, TB_NUM_ROUNDS);
    ref_gen_salt(eff_sk, ref_tx_dig, 0x0007, ref_salt, TB_NUM_ROUNDS);
    ref_gen_salt(sk, ref_tx_dig, 0x0007, ref_salt_solo, TB_NUM_ROUNDS);

    if (memcmp(rtl_tx_dig, ref_tx_dig, 32) != 0) {
        fprintf(stderr, "FAIL: RTL tx_digest != C99 ref tx_digest!\n"); return 1;
    }
    if (memcmp(rtl_salt, ref_salt, 32) != 0) {
        fprintf(stderr, "FAIL: RTL salt != C99 ref Multi-Vendor salt!\n"); return 1;
    }
    if (memcmp(rtl_salt, ref_salt_solo, 32) == 0) {
        fprintf(stderr, "FAIL: Multi-Vendor SE chain key did not mix into salt!\n"); return 1;
    }
    printf("[PASS] Hardware tx_digest & Multi-Vendor SE-Chain salt MATCH C99 IronCA-640 v3 100%% BIT-EXACT!\n");

    // Grind valid constant-sum ctr in C99
    uint8_t digits1[34];
    uint32_t ctr1 = grind_ctr(pub_seed, ref_tx_dig, ref_salt, 0x0007, TB_L_CHAINS, TB_TARGET_SUM, TB_NUM_ROUNDS, digits1);
    printf("       Ground valid constant-sum ctr=%u (sum=%d across L=%d chains)\n", ctr1, TB_TARGET_SUM, TB_L_CHAINS);

    // Verify bad ctr is rejected!
    dut->ctr_in = ctr1 + 1;
    dut->cmd_sign = 1; h.step(); dut->cmd_sign = 0;
    while (!dut->err_bad_sum && !dut->sign_done) h.step();
    if (!dut->err_bad_sum) {
        fprintf(stderr, "FAIL: bad constant-sum ctr was not rejected!\n"); return 1;
    }
    printf("[PASS] On-chip constant-sum auditor REJECTED bad ctr (err_bad_sum=1)!\n");

    // Phase 2: cmd_sign with valid ctr1 -> capture & independently verify EVERY chain element + PK!
    dut->ctr_in = ctr1;
    dut->cmd_sign = 1; h.step(); dut->cmd_sign = 0;
    uint8_t sig_elems[34][32];
    int got_elems = 0;
    while (!dut->sign_done) {
        h.step();
        if (dut->tamper_alarm) { fprintf(stderr, "FAIL: unexpected tamper_alarm during cmd_sign!\n"); return 1; }
        if (dut->elem_valid) {
            int idx = dut->elem_idx;
            get_w256(dut->elem_out, sig_elems[idx]);
            got_elems++;
        }
    }
    if (got_elems != TB_L_CHAINS) {
        fprintf(stderr, "FAIL: expected %d sig elements, got %d!\n", TB_L_CHAINS, got_elems); return 1;
    }

    // Independent C99 WOTS+C Public-Key Verification of ALL L chains!
    for (int c = 0; c < TB_L_CHAINS; c++) {
        uint8_t pk_expected[32], cur_sig[32];
        // Compute true PK from eff_sk = sk ^ ext_sk (255 steps from PRF)
        ref_prf_chain(eff_sk, pub_seed, 0x0007, (uint8_t)c, pk_expected, TB_NUM_ROUNDS);
        for (int s = 0; s < 255; s++) {
            uint8_t nxt[32];
            ref_chain_step(pk_expected, pub_seed, 0x0007, (uint8_t)c, (uint8_t)s, nxt, TB_NUM_ROUNDS);
            memcpy(pk_expected, nxt, 32);
        }
        // Verifier advances RTL signature element sig_elems[c] from step d_c .. 254 -> MUST hit pk_expected!
        memcpy(cur_sig, sig_elems[c], 32);
        for (int s = digits1[c]; s < 255; s++) {
            uint8_t nxt[32];
            ref_chain_step(cur_sig, pub_seed, 0x0007, (uint8_t)c, (uint8_t)s, nxt, TB_NUM_ROUNDS);
            memcpy(cur_sig, nxt, 32);
        }
        if (memcmp(cur_sig, pk_expected, 32) != 0) {
            fprintf(stderr, "FAIL: C99 WOTS+C PK verification FAILED on chain %d (d=%u)!\n", c, digits1[c]);
            return 1;
        }
    }
    printf("[PASS] Independent C99 WOTS+C Public-Key Verification: %d/%d chains 100%% BIT-EXACT (IronCA-640 v3 16R)!\n",
           TB_L_CHAINS, TB_L_CHAINS);

    // Clear HUD & verify OTS Anti-Reuse (cannot reuse burned leaf 0x0007 or older 0x0005!)
    dut->cmd_clear = 1; h.step(); dut->cmd_clear = 0; h.step();
    h.burn_leaf(0x0007); // Attempt replay of leaf 7!
    dut->cmd_salt = 1; h.step(); dut->cmd_salt = 0;
    if (!dut->err_policy) { fprintf(stderr, "FAIL: OTS leaf reuse was not blocked!\n"); return 1; }
    printf("[PASS] Write-Before-Sign Anti-Reuse: Replay of leaf 0x0007 BLOCKED!\n");

    // ========================================================================
    // TEST 2: Crimson `DANGER GRANT` + 3x Physical Hold Enforcement + PNG
    // ========================================================================
    h.burn_leaf(0x0008); // Strictly greater leaf!
    dut->ext_chain_en = 0; // Solo mode to show SE:SOLO on HUD!
    uint8_t to2[32] = {0};
    for (int i = 0; i < 16; i++) to2[31 - i] = (uint8_t)(0xFF - i);
    uint8_t memo2[12] = {0};
    const uint8_t memo2_hex[6] = {0xBA,0xAD,0xF0,0x0D,0x00,0x03};
    for (int i = 0; i < 6; i++) memo2[11 - i] = memo2_hex[i];

    uint8_t tx2[64];
    build_tx_frame(tx2, 0x03 /* DANGER_GRANT */, 0x0539 /* HYPE */, 0x03 /* USDC */,
                   0xCAFE0001u, 99999999999999ULL /* 999999.99999999 USDC */, 5000000u /* 0.05000000 */, to2, memo2);
    h.load_tx_frame(tx2);

    h.tft.reset();
    dut->cmd_display = 1; h.step(); dut->cmd_display = 0;
    while (!dut->disp_cs_n || h.tft.pixels.size() < 240u * 160u) h.step();
    if (!h.tft.write_ppm("ironse06_hud_danger.ppm")) {
        fprintf(stderr, "FAIL: could not write ironse06_hud_danger.ppm\n"); return 1;
    }
    printf("[PASS] ST7789V Live Gate-Driven SPI TFT Capture #2: Crimson DANGER GRANT -> ironse06_hud_danger.ppm\n");

    // Try holding physical button for only 2x BASE_HOLD (must NOT confirm DANGER!)
    dut->btn_confirm_n = 0;
    for (int i = 0; i < TB_BASE_HOLD * 2; i++) h.step();
    dut->btn_confirm_n = 1;
    h.step();
    if (dut->wysiwys_confirmed) {
        fprintf(stderr, "FAIL: DANGER_GRANT confirmed with only 2x hold!\n"); return 1;
    }
    printf("[PASS] Crimson DANGER_GRANT REJECTED 2x button hold (requires continuous 3x hold!)\n");

    // Hold continuously for full 3x BASE_HOLD -> must confirm!
    dut->btn_confirm_n = 0;
    for (int i = 0; i < TB_BASE_HOLD * 3; i++) h.step();
    dut->btn_confirm_n = 1;
    h.step();
    if (!dut->wysiwys_confirmed) {
        fprintf(stderr, "FAIL: DANGER_GRANT did not confirm after full 3x hold!\n"); return 1;
    }
    printf("[PASS] Crimson DANGER_GRANT CONFIRMED after continuous 3x hold (%d cycles)!\n", TB_BASE_HOLD * 3);

    // ========================================================================
    // TEST 3: Live Adversarial Attacks (Evil-MCU Frame Swap + Missing SE Chain + Laser)
    // ========================================================================
    // Attack C: Missing External SE Chain Key when ext_chain_en = 1
    dut->ext_chain_en = 1;
    dut->ext_sk_clear = 1; h.step(); dut->ext_sk_clear = 0; h.step();
    dut->cmd_salt = 1; h.step(); dut->cmd_salt = 0;
    if (!dut->err_policy || dut->signer_busy) {
        fprintf(stderr, "FAIL: Attack C (missing external SE chain key) was not rejected!\n"); return 1;
    }
    printf("[PASS] Attack C: Missing Multi-Vendor SE-Chain key REFUSED (err_policy=1)\n");

    // Attack A: Evil-MCU Mid-Display TX Frame Swap!
    h.reset();
    h.burn_leaf(0x0001);
    h.load_tx_frame(tx1);
    dut->cmd_display = 1; h.step(); dut->cmd_display = 0;
    for (int i = 0; i < 5000; i++) h.step(); // Mid-scanout!
    // Evil MCU tries to overwrite word 8 (recipient address!) mid-display!
    dut->host_tx_we = 1; dut->host_tx_widx = 8; dut->host_tx_wdata = 0x66666666u;
    h.step();
    dut->host_tx_we = 0;
    h.step();
    if (!dut->tamper_alarm || !dut->disp_cs_n) {
        fprintf(stderr, "FAIL: Attack A (Evil-MCU mid-display frame swap) did not trip tamper_alarm!\n");
        return 1;
    }
    printf("[PASS] Attack A: Evil-MCU Mid-Display Frame Swap KILLED INSTANTLY (tamper_alarm=1, disp_cs_n=1)!\n");

    // Attack D: Backside NIR Optical Laser Tamper Mid-Signing!
    h.reset();
    h.burn_leaf(0x0001);
    h.load_tx_frame(tx1);
    dut->cmd_display = 1; h.step(); dut->cmd_display = 0;
    while (!dut->disp_cs_n) h.step();
    dut->btn_confirm_n = 0;
    for (int i = 0; i < TB_BASE_HOLD; i++) h.step();
    dut->btn_confirm_n = 1; h.step();
    dut->cmd_salt = 1; h.step(); dut->cmd_salt = 0;
    for (int i = 0; i < 1000; i++) h.step(); // Mid-IronCA-640-v3 permutation!
    dut->tamper_in = 1; h.step(); dut->tamper_in = 0; h.step();
    uint8_t z_salt[32], z_dig[32];
    get_w256(dut->salt_out, z_salt);
    get_w256(dut->tx_digest_out, z_dig);
    uint8_t zeros[32] = {0};
    if (!dut->tamper_alarm || memcmp(z_salt, zeros, 32) != 0 || memcmp(z_dig, zeros, 32) != 0) {
        fprintf(stderr, "FAIL: Attack D (NIR laser tamper) did not zeroize outputs!\n"); return 1;
    }
    printf("[PASS] Attack D: Live NIR Laser Tamper Mid-Signing KILLED & ZEROIZED!\n");

    printf("========================================================================\n");
    printf("ALL IRONSE-06 E2E + LIVE ST7789V TFT + C99 PQ + RED-TEAM TESTS PASSED!!\n");
    printf("========================================================================\n");
    delete dut;
    return 0;
}
