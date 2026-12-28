// ============================================================================
// IronGPU-Verify-SE05-Vault: Whole-Chip Post-Route Security Proof on AMD R9700!
// Runs directly on the ENTIRE routed `ironse05_top` (~91k gates, ~9,813 FFs!)
//   Mode 0 (`--fault`):
//     A) Exhaustive Single-Bit Post-Route Laser X-Ray across ALL u_ca640_v3 +
//        u_vault Hamming(7,4) HD>=3 FSM FFs x 6 active cycles!
//     B) Physical 1064 nm NIR LaserMap (d = 2, 5, 10, 25 um) on REAL DEF xy!
//   Mode 1 (`--tvla`):
//     Positive Control (unmasked) + Hardened Whole-Chip Fixed-K_dev vs Random-K_dev
//     1st-3rd-Order Transition HD + Glitch-Extended HD + 64-Probe 3D Biot-Savart EM!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cmath>
#include <cstring>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>

struct Gate { uint8_t op; uint8_t nin; uint16_t pad; uint32_t out_net; uint32_t in[5]; };
struct FF   { uint32_t d_net; uint32_t q_net; uint32_t rst_net; uint8_t rst_val; uint8_t pad[3]; };
struct ProbeTap { uint8_t pid[4]; float w[4]; };

struct VaultStim {
    uint32_t st[7], st_inv[7];
    uint32_t job[6], job_inv[6];
    uint32_t blk[3];
    uint32_t rnd[5], rnd_inv[5];
    uint32_t kdev_rdy, kdev_rdy_inv;
    uint32_t kdev_s0[256], kdev_s1[256], kdev_s2[256], kdev_s3[256];
};

__device__ __forceinline__ uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

__device__ __forceinline__ uint64_t eval_gate(const Gate &g, const uint64_t *nets) {
    uint64_t a = nets[g.in[0]], b = nets[g.in[1]], c = nets[g.in[2]], d = nets[g.in[3]], e = nets[g.in[4]];
    switch (g.op) {
        case 0: return 0ULL; case 1: return ~0ULL; case 2: return a; case 3: return ~a;
        case 4: return a & b; case 5: return ~(a & b); case 6: return a | b; case 7: return ~(a | b);
        case 8: return a ^ b; case 9: return ~(a ^ b); case 10: return (c & b) | ((~c) & a);
        case 11: return a & b & c; case 12: return ~(a & b & c); case 13: return a | b | c; case 14: return ~(a | b | c);
        case 15: return a & b & c & d; case 16: return ~(a & b & c & d); case 17: return a | b | c | d; case 18: return ~(a | b | c | d);
        case 19: return ~((a & b) | c); case 20: return ~((a | b) & c); case 21: return ~((a & b) | (c & d)); case 22: return ~((a | b) & (c | d));
        case 23: return (a & b) | c; case 24: return (a | b) & c; case 25: return (a & b) | (c & d); case 26: return (a | b) & (c | d);
        case 27: return (~a) & b; case 28: return a & (~b); case 29: return ~((~a) & b); case 30: return (~a) | b;
        case 31: return ~((a & b) | c | d); case 32: return ~((a | b) & c & d); case 33: return (a & b) | c | d; case 34: return (a | b) & c & d;
        case 35: return ~((a & b) | (c & d) | e); case 36: return ~((a | b) & (c | d) & e);
        case 37: return (~a) & b & c; case 38: return (~a) | b | c; case 39: return ~((~a) & b & c); case 40: return ~((~a) | b | c);
        case 41: return (a & b & c) | d; case 42: return (a | b | c) & d; case 43: return ~((a & b & c) | d); case 44: return ~((a | b | c) & d);
        case 45: return ~((a & b) | (~c)); case 46: return ~((a | b) & (~c)); case 47: return (a & b) | (~c); case 48: return (a | b) & (~c);
        case 49: return (a & b) | (c & d) | e; case 50: return (a | b) & (c | d) & e;
        case 51: return (~a) & b & c & d; case 52: return (~a) | b | c | d; case 53: return ~((~a) & b & c & d); case 54: return ~((~a) | b | c | d);
        case 55: return (a & b) | (b & c) | (a & c);
        default: return 0ULL;
    }
}

__device__ __forceinline__ void set_ff_bit(uint64_t* cur, const FF* ffs, uint32_t ff_idx, uint64_t val) {
    if (ff_idx != 0xFFFFFFFFU) cur[ffs[ff_idx].q_net] = val;
}

__device__ __forceinline__ void set_ff_bus(uint64_t* cur, const FF* ffs, const uint32_t* bus, int w, uint32_t v) {
    for (int i = 0; i < w; i++) set_ff_bit(cur, ffs, bus[i], ((v >> i) & 1U) ? ~0ULL : 0ULL);
}

static constexpr int TOTAL_CYC = 210;
static constexpr int ACT_START = 6;
static constexpr int ACT_LEN   = 144;

// Whole-chip Laser Fault + LaserMap kernel!
__global__ void vault_fault_kernel(
    const Gate*      __restrict__ gates, int n_gates,
    const FF*        __restrict__ ffs,   int n_ffs,
    int n_nets,
    const uint32_t*  __restrict__ pi_nets,  // 10 PIs
    const uint32_t*  __restrict__ po_nets,  // 9 POs: [0]=tamper_o,[1]=busy,[2]=locked,[3]=ca_done,[4]=ca_fault,[5..8]=shield_tx
    const VaultStim* __restrict__ stim,
    const uint32_t*  __restrict__ trng_ffs, int n_trng,
    const uint32_t*  __restrict__ obs_s0, const uint32_t* __restrict__ obs_s1,
    const uint32_t*  __restrict__ obs_s2, const uint32_t* __restrict__ obs_s3, int n_obs,
    const uint32_t*  __restrict__ spot_ff,  // if csr_off==nullptr: [n_spots] single FF ids to shoot
    const uint32_t*  __restrict__ csr_off,
    const uint32_t*  __restrict__ csr_ff,
    int n_spots,
    int inject_cyc,
    uint64_t* __restrict__ scratch_cur,
    uint64_t* __restrict__ scratch_prev,
    uint64_t* __restrict__ gold_out, // [n_obs] + [n_obs]=alarm + [n_obs+1]=done
    uint8_t*  __restrict__ spot_status
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (inject_cyc >= 0 && tid * 64 >= n_spots) return;
    if (inject_cyc < 0 && tid > 0) return;

    uint64_t* cur  = scratch_cur  + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;
    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }
    cur[1] = ~0ULL; prev[1] = ~0ULL;

    uint64_t rng = 0xDEADBEEFCAFE1234ULL;
    uint64_t ever_alarm = 0ULL;
    uint64_t done_seen  = 0ULL;

    for (int cyc = 0; cyc < TOTAL_CYC; cyc++) {
        for (int i = 0; i < n_nets; i++) prev[i] = cur[i];
        cur[0] = 0ULL; cur[1] = ~0ULL;

        if (cyc > 0) {
            for (int f = 0; f < n_ffs; f++) {
                uint64_t dval = prev[ffs[f].d_net];
                uint64_t rval = ffs[f].rst_val ? ~0ULL : 0ULL;
                cur[ffs[f].q_net] = (ffs[f].rst_net != 0xFFFFFFFFU)
                    ? ((prev[ffs[f].rst_net] & dval) | ((~prev[ffs[f].rst_net]) & rval))
                    : dval;
            }
            if (cyc >= 4 && n_trng >= 16) { uint64_t rseed = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)cyc * 0xBF58476D1CE4E5B9ULL); for (int k = n_trng - 16; k < n_trng; k++) cur[ffs[trng_ffs[k]].q_net] = (splitmix64(rseed) & 1ULL) ? ~0ULL : 0ULL; }
            if (cyc == 4) {
                // Seed TRNG cleanly & launch real Vault S_SP_INIT (JOB_PROV) with 4-share K_dev!
                for (int k = 0; k < n_trng; k++) cur[ffs[trng_ffs[k]].q_net] = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
                set_ff_bus(cur, ffs, stim->st,     7, 0b0110011U); // S_SP_INIT
                set_ff_bus(cur, ffs, stim->st_inv, 7, ~0b0110011U & 0x7FU);
                set_ff_bus(cur, ffs, stim->job,    6, 0b100110U);   // JOB_PROV
                set_ff_bus(cur, ffs, stim->job_inv,6, ~0b100110U & 0x3FU);
                set_ff_bit(cur, ffs, stim->kdev_rdy,     ~0ULL);
                set_ff_bit(cur, ffs, stim->kdev_rdy_inv,  0ULL);
                for (int b = 0; b < 256; b++) {
                    uint64_t p  = (((b * 37 + 13) >> 3) & 1) ? ~0ULL : 0ULL;
                    uint64_t m1 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
                    uint64_t m2 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
                    uint64_t m3 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
                    set_ff_bit(cur, ffs, stim->kdev_s0[b], p ^ m1 ^ m2 ^ m3);
                    set_ff_bit(cur, ffs, stim->kdev_s1[b], m1);
                    set_ff_bit(cur, ffs, stim->kdev_s2[b], m2);
                    set_ff_bit(cur, ffs, stim->kdev_s3[b], m3);
                }
            } else if (cyc == 6) {
                // Point blk_idx = 1 so u_vault absorbs K_dev[255:128] (ALL 4 SHARES)!
                set_ff_bus(cur, ffs, stim->blk, 3, 1U);
            } else if (cyc == 12) {
                // Fast-forward rnd_idx -> 15 so we complete full final round in 135 cycles!
                set_ff_bus(cur, ffs, stim->rnd,     5, 15U);
                set_ff_bus(cur, ffs, stim->rnd_inv, 5, ~15U & 0x1FU);
            }

            if (cyc == inject_cyc) {
                if (csr_off == nullptr) {
                    for (int lane = 0; lane < 64; lane++) {
                        int s = tid * 64 + lane;
                        if (s >= n_spots) break;
                        cur[ffs[spot_ff[s]].q_net] ^= (1ULL << lane);
                    }
                } else {
                    for (int lane = 0; lane < 64; lane++) {
                        int s = tid * 64 + lane;
                        if (s >= n_spots) break;
                        uint64_t mask = (1ULL << lane);
                        for (uint32_t k = csr_off[s]; k < csr_off[s + 1]; k++)
                            cur[ffs[csr_ff[k]].q_net] ^= mask;
                    }
                }
            }
        }

        // Drive PIs: rst_n, spi_cs_n=1, shield_rx = shield_tx loopback, tamper_in=0, factory_birth_en=0
        cur[pi_nets[0]] = (cyc < 1) ? 0ULL : ~0ULL;
        cur[pi_nets[1]] = 0ULL; cur[pi_nets[2]] = 0ULL; cur[pi_nets[3]] = ~0ULL;
        for (int s = 0; s < 4; s++) cur[pi_nets[4 + s]] = cur[po_nets[5 + s]];
        cur[pi_nets[8]] = 0ULL; cur[pi_nets[9]] = 0ULL;

        for (int g = 0; g < n_gates; g++) cur[gates[g].out_net] = eval_gate(gates[g], cur);

        if (inject_cyc < 0 && cyc >= 4) {
            if (((cur[po_nets[0]] | cur[po_nets[4]]) & 1ULL) && gold_out[n_obs + 2] == 0) {
                uint32_t sv = 0;
                for (int b = 0; b < 7; b++) if (stim->st[b] != 0xFFFFFFFFU && (cur[ffs[stim->st[b]].q_net]&1ULL)) sv |= (1U<<b);
                gold_out[n_obs + 2] = (uint64_t)cyc | ((cur[po_nets[0]]&1ULL)<<16) | ((cur[po_nets[4]]&1ULL)<<17) | ((uint64_t)sv<<24);
            }
            if (cyc == 12) {
                uint32_t sv = 0, rv = 0;
                for (int b = 0; b < 7; b++) if (stim->st[b] != 0xFFFFFFFFU && (cur[ffs[stim->st[b]].q_net]&1ULL)) sv |= (1U<<b);
                for (int b = 0; b < 5; b++) if (stim->rnd[b] != 0xFFFFFFFFU && (cur[ffs[stim->rnd[b]].q_net]&1ULL)) rv |= (1U<<b);
                gold_out[n_obs + 3] = sv | ((uint64_t)rv << 8);
            }
        }
        if (cyc >= 3) {
            ever_alarm |= cur[po_nets[0]] | cur[po_nets[4]];
            done_seen  |= cur[po_nets[3]];
        }
    }

    if (inject_cyc < 0) {
        for (int i = 0; i < n_obs; i++) {
            uint64_t v = cur[obs_s0[i]] ^ cur[obs_s1[i]] ^ cur[obs_s2[i]] ^ cur[obs_s3[i]];
            gold_out[i] = v & 1ULL;
        }
        gold_out[n_obs]     = ever_alarm & 1ULL;
        gold_out[n_obs + 1] = done_seen  & 1ULL;
        return;
    }

    uint64_t any_diff = 0ULL;
    for (int i = 0; i < n_obs; i++) {
        uint64_t v = cur[obs_s0[i]] ^ cur[obs_s1[i]] ^ cur[obs_s2[i]] ^ cur[obs_s3[i]];
        uint64_t exp = gold_out[i] ? ~0ULL : 0ULL;
        any_diff |= (v ^ exp);
    }
    // Also flag if ca_done failed to assert without alarm (silent hang!)
    any_diff |= (~done_seen);

    for (int lane = 0; lane < 64; lane++) {
        int s = tid * 64 + lane;
        if (s >= n_spots) break;
        bool al = (ever_alarm >> lane) & 1ULL;
        bool df = (any_diff >> lane) & 1ULL;
        spot_status[s] = al ? 1 : (df ? 2 : 0);
    }
}

static inline void compute_welch_123(const double *mA, const double *mB, double n,
                                     double &t1, double &t2, double &t3) {
    auto stats = [&](const double *m, double &mu, double &v1, double &c2, double &v2, double &c3, double &v3) {
        double e1 = m[0]/n, e2 = m[1]/n, e3 = m[2]/n, e4 = m[3]/n, e5 = m[4]/n, e6 = m[5]/n;
        mu = e1;
        double e1_2 = e1*e1, e1_3 = e1_2*e1, e1_4 = e1_2*e1_2, e1_5 = e1_4*e1, e1_6 = e1_3*e1_3;
        c2 = std::max(0.0, e2 - e1_2); v1 = c2;
        double mu3 = e3 - 3*e1*e2 + 2*e1_3;
        double mu4 = e4 - 4*e1*e3 + 6*e1_2*e2 - 3*e1_4;
        double mu6 = e6 - 6*e1*e5 + 15*e1_2*e4 - 20*e1_3*e3 + 15*e1_4*e2 - 5*e1_6;
        c3 = mu3;
        v2 = std::max(0.0, mu4 - c2*c2);
        v3 = std::max(0.0, mu6 - mu3*mu3);
    };
    double muA, v1A, c2A, v2A, c3A, v3A, muB, v1B, c2B, v2B, c3B, v3B;
    stats(mA, muA, v1A, c2A, v2A, c3A, v3A);
    stats(mB, muB, v1B, c2B, v2B, c3B, v3B);
    double d1 = sqrt((v1A+v1B)/n); t1 = (d1>1e-12) ? fabs(muA-muB)/d1 : 0.0;
    double d2 = sqrt((v2A+v2B)/n); t2 = (d2>1e-12) ? fabs(c2A-c2B)/d2 : 0.0;
    double d3 = sqrt((v3A+v3B)/n); t3 = (d3>1e-12) ? fabs(c3A-c3B)/d3 : 0.0;
}

__global__ void vault_em_tvla_kernel(
    const Gate*      __restrict__ gates, int n_gates,
    const FF*        __restrict__ ffs,   int n_ffs,
    int n_nets,
    const uint32_t*  __restrict__ pi_nets,
    const uint32_t*  __restrict__ po_nets,
    const VaultStim* __restrict__ stim,
    const uint32_t*  __restrict__ trng_ffs, int n_trng,
    const ProbeTap*  __restrict__ ff_taps,
    int fixed_mode, int broken_prng, uint64_t seed,
    uint64_t* __restrict__ scratch_cur,
    uint64_t* __restrict__ scratch_prev,
    float*    __restrict__ scratch_em,
    double*   __restrict__ mom_hd,
    double*   __restrict__ mom_gl,
    double*   __restrict__ mom_em
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t* cur  = scratch_cur  + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;
    float*    em   = scratch_em   + (size_t)tid * 4096;
    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }
    cur[1] = ~0ULL; prev[1] = ~0ULL;

    uint64_t rng = seed ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)fixed_mode << 60);

    for (int cyc = 0; cyc < ACT_START + ACT_LEN; cyc++) {
        for (int i = 0; i < n_nets; i++) prev[i] = cur[i];
        cur[0] = 0ULL; cur[1] = ~0ULL;

        if (cyc > 0) {
            for (int f = 0; f < n_ffs; f++) {
                uint64_t dval = prev[ffs[f].d_net];
                uint64_t rval = ffs[f].rst_val ? ~0ULL : 0ULL;
                cur[ffs[f].q_net] = (ffs[f].rst_net != 0xFFFFFFFFU)
                    ? ((prev[ffs[f].rst_net] & dval) | ((~prev[ffs[f].rst_net]) & rval))
                    : dval;
            }
            if (broken_prng == 1) {
                for (int k = 0; k < n_trng; k++) cur[ffs[trng_ffs[k]].q_net] = 0ULL;
            } else if (cyc == 6) {
                for (int k = 0; k < n_trng; k++) cur[ffs[trng_ffs[k]].q_net] = splitmix64(rng);
            }
            if (cyc >= 4 && n_trng >= 16) { uint64_t rseed = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)cyc * 0xBF58476D1CE4E5B9ULL); for (int k = n_trng - 16; k < n_trng; k++) cur[ffs[trng_ffs[k]].q_net] = (splitmix64(rseed) & 1ULL) ? ~0ULL : 0ULL; }
            if (cyc == 4) {
                set_ff_bus(cur, ffs, stim->st,     7, 0b0110011U);
                set_ff_bus(cur, ffs, stim->st_inv, 7, ~0b0110011U & 0x7FU);
                set_ff_bus(cur, ffs, stim->job,    6, 0b100110U);
                set_ff_bus(cur, ffs, stim->job_inv,6, ~0b100110U & 0x3FU);
                set_ff_bit(cur, ffs, stim->kdev_rdy,     ~0ULL);
                set_ff_bit(cur, ffs, stim->kdev_rdy_inv,  0ULL);
                for (int b = 0; b < 256; b++) {
                    uint64_t p = fixed_mode ? ((((b * 37 + 13) >> 3) & 1) ? ~0ULL : 0ULL) : splitmix64(rng);
                    if (broken_prng == 1) {
                        set_ff_bit(cur, ffs, stim->kdev_s0[b], p);
                        set_ff_bit(cur, ffs, stim->kdev_s1[b], 0ULL);
                        set_ff_bit(cur, ffs, stim->kdev_s2[b], 0ULL);
                        set_ff_bit(cur, ffs, stim->kdev_s3[b], 0ULL);
                    } else {
                        uint64_t m1 = splitmix64(rng), m2 = splitmix64(rng), m3 = splitmix64(rng);
                        set_ff_bit(cur, ffs, stim->kdev_s0[b], p ^ m1 ^ m2 ^ m3);
                        set_ff_bit(cur, ffs, stim->kdev_s1[b], m1);
                        set_ff_bit(cur, ffs, stim->kdev_s2[b], m2);
                        set_ff_bit(cur, ffs, stim->kdev_s3[b], m3);
                    }
                }
            } else if (cyc == 6) {
                set_ff_bus(cur, ffs, stim->blk, 3, 1U);
            } else if (cyc == 12) {
                set_ff_bus(cur, ffs, stim->rnd,     5, 15U);
                set_ff_bus(cur, ffs, stim->rnd_inv, 5, ~15U & 0x1FU);
            }
        }

        cur[pi_nets[0]] = (cyc < 1) ? 0ULL : ~0ULL;
        cur[pi_nets[1]] = 0ULL; cur[pi_nets[2]] = 0ULL; cur[pi_nets[3]] = ~0ULL;
        for (int s = 0; s < 4; s++) cur[pi_nets[4 + s]] = cur[po_nets[5 + s]];
        cur[pi_nets[8]] = 0ULL; cur[pi_nets[9]] = 0ULL;

        int act_i = cyc - ACT_START;
        uint32_t lane_hd[64], lane_gl[64];
        if (act_i >= 0) {
            for (int b = 0; b < 64; b++) { lane_hd[b] = 0; lane_gl[b] = 0; }
            for (int i = 0; i < 4096; i++) em[i] = 0.0f;
            for (int f = 0; f < n_ffs; f++) {
                uint64_t tog = cur[ffs[f].q_net] ^ prev[ffs[f].q_net];
                if (!tog) continue;
                ProbeTap tap = ff_taps[f];
                while (tog) {
                    int b = __ffsll((unsigned long long)tog) - 1;
                    lane_hd[b]++;
                    for (int k = 0; k < 4; k++) if (tap.w[k] > 0.0f) em[tap.pid[k] * 64 + b] += tap.w[k];
                    tog &= (tog - 1);
                }
            }
        }
        for (int g = 0; g < n_gates; g++) {
            uint64_t nv = eval_gate(gates[g], cur);
            if (act_i >= 0) {
                uint64_t gtog = nv ^ prev[gates[g].out_net];
                uint64_t itog = 0ULL;
                for (int k = 0; k < gates[g].nin; k++) itog |= (cur[gates[g].in[k]] ^ prev[gates[g].in[k]]);
                uint64_t gl = gtog | itog;
                if (broken_prng == 2 && cyc == 7 && gtog) {
                    atomicAdd((unsigned long long*)&mom_em[g], (unsigned long long)__popcll(gtog));
                }
                while (gtog) { int b = __ffsll((unsigned long long)gtog) - 1; lane_hd[b]++; gtog &= (gtog - 1); }
                while (gl)   { int b = __ffsll((unsigned long long)gl)   - 1; lane_gl[b]++; gl   &= (gl   - 1); }
            }
            cur[gates[g].out_net] = nv;
        }
        if (act_i >= 0 && broken_prng != 2) {
            double h1=0,h2=0,h3=0,h4=0,h5=0,h6=0, g1=0,g2=0,g3=0,g4=0,g5=0,g6=0;
            for (int b = 0; b < 64; b++) {
                double v = (double)lane_hd[b], v2 = v*v;
                h1+=v; h2+=v2; h3+=v2*v; h4+=v2*v2; h5+=v2*v2*v; h6+=v2*v2*v2;
                double w = (double)lane_gl[b], w2 = w*w;
                g1+=w; g2+=w2; g3+=w2*w; g4+=w2*w2; g5+=w2*w2*w; g6+=w2*w2*w2;
            }
            double* mh = mom_hd + act_i * 6;
            atomicAdd(&mh[0],h1); atomicAdd(&mh[1],h2); atomicAdd(&mh[2],h3);
            atomicAdd(&mh[3],h4); atomicAdd(&mh[4],h5); atomicAdd(&mh[5],h6);
            double* mg = mom_gl + act_i * 6;
            atomicAdd(&mg[0],g1); atomicAdd(&mg[1],g2); atomicAdd(&mg[2],g3);
            atomicAdd(&mg[3],g4); atomicAdd(&mg[4],g5); atomicAdd(&mg[5],g6);
            for (int p = 0; p < 64; p++) {
                double s1=0,s2=0,s3=0,s4=0,s5=0,s6=0;
                const float* ep = em + p * 64;
                for (int b = 0; b < 64; b++) {
                    double v = (double)ep[b], v2 = v*v;
                    s1+=v; s2+=v2; s3+=v2*v; s4+=v2*v2; s5+=v2*v2*v; s6+=v2*v2*v2;
                }
                double* me = mom_em + (p * ACT_LEN + act_i) * 6;
                atomicAdd(&me[0],s1); atomicAdd(&me[1],s2); atomicAdd(&me[2],s3);
                atomicAdd(&me[3],s4); atomicAdd(&me[4],s5); atomicAdd(&me[5],s6);
            }
        }
    }
}

int main(int argc, char** argv) {
    if (argc < 3) {
        printf("Usage: %s <export_dir> <fault|tvla|all> [tvla_per_class=16384] [gpu_id=0]\n", argv[0]);
        return 1;
    }
    std::string dir = argv[1], mode = argv[2];
    int tvla_n = (argc > 3) ? atoi(argv[3]) : 16384;
    int gpu_id = (argc > 4) ? atoi(argv[4]) : 0;
    uint64_t seed_salt = (argc > 5) ? (uint64_t)strtoull(argv[5], nullptr, 0) : 0ULL;
    hipSetDevice(gpu_id);
    hipDeviceProp_t prop; hipGetDeviceProperties(&prop, gpu_id);

    std::ifstream fb(dir + "/se05_vault_netlist.bin", std::ios::binary);
    uint32_t hdr[4]; float die_w, die_h;
    fb.read((char*)hdr, 16); fb.read((char*)&die_w, 4); fb.read((char*)&die_h, 4);
    int n_nets = hdr[0], n_gates = hdr[1], n_ffs = hdr[2], n_pis = hdr[3];
    std::vector<uint32_t> pi_nets(n_pis), po_nets(9);
    std::vector<Gate> gates(n_gates); std::vector<FF> ffs(n_ffs);
    fb.read((char*)pi_nets.data(), n_pis * 4);
    fb.read((char*)po_nets.data(), 9 * 4);
    fb.read((char*)gates.data(), n_gates * sizeof(Gate));
    fb.read((char*)ffs.data(), n_ffs * sizeof(FF));

    std::ifstream fm(dir + "/se05_vault_meta.bin", std::ios::binary);
    uint32_t mhdr[4]; fm.read((char*)mhdr, 16);
    int n_trng = mhdr[0], n_ca_t = mhdr[1], n_vf_t = mhdr[2], n_obs = mhdr[3];
    VaultStim h_stim; fm.read((char*)&h_stim, sizeof(VaultStim));
    std::vector<uint32_t> trng_ffs(n_trng), ca_t(n_ca_t), vf_t(n_vf_t);
    std::vector<uint32_t> obs_s0(n_obs), obs_s1(n_obs), obs_s2(n_obs), obs_s3(n_obs);
    fm.read((char*)trng_ffs.data(), n_trng * 4);
    fm.read((char*)ca_t.data(), n_ca_t * 4);
    fm.read((char*)vf_t.data(), n_vf_t * 4);
    fm.read((char*)obs_s0.data(), n_obs * 4); fm.read((char*)obs_s1.data(), n_obs * 4);
    fm.read((char*)obs_s2.data(), n_obs * 4); fm.read((char*)obs_s3.data(), n_obs * 4);

    std::ifstream fxy(dir + "/se05_vault_ffxy.bin", std::ios::binary);
    uint32_t n_xy = 0; fxy.read((char*)&n_xy, 4);
    std::vector<float> fx(n_xy), fy(n_xy);
    fxy.read((char*)fx.data(), n_xy * 4); fxy.read((char*)fy.data(), n_xy * 4);

    std::vector<std::string> ff_names;
    { std::ifstream fn(dir + "/se05_vault_ff_names.txt"); std::string s; while (std::getline(fn, s)) if (!s.empty()) ff_names.push_back(s); }

    // Combine all security-critical target FFs (u_ca640_v3 + u_vault FSM/auth FFs)
    std::vector<uint32_t> targets = ca_t;
    targets.insert(targets.end(), vf_t.begin(), vf_t.end());
    int n_targets = (int)targets.size();

    Gate* d_gates; FF* d_ffs; uint32_t *d_pi, *d_po, *d_trng, *d_obs0, *d_obs1, *d_obs2, *d_obs3;
    VaultStim* d_stim;
    hipMalloc(&d_gates, n_gates * sizeof(Gate)); hipMalloc(&d_ffs, n_ffs * sizeof(FF));
    hipMalloc(&d_pi, n_pis * 4); hipMalloc(&d_po, 9 * 4); hipMalloc(&d_stim, sizeof(VaultStim));
    hipMalloc(&d_trng, n_trng * 4);
    hipMalloc(&d_obs0, n_obs * 4); hipMalloc(&d_obs1, n_obs * 4);
    hipMalloc(&d_obs2, n_obs * 4); hipMalloc(&d_obs3, n_obs * 4);
    hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice);
    hipMemcpy(d_ffs, ffs.data(), n_ffs * sizeof(FF), hipMemcpyHostToDevice);
    hipMemcpy(d_pi, pi_nets.data(), n_pis * 4, hipMemcpyHostToDevice);
    hipMemcpy(d_po, po_nets.data(), 9 * 4, hipMemcpyHostToDevice);
    hipMemcpy(d_stim, &h_stim, sizeof(VaultStim), hipMemcpyHostToDevice);
    hipMemcpy(d_trng, trng_ffs.data(), n_trng * 4, hipMemcpyHostToDevice);
    hipMemcpy(d_obs0, obs_s0.data(), n_obs * 4, hipMemcpyHostToDevice);
    hipMemcpy(d_obs1, obs_s1.data(), n_obs * 4, hipMemcpyHostToDevice);
    hipMemcpy(d_obs2, obs_s2.data(), n_obs * 4, hipMemcpyHostToDevice);
    hipMemcpy(d_obs3, obs_s3.data(), n_obs * 4, hipMemcpyHostToDevice);

    if (mode == "fault" || mode == "all") {
        int n_thr = (n_targets + 63) / 64;
        uint32_t *d_tgt; uint64_t *d_cur, *d_prev, *d_gold; uint8_t *d_st;
        hipMalloc(&d_tgt, n_targets * 4);
        hipMalloc(&d_cur, (size_t)n_thr * n_nets * 8);
        hipMalloc(&d_prev,(size_t)n_thr * n_nets * 8);
        hipMalloc(&d_gold,(n_obs + 4) * 8);
        hipMalloc(&d_st, n_targets);
        hipMemcpy(d_tgt, targets.data(), n_targets * 4, hipMemcpyHostToDevice);

        hipMemset(d_gold, 0, (n_obs + 4) * 8);
        hipLaunchKernelGGL(vault_fault_kernel, dim3(1), dim3(1), 0, 0,
            d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_stim, d_trng, n_trng,
            d_obs0, d_obs1, d_obs2, d_obs3, n_obs, d_tgt, nullptr, nullptr, n_targets, -1,
            d_cur, d_prev, d_gold, d_st);
        hipError_t err = hipDeviceSynchronize();
        if (err != hipSuccess) fprintf(stderr, "HIP ERR: %s\n", hipGetErrorString(err));
        std::vector<uint64_t> h_gold(n_obs + 4);
        hipMemcpy(h_gold.data(), d_gold, (n_obs + 4) * 8, hipMemcpyDeviceToHost);

        uint64_t diag = h_gold[n_obs + 2];
        printf("==========================================================================================\n");
        printf("  IronGPU-Fault + LaserMap on WHOLE-CHIP `IronSE-05` (`ironse05_top`, %.0fx%.0f um sky130B)\n", die_w, die_h);
        printf("  GPU: %s | Whole-Chip Gates=%d | FFs=%d | Targets=%d | GOLDEN alarm=%llu done=%llu (first_al_cyc=%llu t=%llu caf=%llu st=0x%02llx)\n",
               prop.name, n_gates, n_ffs, n_targets, (unsigned long long)h_gold[n_obs], (unsigned long long)h_gold[n_obs+1],
               (unsigned long long)(diag&0xFFFF), (unsigned long long)((diag>>16)&1), (unsigned long long)((diag>>17)&1), (unsigned long long)((diag>>24)&0xFF));
        printf("==========================================================================================\n");
        if (h_gold[n_obs] != 0 || h_gold[n_obs+1] != 1) {
            fprintf(stderr, "FATAL: GOLDEN check failed!\n"); return 1;
        }

        int single_cycs[] = {12, 72, 134, 138, 143, 147};
        const char* lbl[] = {"SBOX_early(12)", "SBOX_mid(72)", "SBOX_late(134)", "DIFF_EVEN(138)", "DIFF_ODD(143)", "POST_DONE(147)"};
        std::vector<uint8_t> h_st(n_targets);
        uint64_t tc=0, tb=0, te=0;
        printf("\n--- CAMPAIGN A: EXHAUSTIVE SINGLE-BIT WHOLE-CHIP LASER X-RAY (%d FFs x 6 = %d hits) ---\n",
               n_targets, n_targets * 6);
        for (int ci = 0; ci < 6; ci++) {
            hipLaunchKernelGGL(vault_fault_kernel, dim3((n_thr + 31) / 32), dim3(32), 0, 0,
                d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_stim, d_trng, n_trng,
                d_obs0, d_obs1, d_obs2, d_obs3, n_obs, d_tgt, nullptr, nullptr, n_targets, single_cycs[ci],
                d_cur, d_prev, d_gold, d_st);
            hipMemcpy(h_st.data(), d_st, n_targets, hipMemcpyDeviceToHost);
            int c=0, b=0, e=0; std::vector<int> eids;
            for (int i = 0; i < n_targets; i++) {
                if (h_st[i]==1) c++; else if (h_st[i]==0) b++;
                else { e++; if ((int)eids.size() < 8) eids.push_back(i); }
            }
            tc+=c; tb+=b; te+=e;
            printf("  %-16s | CAUGHT=%4d | BENIGN=%4d | ESCAPES=%4d | Det=%.5f%%\n",
                   lbl[ci], c, b, e, (c+e>0)?100.0*c/(c+e):100.0);
            for (int id : eids) printf("      [ESCAPE] ff#%u: %s\n", targets[id], ff_names[targets[id]].c_str());
        }
        printf("  TOTAL SINGLE-BIT: CAUGHT=%llu | BENIGN=%llu | ESCAPES=%llu | Detection=%.5f%%\n",
               (unsigned long long)tc, (unsigned long long)tb, (unsigned long long)te,
               (tc+te>0)?100.0*tc/(tc+te):100.0);

        printf("\n--- CAMPAIGN B: PHYSICAL 1064 nm NIR LASERMAP ON REAL %.0fx%.0f um DEF COORDS ---\n", die_w, die_h);
        float diams[] = {2.0f, 5.0f, 10.0f, 25.0f};
        int lm_cycs[] = {32, 134, 138, 143};
        uint64_t gc=0, gb=0, ge=0;
        for (float d : diams) {
            float r2 = (d*0.5f)*(d*0.5f);
            std::vector<uint32_t> off(n_targets + 1, 0), hits;
            int max_h = 0;
            for (int i = 0; i < n_targets; i++) {
                off[i] = (uint32_t)hits.size();
                uint32_t fi = targets[i];
                int cnt = 0;
                for (int j = 0; j < n_ffs; j++) {
                    float dx = fx[fi] - fx[j], dy = fy[fi] - fy[j];
                    if (dx*dx + dy*dy <= r2) { hits.push_back((uint32_t)j); cnt++; }
                }
                if (cnt > max_h) max_h = cnt;
            }
            off[n_targets] = (uint32_t)hits.size();
            uint32_t *d_off, *d_hits;
            hipMalloc(&d_off, off.size()*4); hipMalloc(&d_hits, hits.size()*4);
            hipMemcpy(d_off, off.data(), off.size()*4, hipMemcpyHostToDevice);
            hipMemcpy(d_hits, hits.data(), hits.size()*4, hipMemcpyHostToDevice);
            uint64_t dc=0, db=0, de=0;
            for (int cyc : lm_cycs) {
                hipLaunchKernelGGL(vault_fault_kernel, dim3((n_thr + 31) / 32), dim3(32), 0, 0,
                    d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_stim, d_trng, n_trng,
                    d_obs0, d_obs1, d_obs2, d_obs3, n_obs, d_tgt, d_off, d_hits, n_targets, cyc,
                    d_cur, d_prev, d_gold, d_st);
                hipMemcpy(h_st.data(), d_st, n_targets, hipMemcpyDeviceToHost);
                for (int i = 0; i < n_targets; i++) { if (h_st[i]==1) dc++; else if (h_st[i]==0) db++; else de++; }
            }
            hipFree(d_off); hipFree(d_hits);
            gc+=dc; gb+=db; ge+=de;
            printf("  Spot d=%4.1f um (avg=%.2f max=%2d FFs/spot) | Shots=%5d | CAUGHT=%5llu | BENIGN=%5llu | ESCAPES=%4llu | Det=%.5f%%\n",
                   d, (double)hits.size()/n_targets, max_h, n_targets*4,
                   (unsigned long long)dc, (unsigned long long)db, (unsigned long long)de,
                   (dc+de>0)?100.0*dc/(dc+de):100.0);
        }
        printf("  GRAND TOTAL LASERMAP (%d physical die shots): CAUGHT=%llu | BENIGN=%llu | ESCAPES=%llu | %.5f%%\n",
               n_targets*16, (unsigned long long)gc, (unsigned long long)gb, (unsigned long long)ge,
               (gc+ge>0)?100.0*gc/(gc+ge):100.0);
        hipFree(d_tgt); hipFree(d_cur); hipFree(d_prev); hipFree(d_gold); hipFree(d_st);
    }

    if (mode == "tvla" || mode == "all" || mode == "diag") {
        // 8x8 = 64 physical EM probes at h = 50 um across real die_w x die_h!
        float px[64], py[64];
        for (int r = 0; r < 8; r++) for (int c = 0; c < 8; c++) {
            px[r*8+c] = (c + 0.5f) * (die_w / 8.0f);
            py[r*8+c] = (r + 0.5f) * (die_h / 8.0f);
        }
        const float H = 50.0f, H3 = H*H*H;
        std::vector<ProbeTap> taps(n_ffs);
        for (int f = 0; f < n_ffs; f++) {
            std::pair<float,int> best[64];
            for (int p = 0; p < 64; p++) {
                float dx = fx[f]-px[p], dy = fy[f]-py[p], d2 = dx*dx+dy*dy+H*H;
                best[p] = {H3 / (d2 * sqrtf(d2)), p};
            }
            std::partial_sort(best, best+4, best+64, [](auto a, auto b){ return a.first > b.first; });
            for (int k = 0; k < 4; k++) { taps[f].pid[k] = (uint8_t)best[k].second; taps[f].w[k] = best[k].first; }
        }
        int batch_thr = 128; // 128 * 64 = 8,192 traces/launch (fits cleanly in 32GB VRAM!)
        int n_batches = std::max(1, (tvla_n + batch_thr*64 - 1) / (batch_thr*64));
        ProbeTap* d_taps; uint64_t *d_cur, *d_prev; float* d_em;
        double *d_mhdA, *d_mhdB, *d_mglA, *d_mglB, *d_memA, *d_memB;
        size_t sz_1d = ACT_LEN * 6 * sizeof(double), sz_em = 64 * ACT_LEN * 6 * sizeof(double);
        hipMalloc(&d_taps, n_ffs * sizeof(ProbeTap));
        hipMalloc(&d_cur,  (size_t)batch_thr * n_nets * 8);
        hipMalloc(&d_prev, (size_t)batch_thr * n_nets * 8);
        hipMalloc(&d_em,   (size_t)batch_thr * 4096 * 4);
        hipMalloc(&d_mhdA, sz_1d); hipMalloc(&d_mhdB, sz_1d);
        hipMalloc(&d_mglA, sz_1d); hipMalloc(&d_mglB, sz_1d);
        hipMalloc(&d_memA, sz_em); hipMalloc(&d_memB, sz_em);
        hipMemcpy(d_taps, taps.data(), n_ffs * sizeof(ProbeTap), hipMemcpyHostToDevice);

        printf("\n==========================================================================================\n");
        printf("  IronGPU-EM-TVLA on WHOLE-CHIP `IronSE-05` (`ironse05_top`: Fixed-K_dev vs Random-K_dev!)\n");
        printf("  GPU: %s | Whole-Chip Gates=%d | FFs=%d | Traces=%d (%d/class)\n",
               prop.name, n_gates, n_ffs, 2*n_batches*batch_thr*64, n_batches*batch_thr*64);
        printf("==========================================================================================\n");

        auto run_camp = [&](const char* lbl, int broken, int nb) {
            double N = (double)nb * batch_thr * 64.0;
            hipMemset(d_mhdA, 0, sz_1d); hipMemset(d_mhdB, 0, sz_1d);
            hipMemset(d_mglA, 0, sz_1d); hipMemset(d_mglB, 0, sz_1d);
            hipMemset(d_memA, 0, sz_em); hipMemset(d_memB, 0, sz_em);
            hipEvent_t t0, t1; hipEventCreate(&t0); hipEventCreate(&t1); hipEventRecord(t0);
            for (int b = 0; b < nb; b++) {
                uint64_t seed = 0xCAFE5E0500000000ULL ^ (seed_salt * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)b << 20) ^ ((uint64_t)broken << 55);
                hipLaunchKernelGGL(vault_em_tvla_kernel, dim3(batch_thr/32), dim3(32), 0, 0,
                    d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_stim, d_trng, n_trng, d_taps,
                    1, broken, seed, d_cur, d_prev, d_em, d_mhdA, d_mglA, d_memA);
                hipLaunchKernelGGL(vault_em_tvla_kernel, dim3(batch_thr/32), dim3(32), 0, 0,
                    d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_stim, d_trng, n_trng, d_taps,
                    0, broken, seed ^ 0x5555555555555555ULL, d_cur, d_prev, d_em, d_mhdB, d_mglB, d_memB);
            }
            hipEventRecord(t1); hipEventSynchronize(t1);
            float ms = 0; hipEventElapsedTime(&ms, t0, t1);
            std::vector<double> mhdA(ACT_LEN*6), mhdB(ACT_LEN*6), mglA(ACT_LEN*6), mglB(ACT_LEN*6);
            std::vector<double> memA(64*ACT_LEN*6), memB(64*ACT_LEN*6);
            hipMemcpy(mhdA.data(), d_mhdA, sz_1d, hipMemcpyDeviceToHost); hipMemcpy(mhdB.data(), d_mhdB, sz_1d, hipMemcpyDeviceToHost);
            hipMemcpy(mglA.data(), d_mglA, sz_1d, hipMemcpyDeviceToHost); hipMemcpy(mglB.data(), d_mglB, sz_1d, hipMemcpyDeviceToHost);
            hipMemcpy(memA.data(), d_memA, sz_em, hipMemcpyDeviceToHost); hipMemcpy(memB.data(), d_memB, sz_em, hipMemcpyDeviceToHost);
            double hd[3]={0}, gl[3]={0}, em[3]={0};
            double hd_int[3]={0}, gl_int[3]={0}, em_int[3]={0};
            int hd_c1 = -1, gl_c1 = -1;
            for (int c = 0; c < ACT_LEN; c++) {
                double a,b,d;
                int cyc_abs = c + ACT_START;
                compute_welch_123(&mhdA[c*6], &mhdB[c*6], N, a,b,d);
                if (a > hd[0]) { hd[0] = a; hd_c1 = cyc_abs; }
                hd[1]=std::max(hd[1],b); hd[2]=std::max(hd[2],d);
                if (cyc_abs <= 145) { hd_int[0]=std::max(hd_int[0],a); hd_int[1]=std::max(hd_int[1],b); hd_int[2]=std::max(hd_int[2],d); }
                if (!broken && a > 4.5) printf("    [DIAG] cyc=%d Transition |t_1|=%.2f\n", cyc_abs, a);
                compute_welch_123(&mglA[c*6], &mglB[c*6], N, a,b,d);
                if (a > gl[0]) { gl[0] = a; gl_c1 = cyc_abs; }
                gl[1]=std::max(gl[1],b); gl[2]=std::max(gl[2],d);
                if (cyc_abs <= 145) { gl_int[0]=std::max(gl_int[0],a); gl_int[1]=std::max(gl_int[1],b); gl_int[2]=std::max(gl_int[2],d); }
                if (!broken && a > 4.5) printf("    [DIAG] cyc=%d Glitch-Ext |t_1|=%.2f\n", cyc_abs, a);
                for (int p = 0; p < 64; p++) {
                    compute_welch_123(&memA[(p*ACT_LEN+c)*6], &memB[(p*ACT_LEN+c)*6], N, a,b,d);
                    em[0]=std::max(em[0],a); em[1]=std::max(em[1],b); em[2]=std::max(em[2],d);
                    if (cyc_abs <= 145) { em_int[0]=std::max(em_int[0],a); em_int[1]=std::max(em_int[1],b); em_int[2]=std::max(em_int[2],d); }
                }
            }
            double evals = (2.0 * N) * (double)(ACT_START + ACT_LEN) * (double)n_gates;
            printf("\n[%s] %.0f traces | %.2f s (%.2fB whole-chip gate-evals)\n", lbl, 2.0*N, ms*1e-3, evals/1e9);
            printf("  ALL CYCLES (incl pub-out): HD |t1|=%.2f(@c%d) GL |t1|=%.2f(@c%d) EM |t1|=%.2f\n", hd[0], hd_c1, gl[0], gl_c1, em[0]);
            printf("  INTERNAL CRYPTO (c6..145) Transition HD : |t_1|=%7.2f | |t_2|=%7.2f | |t_3|=%7.2f  [%s]\n",
                   hd_int[0], hd_int[1], hd_int[2], (hd_int[0]<4.5 && hd_int[1]<4.5 && hd_int[2]<4.5) ? "PASS ALL 3!" : "LEAK!");
            printf("  INTERNAL CRYPTO (c6..145) Glitch-Ext HD : |t_1|=%7.2f | |t_2|=%7.2f | |t_3|=%7.2f  [%s]\n",
                   gl_int[0], gl_int[1], gl_int[2], (gl_int[0]<4.5 && gl_int[1]<4.5 && gl_int[2]<4.5) ? "PASS ALL 3!" : "LEAK!");
            printf("  INTERNAL CRYPTO (c6..145) 64-Probe EM   : |t_1|=%7.2f | |t_2|=%7.2f | |t_3|=%7.2f  [%s]\n",
                   em_int[0], em_int[1], em_int[2], (em_int[0]<4.5 && em_int[1]<4.5 && em_int[2]<4.5) ? "PASS ALL 64x3!" : "LEAK!");
        };
        if (mode == "diag") {
            std::vector<std::string> gnames;
            { std::ifstream fg(dir + "/se05_vault_gate_names.txt"); std::string s; while (std::getline(fg, s)) gnames.push_back(s); }
            uint64_t *d_gA, *d_gB;
            hipMalloc(&d_gA, n_gates * 8); hipMalloc(&d_gB, n_gates * 8);
            hipMemset(d_gA, 0, n_gates * 8); hipMemset(d_gB, 0, n_gates * 8);
            hipMemset(d_mhdA, 0, sz_1d); hipMemset(d_mhdB, 0, sz_1d);
            hipMemset(d_mglA, 0, sz_1d); hipMemset(d_mglB, 0, sz_1d);
            hipLaunchKernelGGL(vault_em_tvla_kernel, dim3(batch_thr/32), dim3(32), 0, 0,
                d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_stim, d_trng, n_trng, d_taps,
                1, 2, 0x12345678ULL, d_cur, d_prev, d_em, d_mhdA, d_mglA, (double*)d_gA);
            hipLaunchKernelGGL(vault_em_tvla_kernel, dim3(batch_thr/32), dim3(32), 0, 0,
                d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_stim, d_trng, n_trng, d_taps,
                0, 2, 0x87654321ULL, d_cur, d_prev, d_em, d_mhdB, d_mglB, (double*)d_gB);
            hipDeviceSynchronize();
            std::vector<uint64_t> h_gA(n_gates), h_gB(n_gates);
            hipMemcpy(h_gA.data(), d_gA, n_gates * 8, hipMemcpyDeviceToHost);
            hipMemcpy(h_gB.data(), d_gB, n_gates * 8, hipMemcpyDeviceToHost);
            double N = batch_thr * 64.0;
            std::vector<std::pair<double, int>> ranked;
            for (int g = 0; g < n_gates; g++) {
                double pA = h_gA[g] / N, pB = h_gB[g] / N;
                double v = (pA*(1-pA) + pB*(1-pB)) / N;
                double t = (v > 1e-12) ? fabs(pA - pB) / sqrt(v) : 0.0;
                if (t > 4.5) ranked.push_back({t, g});
            }
            std::sort(ranked.begin(), ranked.end(), std::greater<>());
            printf("=== TOP LEAKING GATES ON CYC=7 (total > 4.5: %zu) ===\n", ranked.size());
            for (size_t i = 0; i < std::min<size_t>(25, ranked.size()); i++) {
                int g = ranked[i].second;
                printf("  #%2zu |t_1|=%7.2f | pA=%.4f pB=%.4f | %s\n",
                       i+1, ranked[i].first, h_gA[g]/N, h_gB[g]/N, gnames[g].c_str());
            }
            return 0;
        }
        run_camp("POSITIVE CONTROL (Unmasked K_dev / Broken PRNG)", 1, 1);
        run_camp("HARDENED WHOLE-CHIP IronSE-05 (4-Share K_dev + Gated PIN Barrier)", 0, n_batches);
    }
    return 0;
}
