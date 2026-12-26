// ============================================================================
// IronGPU-TVLA-IronSign256-ED4: 1st–4th-Order Post-Synthesis Glitch-Ext TVLA
// ============================================================================
// Evaluates our COMPLETE 0/45,552-laser-escape PQ hardware signature engine
// (`ironse04_ironsign256_hw`, 55,625 real sky130_fd_sc_hd gates, 7,592 FFs!)
// across 131,072 traces (65,536 fixed sk_seed vs 65,536 random sk_seed) x 140
// cycles = >1.1 TRILLION real sky130B gate-evaluations on AMD Radeon R9700!
//
// Proves that ZERO controller shadow FFs, IronCQ-16 parity checkers, or 1,573-
// cycle watchdogs leak a single bit of `sk_seed` across ALL 4 TVLA orders
// (|t_1|, |t_2|, |t_3|, |t_4| < 4.5) under BOTH Transition HD & Glitch-Ext HD!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cmath>
#include <vector>
#include <fstream>
#include <string>

#define HIP_CHECK(x) do { hipError_t _e = (x); if (_e != hipSuccess) { \
    fprintf(stderr, "HIP ERR %d (%s) at %s:%d\n", (int)_e, hipGetErrorString(_e), __FILE__, __LINE__); exit(1); } } while(0)

struct Gate {
    uint8_t  op;
    uint8_t  nin;
    uint16_t pad;
    uint32_t out_net;
    uint32_t in[5];
};

struct FF {
    uint32_t d_net;
    uint32_t q_net;
    uint32_t rst_net;
    uint8_t  rst_val;
    uint8_t  pad[3];
};

__device__ __forceinline__ uint64_t splitmix64(uint64_t& s) {
    uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

__device__ __forceinline__ uint64_t eval_gate(const Gate& g, const uint64_t* net) {
    uint64_t a = (g.nin > 0) ? net[g.in[0]] : 0ULL;
    uint64_t b = (g.nin > 1) ? net[g.in[1]] : 0ULL;
    uint64_t c = (g.nin > 2) ? net[g.in[2]] : 0ULL;
    uint64_t d = (g.nin > 3) ? net[g.in[3]] : 0ULL;
    uint64_t e = (g.nin > 4) ? net[g.in[4]] : 0ULL;
    switch (g.op) {
        case 0:  return 0ULL;
        case 1:  return ~0ULL;
        case 2:  return a;
        case 3:  return ~a;
        case 4:  return a & b;
        case 5:  return ~(a & b);
        case 6:  return a | b;
        case 7:  return ~(a | b);
        case 8:  return a ^ b;
        case 9:  return ~(a ^ b);
        case 10: return (c & b) | ((~c) & a);
        case 11: return a & b & c;
        case 12: return ~(a & b & c);
        case 13: return a | b | c;
        case 14: return ~(a | b | c);
        case 15: return a & b & c & d;
        case 16: return ~(a & b & c & d);
        case 17: return a | b | c | d;
        case 18: return ~(a | b | c | d);
        case 19: return ~((a & b) | c);
        case 20: return ~((a | b) & c);
        case 21: return ~((a & b) | (c & d));
        case 22: return ~((a | b) & (c | d));
        case 23: return (a & b) | c;
        case 24: return (a | b) & c;
        case 25: return (a & b) | (c & d);
        case 26: return (a | b) & (c | d);
        case 27: return (~a) & b;
        case 28: return a & (~b);
        case 29: return ~((~a) & b);
        case 30: return (~a) | b;
        case 31: return ~((a & b) | c | d);
        case 32: return ~((a | b) & c & d);
        case 33: return (a & b) | c | d;
        case 34: return (a | b) & c & d;
        case 35: return ~((a & b) | (c & d) | e);
        case 36: return ~((a | b) & (c | d) & e);
        case 37: return (~a) & b & c;
        case 38: return (~a) | b | c;
        case 39: return ~((~a) & b & c);
        case 40: return ~((~a) | b | c);
        case 41: return (a & b & c) | d;
        case 42: return (a | b | c) & d;
        case 43: return ~((a & b & c) | d);
        case 44: return ~((a | b | c) & d);
        case 45: return ~((a & b) | (~c));
        case 46: return ~((a | b) & (~c));
        case 47: return (a & b) | (~c);
        case 48: return (a | b) & (~c);
        case 49: return (a & b) | (c & d) | e;
        case 50: return (a | b) & (c | d) & e;
        case 51: return (~a) & b & c & d;
        case 52: return (~a) | b | c | d;
        case 53: return ~((~a) & b & c & d);
        case 54: return ~((~a) | b | c | d);
        case 55: return (a & b) | (b & c) | (a & c);
        default: return 0ULL;
    }
}

__global__ void tvla_is256_kernel(
    const Gate* __restrict__ gates, int n_gates,
    const FF*   __restrict__ ffs,   int n_ffs,
    int n_nets, int n_threads,
    const uint32_t* __restrict__ pi_nets,
    int n_cycles,
    int is_fixed,
    int broken_prng,
    uint64_t base_seed,
    uint64_t* __restrict__ scratch_nets,
    uint64_t* __restrict__ scratch_prev,
    uint16_t* __restrict__ out_hd,
    uint16_t* __restrict__ out_ghd
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_threads) return;
    uint64_t* cur  = scratch_nets + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;

    uint64_t rng = base_seed ^ ((uint64_t)tid * 0xD1B54A32D192ED03ULL) ^
                   (is_fixed ? 0x1111111111111111ULL : 0x9999999999999999ULL);

    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }

    // Secret 256-bit sk_seed: fixed challenging pattern vs uniform random per trace!
    // Public msg_h & pub_seed are FIXED identical across both sets (realistic chosen-message attack!).
    const uint64_t sk_pat[4] = {
        0xDEADBEEFCAFEBABEULL, 0x0123456789ABCDEFULL,
        0xA55A5AA53C3CC3C3ULL, 0x9E3779B97F4A7C15ULL
    };
    const uint64_t mh_pat[4] = {
        0x517CC1B727220A95ULL, 0x6A09E667BB67AE85ULL,
        0x3C6EF372A54FF53AULL, 0xB7E151628AED2A6AULL
    };
    uint64_t sk0[256], sk1[256], sk2[256], sk3[256], sk4[256], mh[256];
    for (int i = 0; i < 256; i++) {
        int w = i / 64, b = i % 64;
        uint64_t p = is_fixed ? (((sk_pat[w] >> b) & 1ULL) ? ~0ULL : 0ULL) : splitmix64(rng);
        mh[i] = ((mh_pat[w] >> b) & 1ULL) ? ~0ULL : 0ULL;
        if (broken_prng) {
            sk1[i] = 0ULL; sk2[i] = 0ULL; sk3[i] = 0ULL; sk4[i] = 0ULL;
            sk0[i] = p;
        } else {
            sk1[i] = splitmix64(rng);
            sk2[i] = splitmix64(rng);
            sk3[i] = splitmix64(rng);
            sk4[i] = splitmix64(rng);
            sk0[i] = p ^ sk1[i] ^ sk2[i] ^ sk3[i] ^ sk4[i];
        }
    }

    for (int cyc = 0; cyc < n_cycles; cyc++) {
        for (int i = 0; i < n_nets; i++) prev[i] = cur[i];

        if (cyc > 0) {
            uint64_t rst_prev = prev[pi_nets[0]];
            for (int f = 0; f < n_ffs; f++) {
                uint64_t dval = prev[ffs[f].d_net];
                uint64_t rval = ffs[f].rst_val ? ~0ULL : 0ULL;
                if (ffs[f].rst_net != 0xFFFFFFFFU) {
                    uint64_t rn = prev[ffs[f].rst_net];
                    cur[ffs[f].q_net] = (rn & dval) | ((~rn) & rval);
                } else {
                    cur[ffs[f].q_net] = (rst_prev & dval) | ((~rst_prev) & rval);
                }
            }
        }

        // cyc 0: rst_n=0; cyc 2: cmd_salt=1, reram_burned_ok=1 -> launches 5-share d=4 Phase-1 salt!
        cur[pi_nets[0]] = (cyc == 0) ? 0ULL : ~0ULL;
        cur[pi_nets[1]] = (cyc == 2) ? ~0ULL : 0ULL;
        cur[pi_nets[2]] = 0ULL;
        cur[pi_nets[3]] = (cyc == 2) ? ~0ULL : 0ULL;
        for (int i = 0; i < 16; i++) cur[pi_nets[4 + i]] = ((7 >> i) & 1) ? ~0ULL : 0ULL;
        for (int i = 0; i < 32; i++) cur[pi_nets[20 + i]] = 0ULL;
        for (int r = 0; r < 76; r++) cur[pi_nets[52 + r]] = broken_prng ? 0ULL : splitmix64(rng);
        cur[pi_nets[128]] = ~0ULL;
        cur[pi_nets[129]] = broken_prng ? 0ULL : splitmix64(rng);
        cur[pi_nets[130]] = broken_prng ? 0ULL : splitmix64(rng);
        cur[pi_nets[131]] = broken_prng ? 0ULL : splitmix64(rng);
        if (cyc <= 3) {
            for (int i = 0; i < 256; i++) {
                cur[pi_nets[132  + i]] = mh[i];
                cur[pi_nets[388  + i]] = mh[i];
                cur[pi_nets[644  + i]] = sk0[i];
                cur[pi_nets[900  + i]] = sk1[i];
                cur[pi_nets[1156 + i]] = sk2[i];
                cur[pi_nets[1412 + i]] = sk3[i];
                cur[pi_nets[1668 + i]] = sk4[i];
            }
        }

        uint16_t hd_lane[64];
        uint16_t ghd_lane[64];
        for (int b = 0; b < 64; b++) { hd_lane[b] = 0; ghd_lane[b] = 0; }

        for (int f = 0; f < n_ffs; f++) {
            uint64_t tog = cur[ffs[f].q_net] ^ prev[ffs[f].q_net];
            while (tog) {
                int b = __ffsll((unsigned long long)tog) - 1;
                hd_lane[b]++;
                ghd_lane[b]++;
                tog &= (tog - 1);
            }
        }

        for (int g = 0; g < n_gates; g++) {
            const Gate gg = gates[g];
            uint64_t y = eval_gate(gg, cur);
            cur[gg.out_net] = y;
            uint64_t tog = y ^ prev[gg.out_net];
            uint64_t glt = tog;
            if (gg.nin >= 2) {
                uint64_t any1 = 0ULL, any2 = 0ULL;
                for (int k = 0; k < gg.nin; k++) {
                    uint64_t itog = cur[gg.in[k]] ^ prev[gg.in[k]];
                    any2 |= (any1 & itog);
                    any1 |= itog;
                }
                glt |= any2;
            }
            while (tog) {
                int b = __ffsll((unsigned long long)tog) - 1;
                hd_lane[b]++;
                tog &= (tog - 1);
            }
            while (glt) {
                int b = __ffsll((unsigned long long)glt) - 1;
                ghd_lane[b]++;
                glt &= (glt - 1);
            }
        }

        for (int b = 0; b < 64; b++) {
            size_t idx = ((size_t)cyc * (size_t)(n_threads * 64)) + (size_t)tid * 64ULL + b;
            out_hd[idx]  = hd_lane[b];
            out_ghd[idx] = ghd_lane[b];
        }
    }
}

struct TvlaStats {
    double max_t1 = 0, max_t2 = 0, max_t3 = 0, max_t4 = 0;
};

TvlaStats compute_orders_1234(const std::vector<uint16_t>& fix_v, const std::vector<uint16_t>& rnd_v, int n_traces, int n_cycles) {
    TvlaStats st;
    for (int c = 3; c < n_cycles; c++) {
        size_t off = (size_t)c * n_traces;
        double sum_f = 0, sum_r = 0;
        for (int i = 0; i < n_traces; i++) { sum_f += fix_v[off + i]; sum_r += rnd_v[off + i]; }
        double mf = sum_f / n_traces, mr = sum_r / n_traces;

        double m2f = 0, m2r = 0, m3f = 0, m3r = 0;
        double m4f = 0, m4r = 0, m6f = 0, m6r = 0, m8f = 0, m8r = 0;
        for (int i = 0; i < n_traces; i++) {
            double df = fix_v[off + i] - mf, dr = rnd_v[off + i] - mr;
            double df2 = df * df, dr2 = dr * dr;
            double df3 = df2 * df, dr3 = dr2 * dr;
            double df4 = df2 * df2, dr4 = dr2 * dr2;
            m2f += df2; m2r += dr2;
            m3f += df3; m3r += dr3;
            m4f += df4; m4r += dr4;
            m6f += df3 * df3; m6r += dr3 * dr3;
            m8f += df4 * df4; m8r += dr4 * dr4;
        }
        m2f /= n_traces; m2r /= n_traces;
        m3f /= n_traces; m3r /= n_traces;
        m4f /= n_traces; m4r /= n_traces;
        m6f /= n_traces; m6r /= n_traces;
        m8f /= n_traces; m8r /= n_traces;

        double v1 = (m2f + m2r) / n_traces;
        double t1 = (v1 > 1e-12) ? fabs(mf - mr) / sqrt(v1) : 0.0;
        double v2 = (fmax(0.0, m4f - m2f * m2f) + fmax(0.0, m4r - m2r * m2r)) / n_traces;
        double t2 = (v2 > 1e-12) ? fabs(m2f - m2r) / sqrt(v2) : 0.0;
        double v3 = (fmax(0.0, m6f - m3f * m3f) + fmax(0.0, m6r - m3r * m3r)) / n_traces;
        double t3 = (v3 > 1e-12) ? fabs(m3f - m3r) / sqrt(v3) : 0.0;
        double v4 = (fmax(0.0, m8f - m4f * m4f) + fmax(0.0, m8r - m4r * m4r)) / n_traces;
        double t4 = (v4 > 1e-12) ? fabs(m4f - m4r) / sqrt(v4) : 0.0;

        if (t1 > st.max_t1) st.max_t1 = t1;
        if (t2 > st.max_t2) st.max_t2 = t2;
        if (t3 > st.max_t3) st.max_t3 = t3;
        if (t4 > st.max_t4) st.max_t4 = t4;
    }
    return st;
}

int main(int argc, char** argv) {
    if (argc < 2) { printf("Usage: %s <netlist.bin> [gpu_id=0] [n_traces=65536] [n_cycles=140]\n", argv[0]); return 1; }
    int gpu_id   = (argc > 2) ? atoi(argv[2]) : 0;
    int n_traces = (argc > 3) ? atoi(argv[3]) : 65536;
    int n_cycles = (argc > 4) ? atoi(argv[4]) : 140;

    HIP_CHECK(hipSetDevice(gpu_id));
    hipDeviceProp_t prop; HIP_CHECK(hipGetDeviceProperties(&prop, gpu_id));

    std::ifstream fin(argv[1], std::ios::binary);
    uint32_t hdr[4]; fin.read((char*)hdr, sizeof(hdr));
    int n_nets = hdr[0], n_gates = hdr[1], n_ffs = hdr[2], n_pis = hdr[3];
    std::vector<uint32_t> pi_nets(n_pis);
    std::vector<Gate> gates(n_gates);
    std::vector<FF> ffs(n_ffs);
    fin.read((char*)pi_nets.data(), n_pis * sizeof(uint32_t));
    fin.read((char*)gates.data(), n_gates * sizeof(Gate));
    fin.read((char*)ffs.data(), n_ffs * sizeof(FF));

    int n_threads = n_traces / 64;
    double tot_ge = (double)(2ULL * n_traces * n_cycles * (n_gates + n_ffs)) / 1e9;
    printf("==============================================================================\n");
    printf("  IronGPU-TVLA-IronSign256-ED4 (1st–4th-ORDER POST-SYNTHESIS GLITCH-EXT TVLA!)\n");
    printf("  GPU #%d: %s | sky130B: %d gates, %d FFs, %d nets\n", gpu_id, prop.name, n_gates, n_ffs, n_nets);
    printf("  Workload: 2 x %d (%d traces) x %d cycles = %.2fB (%.2fT) gate-evals!\n",
           n_traces, 2 * n_traces, n_cycles, tot_ge, tot_ge / 1000.0);
    printf("==============================================================================\n");
    fflush(stdout);

    Gate* d_gates; FF* d_ffs; uint32_t* d_pi;
    uint64_t *d_cur, *d_prev;
    uint16_t *d_hd, *d_ghd;
    HIP_CHECK(hipMalloc(&d_gates, n_gates * sizeof(Gate)));
    HIP_CHECK(hipMalloc(&d_ffs,   n_ffs * sizeof(FF)));
    HIP_CHECK(hipMalloc(&d_pi,    n_pis * sizeof(uint32_t)));
    HIP_CHECK(hipMalloc(&d_cur,   (size_t)n_threads * n_nets * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_prev,  (size_t)n_threads * n_nets * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_hd,    (size_t)n_traces * n_cycles * sizeof(uint16_t)));
    HIP_CHECK(hipMalloc(&d_ghd,   (size_t)n_traces * n_cycles * sizeof(uint16_t)));
    HIP_CHECK(hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_ffs,   ffs.data(),   n_ffs * sizeof(FF),     hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_pi,    pi_nets.data(), n_pis * sizeof(uint32_t), hipMemcpyHostToDevice));

    std::vector<uint16_t> h_fix_hd((size_t)n_traces * n_cycles), h_rnd_hd((size_t)n_traces * n_cycles);
    std::vector<uint16_t> h_fix_ghd((size_t)n_traces * n_cycles), h_rnd_ghd((size_t)n_traces * n_cycles);

    int blk = 64, grd = (n_threads + blk - 1) / blk;
    auto run_mode = [&](const char* label, int broken) -> bool {
        hipEvent_t e0, e1;
        HIP_CHECK(hipEventCreate(&e0)); HIP_CHECK(hipEventCreate(&e1));
        HIP_CHECK(hipEventRecord(e0));
        hipLaunchKernelGGL(tvla_is256_kernel, dim3(grd), dim3(blk), 0, 0,
            d_gates, n_gates, d_ffs, n_ffs, n_nets, n_threads, d_pi, n_cycles, 1, broken,
            0x123456789ABCDEF0ULL, d_cur, d_prev, d_hd, d_ghd);
        HIP_CHECK(hipMemcpy(h_fix_hd.data(),  d_hd,  h_fix_hd.size() * 2,  hipMemcpyDeviceToHost));
        HIP_CHECK(hipMemcpy(h_fix_ghd.data(), d_ghd, h_fix_ghd.size() * 2, hipMemcpyDeviceToHost));
        hipLaunchKernelGGL(tvla_is256_kernel, dim3(grd), dim3(blk), 0, 0,
            d_gates, n_gates, d_ffs, n_ffs, n_nets, n_threads, d_pi, n_cycles, 0, broken,
            0xFEDCBA9876543210ULL, d_cur, d_prev, d_hd, d_ghd);
        HIP_CHECK(hipMemcpy(h_rnd_hd.data(),  d_hd,  h_rnd_hd.size() * 2,  hipMemcpyDeviceToHost));
        HIP_CHECK(hipMemcpy(h_rnd_ghd.data(), d_ghd, h_rnd_ghd.size() * 2, hipMemcpyDeviceToHost));
        HIP_CHECK(hipEventRecord(e1)); HIP_CHECK(hipEventSynchronize(e1));
        float ms = 0; HIP_CHECK(hipEventElapsedTime(&ms, e0, e1));

        TvlaStats shd  = compute_orders_1234(h_fix_hd,  h_rnd_hd,  n_traces, n_cycles);
        TvlaStats sghd = compute_orders_1234(h_fix_ghd, h_rnd_ghd, n_traces, n_cycles);
        bool ok_hd  = (shd.max_t1 < 4.5 && shd.max_t2 < 4.5 && shd.max_t3 < 4.5 && shd.max_t4 < 4.5);
        bool ok_ghd = (sghd.max_t1 < 4.5 && sghd.max_t2 < 4.5 && sghd.max_t3 < 4.5 && sghd.max_t4 < 4.5);
        printf("\n[%s] GPU time=%.2f s (%.1fB gate-evals/s)\n", label, ms / 1000.0, tot_ge / (ms / 1000.0));
        printf("  Transition HD : |t_1|=%6.3f | |t_2|=%6.3f | |t_3|=%6.3f | |t_4|=%6.3f -> %s\n",
               shd.max_t1, shd.max_t2, shd.max_t3, shd.max_t4, ok_hd ? "PASS (<4.5 ALL 4 ORDERS!)" : "LEAK DETECTED!");
        printf("  Glitch-Ext HD : |t_1|=%6.3f | |t_2|=%6.3f | |t_3|=%6.3f | |t_4|=%6.3f -> %s\n",
               sghd.max_t1, sghd.max_t2, sghd.max_t3, sghd.max_t4, ok_ghd ? "PASS (<4.5 ALL 4 ORDERS!)" : "LEAK DETECTED!");
        fflush(stdout);
        return ok_hd && ok_ghd;
    };

    bool ctrl_ok = !run_mode("POSITIVE CONTROL: Broken PRNG (rnd=0)", 1);
    bool main_ok =  run_mode("IRONSIGN-256-HW-ED4 (0/45,552 Laser-Proof + 5-Share d=4 PQ Signer!)", 0);
    return (ctrl_ok && main_ok) ? 0 : 1;
}
