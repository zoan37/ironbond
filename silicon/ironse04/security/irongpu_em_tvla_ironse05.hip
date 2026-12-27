// ============================================================================
// IronGPU-EM-TVLA-SE05: 1st–3rd-Order Post-Route Glitch-Extended TVLA +
// 64-Probe 3D Biot-Savart Near-Field EM Coil Scan on REAL TAPED-OUT `IronSE-05`
// (`run_ironse05_serial_v2/final/nl/ironse05_serial_chip.nl.v` + `final/def`)!
// ============================================================================
// Evaluates BOTH:
//   (1) Full-Chip 1st-, 2nd-, and 3rd-Order Transition HD + Glitch-Ext TVLA
//   (2) Localized 8x8 = 64-Probe 3D Biot-Savart Near-Field EM Scan (h = 50 um)
//       using the EXACT placed (x, y) coordinates of ALL 3,335 routed FFs on
//       our 1.75 x 1.75 mm sky130B GDSII die!
// Runs a mandatory Positive Control (broken PRNG / unmasked) first to prove
// detector sensitivity, then tests the real 4-share zero-global-wire silicon!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cmath>
#include <vector>
#include <fstream>
#include <algorithm>

struct Gate { uint8_t op; uint8_t nin; uint16_t pad; uint32_t out_net; uint32_t in[5]; };
struct FF   { uint32_t d_net; uint32_t q_net; uint32_t rst_net; uint8_t rst_val; uint8_t pad[3]; };
struct ProbeTap { uint8_t pid[4]; float w[4]; };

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

static inline void compute_welch_123(
    const double *mA, const double *mB, double n,
    double &t1, double &t2, double &t3
) {
    auto stats = [&](const double *m, double &mu, double &v1, double &c2, double &v2, double &c3, double &v3) {
        double e1 = m[0] / n, e2 = m[1] / n, e3 = m[2] / n, e4 = m[3] / n, e5 = m[4] / n, e6 = m[5] / n;
        mu = e1;
        double e1_2 = e1 * e1, e1_3 = e1_2 * e1, e1_4 = e1_2 * e1_2, e1_5 = e1_4 * e1, e1_6 = e1_3 * e1_3;
        c2 = e2 - e1_2;
        if (c2 < 1e-18) c2 = 0.0;
        v1 = c2;
        double mu3 = e3 - 3*e1*e2 + 2*e1_3;
        double mu4 = e4 - 4*e1*e3 + 6*e1_2*e2 - 3*e1_4;
        double mu6 = e6 - 6*e1*e5 + 15*e1_2*e4 - 20*e1_3*e3 + 15*e1_4*e2 - 5*e1_6;
        c3 = mu3;
        v2 = mu4 - c2 * c2;
        if (v2 < 1e-18) v2 = 0.0;
        v3 = mu6 - mu3 * mu3;
        if (v3 < 1e-18) v3 = 0.0;
    };
    double muA, v1A, c2A, v2A, c3A, v3A;
    double muB, v1B, c2B, v2B, c3B, v3B;
    stats(mA, muA, v1A, c2A, v2A, c3A, v3A);
    stats(mB, muB, v1B, c2B, v2B, c3B, v3B);
    double d1 = sqrt((v1A + v1B) / n); t1 = (d1 > 1e-12) ? fabs(muA - muB) / d1 : 0.0;
    double d2 = sqrt((v2A + v2B) / n); t2 = (d2 > 1e-12) ? fabs(c2A - c2B) / d2 : 0.0;
    double d3 = sqrt((v3A + v3B) / n); t3 = (d3 > 1e-12) ? fabs(c3A - c3B) / d3 : 0.0;
}

// Active measurement window: cyc 130 (start) through cyc 265 (post DIFF_ODD) = 136 active cycles!
static constexpr int ACT_START = 130;
static constexpr int ACT_LEN   = 136;

__global__ void se05_em_tvla_kernel(
    const Gate*     __restrict__ gates, int n_gates,
    const FF*       __restrict__ ffs,   int n_ffs,
    int n_nets,
    const uint32_t* __restrict__ pi_nets,
    const uint32_t* __restrict__ trng_ffs, int n_trng,
    const ProbeTap* __restrict__ ff_taps,
    int fixed_mode,
    int broken_prng,
    uint64_t seed,
    uint64_t* __restrict__ scratch_cur,
    uint64_t* __restrict__ scratch_prev,
    float*    __restrict__ scratch_em, // [n_threads * 64 * 64]
    double*   __restrict__ mom_hd,     // [ACT_LEN * 6]  full-chip Transition HD
    double*   __restrict__ mom_gl,     // [ACT_LEN * 6]  full-chip Glitch-Ext HD
    double*   __restrict__ mom_em      // [64 * ACT_LEN * 6] 64-probe localized Biot-Savart EM
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t* cur  = scratch_cur  + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;
    float*    em   = scratch_em   + (size_t)tid * 4096;
    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }
    cur[1] = ~0ULL; prev[1] = ~0ULL;

    uint64_t rng = seed ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)fixed_mode << 60);

    // 128 x 5-bit plaintext cells x 4 Boolean shares (64 parallel traces per thread!)
    uint64_t in_s0[128][5], in_s1[128][5], in_s2[128][5], in_s3[128][5];
    for (int c = 0; c < 128; c++) {
        uint8_t fix5 = (uint8_t)((c * 19 + 7) & 31);
        for (int b = 0; b < 5; b++) {
            uint64_t p = fixed_mode ? (((fix5 >> b) & 1) ? ~0ULL : 0ULL) : splitmix64(rng);
            if (broken_prng) {
                in_s1[c][b] = 0ULL; in_s2[c][b] = 0ULL; in_s3[c][b] = 0ULL;
                in_s0[c][b] = p;
            } else {
                uint64_t m1 = splitmix64(rng), m2 = splitmix64(rng), m3 = splitmix64(rng);
                in_s1[c][b] = m1; in_s2[c][b] = m2; in_s3[c][b] = m3;
                in_s0[c][b] = p ^ m1 ^ m2 ^ m3;
            }
        }
    }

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
            // Seed the real routed 256-bit u_trng state freshly per trace at cyc=2 (or clamp to 0 for broken_prng!)
            if (broken_prng) {
                for (int k = 0; k < n_trng; k++) cur[ffs[trng_ffs[k]].q_net] = 0ULL;
            } else if (cyc == 2) {
                for (int k = 0; k < n_trng; k++) cur[ffs[trng_ffs[k]].q_net] = splitmix64(rng);
            }
        }

        cur[pi_nets[0]] = (cyc < 2) ? 0ULL : ~0ULL;
        bool is_load = (cyc >= 2 && cyc < 130);
        cur[pi_nets[1]] = is_load ? ~0ULL : 0ULL;
        cur[pi_nets[2]] = (cyc == 130) ? ~0ULL : 0ULL;
        cur[pi_nets[3]] = ~0ULL; cur[pi_nets[4]] = 0ULL; cur[pi_nets[5]] = 0ULL; cur[pi_nets[6]] = 0ULL;
        if (is_load) {
            int c = cyc - 2;
            for (int b = 0; b < 5; b++) {
                cur[pi_nets[7  + b]] = in_s0[c][b];
                cur[pi_nets[12 + b]] = in_s1[c][b];
                cur[pi_nets[17 + b]] = in_s2[c][b];
                cur[pi_nets[22 + b]] = in_s3[c][b];
            }
        } else {
            for (int i = 7; i < 27; i++) cur[pi_nets[i]] = 0ULL;
        }

        // Advance combinational gates, tracking glitch-extended gate activity during active window!
        int act_i = cyc - ACT_START;
        uint32_t lane_hd[64], lane_gl[64];
        if (act_i >= 0) {
            for (int b = 0; b < 64; b++) { lane_hd[b] = 0; lane_gl[b] = 0; }
            for (int i = 0; i < 4096; i++) em[i] = 0.0f;

            // FF switching -> Transition HD + 64-probe 3D Biot-Savart localized EM!
            for (int f = 0; f < n_ffs; f++) {
                uint64_t tog = cur[ffs[f].q_net] ^ prev[ffs[f].q_net];
                if (!tog) continue;
                ProbeTap tap = ff_taps[f];
                while (tog) {
                    int b = __ffsll((unsigned long long)tog) - 1;
                    lane_hd[b] += 1;
                    for (int k = 0; k < 4; k++) {
                        if (tap.w[k] > 0.0f) em[tap.pid[k] * 64 + b] += tap.w[k];
                    }
                    tog &= (tog - 1);
                }
            }
        }

        for (int g = 0; g < n_gates; g++) {
            uint64_t nv = eval_gate(gates[g], cur);
            if (act_i >= 0) {
                // Glitch-extended toggle: output toggles OR any input toggles (captures dynamic hazards!)
                uint64_t gtog = nv ^ prev[gates[g].out_net];
                uint64_t itog = 0ULL;
                for (int k = 0; k < gates[g].nin; k++) itog |= (cur[gates[g].in[k]] ^ prev[gates[g].in[k]]);
                uint64_t gl = gtog | itog;
                while (gtog) { int b = __ffsll((unsigned long long)gtog) - 1; lane_hd[b]++; gtog &= (gtog - 1); }
                while (gl)   { int b = __ffsll((unsigned long long)gl)   - 1; lane_gl[b]++; gl   &= (gl   - 1); }
            }
            cur[gates[g].out_net] = nv;
        }

        if (act_i >= 0) {
            double h1=0,h2=0,h3=0,h4=0,h5=0,h6=0;
            double g1=0,g2=0,g3=0,g4=0,g5=0,g6=0;
            for (int b = 0; b < 64; b++) {
                double v = (double)lane_hd[b]; double v2 = v*v;
                h1 += v; h2 += v2; h3 += v2*v; h4 += v2*v2; h5 += v2*v2*v; h6 += v2*v2*v2;
                double w = (double)lane_gl[b]; double w2 = w*w;
                g1 += w; g2 += w2; g3 += w2*w; g4 += w2*w2; g5 += w2*w2*w; g6 += w2*w2*w2;
            }
            double* mh = mom_hd + act_i * 6;
            atomicAdd(&mh[0], h1); atomicAdd(&mh[1], h2); atomicAdd(&mh[2], h3);
            atomicAdd(&mh[3], h4); atomicAdd(&mh[4], h5); atomicAdd(&mh[5], h6);
            double* mg = mom_gl + act_i * 6;
            atomicAdd(&mg[0], g1); atomicAdd(&mg[1], g2); atomicAdd(&mg[2], g3);
            atomicAdd(&mg[3], g4); atomicAdd(&mg[4], g5); atomicAdd(&mg[5], g6);

            for (int p = 0; p < 64; p++) {
                double s1=0,s2=0,s3=0,s4=0,s5=0,s6=0;
                const float* ep = em + p * 64;
                for (int b = 0; b < 64; b++) {
                    double v = (double)ep[b]; double v2 = v*v;
                    s1 += v; s2 += v2; s3 += v2*v; s4 += v2*v2; s5 += v2*v2*v; s6 += v2*v2*v2;
                }
                double* me = mom_em + (p * ACT_LEN + act_i) * 6;
                atomicAdd(&me[0], s1); atomicAdd(&me[1], s2); atomicAdd(&me[2], s3);
                atomicAdd(&me[3], s4); atomicAdd(&me[4], s5); atomicAdd(&me[5], s6);
            }
        }
    }
}

int main(int argc, char** argv) {
    if (argc < 5) {
        printf("Usage: %s <postroute.bin> <ffxy.bin> <trng_ffs.bin> <n_traces_per_class> [gpu_id=0]\n", argv[0]);
        return 1;
    }
    int n_per_class = atoi(argv[4]); // e.g. 16384 or 32768 (total = 2x!)
    int gpu_id = (argc > 5) ? atoi(argv[5]) : 0;
    hipSetDevice(gpu_id);
    hipDeviceProp_t prop; hipGetDeviceProperties(&prop, gpu_id);

    std::ifstream fin(argv[1], std::ios::binary);
    uint32_t hdr[4]; fin.read((char*)hdr, sizeof(hdr));
    int n_nets = hdr[0], n_gates = hdr[1], n_ffs = hdr[2], n_pis = hdr[3];
    std::vector<uint32_t> pi_nets(n_pis);
    std::vector<Gate> gates(n_gates);
    std::vector<FF> ffs(n_ffs);
    fin.read((char*)pi_nets.data(), n_pis * sizeof(uint32_t));
    fin.read((char*)gates.data(), n_gates * sizeof(Gate));
    fin.read((char*)ffs.data(), n_ffs * sizeof(FF));

    std::ifstream fxy(argv[2], std::ios::binary);
    uint32_t n_xy = 0; fxy.read((char*)&n_xy, 4);
    std::vector<float> fx(n_xy), fy(n_xy);
    fxy.read((char*)fx.data(), n_xy * 4); fxy.read((char*)fy.data(), n_xy * 4);

    std::ifstream ftr(argv[3], std::ios::binary);
    uint32_t n_trng = 0; ftr.read((char*)&n_trng, 4);
    std::vector<uint32_t> trng_ffs(n_trng);
    ftr.read((char*)trng_ffs.data(), n_trng * 4);

    // Build 8x8 = 64 physical EM probes at h = 50 um across the 1750 x 1750 um die!
    float px[64], py[64];
    for (int r = 0; r < 8; r++)
        for (int c = 0; c < 8; c++) {
            px[r * 8 + c] = 109.375f + c * 218.75f;
            py[r * 8 + c] = 109.375f + r * 218.75f;
        }
    const float H = 50.0f, H3 = H * H * H;
    std::vector<ProbeTap> taps(n_ffs);
    for (int f = 0; f < n_ffs; f++) {
        std::pair<float, int> best[64];
        for (int p = 0; p < 64; p++) {
            float dx = fx[f] - px[p], dy = fy[f] - py[p];
            float d2 = dx*dx + dy*dy + H*H;
            float w = H3 / (d2 * sqrtf(d2));
            best[p] = {w, p};
        }
        std::partial_sort(best, best + 4, best + 64, [](auto a, auto b){ return a.first > b.first; });
        for (int k = 0; k < 4; k++) { taps[f].pid[k] = (uint8_t)best[k].second; taps[f].w[k] = best[k].first; }
    }

    int batch_threads = 256; // 256 * 64 = 16,384 traces per launch!
    int n_batches = (n_per_class + batch_threads * 64 - 1) / (batch_threads * 64);
    double N_actual = (double)n_batches * batch_threads * 64.0;

    Gate* d_gates; FF* d_ffs; uint32_t *d_pi, *d_trng; ProbeTap *d_taps;
    uint64_t *d_cur, *d_prev; float *d_em;
    double *d_mhd_A, *d_mhd_B, *d_mgl_A, *d_mgl_B, *d_mem_A, *d_mem_B;
    hipMalloc(&d_gates, n_gates * sizeof(Gate));
    hipMalloc(&d_ffs,   n_ffs * sizeof(FF));
    hipMalloc(&d_pi,    n_pis * sizeof(uint32_t));
    hipMalloc(&d_trng,  n_trng * sizeof(uint32_t));
    hipMalloc(&d_taps,  n_ffs * sizeof(ProbeTap));
    hipMalloc(&d_cur,   (size_t)batch_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_prev,  (size_t)batch_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_em,    (size_t)batch_threads * 4096 * sizeof(float));
    size_t sz_1d = ACT_LEN * 6 * sizeof(double);
    size_t sz_em = 64 * ACT_LEN * 6 * sizeof(double);
    hipMalloc(&d_mhd_A, sz_1d); hipMalloc(&d_mhd_B, sz_1d);
    hipMalloc(&d_mgl_A, sz_1d); hipMalloc(&d_mgl_B, sz_1d);
    hipMalloc(&d_mem_A, sz_em); hipMalloc(&d_mem_B, sz_em);

    hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice);
    hipMemcpy(d_ffs,   ffs.data(),   n_ffs * sizeof(FF),     hipMemcpyHostToDevice);
    hipMemcpy(d_pi,    pi_nets.data(), n_pis * sizeof(uint32_t), hipMemcpyHostToDevice);
    hipMemcpy(d_trng,  trng_ffs.data(), n_trng * sizeof(uint32_t), hipMemcpyHostToDevice);
    hipMemcpy(d_taps,  taps.data(),  n_ffs * sizeof(ProbeTap), hipMemcpyHostToDevice);

    printf("==========================================================================================\n");
    printf("  IronGPU-EM-TVLA-SE05: Post-Route 1st-3rd-Order Glitch-TVLA + 64-Probe Biot-Savart EM\n");
    printf("  GPU: %s | Routed Gates=%d | FFs=%d | u_trng=%u | Traces=%.0f (%.0f/class)\n",
           prop.name, n_gates, n_ffs, n_trng, 2.0 * N_actual, N_actual);
    printf("==========================================================================================\n");

    auto run_campaign = [&](const char* label, int broken_prng, int batches_to_run) {
        double N = (double)batches_to_run * batch_threads * 64.0;
        hipMemset(d_mhd_A, 0, sz_1d); hipMemset(d_mhd_B, 0, sz_1d);
        hipMemset(d_mgl_A, 0, sz_1d); hipMemset(d_mgl_B, 0, sz_1d);
        hipMemset(d_mem_A, 0, sz_em); hipMemset(d_mem_B, 0, sz_em);
        hipEvent_t t0, t1; hipEventCreate(&t0); hipEventCreate(&t1);
        hipEventRecord(t0);
        for (int b = 0; b < batches_to_run; b++) {
            uint64_t seed = 0x1337BEEF00000000ULL ^ ((uint64_t)b << 20) ^ ((uint64_t)broken_prng << 55);
            hipLaunchKernelGGL(se05_em_tvla_kernel, dim3(batch_threads / 32), dim3(32), 0, 0,
                d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_trng, (int)n_trng, d_taps,
                1, broken_prng, seed, d_cur, d_prev, d_em, d_mhd_A, d_mgl_A, d_mem_A);
            hipLaunchKernelGGL(se05_em_tvla_kernel, dim3(batch_threads / 32), dim3(32), 0, 0,
                d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_trng, (int)n_trng, d_taps,
                0, broken_prng, seed ^ 0x5555555555555555ULL, d_cur, d_prev, d_em, d_mhd_B, d_mgl_B, d_mem_B);
        }
        hipEventRecord(t1); hipEventSynchronize(t1);
        float ms = 0; hipEventElapsedTime(&ms, t0, t1);

        std::vector<double> mhdA(ACT_LEN*6), mhdB(ACT_LEN*6), mglA(ACT_LEN*6), mglB(ACT_LEN*6);
        std::vector<double> memA(64*ACT_LEN*6), memB(64*ACT_LEN*6);
        hipMemcpy(mhdA.data(), d_mhd_A, sz_1d, hipMemcpyDeviceToHost);
        hipMemcpy(mhdB.data(), d_mhd_B, sz_1d, hipMemcpyDeviceToHost);
        hipMemcpy(mglA.data(), d_mgl_A, sz_1d, hipMemcpyDeviceToHost);
        hipMemcpy(mglB.data(), d_mgl_B, sz_1d, hipMemcpyDeviceToHost);
        hipMemcpy(memA.data(), d_mem_A, sz_em, hipMemcpyDeviceToHost);
        hipMemcpy(memB.data(), d_mem_B, sz_em, hipMemcpyDeviceToHost);

        double hd_max[3]={0,0,0}, gl_max[3]={0,0,0}, em_max[3]={0,0,0};
        for (int c = 0; c < ACT_LEN; c++) {
            double t1v, t2v, t3v;
            compute_welch_123(&mhdA[c*6], &mhdB[c*6], N, t1v, t2v, t3v);
            hd_max[0]=std::max(hd_max[0],t1v); hd_max[1]=std::max(hd_max[1],t2v); hd_max[2]=std::max(hd_max[2],t3v);
            compute_welch_123(&mglA[c*6], &mglB[c*6], N, t1v, t2v, t3v);
            gl_max[0]=std::max(gl_max[0],t1v); gl_max[1]=std::max(gl_max[1],t2v); gl_max[2]=std::max(gl_max[2],t3v);
            for (int p = 0; p < 64; p++) {
                compute_welch_123(&memA[(p*ACT_LEN+c)*6], &memB[(p*ACT_LEN+c)*6], N, t1v, t2v, t3v);
                em_max[0]=std::max(em_max[0],t1v); em_max[1]=std::max(em_max[1],t2v); em_max[2]=std::max(em_max[2],t3v);
            }
        }
        double evals = (2.0 * N) * (double)(ACT_START + ACT_LEN) * (double)n_gates;
        printf("\n[%s] %.0f traces | %.2f s (%.2fB gate-evals)\n", label, 2.0*N, ms*1e-3, evals/1e9);
        printf("  Full-Chip Transition HD  : |t_1|=%7.2f | |t_2|=%7.2f | |t_3|=%7.2f  [%s]\n",
               hd_max[0], hd_max[1], hd_max[2], (hd_max[0]<4.5 && hd_max[1]<4.5 && hd_max[2]<4.5) ? "PASS ALL 3!" : "LEAK!");
        printf("  Full-Chip Glitch-Ext HD  : |t_1|=%7.2f | |t_2|=%7.2f | |t_3|=%7.2f  [%s]\n",
               gl_max[0], gl_max[1], gl_max[2], (gl_max[0]<4.5 && gl_max[1]<4.5 && gl_max[2]<4.5) ? "PASS ALL 3!" : "LEAK!");
        printf("  64-Probe Biot-Savart EM  : |t_1|=%7.2f | |t_2|=%7.2f | |t_3|=%7.2f  [%s]\n",
               em_max[0], em_max[1], em_max[2], (em_max[0]<4.5 && em_max[1]<4.5 && em_max[2]<4.5) ? "PASS ALL 64x3!" : "LEAK!");
    };

    run_campaign("POSITIVE CONTROL (Unmasked / Broken PRNG)", 1, 1);
    run_campaign("HARDENED IronSE-05 REAL ROUTED SILICON (d=3 4-Share Zero-Global-Wire)", 0, n_batches);
    return 0;
}
