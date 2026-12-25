// ============================================================================
// IronSE-04 — R9700 GPU 1st-, 2nd-, AND 3rd-Order (d=3) Mapped-Gate Glitch TVLA
// ============================================================================
// Evaluates the REAL sky130B-synthesized `ironse04_ascon_d3` (4-share d=3!)
// gate-level netlist across 131,072 traces (65,536 fixed + 65,536 random) on
// AMD Radeon AI PRO R9700 (gfx1201) using 64-lane bit-sliced SIMD!
//
// Computes EXACT Welch t-statistics at EVERY cycle of Ascon-p[640] Round 0:
//   - 1st-Order |t_1|  (mean leakage: E[X])
//   - 2nd-Order |t_2|  (variance leakage: E[(X - mu)^2])
//   - 3rd-Order |t_3|  (skewness leakage: E[(X - mu)^3])
// For BOTH:
//   1) Transition Hamming Distance (HD) across ALL mapped sky130_fd_sc_hd gates & FFs
//   2) Glitch-Extended HD (counts BOTH steady-state transitions AND multi-input
//      combinational glitch toggles whenever >=2 inputs of a gate toggle!)
//
// Also runs a Broken-PRNG Positive Control (rnd=0) to prove our GPU TVLA engine
// immediately explodes (|t_1| >> 100) when masking randomness is disabled!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cmath>
#include <vector>
#include <fstream>
#include <string>

// Gate opcodes matching flat netlist binary exported from Yosys JSON
enum GateOp : uint8_t {
    OP_CONST0 = 0, OP_CONST1 = 1,
    OP_BUF    = 2, OP_INV    = 3,
    OP_AND2   = 4, OP_NAND2  = 5,
    OP_OR2    = 6, OP_NOR2   = 7,
    OP_XOR2   = 8, OP_XNOR2  = 9,
    OP_MUX2   = 10, // (S ? B : A) -> in0=A, in1=B, in2=S
    OP_AND3   = 11, OP_NAND3 = 12,
    OP_OR3    = 13, OP_NOR3  = 14,
    OP_AND4   = 15, OP_NAND4 = 16,
    OP_OR4    = 17, OP_NOR4  = 18,
    OP_AOI21  = 19, // ~((A0 & A1) | B0)
    OP_OAI21  = 20, // ~((A0 | A1) & B0)
    OP_AOI22  = 21, // ~((A0 & A1) | (B0 & B1))
    OP_OAI22  = 22, // ~((A0 | A1) & (B0 | B1))
    OP_A21O   = 23, // (A0 & A1) | B0
    OP_O21A   = 24, // (A0 | A1) & B0
    OP_A22O   = 25, // (A0 & A1) | (B0 & B1)
    OP_O22A   = 26, // (A0 | A1) & (B0 | B1)
    OP_AND2B  = 27, // (~A0) & B0
    OP_NOR2B  = 28, // ~((~A0) | B0) = A0 & (~B0)
    OP_NAND2B = 29, // ~((~A0) & B0)
    OP_OR2B   = 30, // (~A0) | B0
    OP_AOI211 = 31, // ~((A0 & A1) | B0 | C0)
    OP_OAI211 = 32, // ~((A0 | A1) & B0 & C0)
    OP_A211O  = 33, // (A0 & A1) | B0 | C0
    OP_O211A  = 34, // (A0 | A1) & B0 & C0
    OP_AOI221 = 35, // ~((A0 & A1) | (B0 & B1) | C0)
    OP_OAI221 = 36, // ~((A0 | A1) & (B0 | B1) & C0)
    OP_AND3B  = 37, // (~A0) & B0 & C0
    OP_OR3B   = 38, // (~A0) | B0 | C0
    OP_NAND3B = 39, // ~((~A0) & B0 & C0)
    OP_NOR3B  = 40, // ~((~A0) | B0 | C0)
    OP_A31O   = 41, // (A0 & A1 & A2) | B0
    OP_O31A   = 42, // (A0 | A1 | A2) & B0
    OP_A31OI  = 43, // ~((A0 & A1 & A2) | B0)
    OP_O31AI  = 44, // ~((A0 | A1 | A2) & B0)
    OP_A21BOI = 45, // ~((A0 & A1) | (~B0))
    OP_O21BAI = 46, // ~((A0 | A1) & (~B0))
    OP_A21BO  = 47, // (A0 & A1) | (~B0)
    OP_O21BA  = 48, // (A0 | A1) & (~B0)
    OP_A221O  = 49, // (A0 & A1) | (B0 & B1) | C0
    OP_O221A  = 50, // (A0 | A1) & (B0 | B1) & C0
    OP_AND4B  = 51, // (~A0) & B0 & C0 & D0
    OP_OR4B   = 52, // (~A0) | B0 | C0 | D0
    OP_NAND4B = 53, // ~((~A0) & B0 & C0 & D0)
    OP_NOR4B  = 54, // ~((~A0) | B0 | C0 | D0)
    OP_MAJ3   = 55  // (A&B) | (B&C) | (A&C)
};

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
    uint32_t rst_net; // 0xFFFFFFFF if none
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
        case OP_CONST0: return 0ULL;
        case OP_CONST1: return ~0ULL;
        case OP_BUF:    return a;
        case OP_INV:    return ~a;
        case OP_AND2:   return a & b;
        case OP_NAND2:  return ~(a & b);
        case OP_OR2:    return a | b;
        case OP_NOR2:   return ~(a | b);
        case OP_XOR2:   return a ^ b;
        case OP_XNOR2:  return ~(a ^ b);
        case OP_MUX2:   return (c & b) | ((~c) & a);
        case OP_AND3:   return a & b & c;
        case OP_NAND3:  return ~(a & b & c);
        case OP_OR3:    return a | b | c;
        case OP_NOR3:   return ~(a | b | c);
        case OP_AND4:   return a & b & c & d;
        case OP_NAND4:  return ~(a & b & c & d);
        case OP_OR4:    return a | b | c | d;
        case OP_NOR4:   return ~(a | b | c | d);
        case OP_AOI21:  return ~((a & b) | c);
        case OP_OAI21:  return ~((a | b) & c);
        case OP_AOI22:  return ~((a & b) | (c & d));
        case OP_OAI22:  return ~((a | b) & (c | d));
        case OP_A21O:   return (a & b) | c;
        case OP_O21A:   return (a | b) & c;
        case OP_A22O:   return (a & b) | (c & d);
        case OP_O22A:   return (a | b) & (c | d);
        case OP_AND2B:  return (~a) & b;
        case OP_NOR2B:  return a & (~b);
        case OP_NAND2B: return ~((~a) & b);
        case OP_OR2B:   return (~a) | b;
        case OP_AOI211: return ~((a & b) | c | d);
        case OP_OAI211: return ~((a | b) & c & d);
        case OP_A211O:  return (a & b) | c | d;
        case OP_O211A:  return (a | b) & c & d;
        case OP_AOI221: return ~((a & b) | (c & d) | e);
        case OP_OAI221: return ~((a | b) & (c | d) & e);
        case OP_AND3B:  return (~a) & b & c;
        case OP_OR3B:   return (~a) | b | c;
        case OP_NAND3B: return ~((~a) & b & c);
        case OP_NOR3B:  return ~((~a) | b | c);
        case OP_A31O:   return (a & b & c) | d;
        case OP_O31A:   return (a | b | c) & d;
        case OP_A31OI:  return ~((a & b & c) | d);
        case OP_O31AI:  return ~((a | b | c) & d);
        case OP_A21BOI: return ~((a & b) | (~c));
        case OP_O21BAI: return ~((a | b) & (~c));
        case OP_A21BO:  return (a & b) | (~c);
        case OP_O21BA:  return (a | b) & (~c);
        case OP_A221O:  return (a & b) | (c & d) | e;
        case OP_O221A:  return (a | b) & (c | d) & e;
        case OP_AND4B:  return (~a) & b & c & d;
        case OP_OR4B:   return (~a) | b | c | d;
        case OP_NAND4B: return ~((~a) & b & c & d);
        case OP_NOR4B:  return ~((~a) | b | c | d);
        case OP_MAJ3:   return (a & b) | (b & c) | (a & c);
        default:        return 0ULL;
    }
}

// Each GPU thread simulates 64 independent traces (bit-sliced uint64_t!)
// Outputs per-trace per-cycle HD & Glitch-HD into device buffer for exact 1st/2nd/3rd-order TVLA!
__global__ void tvla_sim_kernel(
    const Gate* __restrict__ gates, int n_gates,
    const FF*   __restrict__ ffs,   int n_ffs,
    int n_nets,
    const uint32_t* __restrict__ pi_nets, // [0]=rst_n, [1]=start, [2]=load_state, [3..6]=num_rounds[3:0], [7..36]=rnd_30b, [37..356]=in_s0, [357..676]=in_s1, [677..996]=in_s2, [997..1316]=in_s3
    int n_cycles,
    int is_fixed,
    int broken_prng,
    uint64_t base_seed,
    uint64_t* __restrict__ scratch_nets,  // [n_threads * n_nets]
    uint64_t* __restrict__ scratch_prev,  // [n_threads * n_nets]
    uint16_t* __restrict__ out_hd,        // [n_threads * 64 * n_cycles]
    uint16_t* __restrict__ out_ghd        // [n_threads * 64 * n_cycles]
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t* cur  = scratch_nets + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;

    uint64_t rng = base_seed ^ ((uint64_t)tid * 0xD1B54A32D192ED03ULL) ^ (is_fixed ? 0x1111111111111111ULL : 0x9999999999999999ULL);

    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }

    // Generate 640-bit secret plaintext (fixed = all-0xA55A... vs random per trace!)
    uint64_t plain_bits[640];
    if (is_fixed) {
        // Fixed challenging Ascon-Hash256 IV + secret key pattern
        const uint64_t pat[10] = {
            0x0000080100cc0002ULL, 0xDEADBEEFCAFEBABEULL,
            0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL,
            0xA55A5AA53C3CC3C3ULL, 0x9E3779B97F4A7C15ULL,
            0x517CC1B727220A95ULL, 0x6A09E667BB67AE85ULL,
            0x3C6EF372A54FF53AULL, 0xB7E151628AED2A6AULL
        };
        for (int i = 0; i < 640; i++) {
            int w = 9 - (i / 64);
            int b = i % 64;
            plain_bits[i] = ((pat[w] >> b) & 1ULL) ? ~0ULL : 0ULL;
        }
    } else {
        for (int i = 0; i < 640; i++) plain_bits[i] = splitmix64(rng);
    }

    // Fresh 4-share Boolean masking of input state (s0^s1^s2^s3 = plain)
    uint64_t in_s1[640], in_s2[640], in_s3[640], in_s4[640], in_s0[640];
    for (int i = 0; i < 640; i++) {
        if (broken_prng) {
            in_s1[i] = 0ULL; in_s2[i] = 0ULL; in_s3[i] = 0ULL; in_s4[i] = 0ULL;
            in_s0[i] = plain_bits[i];
        } else {
            in_s1[i] = splitmix64(rng);
            in_s2[i] = splitmix64(rng);
            in_s3[i] = splitmix64(rng);
            in_s4[i] = splitmix64(rng);
            in_s0[i] = plain_bits[i] ^ in_s1[i] ^ in_s2[i] ^ in_s3[i] ^ in_s4[i];
        }
    }

    // Pre-set constant num_rounds = 12 (4'b1100)
    // Cycle schedule:
    //   cyc 0: rst_n=0
    //   cyc 1: rst_n=1, load_state=1
    //   cyc 2: rst_n=1, start=1
    //   cyc 3..n_cycles-1: running Ascon-p[640] S-box & diffusion!
    for (int cyc = 0; cyc < n_cycles; cyc++) {
        // Save previous state for HD
        for (int i = 0; i < n_nets; i++) prev[i] = cur[i];

        // Clock edge update of FFs (from previous cycle's combinational D!)
        if (cyc > 0) {
            uint64_t rst_prev = prev[pi_nets[0]]; // active-low rst_n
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

        // Drive primary inputs for current cycle
        cur[pi_nets[0]] = (cyc == 0) ? 0ULL : ~0ULL; // rst_n
        cur[pi_nets[1]] = (cyc == 2) ? ~0ULL : 0ULL; // start
        cur[pi_nets[2]] = (cyc == 1) ? ~0ULL : 0ULL; // load_state
        cur[pi_nets[3]] = 0ULL; cur[pi_nets[4]] = 0ULL; cur[pi_nets[5]] = ~0ULL; cur[pi_nets[6]] = ~0ULL; // 12
        for (int r = 0; r < 76; r++)
            cur[pi_nets[7 + r]] = broken_prng ? 0ULL : splitmix64(rng);
        cur[pi_nets[83]] = ~0ULL;
        cur[pi_nets[84]] = splitmix64(rng);
        cur[pi_nets[85]] = splitmix64(rng);
        cur[pi_nets[86]] = splitmix64(rng);
        if (cyc <= 2) {
            for (int i = 0; i < 640; i++) {
                cur[pi_nets[87   + i]] = in_s0[i];
                cur[pi_nets[727  + i]] = in_s1[i];
                cur[pi_nets[1367 + i]] = in_s2[i];
                cur[pi_nets[2007 + i]] = in_s3[i];
                cur[pi_nets[2647 + i]] = in_s4[i];
            }
        }

        // Evaluate all combinational gates in topological order + track HD & Glitch-HD!
        uint16_t hd_lane[64];
        uint16_t ghd_lane[64];
        for (int b = 0; b < 64; b++) { hd_lane[b] = 0; ghd_lane[b] = 0; }

        // FF toggle contribution
        for (int f = 0; f < n_ffs; f++) {
            uint64_t tog = cur[ffs[f].q_net] ^ prev[ffs[f].q_net];
            while (tog) {
                int b = __ffsll((unsigned long long)tog) - 1;
                hd_lane[b]++;
                ghd_lane[b]++;
                tog &= (tog - 1);
            }
        }

        // Gate evaluation + glitch model (multi-input toggle = potential glitch pulse + steady toggle!)
        for (int g = 0; g < n_gates; g++) {
            const Gate gg = gates[g];
            uint64_t y = eval_gate(gg, cur);
            cur[gg.out_net] = y;
            uint64_t tog = y ^ prev[gg.out_net];
            uint64_t glt = tog;
            if (gg.nin >= 2) {
                // Count lanes where >=2 inputs toggled -> glitch-extended toggle!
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

        // Store per-trace HD & Glitch-HD
        for (int b = 0; b < 64; b++) {
            size_t idx = ((size_t)cyc * (gridDim.x * blockDim.x * 64ULL)) + (size_t)tid * 64ULL + b;
            out_hd[idx]  = hd_lane[b];
            out_ghd[idx] = ghd_lane[b];
        }
    }
}

struct TvlaStats {
    double max_t1 = 0, max_t2 = 0, max_t3 = 0, max_t4 = 0;
    int cyc_t1 = 0, cyc_t2 = 0, cyc_t3 = 0, cyc_t4 = 0;
};

TvlaStats compute_orders_123(const std::vector<uint16_t>& fix_v, const std::vector<uint16_t>& rnd_v, int n_traces, int n_cycles) {
    TvlaStats st;
    for (int c = 3; c < n_cycles; c++) {
        size_t off = (size_t)c * n_traces;
        double sum_f = 0, sum_r = 0;
        for (int i = 0; i < n_traces; i++) { sum_f += fix_v[off + i]; sum_r += rnd_v[off + i]; }
        double mf = sum_f / n_traces, mr = sum_r / n_traces;

        // 1st, 2nd, and 3rd centered moments + their variances for exact Welch t_1, t_2, t_3!
        double m2f = 0, m2r = 0, m3f = 0, m3r = 0;
        double m4f = 0, m4r = 0, m6f = 0, m6r = 0, m8f = 0, m8r = 0;
        for (int i = 0; i < n_traces; i++) {
            double df = fix_v[off + i] - mf;
            double dr = rnd_v[off + i] - mr;
            double df2 = df * df, dr2 = dr * dr;
            double df3 = df2 * df, dr3 = dr2 * dr;
            m2f += df2; m2r += dr2;
            m3f += df3; m3r += dr3;
            m4f += df2 * df2; m4r += dr2 * dr2;
            double df4 = df2 * df2, dr4 = dr2 * dr2;
            m6f += df3 * df3; m6r += dr3 * dr3;
            m8f += df4 * df4; m8r += dr4 * dr4;
        }
        m2f /= n_traces; m2r /= n_traces;
        m3f /= n_traces; m3r /= n_traces;
        m4f /= n_traces; m4r /= n_traces;
        m6f /= n_traces; m6r /= n_traces;
        m8f /= n_traces; m8r /= n_traces;

        // Welch t_1: mean(X)
        double v1 = (m2f + m2r) / n_traces;
        double t1 = (v1 > 1e-12) ? fabs(mf - mr) / sqrt(v1) : 0.0;
        // Welch t_2: mean((X - mu)^2)
        double v2f = fmax(0.0, m4f - m2f * m2f);
        double v2r = fmax(0.0, m4r - m2r * m2r);
        double v2  = (v2f + v2r) / n_traces;
        double t2  = (v2 > 1e-12) ? fabs(m2f - m2r) / sqrt(v2) : 0.0;
        // Welch t_3: mean((X - mu)^3)
        double v3f = fmax(0.0, m6f - m3f * m3f);
        double v3r = fmax(0.0, m6r - m3r * m3r);
        double v3  = (v3f + v3r) / n_traces;
        double t3  = (v3 > 1e-12) ? fabs(m3f - m3r) / sqrt(v3) : 0.0;

        if (t1 > st.max_t1) { st.max_t1 = t1; st.cyc_t1 = c; }
        if (t2 > st.max_t2) { st.max_t2 = t2; st.cyc_t2 = c; }
        double v4f = fmax(0.0, m8f - m4f * m4f), v4r = fmax(0.0, m8r - m4r * m4r);
        double v4  = (v4f + v4r) / n_traces;
        double t4  = (v4 > 1e-12) ? fabs(m4f - m4r) / sqrt(v4) : 0.0;
        if (t3 > st.max_t3) { st.max_t3 = t3; st.cyc_t3 = c; }
        if (t4 > st.max_t4) { st.max_t4 = t4; st.cyc_t4 = c; }
    }
    return st;
}

int main(int argc, char** argv) {
    if (argc < 2) { printf("Usage: %s <netlist.bin> [gpu_id=1] [n_traces=65536] [n_cycles=139]\n", argv[0]); return 1; }
    int gpu_id   = (argc > 2) ? atoi(argv[2]) : 1;
    int n_traces = (argc > 3) ? atoi(argv[3]) : 65536;
    int n_cycles = (argc > 4) ? atoi(argv[4]) : 139;

    int dev_cnt = 0;
    hipGetDeviceCount(&dev_cnt);
    if (gpu_id >= dev_cnt) gpu_id = 0;
    hipSetDevice(gpu_id);
    hipDeviceProp_t prop;
    hipGetDeviceProperties(&prop, gpu_id);

    // Load flat netlist binary
    std::ifstream fin(argv[1], std::ios::binary);
    uint32_t hdr[4];
    fin.read((char*)hdr, sizeof(hdr));
    int n_nets = hdr[0], n_gates = hdr[1], n_ffs = hdr[2], n_pis = hdr[3];
    std::vector<uint32_t> pi_nets(n_pis);
    std::vector<Gate> gates(n_gates);
    std::vector<FF> ffs(n_ffs);
    fin.read((char*)pi_nets.data(), n_pis * sizeof(uint32_t));
    fin.read((char*)gates.data(), n_gates * sizeof(Gate));
    fin.read((char*)ffs.data(), n_ffs * sizeof(FF));

    int n_threads = n_traces / 64;
    printf("==============================================================================\n");
    printf("  IronGPU-TVLA d=4 (1st, 2nd, 3rd & 4TH-ORDER! Post-Synthesis Glitch-Extended TVLA)\n");
    printf("  GPU %d: %s | sky130B Netlist: %d gates, %d FFs, %d nets\n", gpu_id, prop.name, n_gates, n_ffs, n_nets);
    printf("  Workload: 2 x %d traces (%d total) x %d cycles = %.2fB gate-evals\n",
           n_traces, 2 * n_traces, n_cycles, (double)(2ULL * n_traces * n_cycles * (n_gates + n_ffs)) / 1e9);
    printf("==============================================================================\n");

    Gate* d_gates; FF* d_ffs; uint32_t* d_pi;
    uint64_t *d_cur, *d_prev;
    uint16_t *d_hd, *d_ghd;
    hipMalloc(&d_gates, n_gates * sizeof(Gate));
    hipMalloc(&d_ffs,   n_ffs * sizeof(FF));
    hipMalloc(&d_pi,    n_pis * sizeof(uint32_t));
    hipMalloc(&d_cur,   (size_t)n_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_prev,  (size_t)n_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_hd,    (size_t)n_traces * n_cycles * sizeof(uint16_t));
    hipMalloc(&d_ghd,   (size_t)n_traces * n_cycles * sizeof(uint16_t));
    hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice);
    hipMemcpy(d_ffs,   ffs.data(),   n_ffs * sizeof(FF),     hipMemcpyHostToDevice);
    hipMemcpy(d_pi,    pi_nets.data(), n_pis * sizeof(uint32_t), hipMemcpyHostToDevice);

    std::vector<uint16_t> h_fix_hd((size_t)n_traces * n_cycles), h_rnd_hd((size_t)n_traces * n_cycles);
    std::vector<uint16_t> h_fix_ghd((size_t)n_traces * n_cycles), h_rnd_ghd((size_t)n_traces * n_cycles);

    int blk = 64, grd = (n_threads + blk - 1) / blk;
    auto run_mode = [&](const char* label, int broken) {
        hipEvent_t e0, e1; hipEventCreate(&e0); hipEventCreate(&e1);
        hipEventRecord(e0);
        hipLaunchKernelGGL(tvla_sim_kernel, dim3(grd), dim3(blk), 0, 0,
            d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, n_cycles, 1, broken, 0x123456789ABCDEF0ULL, d_cur, d_prev, d_hd, d_ghd);
        hipMemcpy(h_fix_hd.data(),  d_hd,  h_fix_hd.size()*2,  hipMemcpyDeviceToHost);
        hipMemcpy(h_fix_ghd.data(), d_ghd, h_fix_ghd.size()*2, hipMemcpyDeviceToHost);

        hipLaunchKernelGGL(tvla_sim_kernel, dim3(grd), dim3(blk), 0, 0,
            d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, n_cycles, 0, broken, 0xFEDCBA9876543210ULL, d_cur, d_prev, d_hd, d_ghd);
        hipMemcpy(h_rnd_hd.data(),  d_hd,  h_rnd_hd.size()*2,  hipMemcpyDeviceToHost);
        hipMemcpy(h_rnd_ghd.data(), d_ghd, h_rnd_ghd.size()*2, hipMemcpyDeviceToHost);
        hipEventRecord(e1); hipEventSynchronize(e1);
        float ms = 0; hipEventElapsedTime(&ms, e0, e1);

        TvlaStats shd  = compute_orders_123(h_fix_hd,  h_rnd_hd,  n_traces, n_cycles);
        TvlaStats sghd = compute_orders_123(h_fix_ghd, h_rnd_ghd, n_traces, n_cycles);
        double gevals_s = ((double)(2ULL * n_traces * n_cycles * (n_gates + n_ffs)) / 1e9) / (ms / 1000.0);
        printf("\n[%s] GPU time=%.2f s (%.1f B gate-evals/s)\n", label, ms/1000.0, gevals_s);
        printf("  Transition HD    : |t_1|=%6.3f | |t_2|=%6.3f | |t_3|=%6.3f | |t_4|=%6.3f -> %s\n",
               shd.max_t1, shd.max_t2, shd.max_t3, shd.max_t4,
               (shd.max_t1 < 4.5 && shd.max_t2 < 4.5 && shd.max_t3 < 4.5 && shd.max_t4 < 4.5) ? "PASS (<4.5 ALL 4 ORDERS!)" : "LEAK DETECTED!");
        printf("  Glitch-Ext HD    : |t_1|=%6.3f | |t_2|=%6.3f | |t_3|=%6.3f | |t_4|=%6.3f -> %s\n",
               sghd.max_t1, sghd.max_t2, sghd.max_t3, sghd.max_t4,
               (sghd.max_t1 < 4.5 && sghd.max_t2 < 4.5 && sghd.max_t3 < 4.5 && sghd.max_t4 < 4.5) ? "PASS (<4.5 ALL 4 ORDERS!)" : "LEAK DETECTED!");
    };

    run_mode("POSITIVE CONTROL: Broken PRNG (rnd=0)", 1);
    run_mode("IRONSE-04 d=4 (5-SHARE!) sky130B IronPerm-640-ED4 FINAL BOSS (d=4 Fano 38b + IronDOM-ED4 + IronCQ-16!)", 0);
    return 0;
}
