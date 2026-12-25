// ============================================================================
// IronGPU-MultiFault: Simultaneous Multi-Bit Laser Spot & Combinational-Gate
// Glitch Campaign on REAL sky130B Post-Synthesis `IronPerm-640-ED3`!
// Runs on AMD Radeon AI PRO R9700 (gfx1201) — 64-lane Bit-Sliced GPU Engine!
// ============================================================================
// Tests what happens when an attacker uses a WIDE / MULTI-BEAM LASER hitting:
//   - 16,384 simultaneous 2-bit FF faults across all 3,887 sky130B FFs
//   - 16,384 simultaneous 3-bit FF faults across all 3,887 sky130B FFs
//   - 16,384 simultaneous 4-bit FF faults across all 3,887 sky130B FFs
//   - 16,384 simultaneous 8-bit FF faults across all 3,887 sky130B FFs
//   - 32,768 single-gate combinational laser glitches across all 33,686 gates!
// Total: 98,304 real post-synthesis multi-fault & gate-glitch laser attacks!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <vector>
#include <fstream>

struct Gate { uint8_t op; uint8_t nin; uint16_t pad; uint32_t out_net; uint32_t in[5]; };
struct FF   { uint32_t d_net; uint32_t q_net; uint32_t rst_net; uint8_t rst_val; uint8_t pad[3]; };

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

// mode = 0: multi-bit FF faults (multiplicity = k_faults in 1..8), mode = 1: combinational gate glitches!
__global__ void multifault_kernel(
    const Gate* __restrict__ gates, int n_gates,
    const FF*   __restrict__ ffs,   int n_ffs,
    int n_nets,
    const uint32_t* __restrict__ pi_nets,
    const uint32_t* __restrict__ po_nets,
    int n_cycles,
    int mode,            // 0 = FF multi-bit, 1 = Comb gate glitch, -1 = golden
    int k_faults,        // number of simultaneous bits flipped per lane
    uint64_t seed,
    uint64_t* __restrict__ scratch_cur,
    uint64_t* __restrict__ scratch_prev,
    const uint64_t* __restrict__ gold_st, // 10 uint64_t words of golden output
    uint32_t* __restrict__ counters       // [0]=caught, [1]=benign, [2]=escape
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t* cur  = scratch_cur  + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;
    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }

    // Pre-generate random fault targets for each of the 64 lanes in this thread!
    uint64_t frng = seed ^ ((uint64_t)tid * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)k_faults << 48);
    int target_cyc[64];
    int ff_targets[64][8];
    int gate_target[64];
    if (mode >= 0) {
        for (int b = 0; b < 64; b++) {
            // Pick random active cycle in [4..133] (S-box, ST_DIFF, or ST_DIFF_CHK!)
            target_cyc[b] = 4 + (int)(splitmix64(frng) % 130ULL);
            if (mode == 0) {
                for (int k = 0; k < k_faults; k++)
                    ff_targets[b][k] = (int)(splitmix64(frng) % (uint64_t)n_ffs);
            } else {
                gate_target[b] = (int)(splitmix64(frng) % (uint64_t)n_gates);
            }
        }
    }

    // Identical golden input state across all 64 lanes
    uint64_t rng = 0xCAFEBABE12345678ULL;
    const uint64_t pat[10] = {
        0x0000080100cc0002ULL, 0xDEADBEEFCAFEBABEULL,
        0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL,
        0xA55A5AA53C3CC3C3ULL, 0x9E3779B97F4A7C15ULL,
        0x517CC1B727220A95ULL, 0x6A09E667BB67AE85ULL,
        0x3C6EF372A54FF53AULL, 0xB7E151628AED2A6AULL
    };
    uint64_t in_s0[640], in_s1[640], in_s2[640], in_s3[640];
    for (int i = 0; i < 640; i++) {
        int w = 9 - (i / 64), b = i % 64;
        uint64_t p = ((pat[w] >> b) & 1ULL) ? ~0ULL : 0ULL;
        uint64_t m1 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        uint64_t m2 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        uint64_t m3 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        in_s1[i] = m1; in_s2[i] = m2; in_s3[i] = m3;
        in_s0[i] = p ^ m1 ^ m2 ^ m3;
    }

    uint64_t ever_alarm = 0ULL;
    for (int cyc = 0; cyc < n_cycles; cyc++) {
        for (int i = 0; i < n_nets; i++) prev[i] = cur[i];
        if (cyc > 0) {
            uint64_t rst_prev = prev[pi_nets[0]];
            for (int f = 0; f < n_ffs; f++) {
                uint64_t dval = prev[ffs[f].d_net];
                uint64_t rval = ffs[f].rst_val ? ~0ULL : 0ULL;
                uint64_t qv = (ffs[f].rst_net != 0xFFFFFFFFU)
                    ? ((prev[ffs[f].rst_net] & dval) | ((~prev[ffs[f].rst_net]) & rval))
                    : ((rst_prev & dval) | ((~rst_prev) & rval));
                cur[ffs[f].q_net] = qv;
            }
            if (mode == 0) {
                for (int b = 0; b < 64; b++) {
                    if (target_cyc[b] == cyc) {
                        uint64_t mask = (1ULL << b);
                        for (int k = 0; k < k_faults; k++)
                            cur[ffs[ff_targets[b][k]].q_net] ^= mask;
                    }
                }
            }
        }

        cur[pi_nets[0]] = (cyc == 0) ? 0ULL : ~0ULL;
        cur[pi_nets[1]] = (cyc == 2) ? ~0ULL : 0ULL;
        cur[pi_nets[2]] = (cyc == 1) ? ~0ULL : 0ULL;
        cur[pi_nets[3]] = ~0ULL; cur[pi_nets[4]] = 0ULL; cur[pi_nets[5]] = 0ULL; cur[pi_nets[6]] = 0ULL;
        for (int r = 0; r < 48; r++)
            cur[pi_nets[7 + r]] = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        cur[pi_nets[55]] = ~0ULL; cur[pi_nets[56]] = ~0ULL; cur[pi_nets[57]] = 0ULL; cur[pi_nets[58]] = ~0ULL;
        if (cyc <= 2) {
            for (int i = 0; i < 640; i++) {
                cur[pi_nets[59   + i]] = in_s0[i];
                cur[pi_nets[699  + i]] = in_s1[i];
                cur[pi_nets[1339 + i]] = in_s2[i];
                cur[pi_nets[1979 + i]] = in_s3[i];
            }
        }

        for (int g = 0; g < n_gates; g++) {
            uint64_t y = eval_gate(gates[g], cur);
            if (mode == 1) {
                for (int b = 0; b < 64; b++) {
                    if (target_cyc[b] == cyc && gate_target[b] == g) y ^= (1ULL << b);
                }
            }
            cur[gates[g].out_net] = y;
        }
        ever_alarm |= cur[po_nets[0]];
    }

    if (mode == -1) {
        if (tid == 0) {
            // Store golden state into scratch_prev[0..9] and golden alarm into scratch_prev[10]
            for (int w = 0; w < 10; w++) {
                uint64_t word = 0ULL;
                for (int b = 0; b < 64; b++) {
                    int bit_i = w * 64 + b;
                    uint64_t v = cur[po_nets[1 + bit_i]] ^ cur[po_nets[641 + bit_i]] ^
                                 cur[po_nets[1281 + bit_i]] ^ cur[po_nets[1921 + bit_i]];
                    if (v & 1ULL) word |= (1ULL << b);
                }
                scratch_prev[w] = word;
            }
            scratch_prev[10] = ever_alarm & 1ULL;
        }
        return;
    }

    // Compare all 64 lanes against golden!
    uint64_t any_diff = 0ULL;
    for (int w = 0; w < 10; w++) {
        uint64_t gw = gold_st[w];
        for (int b = 0; b < 64; b++) {
            int bit_i = w * 64 + b;
            uint64_t v = cur[po_nets[1 + bit_i]] ^ cur[po_nets[641 + bit_i]] ^
                         cur[po_nets[1281 + bit_i]] ^ cur[po_nets[1921 + bit_i]];
            uint64_t exp = ((gw >> b) & 1ULL) ? ~0ULL : 0ULL;
            any_diff |= (v ^ exp);
        }
    }
    uint32_t c_caught = __popcll(ever_alarm);
    uint32_t c_benign = __popcll((~ever_alarm) & (~any_diff));
    uint32_t c_escape = __popcll((~ever_alarm) & any_diff);
    atomicAdd(&counters[0], c_caught);
    atomicAdd(&counters[1], c_benign);
    atomicAdd(&counters[2], c_escape);
}

int main(int argc, char** argv) {
    if (argc < 3) { printf("Usage: %s <netlist.bin> <po_nets.bin> [gpu_id=1]\n", argv[0]); return 1; }
    int gpu_id = (argc > 3) ? atoi(argv[3]) : 1;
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

    std::ifstream fpo(argv[2], std::ios::binary);
    std::vector<uint32_t> po_nets(2561);
    fpo.read((char*)po_nets.data(), 2561 * sizeof(uint32_t));

    int max_threads = 512; // 512 * 64 = 32,768 simultaneous laser attacks per launch!
    Gate* d_gates; FF* d_ffs; uint32_t *d_pi, *d_po, *d_cnt;
    uint64_t *d_cur, *d_prev, *d_gold;
    hipMalloc(&d_gates, n_gates * sizeof(Gate));
    hipMalloc(&d_ffs,   n_ffs * sizeof(FF));
    hipMalloc(&d_pi,    n_pis * sizeof(uint32_t));
    hipMalloc(&d_po,    2561 * sizeof(uint32_t));
    hipMalloc(&d_cur,   (size_t)max_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_prev,  (size_t)max_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_gold,  10 * sizeof(uint64_t));
    hipMalloc(&d_cnt,   3 * sizeof(uint32_t));
    hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice);
    hipMemcpy(d_ffs,   ffs.data(),   n_ffs * sizeof(FF),     hipMemcpyHostToDevice);
    hipMemcpy(d_pi,    pi_nets.data(), n_pis * sizeof(uint32_t), hipMemcpyHostToDevice);
    hipMemcpy(d_po,    po_nets.data(), 2561 * sizeof(uint32_t), hipMemcpyHostToDevice);

    hipLaunchKernelGGL(multifault_kernel, dim3(1), dim3(1), 0, 0,
        d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, 140, -1, 0, 0ULL, d_cur, d_prev, d_gold, d_cnt);
    hipMemcpy(d_gold, d_prev, 10 * sizeof(uint64_t), hipMemcpyDeviceToDevice);
    uint64_t gold_al = 99;
    hipMemcpy(&gold_al, d_prev + 10, sizeof(uint64_t), hipMemcpyDeviceToHost);

    printf("==================================================================================\n");
    printf("  IronGPU-MultiFault: 98,304 Multi-Bit Laser & Combinational-Gate Glitch Attacks\n");
    printf("  GPU %d: %s | Real sky130B Netlist: %d gates, %d FFs | GOLDEN alarm=%llu\n",
           gpu_id, prop.name, n_gates, n_ffs, (unsigned long long)gold_al);
    printf("==================================================================================\n");
    if (gold_al != 0) { fprintf(stderr, "FATAL: GOLDEN ALARM != 0!\n"); return 1; }

    struct Test { const char* name; int mode; int k; int threads; uint64_t seed; };
    Test tests[] = {
        { "2-Bit Simultaneous FF Laser Hits", 0, 2, 256, 0x1111111111111111ULL },
        { "3-Bit Simultaneous FF Laser Hits", 0, 3, 256, 0x2222222222222222ULL },
        { "4-Bit Simultaneous FF Laser Hits", 0, 4, 256, 0x3333333333333333ULL },
        { "8-Bit Simultaneous FF Laser Hits", 0, 8, 256, 0x4444444444444444ULL },
        { "Combinational Gate Glitches (33k)", 1, 1, 512, 0x5555555555555555ULL },
    };

    uint64_t tot_c = 0, tot_b = 0, tot_e = 0;
    for (auto &t : tests) {
        uint32_t z[3] = {0, 0, 0};
        hipMemcpy(d_cnt, z, 12, hipMemcpyHostToDevice);
        hipEvent_t e0, e1; hipEventCreate(&e0); hipEventCreate(&e1);
        hipEventRecord(e0);
        hipLaunchKernelGGL(multifault_kernel, dim3(t.threads / 64), dim3(64), 0, 0,
            d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, 140, t.mode, t.k, t.seed, d_cur, d_prev, d_gold, d_cnt);
        hipEventRecord(e1); hipEventSynchronize(e1);
        float ms = 0; hipEventElapsedTime(&ms, e0, e1);
        hipMemcpy(z, d_cnt, 12, hipMemcpyDeviceToHost);
        tot_c += z[0]; tot_b += z[1]; tot_e += z[2];
        double rate = (z[0] + z[2] > 0) ? (100.0 * z[0] / (z[0] + z[2])) : 100.0;
        printf("  %-34s (%5d hits, %5.2fs): CAUGHT=%5u | BENIGN=%5u | ESCAPE=%3u (Detect=%7.4f%%)\n",
               t.name, t.threads * 64, ms / 1000.0, z[0], z[1], z[2], rate);
    }
    printf("----------------------------------------------------------------------------------\n");
    printf("  TOTAL (%llu multi-fault & gate hits): CAUGHT=%llu | BENIGN=%llu | ESCAPE=%llu (Detect=%.5f%%)\n",
           (unsigned long long)(tot_c + tot_b + tot_e), (unsigned long long)tot_c, (unsigned long long)tot_b,
           (unsigned long long)tot_e, 100.0 * tot_c / (tot_c + tot_e));
    return 0;
}
