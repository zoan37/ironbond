// ============================================================================
// IronGPU-Fault-ED4 (5-Share d=4 FINAL BOSS!): Exhaustive Post-Synthesis sky130B Laser Fault-Injection Engine
// Runs on AMD Radeon AI PRO R9700 (gfx1201) — 64-lane Bit-Sliced Fault Sim!
// ============================================================================
// Injects REAL single-bit SEU / laser bit-flips into EVERY SINGLE ONE of the
// real sky130_fd_sc_hd flip-flops of `ironse04_ironperm640_ed3` at multiple
// target cycles (S-box, DOM-register, ST_DIFF, ST_DIFF_CHK), and classifies
// every single fault into:
//   - CAUGHT  : fault_alarm == 1 (outputs automatically zeroized!)
//   - BENIGN  : fault_alarm == 0 AND recombined 640-bit state == golden
//   - ESCAPE  : fault_alarm == 0 AND recombined 640-bit state != golden (DFA!)
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>
#include <fstream>
#include <map>
#include <algorithm>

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

__device__ __forceinline__ uint64_t splitmix64(uint64_t &x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

__device__ __forceinline__ uint64_t eval_gate(const Gate &g, const uint64_t *nets) {
    uint64_t a = nets[g.in[0]], b = nets[g.in[1]], c = nets[g.in[2]], d = nets[g.in[3]], e = nets[g.in[4]];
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

// Each GPU thread simulates 64 DIFFERENT flip-flop faults in parallel (lane b flips FF `tid*64 + b`)!
// Thread 0 lane 0 with fault_ff = -1 is run separately as the golden fault-free reference!
__global__ void fault_inject_kernel(
    const Gate* __restrict__ gates, int n_gates,
    const FF*   __restrict__ ffs,   int n_ffs,
    int n_nets,
    const uint32_t* __restrict__ pi_nets,
    const uint32_t* __restrict__ po_nets, // [0]=fault_alarm, [1..640]=out_s0, [641..1280]=out_s1, [1281..1920]=out_s2, [1921..2560]=out_s3
    int n_cycles,
    int inject_cyc,      // Cycle at which laser flips the target FF's Q output (-1 for golden!)
    uint64_t* __restrict__ scratch_cur,
    uint64_t* __restrict__ scratch_prev,
    uint8_t*  __restrict__ out_alarm,     // [n_threads * 64]
    uint64_t* __restrict__ out_state_recomb // [n_threads * 64 * 10] (640b = 10 x uint64_t per lane!)
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t* cur  = scratch_cur  + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;

    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }

    // Identical challenging secret plaintext & fresh random shares across all 64 lanes
    uint64_t rng = 0xCAFEBABE12345678ULL;
    const uint64_t pat[10] = {
        0x0000080100cc0002ULL, 0xDEADBEEFCAFEBABEULL,
        0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL,
        0xA55A5AA53C3CC3C3ULL, 0x9E3779B97F4A7C15ULL,
        0x517CC1B727220A95ULL, 0x6A09E667BB67AE85ULL,
        0x3C6EF372A54FF53AULL, 0xB7E151628AED2A6AULL
    };
    uint64_t in_s0[640], in_s1[640], in_s2[640], in_s3[640], in_s4[640];
    for (int i = 0; i < 640; i++) {
        int w = 9 - (i / 64), b = i % 64;
        uint64_t p = ((pat[w] >> b) & 1ULL) ? ~0ULL : 0ULL;
        uint64_t m1 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        uint64_t m2 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        uint64_t m3 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        uint64_t m4 = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        in_s1[i] = m1; in_s2[i] = m2; in_s3[i] = m3; in_s4[i] = m4;
        in_s0[i] = p ^ m1 ^ m2 ^ m3 ^ m4;
    }

    uint64_t ever_alarm = 0ULL;

    for (int cyc = 0; cyc < n_cycles; cyc++) {
        for (int i = 0; i < n_nets; i++) prev[i] = cur[i];

        if (cyc > 0) {
            uint64_t rst_prev = prev[pi_nets[0]];
            for (int f = 0; f < n_ffs; f++) {
                uint64_t dval = prev[ffs[f].d_net];
                uint64_t rval = ffs[f].rst_val ? ~0ULL : 0ULL;
                uint64_t qv;
                if (ffs[f].rst_net != 0xFFFFFFFFU) {
                    uint64_t rn = prev[ffs[f].rst_net];
                    qv = (rn & dval) | ((~rn) & rval);
                } else {
                    qv = (rst_prev & dval) | ((~rst_prev) & rval);
                }
                // INJECT LASER BIT-FLIP INTO FF `f` on lane `f - tid*64` at `cyc == inject_cyc`!
                if (cyc == inject_cyc) {
                    int lane = f - tid * 64;
                    if (lane >= 0 && lane < 64) {
                        qv ^= (1ULL << lane);
                    }
                }
                cur[ffs[f].q_net] = qv;
            }
        }

        // Drive PIs identically across all 64 lanes (1-round permutation: num_rounds=1)
        cur[pi_nets[0]] = (cyc == 0) ? 0ULL : ~0ULL; // rst_n
        cur[pi_nets[1]] = (cyc == 2) ? ~0ULL : 0ULL; // start
        cur[pi_nets[2]] = (cyc == 1) ? ~0ULL : 0ULL; // load_state
        cur[pi_nets[3]] = ~0ULL; cur[pi_nets[4]] = 0ULL; cur[pi_nets[5]] = 0ULL; cur[pi_nets[6]] = 0ULL; // num_rounds=1
        for (int r = 0; r < 76; r++)
            cur[pi_nets[7 + r]] = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        // alpha_key = 4'b1011
        cur[pi_nets[83]] = ~0ULL; cur[pi_nets[84]] = ~0ULL; cur[pi_nets[85]] = 0ULL; cur[pi_nets[86]] = ~0ULL;
        if (cyc <= 2) {
            for (int i = 0; i < 640; i++) {
                cur[pi_nets[87   + i]] = in_s0[i];
                cur[pi_nets[727  + i]] = in_s1[i];
                cur[pi_nets[1367 + i]] = in_s2[i];
                cur[pi_nets[2007 + i]] = in_s3[i];
                cur[pi_nets[2647 + i]] = in_s4[i];
            }
        }

        for (int g = 0; g < n_gates; g++) {
            cur[gates[g].out_net] = eval_gate(gates[g], cur);
        }
        ever_alarm |= cur[po_nets[0]];
    }

    // Export alarm & final recombined 640-bit output per lane
    for (int lane = 0; lane < 64; lane++) {
        int f_idx = tid * 64 + lane;
        if (f_idx >= n_ffs && inject_cyc >= 0) continue;
        out_alarm[f_idx] = (uint8_t)((ever_alarm >> lane) & 1ULL);
        for (int w = 0; w < 10; w++) {
            uint64_t word = 0ULL;
            for (int b = 0; b < 64; b++) {
                int bit_i = w * 64 + b;
                uint64_t v = cur[po_nets[1 + bit_i]] ^ cur[po_nets[641 + bit_i]] ^
                             cur[po_nets[1281 + bit_i]] ^ cur[po_nets[1921 + bit_i]] ^ cur[po_nets[2561 + bit_i]];
                if ((v >> lane) & 1ULL) word |= (1ULL << b);
            }
            out_state_recomb[(size_t)f_idx * 10 + w] = word;
        }
    }
}

int main(int argc, char** argv) {
    if (argc < 4) { printf("Usage: %s <netlist.bin> <po_nets.bin> <ff_names.txt> [gpu_id=1]\n", argv[0]); return 1; }
    int gpu_id = (argc > 4) ? atoi(argv[4]) : 1;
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
    std::vector<uint32_t> po_nets(3201);
    fpo.read((char*)po_nets.data(), 3201 * sizeof(uint32_t));

    std::ifstream ffn(argv[3]);
    std::vector<std::string> ff_names;
    std::string line;
    while (std::getline(ffn, line)) ff_names.push_back(line);

    int n_threads = (n_ffs + 63) / 64;
    int n_cycles  = 140; // Full Round 0 S-box (129 cyc) + ST_DIFF + ST_DIFF_CHK + settle!

    printf("==============================================================================\n");
    printf("  IronGPU-Fault-ED4 (5-Share d=4 FINAL BOSS!): Exhaustive Post-Synthesis sky130B Laser Fault Campaign\n");
    printf("  GPU %d: %s | %d gates, %d REAL sky130B FFs\n", gpu_id, prop.name, n_gates, n_ffs);
    printf("==============================================================================\n");

    Gate* d_gates; FF* d_ffs; uint32_t *d_pi, *d_po;
    uint64_t *d_cur, *d_prev, *d_out_st; uint8_t *d_out_al;
    hipMalloc(&d_gates,  n_gates * sizeof(Gate));
    hipMalloc(&d_ffs,    n_ffs * sizeof(FF));
    hipMalloc(&d_pi,     n_pis * sizeof(uint32_t));
    hipMalloc(&d_po,     3201 * sizeof(uint32_t));
    hipMalloc(&d_cur,    (size_t)n_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_prev,   (size_t)n_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_out_al, (size_t)n_threads * 64);
    hipMalloc(&d_out_st, (size_t)n_threads * 64 * 10 * sizeof(uint64_t));
    hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice);
    hipMemcpy(d_ffs,   ffs.data(),   n_ffs * sizeof(FF),     hipMemcpyHostToDevice);
    hipMemcpy(d_pi,    pi_nets.data(), n_pis * sizeof(uint32_t), hipMemcpyHostToDevice);
    hipMemcpy(d_po,    po_nets.data(), 3201 * sizeof(uint32_t), hipMemcpyHostToDevice);

    // 1. Golden fault-free run
    hipLaunchKernelGGL(fault_inject_kernel, dim3(1), dim3(1), 0, 0,
        d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, n_cycles, -1, d_cur, d_prev, d_out_al, d_out_st);
    uint8_t gold_al = 0; uint64_t gold_st[10];
    hipMemcpy(&gold_al, d_out_al, 1, hipMemcpyDeviceToHost);
    hipMemcpy(gold_st,  d_out_st, 10 * sizeof(uint64_t), hipMemcpyDeviceToHost);
    printf("  [GOLDEN] fault_alarm=%u | out[0]=%016llx out[9]=%016llx\n",
           gold_al, (unsigned long long)gold_st[0], (unsigned long long)gold_st[9]);

    // 2. Sweep critical cycles across EVERY SINGLE ONE of the 3,184 sky130B FFs!
    const int test_cycles[] = { 10, 40, 80, 130, 132, 133 };
    const char* cyc_labels[] = { "S-box early (c=10)", "S-box mid (c=40)", "S-box late (c=80)",
                                 "S-box end (c=130)", "ST_DIFF latch (c=132)", "ST_DIFF_CHK (c=133)" };
    std::vector<uint8_t> h_al((size_t)n_threads * 64);
    std::vector<uint64_t> h_st((size_t)n_threads * 64 * 10);

    int tot_inj = 0, tot_caught = 0, tot_benign = 0, tot_escape = 0;
    std::map<std::string, int> esc_groups;

    for (int ci = 0; ci < 6; ci++) {
        int ic = test_cycles[ci];
        hipLaunchKernelGGL(fault_inject_kernel, dim3(1), dim3(n_threads), 0, 0,
            d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, n_cycles, ic, d_cur, d_prev, d_out_al, d_out_st);
        hipMemcpy(h_al.data(), d_out_al, n_ffs, hipMemcpyDeviceToHost);
        hipMemcpy(h_st.data(), d_out_st, (size_t)n_ffs * 10 * sizeof(uint64_t), hipMemcpyDeviceToHost);

        int caught = 0, benign = 0, escape = 0;
        for (int f = 0; f < n_ffs; f++) {
            bool diff = false;
            for (int w = 0; w < 10; w++) if (h_st[(size_t)f * 10 + w] != gold_st[w]) { diff = true; break; }
            if (h_al[f]) caught++;
            else if (!diff) benign++;
            else {
                escape++;
                std::string nm = (f < (int)ff_names.size()) ? ff_names[f] : "?";
                // Group by register prefix (strip bit index)
                size_t p = nm.find('[');
                std::string grp = (p != std::string::npos) ? nm.substr(0, p) : nm;
                esc_groups[grp]++;
            }
        }
        tot_inj += n_ffs; tot_caught += caught; tot_benign += benign; tot_escape += escape;
        printf("  %-22s: %4d FFs -> CAUGHT=%4d | BENIGN=%4d | SILENT_ESCAPE=%4d (Detect=%.2f%%)\n",
               cyc_labels[ci], n_ffs, caught, benign, escape,
               (caught + escape > 0) ? (100.0 * caught / (caught + escape)) : 100.0);
    }
    printf("------------------------------------------------------------------------------\n");
    printf("  TOTAL (%d FF laser injections): CAUGHT=%d | BENIGN=%d | SILENT_ESCAPE=%d\n",
           tot_inj, tot_caught, tot_benign, tot_escape);
    if (!esc_groups.empty()) {
        printf("  Top escaping register groups (EXACT X-ray targets to harden next!):\n");
        std::vector<std::pair<int,std::string>> v;
        for (auto &kv : esc_groups) v.push_back({kv.second, kv.first});
        std::sort(v.rbegin(), v.rend());
        for (size_t i = 0; i < std::min<size_t>(10, v.size()); i++)
            printf("    %4d escapes -> %s\n", v[i].first, v[i].second.c_str());
    }
    return 0;
}
