// ============================================================================
// IronGPU-Fault-IronSign256-ED4: Exhaustive Post-Synthesis sky130B Laser X-Ray
// ============================================================================
// Injects REAL single-bit laser bit-flips into EVERY SINGLE ONE of ALL ~7,400+
// real `sky130_fd_sc_hd` flip-flops of `ironse04_ironsign256_hw` across live
// 12-round 5-share (d=4!) signing cycles on AMD Radeon AI PRO R9700 (gfx1201)!
//
// Classifies EVERY single injection into:
//   - CAUGHT : tamper_alarm == 1 (outputs & all 5 shares automatically zeroized!)
//   - BENIGN : tamper_alarm == 0 AND salt_out == golden AND salt_done == golden
//   - ESCAPE : tamper_alarm == 0 AND (salt_out != golden OR control diverged!)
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
#include <chrono>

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

#define HIP_CHECK(x) do { hipError_t _e = (x); if (_e != hipSuccess) { \
    fprintf(stderr, "HIP ERR %d (%s) at %s:%d\n", (int)_e, hipGetErrorString(_e), __FILE__, __LINE__); exit(1); } } while(0)

__global__ void fault_inject_is256_kernel(
    const Gate* __restrict__ gates, int n_gates,
    const FF*   __restrict__ ffs,   int n_ffs,
    int n_nets, int n_threads,
    const uint32_t* __restrict__ pi_nets,
    const uint32_t* __restrict__ po_nets, // [0]=tamper_alarm,[1]=salt_done,[2]=err_bad_sum,[3]=err_not_armed,[4]=busy,[5..260]=salt_out
    int n_cycles,
    int inject_cyc,
    uint64_t* __restrict__ scratch_cur,
    uint64_t* __restrict__ scratch_prev,
    uint8_t*  __restrict__ out_alarm,
    uint64_t* __restrict__ out_salt,     // [n_ffs * 4] (256-bit salt_out)
    uint8_t*  __restrict__ out_flags     // [n_ffs] bit0=ever_salt_done, bit1=final_busy
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= n_threads) return;
    uint64_t* cur  = scratch_cur  + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;

    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }

    // 5-share secret sk_seed + msg_h + pub_seed
    uint64_t rng = 0xCAFEBABE12345678ULL;
    uint64_t sk0[256], sk1[256], sk2[256], sk3[256], sk4[256], mh[256], ps[256];
    for (int i = 0; i < 256; i++) {
        uint64_t p  = ((splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL);
        uint64_t m1 = ((splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL);
        uint64_t m2 = ((splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL);
        uint64_t m3 = ((splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL);
        uint64_t m4 = ((splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL);
        sk1[i] = m1; sk2[i] = m2; sk3[i] = m3; sk4[i] = m4;
        sk0[i] = p ^ m1 ^ m2 ^ m3 ^ m4;
        mh[i]  = ((splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL);
        ps[i]  = ((splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL);
    }

    uint64_t ever_alarm = 0ULL;
    uint64_t ever_salt_done = 0ULL;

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
                if (cyc == inject_cyc) {
                    int lane = f - tid * 64;
                    if (lane >= 0 && lane < 64) qv ^= (1ULL << lane);
                }
                cur[ffs[f].q_net] = qv;
            }
        }

        // Drive PIs:
        // cyc 0: rst_n=0; cyc 2: cmd_salt=1, reram_burned_ok=1 -> runs full 12-round 5-share Phase-1 salt!
        cur[pi_nets[0]] = (cyc == 0) ? 0ULL : ~0ULL;   // rst_n
        cur[pi_nets[1]] = (cyc == 2) ? ~0ULL : 0ULL;   // cmd_salt
        cur[pi_nets[2]] = 0ULL;                        // cmd_sign
        cur[pi_nets[3]] = (cyc == 2) ? ~0ULL : 0ULL;   // reram_burned_ok
        // leaf_idx_in = 7 (16 bits: 4..19)
        for (int i = 0; i < 16; i++) cur[pi_nets[4 + i]] = ((7 >> i) & 1) ? ~0ULL : 0ULL;
        // ctr_in = 0 (32 bits: 20..51)
        for (int i = 0; i < 32; i++) cur[pi_nets[20 + i]] = 0ULL;
        // Fresh 76b Fano randomness every cycle (52..127)
        for (int r = 0; r < 76; r++) cur[pi_nets[52 + r]] = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
        // alpha_key = 4'b1011 (128..131)
        cur[pi_nets[128]] = ~0ULL; cur[pi_nets[129]] = ~0ULL; cur[pi_nets[130]] = 0ULL; cur[pi_nets[131]] = ~0ULL;
        if (cyc <= 2) {
            for (int i = 0; i < 256; i++) {
                cur[pi_nets[132  + i]] = mh[i];
                cur[pi_nets[388  + i]] = ps[i];
                cur[pi_nets[644  + i]] = sk0[i];
                cur[pi_nets[900  + i]] = sk1[i];
                cur[pi_nets[1156 + i]] = sk2[i];
                cur[pi_nets[1412 + i]] = sk3[i];
                cur[pi_nets[1668 + i]] = sk4[i];
            }
        }

        for (int g = 0; g < n_gates; g++) {
            cur[gates[g].out_net] = eval_gate(gates[g], cur);
        }
        ever_alarm     |= cur[po_nets[0]];
        ever_salt_done |= cur[po_nets[1]];
    }

    uint64_t final_busy = cur[po_nets[4]];
    for (int lane = 0; lane < 64; lane++) {
        int f_idx = tid * 64 + lane;
        if (f_idx >= n_ffs && inject_cyc >= 0) continue;
        out_alarm[f_idx] = (uint8_t)((ever_alarm >> lane) & 1ULL);
        out_flags[f_idx] = (uint8_t)(((ever_salt_done >> lane) & 1ULL) | (((final_busy >> lane) & 1ULL) << 1));
        for (int w = 0; w < 4; w++) {
            uint64_t word = 0ULL;
            for (int b = 0; b < 64; b++) {
                if ((cur[po_nets[5 + w * 64 + b]] >> lane) & 1ULL) word |= (1ULL << b);
            }
            out_salt[(size_t)f_idx * 4 + w] = word;
        }
    }
}

int main(int argc, char** argv) {
    if (argc < 4) {
        printf("Usage: %s <netlist.bin> <po_nets.bin> <ff_names.txt> [gpu_id=1]\n", argv[0]);
        return 1;
    }
    int gpu_id = (argc > 4) ? atoi(argv[4]) : 1;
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

    std::ifstream fpo(argv[2], std::ios::binary);
    std::vector<uint32_t> po_nets(261);
    fpo.read((char*)po_nets.data(), 261 * sizeof(uint32_t));

    std::ifstream ffn(argv[3]);
    std::vector<std::string> ff_names;
    std::string line;
    while (std::getline(ffn, line)) ff_names.push_back(line);

    int n_threads = (n_ffs + 63) / 64;
    int n_cycles  = 1590; // Complete 12-round 5-share Phase-1 salt derivation + settle!

    Gate* d_gates; FF* d_ffs; uint32_t *d_pi, *d_po;
    uint64_t *d_cur, *d_prev, *d_salt;
    uint8_t *d_alarm, *d_flags;
    HIP_CHECK(hipMalloc(&d_gates, n_gates * sizeof(Gate)));
    HIP_CHECK(hipMalloc(&d_ffs,   n_ffs * sizeof(FF)));
    HIP_CHECK(hipMalloc(&d_pi,    n_pis * sizeof(uint32_t)));
    HIP_CHECK(hipMalloc(&d_po,    261 * sizeof(uint32_t)));
    HIP_CHECK(hipMalloc(&d_cur,   (size_t)n_threads * n_nets * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_prev,  (size_t)n_threads * n_nets * sizeof(uint64_t)));
    HIP_CHECK(hipMalloc(&d_alarm, (size_t)n_threads * 64));
    HIP_CHECK(hipMalloc(&d_flags, (size_t)n_threads * 64));
    HIP_CHECK(hipMalloc(&d_salt,  (size_t)n_threads * 64 * 4 * sizeof(uint64_t)));

    HIP_CHECK(hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_ffs,   ffs.data(),   n_ffs * sizeof(FF),     hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_pi,    pi_nets.data(), n_pis * sizeof(uint32_t), hipMemcpyHostToDevice));
    HIP_CHECK(hipMemcpy(d_po,    po_nets.data(), 261 * sizeof(uint32_t),   hipMemcpyHostToDevice));

    printf("==============================================================================\n");
    printf("  IronGPU-Fault-IronSign256-ED4: EXHAUSTIVE REAL sky130B POST-SYNTH LASER X-RAY\n");
    printf("  GPU #%d: %s | %d gates | %d FFs | %d cycles (FULL 12R 5-Share!)\n",
           gpu_id, prop.name, n_gates, n_ffs, n_cycles);
    printf("==============================================================================\n");

    // 1. Golden fault-free run
    hipLaunchKernelGGL(fault_inject_is256_kernel, dim3(1), dim3(1), 0, 0,
                       d_gates, n_gates, d_ffs, n_ffs, n_nets, 1, d_pi, d_po, n_cycles, -1,
                       d_cur, d_prev, d_alarm, d_salt, d_flags);
    HIP_CHECK(hipDeviceSynchronize());
    uint8_t g_alarm = 0, g_flag = 0;
    uint64_t g_salt[4];
    HIP_CHECK(hipMemcpy(&g_alarm, d_alarm, 1, hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(&g_flag,  d_flags, 1, hipMemcpyDeviceToHost));
    HIP_CHECK(hipMemcpy(g_salt,   d_salt,  4 * sizeof(uint64_t), hipMemcpyDeviceToHost));
    printf("  [GOLDEN] tamper_alarm=%u | salt_done=%u | busy=%u | salt[63:0]=%016llx\n",
           g_alarm, g_flag & 1, (g_flag >> 1) & 1, (unsigned long long)g_salt[0]);
    fflush(stdout);
    if (g_alarm != 0 || (g_flag & 1) == 0) {
        printf("  [FATAL] Golden fault-free run failed!\n");
        return 1;
    }

    // 2. Exhaustive laser sweep across ALL n_ffs at 6 critical cycles!
    int target_cycs[6] = { 3, 25, 134, 600, 1100, 1575 };
    long long tot_inj = 0, tot_caught = 0, tot_benign = 0, tot_escape = 0;
    std::map<std::string, int> esc_by_prefix;
    std::vector<uint8_t> h_alarm(n_threads * 64), h_flags(n_threads * 64);
    std::vector<uint64_t> h_salt(n_threads * 64 * 4);

    auto t0 = std::chrono::high_resolution_clock::now();
    for (int ci = 0; ci < 6; ci++) {
        int ic = target_cycs[ci];
        // Spread all 118 threads across ALL 32 R9700 CUs (dim3(4) -> 30 WGs vs 4 WGs = ~7.5x faster!)
        hipLaunchKernelGGL(fault_inject_is256_kernel, dim3((n_threads + 3) / 4), dim3(4), 0, 0,
                           d_gates, n_gates, d_ffs, n_ffs, n_nets, n_threads, d_pi, d_po, n_cycles, ic,
                           d_cur, d_prev, d_alarm, d_salt, d_flags);
        HIP_CHECK(hipDeviceSynchronize());
        HIP_CHECK(hipMemcpy(h_alarm.data(), d_alarm, n_ffs, hipMemcpyDeviceToHost));
        HIP_CHECK(hipMemcpy(h_flags.data(), d_flags, n_ffs, hipMemcpyDeviceToHost));
        HIP_CHECK(hipMemcpy(h_salt.data(),  d_salt,  (size_t)n_ffs * 4 * sizeof(uint64_t), hipMemcpyDeviceToHost));

        int c_caught = 0, c_benign = 0, c_escape = 0;
        for (int f = 0; f < n_ffs; f++) {
            tot_inj++;
            if (h_alarm[f]) {
                c_caught++; tot_caught++;
            } else {
                bool same = (h_flags[f] == g_flag);
                for (int w = 0; w < 4 && same; w++) {
                    if (h_salt[(size_t)f * 4 + w] != g_salt[w]) same = false;
                }
                if (same) {
                    c_benign++; tot_benign++;
                } else {
                    c_escape++; tot_escape++;
                    std::string nm = (f < (int)ff_names.size()) ? ff_names[f] : "unknown";
                    size_t br = nm.find('[');
                    std::string pfx = (br != std::string::npos) ? nm.substr(0, br) : nm;
                    esc_by_prefix[pfx]++;
                }
            }
        }
        printf("  [cyc=%4d] injected=%d | CAUGHT=%d | BENIGN=%d | SILENT_ESCAPE=%d (%.4f%%)\n",
               ic, n_ffs, c_caught, c_benign, c_escape, 100.0 * (c_caught + c_benign) / n_ffs);
        fflush(stdout);
    }
    double sec = std::chrono::duration<double>(std::chrono::high_resolution_clock::now() - t0).count();

    printf("------------------------------------------------------------------------------\n");
    printf("  TOTAL: %lld laser injections in %.2fs | CAUGHT=%lld | BENIGN=%lld | ESCAPES=%lld (%.5f%%)\n",
           tot_inj, sec, tot_caught, tot_benign, tot_escape,
           100.0 * (tot_caught + tot_benign) / std::max(1LL, tot_inj));
    if (tot_escape > 0) {
        printf("  [X-RAY ESCAPE BREAKDOWN BY FF PREFIX]:\n");
        std::vector<std::pair<int, std::string>> sorted_esc;
        for (auto &kv : esc_by_prefix) sorted_esc.push_back({kv.second, kv.first});
        std::sort(sorted_esc.rbegin(), sorted_esc.rend());
        for (size_t i = 0; i < std::min<size_t>(sorted_esc.size(), 15); i++) {
            printf("    %6d escapes : %s\n", sorted_esc[i].first, sorted_esc[i].second.c_str());
        }
    }
    printf("==============================================================================\n");
    return (tot_escape == 0) ? 0 : 2;
}
