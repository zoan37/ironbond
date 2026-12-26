// ============================================================================
// IronGPU-LaserMap-ED4: Physical 1064 nm Backside NIR Laser-Spot Campaign on
// REAL Placed `sky130B` Silicon Coordinates (`run_v7_ed4/ironse04_top_v4.def`)!
// ============================================================================
// Aims a real Gaussian-circle laser beam of diameter d = 2, 5, 10, 25 um at
// EVERY SINGLE ONE of all 4,917 placed `IronPerm-640-ED4` (5-share d=4!)
// flip-flops on our actual 2.35 x 2.35 mm sky130B silicon die across 3 active
// phases (59,004 physical die-coordinate laser attacks!), simultaneously
// flipping ALL FFs whose real placed silicon coordinates lie within R^2!
// ============================================================================
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cmath>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>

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

__global__ void lasermap_ed4_kernel(
    const Gate* __restrict__ gates, int n_gates,
    const FF*   __restrict__ ffs,   int n_ffs,
    int n_nets,
    const uint32_t* __restrict__ pi_nets,
    const uint32_t* __restrict__ po_nets,
    const uint32_t* __restrict__ csr_off,
    const uint32_t* __restrict__ csr_ff,
    int n_spots,
    int inject_cyc,      // -1 for golden
    int n_cycles,
    uint64_t* __restrict__ scratch_cur,
    uint64_t* __restrict__ scratch_prev,
    const uint64_t* __restrict__ gold_st,
    uint8_t*  __restrict__ spot_status // 0=benign, 1=caught, 2=ESCAPE!
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (inject_cyc >= 0 && tid * 64 >= n_spots) return;
    if (inject_cyc < 0 && tid > 0) return;

    uint64_t* cur  = scratch_cur  + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;
    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }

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
        uint64_t p  = ((pat[w] >> b) & 1ULL) ? ~0ULL : 0ULL;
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
                uint64_t qv = (ffs[f].rst_net != 0xFFFFFFFFU)
                    ? ((prev[ffs[f].rst_net] & dval) | ((~prev[ffs[f].rst_net]) & rval))
                    : ((rst_prev & dval) | ((~rst_prev) & rval));
                cur[ffs[f].q_net] = qv;
            }
            if (cyc == inject_cyc) {
                for (int lane = 0; lane < 64; lane++) {
                    int s = tid * 64 + lane;
                    if (s >= n_spots) break;
                    uint64_t mask = (1ULL << lane);
                    uint32_t beg = csr_off[s], end = csr_off[s + 1];
                    for (uint32_t k = beg; k < end; k++) {
                        cur[ffs[csr_ff[k]].q_net] ^= mask;
                    }
                }
            }
        }

        cur[pi_nets[0]] = (cyc == 0) ? 0ULL : ~0ULL;
        cur[pi_nets[1]] = (cyc == 2) ? ~0ULL : 0ULL;
        cur[pi_nets[2]] = (cyc == 1) ? ~0ULL : 0ULL;
        cur[pi_nets[3]] = ~0ULL; cur[pi_nets[4]] = 0ULL; cur[pi_nets[5]] = 0ULL; cur[pi_nets[6]] = 0ULL;
        for (int r = 0; r < 76; r++)
            cur[pi_nets[7 + r]] = (splitmix64(rng) & 1ULL) ? ~0ULL : 0ULL;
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

        for (int g = 0; g < n_gates; g++) cur[gates[g].out_net] = eval_gate(gates[g], cur);
        ever_alarm |= cur[po_nets[0]];
    }

    if (inject_cyc < 0) {
        for (int w = 0; w < 10; w++) {
            uint64_t word = 0ULL;
            for (int b = 0; b < 64; b++) {
                int bit_i = w * 64 + b;
                uint64_t v = cur[po_nets[1 + bit_i]] ^ cur[po_nets[641 + bit_i]] ^
                             cur[po_nets[1281 + bit_i]] ^ cur[po_nets[1921 + bit_i]] ^
                             cur[po_nets[2561 + bit_i]];
                if (v & 1ULL) word |= (1ULL << b);
            }
            scratch_prev[w] = word;
        }
        scratch_prev[10] = ever_alarm & 1ULL;
        return;
    }

    uint64_t any_diff = 0ULL;
    for (int w = 0; w < 10; w++) {
        uint64_t gw = gold_st[w];
        for (int b = 0; b < 64; b++) {
            int bit_i = w * 64 + b;
            uint64_t v = cur[po_nets[1 + bit_i]] ^ cur[po_nets[641 + bit_i]] ^
                         cur[po_nets[1281 + bit_i]] ^ cur[po_nets[1921 + bit_i]] ^
                         cur[po_nets[2561 + bit_i]];
            uint64_t exp = ((gw >> b) & 1ULL) ? ~0ULL : 0ULL;
            any_diff |= (v ^ exp);
        }
    }
    for (int lane = 0; lane < 64; lane++) {
        int s = tid * 64 + lane;
        if (s >= n_spots) break;
        bool al = (ever_alarm >> lane) & 1ULL;
        bool df = (any_diff >> lane) & 1ULL;
        spot_status[s] = al ? 1 : (df ? 2 : 0);
    }
}

int main(int argc, char** argv) {
    if (argc < 5) {
        printf("Usage: %s <netlist.bin> <po_nets.bin> <ffxy.bin> <ff_names.txt> [gpu_id=1]\n", argv[0]);
        return 1;
    }
    int gpu_id = (argc > 5) ? atoi(argv[5]) : 1;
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

    std::ifstream fxy(argv[3], std::ios::binary);
    uint32_t n_xy = 0; fxy.read((char*)&n_xy, 4);
    std::vector<float> fx(n_xy), fy(n_xy);
    fxy.read((char*)fx.data(), n_xy * 4);
    fxy.read((char*)fy.data(), n_xy * 4);

    std::vector<std::string> ff_names;
    { std::ifstream fn(argv[4]); std::string s; while (std::getline(fn, s)) if (!s.empty()) ff_names.push_back(s); }

    std::vector<int> placed_ids;
    for (int i = 0; i < (int)n_xy; i++) if (fx[i] >= 0.0f) placed_ids.push_back(i);
    int n_spots = (int)placed_ids.size();
    int n_threads = (n_spots + 63) / 64;

    Gate* d_gates; FF* d_ffs; uint32_t *d_pi, *d_po;
    uint64_t *d_cur, *d_prev, *d_gold;
    uint8_t *d_status;
    hipMalloc(&d_gates, n_gates * sizeof(Gate));
    hipMalloc(&d_ffs,   n_ffs * sizeof(FF));
    hipMalloc(&d_pi,    n_pis * sizeof(uint32_t));
    hipMalloc(&d_po,    3201 * sizeof(uint32_t));
    hipMalloc(&d_cur,   (size_t)n_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_prev,  (size_t)n_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_gold,  10 * sizeof(uint64_t));
    hipMalloc(&d_status, n_spots);
    hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice);
    hipMemcpy(d_ffs,   ffs.data(),   n_ffs * sizeof(FF),     hipMemcpyHostToDevice);
    hipMemcpy(d_pi,    pi_nets.data(), n_pis * sizeof(uint32_t), hipMemcpyHostToDevice);
    hipMemcpy(d_po,    po_nets.data(), 3201 * sizeof(uint32_t), hipMemcpyHostToDevice);

    hipLaunchKernelGGL(lasermap_ed4_kernel, dim3(1), dim3(1), 0, 0,
        d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, nullptr, nullptr, n_spots, -1, 140, d_cur, d_prev, d_gold, d_status);
    hipMemcpy(d_gold, d_prev, 10 * sizeof(uint64_t), hipMemcpyDeviceToDevice);
    uint64_t gold_al = 99; hipMemcpy(&gold_al, d_prev + 10, 8, hipMemcpyDeviceToHost);

    printf("==========================================================================================\n");
    printf("  IronGPU-LaserMap-ED4 (5-Share d=4 FINAL BOSS): Physical 1064 nm NIR Laser-Spot Scan\n");
    printf("  GPU %d: %s | Placed FFs=%d / %d | GOLDEN alarm=%llu\n",
           gpu_id, prop.name, n_spots, n_ffs, (unsigned long long)gold_al);
    printf("==========================================================================================\n");
    if (gold_al != 0) { fprintf(stderr, "FATAL: GOLDEN ALARM != 0!\n"); return 1; }

    float diams[] = {2.0f, 5.0f, 10.0f, 25.0f};
    int cycs[] = {28, 132, 133};
    uint64_t grand_c = 0, grand_b = 0, grand_e = 0;

    for (float d_um : diams) {
        float r2 = (d_um * 0.5f) * (d_um * 0.5f);
        std::vector<uint32_t> csr_off(n_spots + 1, 0), csr_ff;
        uint64_t total_flips = 0; int max_flips = 0;
        for (int s = 0; s < n_spots; s++) {
            int center = placed_ids[s];
            float cx = fx[center], cy = fy[center];
            csr_off[s] = (uint32_t)csr_ff.size();
            for (int f : placed_ids) {
                float dx = fx[f] - cx, dy = fy[f] - cy;
                if (dx * dx + dy * dy <= r2) csr_ff.push_back((uint32_t)f);
            }
            int cnt = (int)csr_ff.size() - (int)csr_off[s];
            total_flips += cnt;
            if (cnt > max_flips) max_flips = cnt;
        }
        csr_off[n_spots] = (uint32_t)csr_ff.size();

        uint32_t *d_off, *d_ff;
        hipMalloc(&d_off, csr_off.size() * 4);
        hipMalloc(&d_ff,  csr_ff.size() * 4);
        hipMemcpy(d_off, csr_off.data(), csr_off.size() * 4, hipMemcpyHostToDevice);
        hipMemcpy(d_ff,  csr_ff.data(),  csr_ff.size() * 4,  hipMemcpyHostToDevice);

        uint64_t dc = 0, db = 0, de = 0;
        std::vector<uint8_t> h_st(n_spots);
        std::vector<int> esc_spots;

        hipEvent_t e0, e1; hipEventCreate(&e0); hipEventCreate(&e1);
        hipEventRecord(e0);
        for (int cyc : cycs) {
            int blk = (n_threads + 63) / 64;
            hipLaunchKernelGGL(lasermap_ed4_kernel, dim3(blk), dim3(64), 0, 0,
                d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_off, d_ff, n_spots, cyc, 140, d_cur, d_prev, d_gold, d_status);
            hipMemcpy(h_st.data(), d_status, n_spots, hipMemcpyDeviceToHost);
            for (int s = 0; s < n_spots; s++) {
                if (h_st[s] == 1) dc++;
                else if (h_st[s] == 0) db++;
                else { de++; if (esc_spots.size() < 5) esc_spots.push_back(s); }
            }
        }
        hipEventRecord(e1); hipEventSynchronize(e1);
        float ms = 0; hipEventElapsedTime(&ms, e0, e1);
        hipFree(d_off); hipFree(d_ff);

        grand_c += dc; grand_b += db; grand_e += de;
        double avg_f = (double)total_flips / n_spots;
        double rate = (dc + de > 0) ? (100.0 * dc / (dc + de)) : 100.0;
        printf("  Beam d=%4.1f um (avg=%4.1f, max=%3d FFs/spot | %5d shots, %5.2fs): CAUGHT=%5llu | BENIGN=%4llu | ESCAPE=%2llu (Detect=%7.4f%%)\n",
               d_um, avg_f, max_flips, n_spots * 3, ms / 1000.0,
               (unsigned long long)dc, (unsigned long long)db, (unsigned long long)de, rate);
        for (int s : esc_spots) {
            int c = placed_ids[s];
            printf("     [!] Escape spot @ (%.1f, %.1f) um center=%s (hits %u FFs:",
                   fx[c], fy[c], ff_names[c].c_str(), csr_off[s+1] - csr_off[s]);
            for (uint32_t k = csr_off[s]; k < csr_off[s+1] && k < csr_off[s] + 4; k++)
                printf(" %s", ff_names[csr_ff[k]].c_str());
            printf(")\n");
        }
    }
    printf("------------------------------------------------------------------------------------------\n");
    printf("  TOTAL PHYSICAL DIE LASER SHOTS (%llu): CAUGHT=%llu | BENIGN=%llu | ESCAPE=%llu (Detect=%.5f%%)\n",
           (unsigned long long)(grand_c + grand_b + grand_e), (unsigned long long)grand_c,
           (unsigned long long)grand_b, (unsigned long long)grand_e, 100.0 * grand_c / (grand_c + grand_e));
    return 0;
}
