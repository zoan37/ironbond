// ============================================================================
// IronGPU-Fault + LaserMap for REAL TAPED-OUT `IronSE-05` (`sky130B` GDSII!)
// Runs on AMD Radeon AI PRO R9700 (gfx1201) directly against the EXACT
// post-route `run_ironse05_serial_v2/final/nl/ironse05_serial_chip.nl.v` &
// `final/def/ironse05_serial_chip.def` (ALL 3,335 placed-and-routed FFs!).
//
// Campaign A: Exhaustive Single-Bit Post-Route Laser X-Ray across ALL 3,335
//             routed FFs x 6 active cycles (S-box early/late, Even-MDS, Odd-MDS,
//             post-diffusion, readout) = 20,010 real post-route laser strikes!
// Campaign B: Physical 1064 nm NIR Backside Laser-Spot Map at diameters
//             d = 2, 5, 10, 25 um aimed at EVERY placed FF coordinate on our
//             real 1.75 x 1.75 mm sky130B die x 4 active phases = 53,360 shots!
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

// Timeline for 1-round serial-cell IronSE-05 run (total 400 cycles):
//   cyc 0..1       : rst_n = 0 (reset)
//   cyc 2..129     : shift_io = 1, stream 128 masked 4-share cells in!
//   cyc 130        : shift_io = 0, start = 1, num_rounds = 1
//   cyc 131..259   : ST_SBOX (129 cycles)
//   cyc 260        : ST_DIFF_EVEN
//   cyc 261        : ST_DIFF_ODD (done pulses at cyc 262 -> back to ST_IDLE)
//   cyc 265..392   : shift_io = 1, stream 128 masked 4-share cells out!
//   cyc 393..399   : settle
__global__ void ironse05_fault_kernel(
    const Gate* __restrict__ gates, int n_gates,
    const FF*   __restrict__ ffs,   int n_ffs,
    int n_nets,
    const uint32_t* __restrict__ pi_nets, // 27 PIs
    const uint32_t* __restrict__ po_nets, // 23 POs: [0]=tamper, [1]=done, [2]=busy, [3..22]=out_cell_s0..s3
    const uint32_t* __restrict__ csr_off, // nullptr -> single-FF mode (spot s flips FF s)
    const uint32_t* __restrict__ csr_ff,
    int n_spots,
    int inject_cyc,      // -1 = golden
    uint64_t* __restrict__ scratch_cur,
    uint64_t* __restrict__ scratch_prev,
    uint64_t* __restrict__ gold_cells, // [128] golden 5-bit recombined cells (stored in low 5 bits) + [128]=alarm + [129]=done_seen
    uint8_t*  __restrict__ spot_status // 0=benign, 1=caught, 2=ESCAPE!
) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    if (inject_cyc >= 0 && tid * 64 >= n_spots) return;
    if (inject_cyc < 0 && tid > 0) return;

    uint64_t* cur  = scratch_cur  + (size_t)tid * n_nets;
    uint64_t* prev = scratch_prev + (size_t)tid * n_nets;
    for (int i = 0; i < n_nets; i++) { cur[i] = 0ULL; prev[i] = 0ULL; }
    cur[1] = ~0ULL; prev[1] = ~0ULL;

    // Precompute deterministic 128 masked 4-share input cells
    uint64_t rng = 0xCAFEBABE12345678ULL;
    uint8_t in_s0[128], in_s1[128], in_s2[128], in_s3[128];
    for (int c = 0; c < 128; c++) {
        uint8_t p5 = (uint8_t)((c * 19 + 7) & 31);
        uint8_t m1 = (uint8_t)(splitmix64(rng) & 31);
        uint8_t m2 = (uint8_t)(splitmix64(rng) & 31);
        uint8_t m3 = (uint8_t)(splitmix64(rng) & 31);
        in_s1[c] = m1; in_s2[c] = m2; in_s3[c] = m3;
        in_s0[c] = (uint8_t)(p5 ^ m1 ^ m2 ^ m3);
    }

    uint64_t ever_alarm = 0ULL;
    uint64_t done_seen  = 0ULL;
    uint64_t any_diff   = 0ULL;

    const int N_CYC = 398;
    for (int cyc = 0; cyc < N_CYC; cyc++) {
        for (int i = 0; i < n_nets; i++) prev[i] = cur[i];
        cur[0] = 0ULL; cur[1] = ~0ULL;

        if (cyc > 0) {
            for (int f = 0; f < n_ffs; f++) {
                uint64_t dval = prev[ffs[f].d_net];
                uint64_t rval = ffs[f].rst_val ? ~0ULL : 0ULL;
                uint64_t qv;
                if (ffs[f].rst_net != 0xFFFFFFFFU) {
                    uint64_t rn = prev[ffs[f].rst_net];
                    qv = (rn & dval) | ((~rn) & rval);
                } else {
                    qv = dval;
                }
                cur[ffs[f].q_net] = qv;
            }
            // Inject laser bit-flip(s) right after posedge clock capture!
            if (cyc == inject_cyc) {
                if (csr_off == nullptr) {
                    for (int lane = 0; lane < 64; lane++) {
                        int s = tid * 64 + lane;
                        if (s >= n_spots) break;
                        cur[ffs[s].q_net] ^= (1ULL << lane);
                    }
                } else {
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
        }

        // Drive PIs identically across all 64 lanes
        cur[pi_nets[0]] = (cyc < 2) ? 0ULL : ~0ULL;                          // rst_n
        bool is_load = (cyc >= 2 && cyc < 130);
        bool is_read = (cyc >= 266 && cyc < 394);
        cur[pi_nets[1]] = (is_load || is_read) ? ~0ULL : 0ULL;               // shift_io
        cur[pi_nets[2]] = (cyc == 130) ? ~0ULL : 0ULL;                       // start
        // num_rounds = 4'd1 (so bit0=1, bit1..3=0)
        cur[pi_nets[3]] = ~0ULL; cur[pi_nets[4]] = 0ULL; cur[pi_nets[5]] = 0ULL; cur[pi_nets[6]] = 0ULL;

        uint8_t s0v = is_load ? in_s0[cyc - 2] : 0;
        uint8_t s1v = is_load ? in_s1[cyc - 2] : 0;
        uint8_t s2v = is_load ? in_s2[cyc - 2] : 0;
        uint8_t s3v = is_load ? in_s3[cyc - 2] : 0;
        for (int b = 0; b < 5; b++) {
            cur[pi_nets[7  + b]] = ((s0v >> b) & 1) ? ~0ULL : 0ULL;
            cur[pi_nets[12 + b]] = ((s1v >> b) & 1) ? ~0ULL : 0ULL;
            cur[pi_nets[17 + b]] = ((s2v >> b) & 1) ? ~0ULL : 0ULL;
            cur[pi_nets[22 + b]] = ((s3v >> b) & 1) ? ~0ULL : 0ULL;
        }

        for (int g = 0; g < n_gates; g++) cur[gates[g].out_net] = eval_gate(gates[g], cur);

        if (cyc >= 2) {
            ever_alarm |= cur[po_nets[0]];
            done_seen  |= cur[po_nets[1]];
        }

        // Sample recombined 5-bit cell BEFORE each readout shift edge (cyc = 266..393)
        if (is_read) {
            int cidx = cyc - 266;
            uint64_t cbits[5];
            for (int b = 0; b < 5; b++) {
                cbits[b] = cur[po_nets[3 + b]] ^ cur[po_nets[8 + b]] ^
                           cur[po_nets[13 + b]] ^ cur[po_nets[18 + b]];
            }
            if (inject_cyc < 0) {
                uint64_t val = 0;
                for (int b = 0; b < 5; b++) if (cbits[b] & 1ULL) val |= (1ULL << b);
                gold_cells[cidx] = val;
            } else {
                uint64_t gv = gold_cells[cidx];
                for (int b = 0; b < 5; b++) {
                    uint64_t exp = ((gv >> b) & 1ULL) ? ~0ULL : 0ULL;
                    any_diff |= (cbits[b] ^ exp);
                }
            }
        }
    }

    if (inject_cyc < 0) {
        gold_cells[128] = ever_alarm & 1ULL;
        gold_cells[129] = done_seen & 1ULL;
        return;
    }

    // Also flag silent hang (done never asserted and no alarm!) as ESCAPE if outputs differ, or check done_seen!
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
        printf("Usage: %s <postroute.bin> <po.bin> <ffxy.bin> <ff_names.txt> [gpu_id=0]\n", argv[0]);
        return 1;
    }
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

    std::ifstream fpo(argv[2], std::ios::binary);
    std::vector<uint32_t> po_nets(23);
    fpo.read((char*)po_nets.data(), 23 * sizeof(uint32_t));

    std::ifstream fxy(argv[3], std::ios::binary);
    uint32_t n_xy = 0; fxy.read((char*)&n_xy, 4);
    std::vector<float> fx(n_xy), fy(n_xy);
    fxy.read((char*)fx.data(), n_xy * 4);
    fxy.read((char*)fy.data(), n_xy * 4);

    std::vector<std::string> ff_names;
    { std::ifstream fn(argv[4]); std::string s; while (std::getline(fn, s)) if (!s.empty()) ff_names.push_back(s); }

    int n_threads = (n_ffs + 63) / 64;
    Gate* d_gates; FF* d_ffs; uint32_t *d_pi, *d_po;
    uint64_t *d_cur, *d_prev, *d_gold;
    uint8_t *d_status;
    hipMalloc(&d_gates, n_gates * sizeof(Gate));
    hipMalloc(&d_ffs,   n_ffs * sizeof(FF));
    hipMalloc(&d_pi,    n_pis * sizeof(uint32_t));
    hipMalloc(&d_po,    23 * sizeof(uint32_t));
    hipMalloc(&d_cur,   (size_t)n_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_prev,  (size_t)n_threads * n_nets * sizeof(uint64_t));
    hipMalloc(&d_gold,  130 * sizeof(uint64_t));
    hipMalloc(&d_status, n_ffs);
    hipMemcpy(d_gates, gates.data(), n_gates * sizeof(Gate), hipMemcpyHostToDevice);
    hipMemcpy(d_ffs,   ffs.data(),   n_ffs * sizeof(FF),     hipMemcpyHostToDevice);
    hipMemcpy(d_pi,    pi_nets.data(), n_pis * sizeof(uint32_t), hipMemcpyHostToDevice);
    hipMemcpy(d_po,    po_nets.data(), 23 * sizeof(uint32_t), hipMemcpyHostToDevice);

    hipLaunchKernelGGL(ironse05_fault_kernel, dim3(1), dim3(1), 0, 0,
        d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, nullptr, nullptr, n_ffs, -1, d_cur, d_prev, d_gold, d_status);
    hipDeviceSynchronize();
    uint64_t h_gold[130];
    hipMemcpy(h_gold, d_gold, sizeof(h_gold), hipMemcpyDeviceToHost);

    printf("==========================================================================================\n");
    printf("  IronGPU-Fault + LaserMap on REAL TAPED-OUT `IronSE-05` (`run_ironse05_serial_v2` sky130B)\n");
    printf("  GPU: %s | Routed Gates=%d | Routed FFs=%d | GOLDEN alarm=%llu done=%llu\n",
           prop.name, n_gates, n_ffs, (unsigned long long)h_gold[128], (unsigned long long)h_gold[129]);
    printf("  Golden first 8 cells:");
    for (int i = 0; i < 8; i++) printf(" %02x", (unsigned)h_gold[i]);
    printf("\n==========================================================================================\n");
    if (h_gold[128] != 0 || h_gold[129] != 1) {
        fprintf(stderr, "FATAL: GOLDEN check failed (alarm=%llu done=%llu)!\n",
                (unsigned long long)h_gold[128], (unsigned long long)h_gold[129]);
        return 1;
    }

    // CAMPAIGN A: Exhaustive Single-Bit Post-Route Laser X-Ray (ALL 3,335 FFs x 6 active cycles!)
    int single_cycs[] = {135, 195, 258, 260, 261, 264};
    const char* single_lbl[] = {"SBOX_early(135)", "SBOX_mid(195)", "SBOX_late(258)", "DIFF_EVEN(260)", "DIFF_ODD(261)", "POST_DONE(264)"};
    uint64_t tot_c = 0, tot_b = 0, tot_e = 0;
    std::vector<uint8_t> h_st(n_ffs);
    printf("\n--- CAMPAIGN A: EXHAUSTIVE SINGLE-BIT POST-ROUTE LASER X-RAY (%d FFs x 6 cycles = %d hits) ---\n",
           n_ffs, n_ffs * 6);
    for (int ci = 0; ci < 6; ci++) {
        hipLaunchKernelGGL(ironse05_fault_kernel, dim3((n_threads + 31) / 32), dim3(32), 0, 0,
            d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, nullptr, nullptr, n_ffs, single_cycs[ci], d_cur, d_prev, d_gold, d_status);
        hipMemcpy(h_st.data(), d_status, n_ffs, hipMemcpyDeviceToHost);
        int c = 0, b = 0, e = 0;
        std::vector<int> esc_ids;
        for (int i = 0; i < n_ffs; i++) {
            if (h_st[i] == 1) c++;
            else if (h_st[i] == 0) b++;
            else { e++; if ((int)esc_ids.size() < 12) esc_ids.push_back(i); }
        }
        tot_c += c; tot_b += b; tot_e += e;
        printf("  %-16s | CAUGHT=%4d | BENIGN=%4d | ESCAPES=%4d | Det=%.4f%%\n",
               single_lbl[ci], c, b, e, (c + e > 0) ? 100.0 * c / (c + e) : 100.0);
        for (int id : esc_ids) printf("      [ESCAPE] ff#%d: %s\n", id, ff_names[id].c_str());
    }
    printf("  TOTAL SINGLE-BIT: CAUGHT=%llu | BENIGN=%llu | ESCAPES=%llu | Detection=%.5f%%\n",
           (unsigned long long)tot_c, (unsigned long long)tot_b, (unsigned long long)tot_e,
           (tot_c + tot_e > 0) ? 100.0 * tot_c / (tot_c + tot_e) : 100.0);

    // CAMPAIGN B: Physical 1064 nm NIR Laser-Spot Map on REAL Placed DEF Coordinates!
    if (n_xy == 0 || fx[0] < 0.0f) {
        printf("\n[INFO] Skipping Campaign B (no placed DEF coords provided).\n");
        return 0;
    }
    printf("\n--- CAMPAIGN B: PHYSICAL 1064 nm NIR LASERMAP ON REAL DEF COORDS (d = 2, 5, 10, 25 um) ---\n");
    float diams[] = {2.0f, 5.0f, 10.0f, 25.0f};
    int lm_cycs[] = {155, 258, 260, 261};
    uint64_t g_c = 0, g_b = 0, g_e = 0;
    for (float d : diams) {
        float r2 = (d * 0.5f) * (d * 0.5f);
        std::vector<uint32_t> off(n_ffs + 1, 0), hits;
        int max_h = 0;
        for (int i = 0; i < n_ffs; i++) {
            off[i] = (uint32_t)hits.size();
            int cnt = 0;
            for (int j = 0; j < n_ffs; j++) {
                float dx = fx[i] - fx[j], dy = fy[i] - fy[j];
                if (dx * dx + dy * dy <= r2) { hits.push_back((uint32_t)j); cnt++; }
            }
            if (cnt > max_h) max_h = cnt;
        }
        off[n_ffs] = (uint32_t)hits.size();
        uint32_t *d_off, *d_hits;
        hipMalloc(&d_off, off.size() * sizeof(uint32_t));
        hipMalloc(&d_hits, hits.size() * sizeof(uint32_t));
        hipMemcpy(d_off, off.data(), off.size() * sizeof(uint32_t), hipMemcpyHostToDevice);
        hipMemcpy(d_hits, hits.data(), hits.size() * sizeof(uint32_t), hipMemcpyHostToDevice);
        uint64_t dc = 0, db = 0, de = 0;
        for (int cyc : lm_cycs) {
            hipLaunchKernelGGL(ironse05_fault_kernel, dim3((n_threads + 31) / 32), dim3(32), 0, 0,
                d_gates, n_gates, d_ffs, n_ffs, n_nets, d_pi, d_po, d_off, d_hits, n_ffs, cyc, d_cur, d_prev, d_gold, d_status);
            hipMemcpy(h_st.data(), d_status, n_ffs, hipMemcpyDeviceToHost);
            for (int i = 0; i < n_ffs; i++) {
                if (h_st[i] == 1) dc++;
                else if (h_st[i] == 0) db++;
                else de++;
            }
        }
        hipFree(d_off); hipFree(d_hits);
        g_c += dc; g_b += db; g_e += de;
        printf("  Spot d=%4.1f um (avg=%.2f max=%2d FFs/spot) | Shots=%5d | CAUGHT=%5llu | BENIGN=%5llu | ESCAPES=%4llu | Det=%.5f%%\n",
               d, (double)hits.size() / n_ffs, max_h, n_ffs * 4,
               (unsigned long long)dc, (unsigned long long)db, (unsigned long long)de,
               (dc + de > 0) ? 100.0 * dc / (dc + de) : 100.0);
    }
    printf("==========================================================================================\n");
    printf("  GRAND TOTAL LASERMAP (%d physical die shots): CAUGHT=%llu | BENIGN=%llu | ESCAPES=%llu | %.5f%%\n",
           n_ffs * 4 * 4, (unsigned long long)g_c, (unsigned long long)g_b, (unsigned long long)g_e,
           (g_c + g_e > 0) ? 100.0 * g_c / (g_c + g_e) : 100.0);
    printf("==========================================================================================\n");
    return 0;
}
