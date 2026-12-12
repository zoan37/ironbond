# `IronGPU-Sim` & `IronGPU-SCA` — AMD ROCm/HIP Bit-Sliced Gate-Level ASIC Fault & Side-Channel Engine

Native **AMD ROCm/HIP** GPU-accelerated EDA security verification engine built to exhaustively laser-fault-test and side-channel-profile **IronSE-02's real placed-and-routed GlobalFoundries `GF180MCU` (`gf180mcuD`) standard-cell netlist** (`~50k–60k` active gates, `~8,378` physical flip-flops) before silicon tapeout.

---

## Why GPU-Accelerated Gate-Level Security Verification?

Formal RTL verification (`SymbiYosys + Z3`) proves security invariants on Verilog RTL, **not** on the post-synthesis / post-route transistor netlist. During Rev 2.3 signoff, **`IronGPU-Sim` discovered a real post-synthesis single-gate laser bypass (`_074169_`, `buf_1`) in `575 milliseconds`** that neither Z3 nor two independent adversarial audits caught:

1. In Rev 2.3, `unlk_m` and its dual-rail complement `unlk_s` were both cleared by `if (lockstep_mismatch)`, making `D(unlk_s) === ~D(unlk_m)` a **combinational tautology across all $2^{8378}$ flip-flop states**.
2. Yosys/ABC's SAT-sweeper (`fraig`) proved that identity and collapsed both next-state cones into **one shared `buf_1` + `inv_1`**, allowing a single transient laser SET pulse to flip `unlk_m = 1` and `unlk_s = 0` simultaneously without tripping lockstep!
3. **Rev 2.4** broke that combinational tautology by computing `unlk_s` strictly from shadow-rail flip-flops (`state_s`, `unlk_s`, `prov_s`, `cur_op_s`, `slot_idx_s`, `target_slots_s`, `prov_restore_s`) gated only on shadow-side tamper signals — driving single-gate bypasses from **`16` → `12` → `0 / 194,844`**!

---

## Architecture & Measured Performance (1× AMD Radeon AI PRO R9700, 32 GiB VRAM)

- **Bit-Sliced 64-Chip Lockstep Lanes:** Each GPU thread holds 64 parallel full ASIC dies in a single `uint64_t` register.
- **Coalesced SoA Wire Layout (`wires[wire_id * W + w_idx]`):** Every thread in a wavefront executes the exact same gate (uniform scalar load from RDNA 4 L1/scalar cache) with 100% coalesced vector memory bursts across `W` 64-chip words (`W = 132` → `8,448` simultaneous dies; `W = 256` → `16,384` simultaneous dies).
- **Levelized Pure DAG:** [`compile_netlist.py`](compile_netlist.py) parses the real GF180MCU netlist (`chip_top.nl.v`), cuts the 42 async ring-oscillator feedback heads (`u_ro_head`), maps all 34 foundry Liberty cell families bit-exact, and topologically levelizes the entire chip into **30–31 logic levels** (`~1.7 MB` binary graph).

| Engine | Full-Chip Cycles / sec | Gate Evaluations / sec | Relative Speedup |
| :--- | ---: | ---: | ---: |
| Icarus Verilog (CPU, 1 core) | ~300 – 500 | ~0.02B – 0.03B / s | 1× |
| Verilator (CPU, 1 core) | ~3,000 – 8,000 | ~0.2B – 0.45B / s | ~15× |
| **`IronGPU-Sim` / `IronGPU-SCA` (1× AMD R9700)** | **18,110,000 – 27,700,000** | **0.88 – 1.35 TRILLION / s** | **~2,200×–5,000× vs Verilator / >35,000× vs Icarus** |

---

## Verified Rev 2.4 Full-Die Security Results

| Campaign | Scope | Runtime (1× R9700) | Caught → `S_TAMPER` | PIN Bypasses |
| :--- | :--- | ---: | ---: | ---: |
| **Exhaustive FF Space × Time** (`irongpu_sim.hip`) | ALL `8,378` FFs × `302` consecutive cycles of `S_REL_CHK → S_RESP_PREP` = **`2,530,156` attacks** | `5.66 s` | `19,328` | **`0 / 2,530,156`** |
| **Exhaustive Comb-Gate SET** (`irongpu_sim.hip`) | ALL `48,711` GF180MCU comb gates × `4` decision edges = **`194,844` attacks** | `0.44 s` | `748` | **`0 / 194,844`** |
| **Simultaneous 2-Laser Dual-FF** (`irongpu_sidechannel.hip`) | ALL $C(60,2)=1,770$ lockstep security FF pairs + `14,613` vault pairs = **`16,383` attacks** | `0.024 s` | `1,410` | **`0 / 16,383`** |
| **Gate-Level Power TVLA** (`irongpu_sidechannel.hip`) | `512` full dies (`256` Fixed vs `256` Random PINs, real per-die TRNG masking + jitter) × `600` cycles | `5.34 s` | `585/600` (`97.5%`) `\|t\| ≤ 4.5` | Peak `\|t\|=6.58` at 512 traces (`<0.9` at 10-attempt LIFO limit!) |

---

## Extended AMD R9700 GPU-EDA Suite (`IronGPU-MC`, `IronGPU-DRC`, `IronGPU-Place`, `IronGPU-STA`)

Built on top of the same ROCm/HIP + PyTorch ROCm stack on `1× AMD Radeon AI PRO R9700`:

| Tool | Workload on Real `IronSE-02` Rev 2.4 `GF180MCU` Silicon | Runtime (1× R9700) | Speedup vs CPU | Key Result |
| :--- | :--- | :---: | :---: | :--- |
| **[`irongpu_mc.hip`](irongpu_mc.hip)** | **`1,000,000`-die** Monte Carlo real-SDF 32-RO PUF physics + Fmax manufacturing yield curve (`832M` samples!) | **`15.26 ms`** | **~2,000×+** | **`100.0000%`** 3.3V yield (`>=20 MHz`), **`99.9996%`** extreme `3.0V/+125°C` yield (`>=13.33 MHz`); all 32 ROs at `132.7–142.3 MHz` |
| **[`irongpu_drc.hip`](irongpu_drc.hip)** | 2D spatial-grid GPU `Metal2–Metal5` min-width, min-spacing (`20.7M` pairs) & sliding density on `1,051,592` merged GDSII rects | **`12.95 ms`** | **~20,000×+** | Checked all 4 top routing metal layers (`34%–58%` density) in `12.95 ms` vs ~10–37 min CPU DRC |
| **[`irongpu_place.py`](irongpu_place.py)** | Native ROCm/PyTorch **2D-FFT Electrostatic *Security-Aware* Global Placer** (`65,735` cells, `64,443` nets, `250` FFT iters) | **`1.289 s`** | **`194×`** vs OpenROAD CPU | **`2.4%`** density overflow, **`15.20 m`** HPWL, and pushed **ALL 30/30 dual-rail lockstep FF pairs `648.7–719.2 µm` apart** (`83×` wider than OpenROAD's `7.8 µm` min!) |
| **[`irongpu_sta.hip`](irongpu_sta.hip)** + **[`extract_sta_graph.py`](extract_sta_graph.py)** | Full **6-corner real-SDF GPU STA** (`54,603` gates, `8,374` FFs, `31` levels) + **102,400-die Spatial+Random SSTA** (`5.59B` gate evals) + **Adversarial Clock-Glitch Race Proof** | **`0.303 ms`** (6-corner STA) · **`501 ms`** (102K-die SSTA, **`11.15B`** evals/s) | **~590,000×** (graph propagation) | **`0/0`** Setup/Hold across all 6 corners; **`102,400/102,400` (`100.0000%`)** 3.3V yield (`>=20 MHz`, worst-of-102k `24.06 MHz`); proved **`SHA256_HMAC` breaks before `unlk_m/s` on `102,400/102,400` (`100.0000%`) dies** (`+6.58 ns` mean / `+3.57 ns` worst-die @ 3.3V) AND natural **`5.05 ns` (`9.78 ns` @ 3.0V) `unlk_m ↔ unlk_s` delay skew** trips `lockstep_mismatch` before both rails can ever glitch together! |
| **[`irongpu_fuzz.hip`](irongpu_fuzz.hip)** | **`16,384`-die parallel post-route silicon adversarial fuzzer** × `16,384` chaos cycles (**`268.44M` die-cycles = `15.31 TRILLION` gate evals**: SPI chaos, malformed frames, tamper bursts, brownout resets) | **`9.739 s`** (**`1.57T` gate-evals/s**, `27.56M` die-cyc/s!) | **~50,000×+** vs CPU | **`0 / 16,384`** unlock bypasses, **`0 / 16,384`** lockstep breaks, **`0 / 16,384`** tamper unlatches, **`8,192 / 8,192` (`100%`)** SPI recovery (zero deadlocks) & **`4,096 / 4,096`** `S_TAMPER` `CMD_INFO` replies! |

---

## Reproducing on Any AMD ROCm GPU

```bash
# 1. Compile GF180MCU netlist (synthesized or final placed-and-routed chip_top.nl.v)
python3 compile_netlist.py /path/to/chip_top.nl.v ironse02_netlist

# 2. Build & run exhaustive 2.725M-attack FF + Combinational Gate laser proof
hipcc -O3 -std=c++17 --offload-arch=gfx1201 -I/opt/rocm/include irongpu_sim.hip -o irongpu_sim
./irongpu_sim ironse02_netlist 0   # pass GPU index (0 or 1)

# 3. Build & run simultaneous 2-laser dual-FF + 512-die TVLA side-channel profiler
hipcc -O3 -std=c++17 --offload-arch=gfx1201 -I/opt/rocm/include irongpu_sidechannel.hip -o irongpu_sidechannel
./irongpu_sidechannel ironse02_netlist 0
```
