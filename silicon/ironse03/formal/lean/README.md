# IronSE-03 Machine-Checked Lean 4 Proofs & Proof-Carrying EDA Certifiers

This directory contains zero-`sorry` Lean 4 (`v4.24.0`) mathematical proofs and standalone proof-carrying certifiers for the **IronSE-03** hardware security element and **IronGPU-EDA** verification stack.

## Theorem Libraries (`IronSE03`)

| Module | What Is Proved (Zero `sorry`) | Axioms |
|---|---|---|
| `IronSE03/DomMasking.lean` | 2nd-order (`d = 2`, 3-share) Domain-Oriented Masking algebraic correctness & 2-probe security (`dom_and_correct`, `dom_and_2probe_uniform`, `dom_maj_correct`, `dom_ch_correct`) | `[propext, Quot.sound]` |
| `IronSE03/VaultLockout.lean` | Monotonic fuse/EEPROM/antifuse PIN lockout soundness (`F - B >= 10` permanently blocks unlock; right PIN advances `B := F` without ever reducing `F`) | `[propext, Quot.sound]` |
| `IronSE03/LvsBijection.lean` | Graph isomorphism / bijection soundness for netlist-to-layout LVS equivalence | `[propext, Quot.sound]` |
| `IronSE03/MaskVerifySound.lean` | Soundness of exhaustive `d = 2` 2-probe uniformity / zero-MI verification kernels (`irongpu_maskverify.hip`) | `[propext, Quot.sound]` |
| `IronSE03/UnionFindSound.lean` | Lock-free GPU Union-Find convergence & root invariance (`initParent_monotone`, `compressStep_monotone`, `fixpoint_unifies_connected_components` — **0 axioms**, `minFin_comm`, `minFin_assoc`, `hookStep_monotone`, `findFuel_is_root`, `compressStep_preserves_root`) | `[]` / `[propext, Quot.sound]` |

## Standalone Proof-Carrying Certifiers

Rather than trusting fast C++/HIP GPU EDA engines, the GPU engines emit compact witnesses that these independent Lean 4 binaries check from scratch:

1. **`lvs-cert-chk`** (`LvsCertChecker.lean`) — Independent full-chip LVS bijection certifier:
   - Certified full-chip `IronSE-03` (`wave14_gpu4_12of12_perfect`: `107,325` devices, `106,887` nets, `327,443` edges) in **`266 ms`** after `IronGPU-LVS` solved the bijection in **`2.318 ms`** on AMD Radeon R9700.
   - Rejects any tampered vertex/edge witness.
2. **`fpga-route-cert-chk`** (`FpgaRouteCertChecker.lean`) — Independent Gowin `GW2AR-18C` FPGA PIP-graph routing certifier:
   - Certified 100% GPU-placed & GPU-routed `IronSE-03` Wave 14 bitstream (`26,759` nets, `76,404` sinks, `245,286` legal PIPs across `272,045` unique wires in the `525,771`-wire / `8,116,982`-PIP chipdb) in **`338 ms`**: **`0` electrical shorts, `0` blocked collisions, `0` unreached sinks**.
   - Verified live on physical Sipeed Tang Nano 20K (`GW2AR-18C`) silicon across all 7 hardware wallet lifecycle stages (`CMD_INFO`, 8-RO TRNG, physical RO-PUF + `BCH(255,131,18)` enrollment, `PAIR_ONCE`, mutual-auth session, 3-share `d=2` DOM HMAC-SHA256, AEAD NVM export, and 10-wrong-PIN permanent fuse lockout).
   - Catches injected 1-PIP shorts and partial unrouted nets deterministically.

## Build & Run

```bash
lake build
./.lake/build/bin/ironse03-check
./.lake/build/bin/lvs-cert-chk <lvs_cert.bin>
./.lake/build/bin/fpga-route-cert-chk <gw2a18c_rrg.igrrg> <nets.igfnet> <routed.igfpip>
```
