# IronCA-640 v3 Cryptographic Permutation Specification & Assurance Summary

**Status:** Normative Specification (v3, 16 rounds) — Production Permutation of `IronSE-05N v3`  
**Date:** December 2026  
**Repository:** `silicon/ironse04/` (`rtl/ironse05n_ca640_v3_d3_ed.v`, `sw/ironca640_v3.h`, `lean/IronCA640v3*.lean`)

> **Research Primitive Notice:** `IronCA-640 v3` is a first-principles cryptographic permutation designed specifically for masked, laser-hardened open silicon. Although it has undergone 20 internal cryptanalysis campaigns, formal verification in Lean 4 and Bitwuzla SMT, large-scale GPU statistical testing, and two rounds of independent static implementation-equivalence & formal-verification audits, it has **not** yet received years of independent public cryptanalysis comparable to SHA-3 / Keccak or Ascon. In Ironbond's production hardware wallet architecture, `IronSE-05N` is therefore deployed inside a multi-vendor defense-in-depth chain alongside `TROPIC01`, `OPTIGA Trust M`, and `STM32U585`.

---

## 1. Scope & Version

This document is the normative specification for **`IronCA-640 v3`**: a fixed **16-round**, **640-bit** cryptographic permutation intended for sponge and duplex-AEAD constructions (`r = 128` bits rate, `c = 512` bits capacity).

- Earlier prototypes (`IronCA-640 v1` and `IronCA-640 v2`, which lacked vertical shear and column rotation and had a linear transformation of multiplicative order 8) are **superseded** and MUST NOT be used.
- All round counts other than `16` are reduced-round analysis targets only.

---

## 2. Mathematical Conventions

- **Finite Field $\mathbb{F}_{2^5}$:** Represented as $\mathbb{F}_2[x] / (x^5 + x^2 + 1)$ (`0x25`). A 5-bit cell value $a \in \{0, \dots, 31\}$ encodes the polynomial $\sum_{b=0}^{4} a_b x^b$ where $a_b = (a \gg b) \bmod 2$ (LSB is $b = 0$, MSB is $b = 4$).
- **Field Multiplication by $2$ ($x$) and $16$ ($x^4$):**
  - $\mathrm{m2}(a) = ((a \ll 1) \oplus (((a \gg 4) \mathbin{\&} 1) \cdot \texttt{0x05})) \mathbin{\&} \texttt{0x1F}$
  - $\mathrm{m16}(a) = \mathrm{m2}(\mathrm{m2}(\mathrm{m2}(\mathrm{m2}(a))))$
  - Explicitly in bit coordinates $(a_0, a_1, a_2, a_3, a_4)$:
    - $\mathrm{m2}(a) = (a_4,\; a_0,\; a_1 \oplus a_4,\; a_2,\; a_3)$
    - $\mathrm{m16}(a) = (a_1 \oplus a_4,\; a_2,\; a_1 \oplus a_3 \oplus a_4,\; a_2 \oplus a_4,\; a_0 \oplus a_3)$
- **5-Bit Cyclic Left Rotation:**
  $$\mathrm{rot5}(a, s) = ((a \ll (s \bmod 5)) \mathbin{|} (a \gg (5 - (s \bmod 5)))) \mathbin{\&} \texttt{0x1F}$$
- **Bitwise Operators:** $\oplus$ denotes XOR, $\mathbin{\&}$ denotes AND, $\mathbin{|}$ denotes OR, and $\sim$ denotes bitwise complement.

---

## 3. State Representation & Rate Byte Serialization

The 640-bit state is an **$8 \times 16$ periodic torus** of **128 five-bit cells**:
$$s[r][c] \in \mathbb{F}_{2^5}, \qquad r \in \{0,\dots,7\},\quad c \in \{0,\dots,15\}$$

Equivalently, in bitsliced form, the state consists of **5 bitplanes** $P_b \in \{0,1\}^{128}$ ($b \in \{0,\dots,4\}$), each stored as two 64-bit little-endian-indexed words `(lo[b], hi[b])`:
- Cell linear index: $i = 16r + c \in \{0,\dots,127\}$.
- For $r \in \{0,1,2,3\}$ ($i \in \{0,\dots,63\}$): bit $i$ of `lo[b]` equals bit $b$ of $s[r][c]$.
- For $r \in \{4,5,6,7\}$ ($i \in \{64,\dots,127\}$): bit $(i - 64)$ of `hi[b]` equals bit $b$ of $s[r][c]$.

**Rate / Capacity Partition:**
- **Rate (`128` bits):** Bitplane $b = 0$ (`(lo[0], hi[0])`), i.e., LSB $s[r][c]_0$ across all 128 cells.
- **Capacity (`512` bits):** Bitplanes $b \in \{1, 2, 3, 4\}$, i.e., upper 4 bits of all 128 cells.

**128-Bit Rate Byte Serialization (Big-Endian 128-Bit Integer Wire Format):**  
Matching the RTL 128-bit bus `ca_rate_in[127:0]` / `ca_rate_out[127:0]` and `sw/ironnoise_ca.h`, a 16-byte block `blk[0..15]` maps bit $k = 16r + c \in \{0,\dots,127\}$ via:
$$\mathrm{byteIndex}(k) = 15 - \lfloor k / 8 \rfloor, \qquad \mathrm{bitIndex}(k) = k \bmod 8$$
$$\text{bit } k \text{ of } P_0 \;\longleftrightarrow\; (\texttt{blk}[15 - (k \gg 3)] \gg (k \mathbin{\&} 7)) \mathbin{\&} 1$$
Thus, printed as a 32-hex-digit 128-bit integer, bitplane $b$ is `hex64(hi[b]) || hex64(lo[b])`.

---

## 4. Round Constants (`AddRC`)

For round index $\mathrm{rnd} \in \{0,\dots,15\}$, row $r \in \{0,\dots,7\}$, and column $c \in \{0,\dots,15\}$:
$$v(\mathrm{rnd}, r, c) = 29(\mathrm{rnd} + 1) + 11r + 7c + 13$$
$$\mathrm{RC}[\mathrm{rnd}][r][c] = (v \oplus (v \gg 5)) \mathbin{\&} \texttt{0x1F}$$
$$\text{AddRC}_{\mathrm{rnd}}:\quad s[r][c] \leftarrow s[r][c] \oplus \mathrm{RC}[\mathrm{rnd}][r][c]$$

Verified constant separation properties (proved in Lean 4 `IronCA640v3Round17Theorems.lean` and `IronCA640v3Round18Theorems.lean`):
- All $\binom{16}{2} = 120$ distinct round-constant pairs satisfy bit Hamming distance $\ge 188 / 640$ ($29.4\%$) and cell Hamming distance $\ge 98 / 128$ ($76.6\%$).
- All $16 \times 16 \times 4 = 1{,}024$ non-trivial rotated pairs $(\mathrm{rot5}(\mathrm{RC}_i, s), \mathrm{RC}_j)$ ($s \in \{1,2,3,4\}$) satisfy bit Hamming distance $\ge 297 / 640$ ($46.4\%$).
- Column XOR parity $\bigoplus_{r=0}^{7} \mathrm{RC}[\mathrm{rnd}][r][c]$ is nonzero in **15 or 16 out of 16 columns** in every round $\mathrm{rnd} \in \{0,\dots,15\}$.

---

## 5. Nonlinear Layer (`SubCells`: 7-AND Depth-1 Gold APN S-Box $S_5$)

`SubCells` applies the 5-bit bijection $S_5 : \mathbb{F}_2^5 \to \mathbb{F}_2^5$ independently to each of the 128 cells.

### 5.1 Bitsliced 7-AND Depth-1 Circuit (Normative)
Given input bitplanes $(c_0, c_1, c_2, c_3, c_4)$:
```text
c02 = c0 ^ c2;   c01 = c0 ^ c1;   c13 = c1 ^ c3
a0  = c0 & c1
a1  = c0 & c4
a2  = c02 & (c01 ^ c3)
a3  = (c1 ^ c2) & c13
a4  = (c01 ^ c2) & (c01 ^ c3 ^ c4)
a5  = c3 & (c0 ^ c4)
a6  = (c02 ^ c3) & (c02 ^ c4)

y0  = ~(c01 ^ a3 ^ a1)
y1  =   c2 ^ c3 ^ c4 ^ a0 ^ a5
y2  = ~(c4 ^ c2 ^ a2 ^ a6)
y3  =   c13 ^ c4 ^ c0 ^ a6 ^ a5
y4  = ~(c3 ^ c01 ^ a4 ^ a5)
```

### 5.2 Lookup Tables ($S_5$ and $S_5^{-1}$)

| $x$ | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| $S_5(x)$ | 21 | 20 | 29 | 26 | 31 | 10 | 2 | 17 | 15 | 12 | 22 | 19 | 28 | 11 | 16 | 1 |
| $S_5^{-1}(x)$ | 22 | 15 | 6 | 18 | 30 | 21 | 27 | 17 | 31 | 25 | 5 | 13 | 9 | 20 | 23 | 8 |

| $x$ | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| $S_5(x)$ | 27 | 7 | 3 | 25 | 13 | 5 | 0 | 14 | 23 | 9 | 30 | 6 | 24 | 18 | 4 | 8 |
| $S_5^{-1}(x)$ | 14 | 7 | 29 | 11 | 1 | 0 | 10 | 24 | 28 | 19 | 3 | 16 | 12 | 2 | 26 | 4 |

### 5.3 Cryptographic Properties vs. 5-Bit Standards

*(Note: `IronCA` $S_5$ and $S_5^{-1}$ properties marked with `*` are proved in Lean 4; `AI` and comparative Keccak/Ascon columns are computed by standalone Python verification scripts in `research/`.)*

| Metric (lower is stronger except deg/AI) | `IronCA` $S_5$ | `IronCA` $S_5^{-1}$ | Keccak $\chi_5$ | NIST Ascon $S_5$ |
|---|---:|---:|---:|---:|
| Differential Uniformity (`DDT`) | **2\*** (APN) | **2\*** (APN) | 8 | 8 |
| Max Linear Bias (`LAT` out of 16) | **4\*** (AB) | **4\*** (AB) | 8 | 8 |
| Boomerang Uniformity (`BCT`) | **2\*** | **2\*** | 16 | 16 |
| Differential-Linear (`DLCT`) | 16 | **4\*** | 16 | 16 |
| Feistel Boomerang (`FBCT`) | **0\*** | **0\*** | 32 | 32 |
| Upper / Lower BCT (`UBCT` / `LBCT`) | **2\* / 2\*** | **2 / 2** | 8 / 8 | 8 / 8 |
| $c$-Differential Uniformity ($c \notin \{0,1\}$) | **3\*** | 5 | 7 | 7 |
| Fixed Points | **0\*** | **0\*** | 2 | 0 |
| Component Degree (all 31 nonzero masks) | 2\* (`31/31`) | **3\* (`31/31`)** | 2 | 2 |
| Algebraic Immunity (`AI`, all 31 masks) | 2 | **3 (`31/31`)** | 2 | 2 |
| Todo `BDPT` Min Weights (`hw = 1..5`) | `[1,1,2,2,5]`\* | `[1,1,1,3,5]`\* | — | — |
| $k$-Bit Product Max Degrees (`k = 1..5`) | `[2,4,4,4,5]`\* | `[3,3,4,4,5]`\* | — | — |

---

## 6. Linear Diffusion Layer (`Even-MDS` and `Odd-MDS`)

Both diffusion sublayers apply the involutory $4 \times 4$ Hadamard-MDS matrix $H(1, 2, 16, 18)$ over $\mathbb{F}_{2^5}$ independently to 32 disjoint $2 \times 2$ local plaquettes $(a, b, c, d)$ (top-left, top-right, bottom-left, bottom-right):

$$H = \begin{pmatrix} 1 & 2 & 16 & 18 \\ 2 & 1 & 18 & 16 \\ 16 & 18 & 1 & 2 \\ 18 & 16 & 2 & 1 \end{pmatrix}, \qquad H^2 = I_4, \qquad \mathrm{BN}(H) = \mathrm{BN}(H^T) = 5$$

Equivalently:
$$\begin{aligned}
a' &= a \oplus \mathrm{m2}(b \oplus d) \oplus \mathrm{m16}(c \oplus d) \\
b' &= b \oplus \mathrm{m2}(a \oplus c) \oplus \mathrm{m16}(c \oplus d) \\
c' &= c \oplus \mathrm{m2}(b \oplus d) \oplus \mathrm{m16}(a \oplus b) \\
d' &= d \oplus \mathrm{m2}(a \oplus c) \oplus \mathrm{m16}(a \oplus b)
\end{aligned}$$

- **`Even-MDS`:** Applies $H$ to every plaquette with top-left $(r, c) \in \{0,2,4,6\} \times \{0,2,4,6,8,10,12,14\}$ covering $(r,c), (r,c+1), (r+1,c), (r+1,c+1)$.
- **`Odd-MDS`:** Applies $H$ to every shifted toroidal plaquette with top-left $(r, c) \in \{1,3,5,7\} \times \{1,3,5,7,9,11,13,15\}$ covering:
  $$(r, c),\quad (r, (c+1) \bmod 16),\quad ((r+1) \bmod 8, c),\quad ((r+1) \bmod 8, (c+1) \bmod 16)$$

Because $H^2 = I_4$, both `Even-MDS` and `Odd-MDS` are strictly self-inverse involutions.

---

## 7. Vertical Shear & Column Rotation (`ShearRot`)

`ShearRot` shifts odd columns downward by 1 row (modulo 8) and applies a column-dependent cyclic left rotation by $(c \bmod 4) \in \{0, 1, 2, 3\}$ bits within each 5-bit cell:

- **Forward (`ShearRot`):**
  $$s'[(r + (c \mathbin{\&} 1)) \bmod 8][c] = \mathrm{rot5}(s[r][c],\; c \mathbin{\&} 3)$$
- **Inverse (`ShearRot`$^{-1}$):**
  $$s[(r - (c \mathbin{\&} 1)) \bmod 8][c] = \mathrm{rot5}(s'[r][c],\; (5 - (c \mathbin{\&} 3)) \bmod 5)$$

**Global Linear Layer Properties:**  
Let $L = \mathrm{ShearRot} \circ \mathrm{OddMDS} \circ \mathrm{EvenMDS}$ as a $640 \times 640$ invertible matrix over $\mathbb{F}_2$. Exact Cantor–Zassenhaus factorization over $\mathbb{F}_2$ yields minimal polynomial $m_L(x) = (x+1)^{11} \cdot p_{16}(x)^8$ ($\deg = 139$, primitive factor order $65{,}535$), giving exact multiplicative order:
$$\mathrm{ord}(L) = 1{,}048{,}560$$
Every single cell spreads to exactly $16$ cells in one round (both forward and backward, proved in Lean 4), and full $640 \times 640$ bit dependency ($409{,}600 / 409{,}600$ bits) is reached at Round 4 in both directions (verified by Python script).

---

## 8. Full 16-Round Permutation ($P$ and $P^{-1}$)

For $\mathrm{rnd} \in \{0, \dots, 15\}$, define round $R_{\mathrm{rnd}}$ and its exact inverse $R_{\mathrm{rnd}}^{-1}$:
$$R_{\mathrm{rnd}} = \mathrm{ShearRot} \circ \mathrm{OddMDS} \circ \mathrm{EvenMDS} \circ \mathrm{SubCells} \circ \mathrm{AddRC}_{\mathrm{rnd}}$$
$$R_{\mathrm{rnd}}^{-1} = \mathrm{AddRC}_{\mathrm{rnd}} \circ \mathrm{SubCells}^{-1} \circ \mathrm{EvenMDS} \circ \mathrm{OddMDS} \circ \mathrm{ShearRot}^{-1}$$

The normative 16-round forward and inverse permutations are:
$$P = R_{15} \circ R_{14} \circ \dots \circ R_1 \circ R_0, \qquad P^{-1} = R_0^{-1} \circ R_1^{-1} \circ \dots \circ R_{14}^{-1} \circ R_{15}^{-1}$$

**Universal Bijectivity:** `ironca640_v3_concrete_16r_bijective` in [`lean/IronCA640v3FullPermTheorems.lean`](lean/IronCA640v3FullPermTheorems.lean) proves unconditionally over all $2^{640}$ `State640` values that $P^{-1}(P(s)) = s$ and $P(P^{-1}(s)) = s$.

---

## 9. Full 640-Bit Canonical Known-Answer Tests (All 5 Bitplanes)

Each bitplane $P_b$ is printed as the 128-bit big-endian hex string `hi[b] || lo[b]`; `P_0` is the canonical 128-bit sponge rate output.

### 9.1 `KAT0_ALL_ZERO` (`cell[i] = 0` for all $i \in \{0,\dots,127\}$)
- **Rate (`P_0`):** `cf991c1ae0ea831baa4ecc27a11a8aaa` (`lo=0xaa4ecc27a11a8aaa`, `hi=0xcf991c1ae0ea831b`)
- **Cap (`P_1`):** `4c5a6a288e3780bfd564c03bda2e7314` (`lo=0xd564c03bda2e7314`, `hi=0x4c5a6a288e3780bf`)
- **Cap (`P_2`):** `a8fa6cc48c92703d7faeca075d89cd9b` (`lo=0x7faeca075d89cd9b`, `hi=0xa8fa6cc48c92703d`)
- **Cap (`P_3`):** `7b293bc5c7ff427617a5e21c4f444d69` (`lo=0x17a5e21c4f444d69`, `hi=0x7b293bc5c7ff4276`)
- **Cap (`P_4`):** `a01b56fb933d6f43d582c4e025cfac45` (`lo=0xd582c4e025cfac45`, `hi=0xa01b56fb933d6f43`)

### 9.2 `KAT1_BIT0_SET` (`cell[0] = 1`, all other cells `0`)
- **Rate (`P_0`):** `12d39a6cad5601f6de659fabc96ce71a` (`lo=0xde659fabc96ce71a`, `hi=0x12d39a6cad5601f6`)
- **Cap (`P_1`):** `a147cba8088c8b55ab766fcca560f9d1` (`lo=0xab766fcca560f9d1`, `hi=0xa147cba8088c8b55`)
- **Cap (`P_2`):** `c985cc14f16ba2176a73fa35849d28c7` (`lo=0x6a73fa35849d28c7`, `hi=0xc985cc14f16ba217`)
- **Cap (`P_3`):** `0b3ef642eccb281b5cce81afc4a6e0cf` (`lo=0x5cce81afc4a6e0cf`, `hi=0x0b3ef642eccb281b`)
- **Cap (`P_4`):** `73cb4b57fa02394e8e05c95d0637750b` (`lo=0x8e05c95d0637750b`, `hi=0x73cb4b57fa02394e`)

### 9.3 `KAT2_AFFINE_7I_PLUS_3` (historical alias `KAT2_INCR_MOD32`; `cell[i] = (7*i + 3) mod 32`)
- **Rate (`P_0`):** `f447ce64b720deda1e5a2187ce895b80` (`lo=0x1e5a2187ce895b80`, `hi=0xf447ce64b720deda`)
- **Cap (`P_1`):** `97f3c75712d7176be5c26ced6d25b7a0` (`lo=0xe5c26ced6d25b7a0`, `hi=0x97f3c75712d7176b`)
- **Cap (`P_2`):** `3a6ec79714fcc9c156898f49dbd8f24f` (`lo=0x56898f49dbd8f24f`, `hi=0x3a6ec79714fcc9c1`)
- **Cap (`P_3`):** `a5f2237c094c2a72e2258ce948e94d2d` (`lo=0xe2258ce948e94d2d`, `hi=0xa5f2237c094c2a72`)
- **Cap (`P_4`):** `64aa7a101ced3d2631a4d52d5f07feae` (`lo=0x31a4d52d5f07feae`, `hi=0x64aa7a101ced3d26`)

### 9.4 Implementation-by-Implementation KAT Coverage Matrix

| Implementation | Source File | Actual KAT Coverage in Source |
|---|---|---|
| **Lean 4 Concrete** | `lean/IronCA640v3FullPermTheorems.lean` | **Full 640-bit (all 5 bitplanes)** on `KAT0`, `KAT1`, `KAT2` + inverse recovery & both-direction round-trips (`0 sorry`, `0 native_decide`). |
| **Bitsliced C99** | `sw/bench_ironca640_v3_bitslice.c` | **Full 640-bit (all 5 bitplanes)** differential comparison against Scalar C99 across `1,003` states incl. `KAT0`, `KAT1`, `KAT2`. |
| **8-Way AVX-512 C99** | `sw/bench_ironca640_v3_avx512.c` | **Full 640-bit (all 128 cells)** differential comparison against Scalar C99 across 8 lanes incl. `KAT0`, `KAT1`, `KAT2`. |
| **Python Reference (R3)** | `research/verify_ironca_v3_r3.py` | **128-bit rate (`P_0`)** output verification on `KAT0`, `KAT1`, `KAT2`. |
| **Python Reference (R19/R20)** | `research/prove_ironca640_v3_r19/r20*.py` | **128-bit rate (`P_0`)** assertion on `KAT0` (+ `P⁻¹(P(0)) = 0` in R20). |
| **4-Share Clocked RTL** | `sim/tb_ironca640_v3_equiv.cpp` | **128-bit rate (`P_0`, 16 bytes)** comparison against Scalar C99 across `96` randomized multi-block runs incl. explicit `KAT0` & `KAT1` inputs. |
| **ROCm/HIP GPU Suite** | `research/irongpu_verify_ironca_v3_r20.hip` | Statistical workloads only (no canonical KAT assertion in `main()`; static source equivalence verified line-by-line). |

---

## 10. Hardware Implementation Reference (`IronSE-05N v3`)

The production hardware core is [`rtl/ironse05n_ca640_v3_d3_ed.v`](rtl/ironse05n_ca640_v3_d3_ed.v), integrated into [`rtl/ironse05n_vault_ca3.v`](rtl/ironse05n_vault_ca3.v) and paired with the host C99 driver [`sw/ironnoise_ca.h`](sw/ironnoise_ca.h).

### 10.1 4-Share ($d=3$) DOM Masking
- Every state bit is split into 4 Boolean shares $(s_0, s_1, s_2, s_3)$ satisfying $s_0 \oplus s_1 \oplus s_2 \oplus s_3 = s$.
- Each of the 7 quadratic AND gates in $S_5$ is implemented as a registered 4-share Domain-Oriented Masking (DOM) multiplier (`rtl/ironse04_dom_and_d3.v`) consuming 6 fresh TRNG bits per gate, pipelined in the RTL datapath.
- **Scope boundary:** `IronCA640v3DOMTheorems.lean` proves algebraic recombination (`dom4_and_correct`), share-wise linearity (`dom4_linear_and_rc_correct`), and constructive mask blinding of the specific 3-share triple `(q0, q1, q2)` (`dom4_three_shares_blinded`; symmetry over share indices is informal) on an idealized gate model. Statistical independence, complete randomness-schedule independence, post-synthesis structure preservation, and physical side-channel resistance (glitches, transitions, coupling, EM leakage) are outside Lean's scope and are evaluated separately by post-route GPU/SPICE/EM experiments (`EXPERIMENTS.md`).

### 10.2 Algebraic Column-Parity Shadow (Laser Fault Detection)
Define the **80-bit column-parity shadow** per share $p[c] = \bigoplus_{r=0}^{7} s[r][c] \in \mathbb{F}_{2^5}$ ($c \in \{0,\dots,15\}$), whose zero-parity subspace has dimension $640 - 80 = 560$. Because $\mathrm{m2}$ terms cancel identically vertically inside every $2 \times 2$ plaquette:
$$p'[2k] = p[2k] \oplus \mathrm{m16}(p[2k] \oplus p[2k+1]), \qquad p'[2k+1] = p[2k+1] \oplus \mathrm{m16}(p[2k] \oplus p[2k+1])$$
for Even-MDS (and shifted pairs $(2k+1, (2k+2) \bmod 16)$ for Odd-MDS), while `ShearRot` preserves column XOR sums and simply applies $\mathrm{rot5}(p[c], c \mathbin{\&} 3)$.
- **Storage compression ratio:** $80$ shadow bits vs. $640$ state bits per share ($8:1$ ratio).
- **Scope boundary:** `single_cell_fault_detected` in Lean 4 proves algebraic single-cell visibility (any single-cell nonzero fault changes its column parity). Multi-cell physical fault models (e.g., $2\text{--}5\,\mu\text{m}$ NIR laser spots that could flip an even number of cells in the same column with cancelling delta) are characterized separately by post-route physical layout fault simulation (`0 / 21,348` single-bit and `0 / 28,464` multi-bit spot escapes reported in `EXPERIMENTS.md`).

### 10.3 Production `IronNoise-CA` Domain Separation IVs & Authenticated Response Metadata
The production encrypted-SPI vault (`rtl/ironse05n_vault_ca3.v` and `sw/ironnoise_ca.h`) initializes the sponge rate with seven distinct 128-bit ASCII-prefixed IVs (minimum pairwise Hamming distance `6 ≥ 2`; `IV_BUS_REQ` and `IV_BUS_RESP` additionally XOR `wipe_epoch & 0x1F` into byte 15):
- `IV_KDEV     = 0x49524F4E354E56334B44455600010001` (`"IRON5NV3KDEV...."`)
- `IV_PAIR     = 0x49524F4E354E56335041495200020002` (`"IRON5NV3PAIR...."`)
- `IV_PINT     = 0x49524F4E354E563350494E5400030003` (`"IRON5NV3PINT...."`)
- `IV_SESS     = 0x49524F4E354E56335345435200040004` (`"IRON5NV3SECR...."`)
- `IV_BUS_REQ  = 0x49524F4E354E56334252455100050005` (`"IRON5NV3BREQ...."`)
- `IV_BUS_RESP = 0x49524F4E354E56334252535000060006` (`"IRON5NV3BRSP...."`)
- `IV_RSET     = 0x49524F4E354E56335253455400070007` (`"IRON5NV3RSET...."`)

In `JOB_BUS_RESP`, block 4 (`meta[0..15]`) binds `{r_host[0..7], 48'd0, tries_avail(1B), cmd_op(1B)}` into the duplex transcript before squeezing `ks_resp` and `mac_resp`, authenticating byte 48 (`tries`) alongside the ciphertext with zero additional permutations.

*(Note: `IronCA640v3Round10Theorems.lean` checks four illustrative 8-bit tags `[0x11, 0x22, 0x44, 0x88]`, and `irongpu_verify_ironca_v3_r20.hip` tests synthetic `HD = 2` capacity-bit differences `SynthTag0`/`SynthTag1` on the raw permutation; production `IronNoise-CA` uses the seven 128-bit IVs above.)*

---

## 11. Formal Assurance Inventory (`110` IronCA · `417` Repo-Wide Lean 4 Theorems)

### 11.1 Exact Counting Convention & Directory Scope
All counts below use the strict `^theorem ` line-prefix convention (zero Mathlib, `0 sorry`, `0 admit`, `0 axiom`, `0 native_decide` across all 15 `IronCA640v3*.lean` modules; an additional `16` `private theorem` / `@[simp] theorem` internal helper lemmas exist across the repository and are excluded from public counts):

| Directory | Public `^theorem ` Count | Scope |
|---|---:|---|
| `silicon/ironse04/lean/` | **110** | `IronCA-640 v3` (15 standalone modules) |
| `silicon/ironse04/research/lean/` | 152 | PQ signatures, ZK, privacy & research primitives |
| `silicon/ironse07/lean/` | 6 | `IronSE-07` physical-defense models |
| **Active Silicon/PQ/ZK Subtotal** | **268** | `ironse04` + `ironse07` |
| `formal/lean/` | 109 | Ironbond wallet firmware (`67` protocol + `42` C/JS bridge) |
| **Active Ironbond + IronSE-04/05N/07 Subtotal** | **377** | Current production wallet + silicon stack |
| `silicon/ironse03/formal/lean/` | 40 | Earlier `IronSE-03` EDA/LVS/masking formalizations |
| **Repository-Wide Total (`^theorem `)** | **417** | Entire `ironbond` repository (`433` incl. `16` internal helpers) |

### 11.2 Per-Module Five-Class Breakdown of All `110` `IronCA-640 v3` Theorems
To separate machine-checked concrete proofs from arithmetic corollaries over external SMT/DP computations and historical parameter snapshots, every single `IronCA640v3*.lean` declaration is classified into five transparent tiers:
- **Class A (`75`):** Concrete circuit, finite-field, S-box table, round-constant, torus geometry, universal 640-bit bijectivity, and 640-bit KAT proofs (via `decide`, `bv_decide`, or explicit constructive/omega proof steps).
- **Class B (`6`):** Auxiliary combinatorial / graph-theoretic inequalities (including `kovari_sos_turan_2r_global_bound`, `bipartite_f_le_15_exhaustion`, `w11_w12_upgrade_to_32`).
- **Class C (`14`):** Conditional numerical corollaries combining externally computed Bitwuzla SMT / zero-pruning torus DP bounds (Lean verifies the arithmetic implication; external Python/Bitwuzla scripts verify the SMT UNSAT premises).
- **Class D (`13`):** Closed numerical & parameter identities (e.g., MQ variable/equation scale, powers `2^R`/`3^R`, 8:1 shadow storage ratio, and **historical arithmetic milestone snapshots** such as R15's superseded `R_dlct = 6`, R18's `350` tally, and R20's `100`/`358` tally).
- **Class E (`2`):** Generic inductive composition theorems (`iterateN` in R20; round-indexed `applyRoundsFwd/Inv` in `FullPerm`, instantiated unconditionally in Class A `ironca640_v3_concrete_16r_bijective`).

| Module (`silicon/ironse04/lean/`) | A | B | C | D | E | Total |
|---|---:|---:|---:|---:|---:|---:|
| `IronCA640v3Theorems.lean` | 17 | 0 | 0 | 0 | 0 | **17** |
| `IronCA640v3DOMTheorems.lean` | 5 | 0 | 0 | 0 | 0 | **5** |
| `IronCA640v3Round9Theorems.lean` | 9 | 0 | 0 | 0 | 0 | **9** |
| `IronCA640v3Round10Theorems.lean` | 11 | 0 | 0 | 0 | 0 | **11** |
| `IronCA640v3Round11Theorems.lean` | 4 | 1 | 2 | 0 | 0 | **7** |
| `IronCA640v3Round12Theorems.lean` | 1 | 1 | 2 | 2 | 0 | **6** |
| `IronCA640v3Round13Theorems.lean` | 1 | 2 | 2 | 0 | 0 | **5** |
| `IronCA640v3Round14Theorems.lean` | 2 | 2 | 2 | 0 | 0 | **6** |
| `IronCA640v3Round15Theorems.lean` | 2 | 0 | 2 | 2 | 0 | **6** |
| `IronCA640v3Round16Theorems.lean` | 6 | 0 | 0 | 1 | 0 | **7** |
| `IronCA640v3Round17Theorems.lean` | 2 | 0 | 3 | 1 | 0 | **6** |
| `IronCA640v3Round18Theorems.lean` | 6 | 0 | 0 | 1 | 0 | **7** |
| `IronCA640v3Round19Theorems.lean` | 0 | 0 | 1 | 3 | 0 | **4** |
| `IronCA640v3Round20Theorems.lean` | 0 | 0 | 0 | 3 | 1 | **4** |
| `IronCA640v3FullPermTheorems.lean` | 9 | 0 | 0 | 0 | 1 | **10** |
| **Total** | **75** | **6** | **14** | **13** | **2** | **110** |

### 11.3 Trail & Rebound Bounds (Externally Verified via Bitwuzla SMT + Torus DP)
- **Exact 2R Bound:** $\ge 8$ active S-boxes ($\ge 32$ bits / 2R) on both Differential (`L`) and Linear (`(L⁻¹)^T`); inside the 560-D zero-parity subspace, $\ge 9$ S-boxes ($\ge 36$ bits / 2R).
- **Exact 3R Bound:** $\ge 12$ active S-boxes ($\ge 48$ bits / 3R) on both Differential and Linear.
- **4R Super-Additive Bound (`1,192 / 1,192` exhaustive Bitwuzla subcases + Kővári–Sós–Turán + zero-pruning $2^{64}$ DP):** Every 4-round Differential and Linear trail activates **$\ge 32$ S-boxes ($\ge 128$ bits / 4R)**, yielding **$\ge 128$ S-boxes ($\ge 512$ bits) across 16 rounds** ($p_{\text{diff}}, c_{\text{lin}}^2 \le 2^{-512}$, matching 100% of the 512-bit capacity).
- **Exact `W8` Differential-Effect & Linear-Hull Clustering:** Exhaustive evaluation over all $31^8 = 852.9\text{B}$ `W8` pairs proves exact max cluster multiplicity $k_{\text{diff}} = k_{\text{lin}} = 10/31$, bounding $\mathrm{EDP}(W8), \mathrm{ELP}(W8) \le 10 \cdot 2^{-32} = 2^{-28.678}$.
- **Centered 4R Rebound Outbound Bounds:** Across all sub-16 2R inbound topologies, centered 4R rebound trails activate $\ge 32$ outbound S-boxes ($\ge 44$ total; `W8`: $\ge 50$ outbound / $\ge 58$ total), giving $\ge 128$ outbound S-boxes ($\ge 512$ bits) across any 16-round rebound placement.
- **Algebraic Degree & Zero-Sum Analysis:** Exact 640-bit cube sums verify zero degree cancellation in both forward ($\deg(1..4) = 2, 4, 8, 16$; rate-only $1, 2, 4, 8$) and backward ($\deg_{\text{bwd}}(1..2) = 3, 9$) directions. Under Boura–Canteaut bounds, a `128`-bit rate attacker saturates at `R = 7..8` and a `512`-bit bounded zero-sum cannot exceed `14R < 16R`. *(As with Keccak-f[1600] 24R, an unbounded inside-out full-state permutation zero-sum of cost $\approx 2^{638} \gg 2^{512}$ exists whenever full-state degree $< 639$, but is unreachable through the 128-bit sponge rate.)*

---

## 12. Experimental Assurance History (`Current` / `Superseded` / `Erratum`)

Large-scale GPU statistical campaigns were executed on an **AMD Radeon AI PRO R9700 (`gfx1201`)** GPU (`>306B` cumulative configured evaluations across Rounds 1–20, including **`173.95B` configured evaluations across Rounds 16–20** using double-mixed `init_thread_rng(seed, tid)` with explicit `HIP_CHECK` verification in Round 20). Finite-sample statistical passes (`max|Z| < 4.5`) indicate **no deviation detected at the tested discrete round set and sample size** and do not prove random-oracle behavior.

| Campaign | Scope & Exact Tested Round Sets | Status | Summary |
|---|---|---|---|
| **R1–R13** | 2R/3R SMT, linear order `1,048,560`, invariants, SAC (`{4,5,6,16}`), BIC (`{16}`), NIST 800-22, 1 GiB sponge, CICO/fixed-point SAT, DOM gate probing (`0/1,350`), Verilator RTL (`96/96`), AVX-512 (`7.32M` perms/s), Lean R1–R13 | **Current** | Established baseline algebraic properties, idealized 3rd-order DOM gate check, constant-time software/RTL rate equivalence, and early GPU walls (`R ≤ 4`). |
| **R14–R15 (SMT & Lean)** | `1,192`-case 4R `≥ 32` SMT proof, exact `W8` `EDP/ELP ≤ 2^{-28.68}`, 16R MQ (`N=10,240, M=51,200`), Lean R14–R15 | **Current** *(except R15 `R_dlct=6` snapshot)* | SMT & `W8` clustering unchanged; `ironca640_v3_16r_cryptanalytic_margins` (`R_dlct := 6`) is retained as a historical arithmetic snapshot superseded by R16–R18. |
| **R14–R15 (GPU DLCT)** | `r14.hip` / `r15.hip` `R = 5, 6` DLCT alerts | **Erratum / Superseded by R16–R18** | Used `tid * 0x9e3779b97f4a7c15ULL`, matching `splitmix64`'s additive Weyl constant and overlapping adjacent thread streams at high `ppt`. Re-tested with double-mixed `init_thread_rng` in R16–R18: forward DLCT wall is **`R = 4`** (`12` rounds below `16R`). |
| **R16–R18** | Exact `31/31` `deg`/`AI`/Todo `BDPT`, 7-table S-box scoreboard, centered 4R Rebound, `111.7B` double-mixed GPU suite: 4 patterns × 256 masks (`R ∈ {4,5,6,7,8,16}` / `{4,5,6,16}`), `P(x)⊕x` Davies–Meyer (`{4,5,6,16}`), `2^{30}` Boom (`{5,6}` / `{5,6,7,16}`), `RX-DLCT` (`{3,4,5,16}`) | **Current** | Forward DLCT wall `R = 4` (no deviation on tested `R ∈ {5,6,7,8,16}`, `max|Z| ≤ 3.73`); `K_{2,2}` & Davies–Meyer no deviation on `{4,5,6,16}` (`{4,5,6,7,8,16}` for `K_{2,2}`); `RX-DLCT` no deviation on `{3,4,5,16}`. |
| **R19–R20** | Exact forward `deg(1..4)` & backward `deg_bwd(1..2)` cubes, `62.28B` double-mixed GPU suite: backward `P⁻¹` DLCT (`R ∈ {3,4,5,6,16}`), 4th/8th-order HOD (`{4,5,6,16}`), synthetic duplex (`{4,5,6,16}`), nonce-misuse (`{5,16}`), synthetic `HD=2` 128b-rate domain-sep (`{16}`) | **Current** | Backward `P⁻¹` DLCT wall `R = 3` (no deviation on `{4,5,6,16}`, `max|Z| ≤ 2.61`); 4th/8th-order HOD no deviation on `{4,5,6,16}` (`max|Z| ≤ 2.27`); `r20.hip` verified with full `HIP_CHECK`. |
| **Post-R20 Audits (R1 & R2)** | Two independent static audits by Codex (`gpt-6.3-astra`) + universal concrete 640-bit bijectivity & 5-bitplane KAT proofs (`IronCA640v3FullPermTheorems.lean`) | **Current** | **Zero** functional mismatches across Verilog RTL, Scalar/Bitsliced C99, AVX-512, Python, HIP, `IronNoise-CA` C99↔RTL protocol, and Lean 4; universal concrete 640-bit bijectivity proved over all $2^{640}$ states (`110` IronCA / `417` repo-wide Lean 4 theorems). |

---

## 13. Closed Engineering Items & Formalization Boundaries

### 13.1 `IronSE-05N` Protocol / RTL Engineering Items (Closed & Formally Verified)
Both protocol/RTL polish items previously tracked from pre-R20 audits have been closed and verified via full Verilator E2E simulation (`sim/tb_ironse05n_top.cpp`, `14/14 PASS`) and unbounded SymbiYosys Z3 k-induction (`formal/ironse05n_noise_formal.sby`, `P1..P7 PASS`):
1. **`tries` Response Field Authentication (CLOSED):** `JOB_BUS_RESP` block 4 now binds `{4'd0, rr_tries_avail}` into `cur_pub_blk[15:8]` (`meta[14]`) in both `rtl/ironse05n_vault_ca3.v` and `sw/ironnoise_ca.h`. Any 1-bit tamper on byte 48 (`tries`) fails MAC verification and zeroizes output buffers (verified in `tb_ironse05n_top.cpp` and proved via formal assertion `P7`).
2. **System-Wide `CMD_ZEROIZE` Wipe Routing (CLOSED):** `CMD_ZEROIZE` now asserts registered `wipe_q <= 1` (`wipe_o`) alongside clearing all vault secret/scratch registers and dual-rail flags, synchronously zeroizing `ironse05n_ca640_v3_d3_ed.v`, `ironse03_bch255.v`, `ironse04_puf_256`, `ironse05n_trng_prng.v`, and `ironse03_spi_slave.v` while still delivering a clean `ST_OK` frame before locking to `ST_ERR_TAMPER` (verified in `tb_ironse05n_top.cpp` and proved via formal assertion `P6`).
3. **All-4-Command Challenge Disarming (CLOSED):** Formal assertion `P4` in `rtl/ironse05n_vault_ca3.v` now covers immediate `R_chip` disarming across all four encrypted commands (`CMD_UNLOCK_ENC`, `CMD_PROVISION_ENC`, `CMD_SET_RESET_ENC`, `CMD_AUTH_RESET_ENC`).

*(Note: Because `rtl/ironse05n_vault_ca3.v` was updated after the earlier LibreLane GDSII freeze, re-running LibreLane P&R + STA will be required before submitting an updated tapeout GDSII.)*

### 13.2 Formalization & Assurance Boundaries
1. **Symbolic 640-Bit RTL-to-Lean Equivalence:** Current equivalence between `rtl/ironse05n_ca640_v3_d3_ed.v` and `IronCA640v3FullPermTheorems.lean` rests on static source inspection, bit-exact KAT verification (see coverage matrix §9.4), and `96/96` randomized clocked Verilator rate checks — not yet a symbolic netlist-to-Lean equivalence proof over all $2^{640}$ inputs.
2. **Importing SMT Certificates into Lean 4:** The 1,192 Bitwuzla SMT UNSAT subcases for `4R ≥ 32` and the centered Rebound SMT bounds are reproducible via standalone Python/Bitwuzla scripts; Lean 4 currently proves the arithmetic composition corollaries (Class C) rather than replaying external SMT proof certificates inside the Lean kernel.
3. **Physical Fault & Side-Channel Boundaries:** Algebraic Lean 4 theorems on column parity and 4-share DOM gates model idealized single-cell faults and probing gates; real silicon security depends on post-route physical verification and post-tapeout laboratory characterization.
4. **Independent Human Cryptanalysis:** Independent review by external symmetric cryptanalysts remains the ultimate benchmark for any new cryptographic primitive.
