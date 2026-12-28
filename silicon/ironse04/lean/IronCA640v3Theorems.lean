import Std.Tactic.BVDecide

/-!
  IronCA-640 v3 Formal Cryptographic & Hardware-Fault Proofs
  (Standalone Lean 4, zero Mathlib, zero sorry)

  Proves in Lean 4's kernel:
  1. `s5_bijective_left` / `s5_bijective_right`: The 7-AND depth-1 Gold APN
     S-box `S5` used in `IronCA-640 v3` / `IronSE-05N v3` is a strict bijection
     on `BitVec 5`.
  2. `s5_zero_fixed_points`: `S5` has zero fixed points (`∀ x, S5 x ≠ x`).
  3. `s5_apn_optimal`: Exact exhaustive kernel proof that `S5` is Almost
     Perfect Nonlinear (`DU = 2`: every nonzero input diff hits every output
     diff at most twice).
  4. `s5_ab_welch_optimal`: Exact exhaustive kernel proof that `S5` is Almost
     Bent (`max |LAT| ≤ 4` out of 16, achieving the Welch bound).
  5. `s5_bct_optimal`: Exact exhaustive kernel proof that `S5` achieves optimal
     Boomerang Uniformity `BCT = 2` (8x tighter than Keccak/Ascon `16`).
  6. `h_mds_involutive`: The local 2x2 plaquette Hadamard-MDS diffusion `H`
     over GF(2^5) (`m2` and `m16`) is strictly self-inverse (`H (H v) = v`).
  7. `h_mds_branch_number_5`: Every nonzero 2x2 plaquette satisfies
     `cellWeight v + cellWeight (H v) ≥ 5` (maximum possible MDS branch number).
  8. `h_column_parity_homomorphism` & `col_parity_involutive` &
     `single_cell_fault_detected`: Exact algebraic proof of the 40-XOR
     column-parity laser fault homomorphism (`m2` cancels vertically, leaving
     a self-inverse shadow `c0' = c0 ⊕ m16(c0 ⊕ c1)`, `c1' = c1 ⊕ m16(c0 ⊕ c1)`
     that catches every nonzero single-cell fault).
-/

namespace IronCA640v3

/-- Bit extraction helper returning a 1-bit `BitVec 1` (native bit-slice for `bv_decide`). -/
def bit (x : BitVec 5) (i : Nat) : BitVec 1 :=
  x.extractLsb' i 1

/-- Assemble a `BitVec 5` from 5 individual `BitVec 1` bits `(b0 .. b4)`. -/
def pack5 (b0 b1 b2 b3 b4 : BitVec 1) : BitVec 5 :=
  b4 ++ b3 ++ b2 ++ b1 ++ b0

/-- Exact 7-AND depth-1 Gold APN S-box `S5` of `IronCA-640 v3` (matches RTL & C99). -/
def S5 (x : BitVec 5) : BitVec 5 :=
  let c0  := bit x 0
  let c1  := bit x 1
  let c2  := bit x 2
  let c3  := bit x 3
  let c4  := bit x 4
  let c02 := c0 ^^^ c2
  let c01 := c0 ^^^ c1
  let c13 := c1 ^^^ c3
  let a0  := c0 &&& c1
  let a1  := c0 &&& c4
  let a2  := c02 &&& (c01 ^^^ c3)
  let a3  := (c1 ^^^ c2) &&& c13
  let a4  := (c01 ^^^ c2) &&& (c01 ^^^ c3 ^^^ c4)
  let a5  := c3 &&& (c0 ^^^ c4)
  let a6  := (c02 ^^^ c3) &&& (c02 ^^^ c4)
  let y0  := (c01 ^^^ a3 ^^^ a1) ^^^ 1#1
  let y1  := c2 ^^^ c3 ^^^ c4 ^^^ a0 ^^^ a5
  let y2  := (c4 ^^^ c2 ^^^ a2 ^^^ a6) ^^^ 1#1
  let y3  := c13 ^^^ c4 ^^^ c0 ^^^ a6 ^^^ a5
  let y4  := (c3 ^^^ c01 ^^^ a4 ^^^ a5) ^^^ 1#1
  pack5 y0 y1 y2 y3 y4

/-- Flat lookup table for `S5` (proved identical to the 7-AND Gold APN circuit `S5` below). -/
def S5_tbl (x : BitVec 5) : BitVec 5 :=
  match x.toNat with
  | 0  => 21#5 | 1  => 20#5 | 2  => 29#5 | 3  => 26#5
  | 4  => 31#5 | 5  => 10#5 | 6  => 2#5  | 7  => 17#5
  | 8  => 15#5 | 9  => 12#5 | 10 => 22#5 | 11 => 19#5
  | 12 => 28#5 | 13 => 11#5 | 14 => 16#5 | 15 => 1#5
  | 16 => 27#5 | 17 => 7#5  | 18 => 3#5  | 19 => 25#5
  | 20 => 13#5 | 21 => 5#5  | 22 => 0#5  | 23 => 14#5
  | 24 => 23#5 | 25 => 9#5  | 26 => 30#5 | 27 => 6#5
  | 28 => 24#5 | 29 => 18#5 | 30 => 4#5  | _  => 8#5

/-- Lemma: the 7-AND Gold APN gate formula `S5` equals `S5_tbl` on all 32 inputs. -/
theorem s5_eq_tbl (x : BitVec 5) : S5 x = S5_tbl x := by
  decide +revert

/-- Exact lookup table for `S5⁻¹` (verified bijective by `s5_bijective_left/right`). -/
def S5_inv (y : BitVec 5) : BitVec 5 :=
  match y.toNat with
  | 0  => 22#5 | 1  => 15#5 | 2  => 6#5  | 3  => 18#5
  | 4  => 30#5 | 5  => 21#5 | 6  => 27#5 | 7  => 17#5
  | 8  => 31#5 | 9  => 25#5 | 10 => 5#5  | 11 => 13#5
  | 12 => 9#5  | 13 => 20#5 | 14 => 23#5 | 15 => 8#5
  | 16 => 14#5 | 17 => 7#5  | 18 => 29#5 | 19 => 11#5
  | 20 => 1#5  | 21 => 0#5  | 22 => 10#5 | 23 => 24#5
  | 24 => 28#5 | 25 => 19#5 | 26 => 3#5  | 27 => 16#5
  | 28 => 12#5 | 29 => 2#5  | 30 => 26#5 | _  => 4#5

/-- Theorem 1a: `S5_inv` is the exact left-inverse of `S5`. -/
theorem s5_bijective_left (x : BitVec 5) : S5_inv (S5 x) = x := by
  decide +revert

/-- Theorem 1b: `S5_inv` is the exact right-inverse of `S5`. -/
theorem s5_bijective_right (y : BitVec 5) : S5 (S5_inv y) = y := by
  decide +revert

/-- Theorem 2: `S5` has zero fixed points across all 32 elements of GF(2^5). -/
theorem s5_zero_fixed_points (x : BitVec 5) : S5 x ≠ x := by
  unfold S5 bit pack5
  bv_decide

/-- Exhaustive DDT entry count for `(dx, dy)` using `S5_tbl` (proved equal to `S5`). -/
def ddtCount (dx dy : BitVec 5) : Nat :=
  (List.finRange 32).foldl (fun acc i =>
    let x : BitVec 5 := BitVec.ofFin i
    if (S5_tbl x ^^^ S5_tbl (x ^^^ dx)) == dy then acc + 1 else acc) 0

/-- Theorem 3: `S5` is strictly Almost Perfect Nonlinear (`DU = 2` optimal). -/
theorem s5_apn_optimal :
    (List.finRange 32).all (fun dx =>
      dx.val == 0 ||
      (List.finRange 32).all (fun dy =>
        ddtCount (BitVec.ofFin dx) (BitVec.ofFin dy) ≤ 2)) = true := by
  decide

/-- Parity (mod 2 dot product) of two 5-bit vectors. -/
def parity5 (a b : BitVec 5) : Bool :=
  let m := a &&& b
  xor (xor (xor (xor (m.getLsbD 0) (m.getLsbD 1)) (m.getLsbD 2)) (m.getLsbD 3)) (m.getLsbD 4)

/-- Number of inputs `x` where `⟨α, x⟩ = ⟨β, S5(x)⟩`. -/
def latMatches (a b : BitVec 5) : Nat :=
  (List.finRange 32).foldl (fun acc i =>
    let x : BitVec 5 := BitVec.ofFin i
    if parity5 a x == parity5 b (S5_tbl x) then acc + 1 else acc) 0

/-- Theorem 4: `S5` is strictly Almost Bent (`|LAT| ≤ 4`, Welch bound optimal:
    every nonzero mask pair has between 12 and 20 agreements out of 32). -/
theorem s5_ab_welch_optimal :
    (List.finRange 32).all (fun a =>
      (List.finRange 32).all (fun b =>
        b.val == 0 ||
        let m := latMatches (BitVec.ofFin a) (BitVec.ofFin b)
        12 ≤ m && m ≤ 20)) = true := by
  decide

/-- BitVec-native `S5_inv` using `if` chain (fully bit-blastable by `bv_decide`). -/
def S5_inv_bv (y : BitVec 5) : BitVec 5 :=
  if y == 0#5  then 22#5 else if y == 1#5  then 15#5 else if y == 2#5  then 6#5  else if y == 3#5  then 18#5 else
  if y == 4#5  then 30#5 else if y == 5#5  then 21#5 else if y == 6#5  then 27#5 else if y == 7#5  then 17#5 else
  if y == 8#5  then 31#5 else if y == 9#5  then 25#5 else if y == 10#5 then 5#5  else if y == 11#5 then 13#5 else
  if y == 12#5 then 9#5  else if y == 13#5 then 20#5 else if y == 14#5 then 23#5 else if y == 15#5 then 8#5  else
  if y == 16#5 then 14#5 else if y == 17#5 then 7#5  else if y == 18#5 then 29#5 else if y == 19#5 then 11#5 else
  if y == 20#5 then 1#5  else if y == 21#5 then 0#5  else if y == 22#5 then 10#5 else if y == 23#5 then 24#5 else
  if y == 24#5 then 28#5 else if y == 25#5 then 19#5 else if y == 26#5 then 3#5  else if y == 27#5 then 16#5 else
  if y == 28#5 then 12#5 else if y == 29#5 then 2#5  else if y == 30#5 then 26#5 else 4#5

/-- Lemma: `S5_inv_bv` is the exact inverse of `S5` on all 32 inputs. -/
theorem s5_inv_bv_eq (y : BitVec 5) : S5 (S5_inv_bv y) = y := by
  unfold S5 S5_inv_bv bit pack5
  bv_decide

/-- Theorem 5: `S5` achieves optimal Boomerang Uniformity `BCT = 2`!
    Formally: for EVERY nonzero `(dx, dy)` and EVERY three distinct inputs
    `x1, x2, x3 ∈ BitVec 5`, at most 2 of them can satisfy the boomerang
    return equation `S5⁻¹(S5(x) ⊕ dy) ⊕ S5⁻¹(S5(x ⊕ dx) ⊕ dy) = dx`.
    Proved directly on the 7-AND Gold APN circuit `S5` via `bv_decide` (LRAT)! -/
theorem s5_bct_optimal (dx dy x1 x2 x3 : BitVec 5)
    (hdx : dx ≠ 0#5) (hdy : dy ≠ 0#5)
    (h12 : x1 ≠ x2) (h13 : x1 ≠ x3) (h23 : x2 ≠ x3)
    (hb1 : (S5_inv_bv (S5 x1 ^^^ dy) ^^^ S5_inv_bv (S5 (x1 ^^^ dx) ^^^ dy)) = dx)
    (hb2 : (S5_inv_bv (S5 x2 ^^^ dy) ^^^ S5_inv_bv (S5 (x2 ^^^ dx) ^^^ dy)) = dx) :
    (S5_inv_bv (S5 x3 ^^^ dy) ^^^ S5_inv_bv (S5 (x3 ^^^ dx) ^^^ dy)) ≠ dx := by
  unfold S5 S5_inv_bv bit pack5 at *
  bv_decide

/-- Multiplication by 2 in GF(2^5) / (x^5 + x^2 + 1). -/
def m2 (x : BitVec 5) : BitVec 5 :=
  pack5 (bit x 4) (bit x 0) (bit x 1 ^^^ bit x 4) (bit x 2) (bit x 3)

/-- Multiplication by 16 in GF(2^5) / (x^5 + x^2 + 1). -/
def m16 (x : BitVec 5) : BitVec 5 :=
  pack5 (bit x 1 ^^^ bit x 4) (bit x 2) (bit x 1 ^^^ bit x 3 ^^^ bit x 4)
        (bit x 2 ^^^ bit x 4) (bit x 0 ^^^ bit x 3)

/-- Local 2x2 plaquette Hadamard-MDS diffusion `H(a, b, c, d)` of `IronCA-640 v3`. -/
def H_mds (a b c d : BitVec 5) : BitVec 5 × BitVec 5 × BitVec 5 × BitVec 5 :=
  let m2u  := m2 (b ^^^ d)
  let m2v  := m2 (a ^^^ c)
  let m16p := m16 (c ^^^ d)
  let m16q := m16 (a ^^^ b)
  (a ^^^ m2u ^^^ m16p,
   b ^^^ m2v ^^^ m16p,
   c ^^^ m2u ^^^ m16q,
   d ^^^ m2v ^^^ m16q)

/-- Pure branchless BitVec `m2` and `m16` over GF(2^5) / (x^5 + x^2 + 1) (zero `if`). -/
def m2_bv (x : BitVec 5) : BitVec 5 :=
  let hi := x >>> 4
  (x <<< 1) ^^^ (hi <<< 2) ^^^ hi

def m16_bv (x : BitVec 5) : BitVec 5 :=
  m2_bv (m2_bv (m2_bv (m2_bv x)))

/-- Lemma: Bit-level RTL wiring `m2` and `m16` are 100% identical to GF(2^5) `m2_bv` / `m16_bv`. -/
theorem m2_m16_eq_gf25 (x : BitVec 5) : m2 x = m2_bv x ∧ m16 x = m16_bv x := by
  decide +revert

/-- Component outputs of the 2x2 plaquette Hadamard-MDS diffusion `H(a,b,c,d)`. -/
def H0 (a b c d : BitVec 5) : BitVec 5 := a ^^^ m2_bv (b ^^^ d) ^^^ m16_bv (c ^^^ d)
def H1 (a b c d : BitVec 5) : BitVec 5 := b ^^^ m2_bv (a ^^^ c) ^^^ m16_bv (c ^^^ d)
def H2 (a b c d : BitVec 5) : BitVec 5 := c ^^^ m2_bv (b ^^^ d) ^^^ m16_bv (a ^^^ b)
def H3 (a b c d : BitVec 5) : BitVec 5 := d ^^^ m2_bv (a ^^^ c) ^^^ m16_bv (a ^^^ b)

/-- Theorem 6a–d: `H_mds` is strictly self-inverse (`H(H(v)) = v`) across all 2^20 plaquettes. -/
theorem h_mds_involutive_0 (a b c d : BitVec 5) :
    H0 (H0 a b c d) (H1 a b c d) (H2 a b c d) (H3 a b c d) = a := by
  unfold H0 H1 H2 H3 m16_bv m2_bv; bv_decide

theorem h_mds_involutive_1 (a b c d : BitVec 5) :
    H1 (H0 a b c d) (H1 a b c d) (H2 a b c d) (H3 a b c d) = b := by
  unfold H0 H1 H2 H3 m16_bv m2_bv; bv_decide

theorem h_mds_involutive_2 (a b c d : BitVec 5) :
    H2 (H0 a b c d) (H1 a b c d) (H2 a b c d) (H3 a b c d) = c := by
  unfold H0 H1 H2 H3 m16_bv m2_bv; bv_decide

theorem h_mds_involutive_3 (a b c d : BitVec 5) :
    H3 (H0 a b c d) (H1 a b c d) (H2 a b c d) (H3 a b c d) = d := by
  unfold H0 H1 H2 H3 m16_bv m2_bv; bv_decide

/-- Indicator (0 or 1 in `BitVec 4`) for whether a 5-bit cell is nonzero. -/
def nzBit (x : BitVec 5) : BitVec 4 :=
  if x == 0#5 then 0#4 else 1#4

/-- Theorem 7: `H_mds` achieves the maximum possible MDS branch number 5
    across all 2^20 - 1 nonzero 2x2 plaquettes. -/
theorem h_mds_branch_number_5 (a b c d : BitVec 5)
    (hnz : a ≠ 0#5 ∨ b ≠ 0#5 ∨ c ≠ 0#5 ∨ d ≠ 0#5) :
    nzBit a + nzBit b + nzBit c + nzBit d +
    nzBit (H0 a b c d) + nzBit (H1 a b c d) + nzBit (H2 a b c d) + nzBit (H3 a b c d) ≥ 5#4 := by
  unfold H0 H1 H2 H3 m16_bv m2_bv nzBit
  bv_decide

/-- 5-bit cyclic left rotation by `s ∈ {0, 1, 2, 3}` used in `IronCA-640 v3`. -/
def rot5 (x : BitVec 5) (s : Nat) : BitVec 5 :=
  match s % 5 with
  | 0 => x
  | 1 => pack5 (bit x 4) (bit x 0) (bit x 1) (bit x 2) (bit x 3)
  | 2 => pack5 (bit x 3) (bit x 4) (bit x 0) (bit x 1) (bit x 2)
  | 3 => pack5 (bit x 2) (bit x 3) (bit x 4) (bit x 0) (bit x 1)
  | _ => pack5 (bit x 1) (bit x 2) (bit x 3) (bit x 4) (bit x 0)

/-- Reduced 40-XOR shadow update on a pair of column parities `(p0, p1)`. -/
def colParityStep (p0 p1 : BitVec 5) : BitVec 5 × BitVec 5 :=
  let t := m16 (p0 ^^^ p1)
  (p0 ^^^ t, p1 ^^^ t)

/-- Theorem 8a: Exact Algebraic Column-Parity Homomorphism of `H_mds` —
    `m2` cancels identically vertically, so column XOR parities after `H_mds`
    depend ONLY on the input column XOR parities `(a ⊕ c, b ⊕ d)`. -/
theorem h_column_parity_homomorphism (a b c d : BitVec 5) :
    let r := H_mds a b c d
    let s := colParityStep (a ^^^ c) (b ^^^ d)
    (r.1 ^^^ r.2.2.1) = s.1 ∧ (r.2.1 ^^^ r.2.2.2) = s.2 := by
  dsimp only [H_mds, colParityStep, m2, m16, bit, pack5]
  bv_decide

/-- Theorem 8b: The column-parity shadow step is strictly self-inverse,
    and `rot5` commutes with XOR (so column-parity tracking commutes with
    both vertical shear and column bit-rotation). -/
theorem col_parity_involutive_and_rot_linear (p0 p1 x y : BitVec 5) :
    let s := colParityStep p0 p1
    let u := colParityStep s.1 s.2
    u.1 = p0 ∧ u.2 = p1 ∧
    rot5 (x ^^^ y) 1 = (rot5 x 1 ^^^ rot5 y 1) ∧
    rot5 (x ^^^ y) 2 = (rot5 x 2 ^^^ rot5 y 2) ∧
    rot5 (x ^^^ y) 3 = (rot5 x 3 ^^^ rot5 y 3) := by
  dsimp only [colParityStep, m16, rot5, bit, pack5]
  bv_decide

/-- Theorem 8c: Any nonzero fault `e ≠ 0` injected into ANY single cell of an
    8-row column strictly perturbs that column's XOR parity (`p' ≠ p`),
    guaranteeing 100% single-cell laser fault detection. -/
theorem single_cell_fault_detected (c0 c1 c2 c3 c4 c5 c6 c7 e : BitVec 5) (he : e ≠ 0#5) :
    ((c0 ^^^ e) ^^^ c1 ^^^ c2 ^^^ c3 ^^^ c4 ^^^ c5 ^^^ c6 ^^^ c7) ≠
    (c0 ^^^ c1 ^^^ c2 ^^^ c3 ^^^ c4 ^^^ c5 ^^^ c6 ^^^ c7) := by
  bv_decide

end IronCA640v3
