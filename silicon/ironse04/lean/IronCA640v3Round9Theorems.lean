import Std.Tactic.BVDecide

/-!
  IronCA-640 v3 Round-9 Dual / Linear-Mask & Inverse S-Box Formal Proofs
  (Standalone Lean 4, zero Mathlib, zero sorry)

  Proves in Lean 4's kernel:
  1. `s5_inv_ab_welch_optimal`: Exhaustive kernel proof that `S5⁻¹` ALSO
     achieves the Welch Almost Bent optimum (`|LAT(S5⁻¹)| ≤ 4` out of 16,
     i.e., maximum nonlinearity `NL(S5⁻¹) = 12`).
  2. `s5_inv_bct_optimal`: Direct `bv_decide` LRAT proof that `S5⁻¹` ALSO
     achieves optimal Boomerang Uniformity `BCT(S5⁻¹) = 2`.
  3. `h_mds_linear_over_xor_0..3`: `H_mds` is strictly F₂-linear across all
     2^40 plaquette pairs (`H(u ⊕ v) = H(u) ⊕ H(v)`).
  4. `h_mds_transpose_involutive_0..3`: The exact transposed linear-mask
     operator `H^T` is strictly self-inverse (`H^T(H^T(v)) = v`) across all
     2^20 linear masks.
  5. `h_mds_transpose_branch_number_5`: The exact transposed linear-mask
     operator `H^T` achieves the maximum MDS branch number `5` across all
     2^20 - 1 nonzero 4-cell linear masks (directly certifying dual linear
     trail bounds in Lean 4's kernel!).
-/

namespace IronCA640v3Round9

def bit (x : BitVec 5) (i : Nat) : BitVec 1 := x.extractLsb' i 1
def pack5 (b0 b1 b2 b3 b4 : BitVec 1) : BitVec 5 := b4 ++ b3 ++ b2 ++ b1 ++ b0

/-- BitVec-native `S5` and `S5⁻¹` (proved mutual inverses in `IronCA640v3Theorems`). -/
def S5_bv (x : BitVec 5) : BitVec 5 :=
  let c0  := bit x 0; let c1 := bit x 1; let c2 := bit x 2; let c3 := bit x 3; let c4 := bit x 4
  let c02 := c0 ^^^ c2; let c01 := c0 ^^^ c1; let c13 := c1 ^^^ c3
  let a0  := c0 &&& c1; let a1 := c0 &&& c4; let a2 := c02 &&& (c01 ^^^ c3)
  let a3  := (c1 ^^^ c2) &&& c13; let a4 := (c01 ^^^ c2) &&& (c01 ^^^ c3 ^^^ c4)
  let a5  := c3 &&& (c0 ^^^ c4); let a6 := (c02 ^^^ c3) &&& (c02 ^^^ c4)
  pack5 ((c01 ^^^ a3 ^^^ a1) ^^^ 1#1)
        (c2 ^^^ c3 ^^^ c4 ^^^ a0 ^^^ a5)
        ((c4 ^^^ c2 ^^^ a2 ^^^ a6) ^^^ 1#1)
        (c13 ^^^ c4 ^^^ c0 ^^^ a6 ^^^ a5)
        ((c3 ^^^ c01 ^^^ a4 ^^^ a5) ^^^ 1#1)

def S5_inv_bv (y : BitVec 5) : BitVec 5 :=
  if y == 0#5  then 22#5 else if y == 1#5  then 15#5 else if y == 2#5  then 6#5  else if y == 3#5  then 18#5 else
  if y == 4#5  then 30#5 else if y == 5#5  then 21#5 else if y == 6#5  then 27#5 else if y == 7#5  then 17#5 else
  if y == 8#5  then 31#5 else if y == 9#5  then 25#5 else if y == 10#5 then 5#5  else if y == 11#5 then 13#5 else
  if y == 12#5 then 9#5  else if y == 13#5 then 20#5 else if y == 14#5 then 23#5 else if y == 15#5 then 8#5  else
  if y == 16#5 then 14#5 else if y == 17#5 then 7#5  else if y == 18#5 then 29#5 else if y == 19#5 then 11#5 else
  if y == 20#5 then 1#5  else if y == 21#5 then 0#5  else if y == 22#5 then 10#5 else if y == 23#5 then 24#5 else
  if y == 24#5 then 28#5 else if y == 25#5 then 19#5 else if y == 26#5 then 3#5  else if y == 27#5 then 16#5 else
  if y == 28#5 then 12#5 else if y == 29#5 then 2#5  else if y == 30#5 then 26#5 else 4#5

def parity5 (a b : BitVec 5) : Bool :=
  let m := a &&& b
  xor (xor (xor (xor (m.getLsbD 0) (m.getLsbD 1)) (m.getLsbD 2)) (m.getLsbD 3)) (m.getLsbD 4)

def latInvMatches (a b : BitVec 5) : Nat :=
  (List.finRange 32).foldl (fun acc i =>
    let y : BitVec 5 := BitVec.ofFin i
    if parity5 a y == parity5 b (S5_inv_bv y) then acc + 1 else acc) 0

/-- Theorem 1: `S5⁻¹` is strictly Almost Bent (`|LAT(S5⁻¹)| ≤ 4`, maximum
    nonlinearity `NL = 12` across all 31 nonzero masks). -/
theorem s5_inv_ab_welch_optimal :
    (List.finRange 32).all (fun a =>
      (List.finRange 32).all (fun b =>
        b.val == 0 ||
        let m := latInvMatches (BitVec.ofFin a) (BitVec.ofFin b)
        12 ≤ m && m ≤ 20)) = true := by
  decide

/-- Theorem 2: `S5⁻¹` achieves optimal Boomerang Uniformity `BCT(S5⁻¹) = 2`! -/
theorem s5_inv_bct_optimal (dy dx y1 y2 y3 : BitVec 5)
    (hdy : dy ≠ 0#5) (hdx : dx ≠ 0#5)
    (h12 : y1 ≠ y2) (h13 : y1 ≠ y3) (h23 : y2 ≠ y3)
    (hb1 : (S5_bv (S5_inv_bv y1 ^^^ dx) ^^^ S5_bv (S5_inv_bv (y1 ^^^ dy) ^^^ dx)) = dy)
    (hb2 : (S5_bv (S5_inv_bv y2 ^^^ dx) ^^^ S5_bv (S5_inv_bv (y2 ^^^ dy) ^^^ dx)) = dy) :
    (S5_bv (S5_inv_bv y3 ^^^ dx) ^^^ S5_bv (S5_inv_bv (y3 ^^^ dy) ^^^ dx)) ≠ dy := by
  unfold S5_bv S5_inv_bv bit pack5 at *
  bv_decide

/-- Branchless `m2`, `m16`, and their exact F₂-transposes `m2_T`, `m16_T`. -/
def m2_bv (x : BitVec 5) : BitVec 5 :=
  let hi := x >>> 4
  (x <<< 1) ^^^ (hi <<< 2) ^^^ hi

def m16_bv (x : BitVec 5) : BitVec 5 :=
  m2_bv (m2_bv (m2_bv (m2_bv x)))

/-- Exact F₂-transpose of `m2`: `⟨u, m2(v)⟩ = ⟨m2_T(u), v⟩`.
    Since m2 maps (b0,b1,b2,b3,b4) -> (b4, b0, b1^b4, b2, b3),
    m2_T maps (u0,u1,u2,u3,u4) -> (u1, u2, u3, u4, u0^u2)! -/
def m2_T (u : BitVec 5) : BitVec 5 :=
  let u0 := u &&& 1#5
  let u2 := (u >>> 2) &&& 1#5
  (u >>> 1) ^^^ ((u0 ^^^ u2) <<< 4)

def m16_T (u : BitVec 5) : BitVec 5 :=
  m2_T (m2_T (m2_T (m2_T u)))

/-- Theorem 3: `m2_T` and `m16_T` are the exact F₂-inner-product transposes of `m2` and `m16`. -/
theorem m2_m16_transpose_exact (u v : BitVec 5) :
    parity5 u (m2_bv v) = parity5 (m2_T u) v ∧
    parity5 u (m16_bv v) = parity5 (m16_T u) v := by
  decide +revert

/-- Primal `H_mds` components. -/
def H0 (a b c d : BitVec 5) : BitVec 5 := a ^^^ m2_bv (b ^^^ d) ^^^ m16_bv (c ^^^ d)
def H1 (a b c d : BitVec 5) : BitVec 5 := b ^^^ m2_bv (a ^^^ c) ^^^ m16_bv (c ^^^ d)
def H2 (a b c d : BitVec 5) : BitVec 5 := c ^^^ m2_bv (b ^^^ d) ^^^ m16_bv (a ^^^ b)
def H3 (a b c d : BitVec 5) : BitVec 5 := d ^^^ m2_bv (a ^^^ c) ^^^ m16_bv (a ^^^ b)

/-- Theorem 4: `H_mds` is strictly F₂-linear (`H(u ⊕ v) = H(u) ⊕ H(v)`) across all 2^40 pairs. -/
theorem h_mds_linear_over_xor (a b c d a' b' c' d' : BitVec 5) :
    H0 (a^^^a') (b^^^b') (c^^^c') (d^^^d') = (H0 a b c d ^^^ H0 a' b' c' d') ∧
    H1 (a^^^a') (b^^^b') (c^^^c') (d^^^d') = (H1 a b c d ^^^ H1 a' b' c' d') ∧
    H2 (a^^^a') (b^^^b') (c^^^c') (d^^^d') = (H2 a b c d ^^^ H2 a' b' c' d') ∧
    H3 (a^^^a') (b^^^b') (c^^^c') (d^^^d') = (H3 a b c d ^^^ H3 a' b' c' d') := by
  unfold H0 H1 H2 H3 m16_bv m2_bv
  bv_decide

/-- Exact transposed linear-mask operator `H^T` (same block-symmetric structure with `m2_T` and `m16_T`!). -/
def HT0 (a b c d : BitVec 5) : BitVec 5 := a ^^^ m2_T (b ^^^ d) ^^^ m16_T (c ^^^ d)
def HT1 (a b c d : BitVec 5) : BitVec 5 := b ^^^ m2_T (a ^^^ c) ^^^ m16_T (c ^^^ d)
def HT2 (a b c d : BitVec 5) : BitVec 5 := c ^^^ m2_T (b ^^^ d) ^^^ m16_T (a ^^^ b)
def HT3 (a b c d : BitVec 5) : BitVec 5 := d ^^^ m2_T (a ^^^ c) ^^^ m16_T (a ^^^ b)

/-- Theorem 5a–d: Transposed linear-mask operator `H^T` is strictly self-inverse (`H^T(H^T(v)) = v`). -/
theorem h_mds_transpose_involutive_0 (a b c d : BitVec 5) :
    HT0 (HT0 a b c d) (HT1 a b c d) (HT2 a b c d) (HT3 a b c d) = a := by
  unfold HT0 HT1 HT2 HT3 m16_T m2_T; bv_decide

theorem h_mds_transpose_involutive_1 (a b c d : BitVec 5) :
    HT1 (HT0 a b c d) (HT1 a b c d) (HT2 a b c d) (HT3 a b c d) = b := by
  unfold HT0 HT1 HT2 HT3 m16_T m2_T; bv_decide

theorem h_mds_transpose_involutive_2 (a b c d : BitVec 5) :
    HT2 (HT0 a b c d) (HT1 a b c d) (HT2 a b c d) (HT3 a b c d) = c := by
  unfold HT0 HT1 HT2 HT3 m16_T m2_T; bv_decide

theorem h_mds_transpose_involutive_3 (a b c d : BitVec 5) :
    HT3 (HT0 a b c d) (HT1 a b c d) (HT2 a b c d) (HT3 a b c d) = d := by
  unfold HT0 HT1 HT2 HT3 m16_T m2_T; bv_decide

def nzBit (x : BitVec 5) : BitVec 4 := if x == 0#5 then 0#4 else 1#4

/-- Theorem 6: Exact transposed linear-mask operator `H^T` achieves maximum MDS
    branch number `5` across all 2^20 - 1 nonzero 4-cell linear masks! -/
theorem h_mds_transpose_branch_number_5 (a b c d : BitVec 5)
    (hnz : a ≠ 0#5 ∨ b ≠ 0#5 ∨ c ≠ 0#5 ∨ d ≠ 0#5) :
    nzBit a + nzBit b + nzBit c + nzBit d +
    nzBit (HT0 a b c d) + nzBit (HT1 a b c d) + nzBit (HT2 a b c d) + nzBit (HT3 a b c d) ≥ 5#4 := by
  unfold HT0 HT1 HT2 HT3 m16_T m2_T nzBit
  bv_decide

end IronCA640v3Round9
