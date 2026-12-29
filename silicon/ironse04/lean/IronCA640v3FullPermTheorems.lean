import Std.Tactic.BVDecide

/-!
  IronCA-640 v3 Concrete Full-640-Bit 16-Round Permutation, Universal
  Bijectivity & Canonical 5-Bitplane KAT Theorems
  (Standalone Lean 4, zero Mathlib, zero sorry, zero native_decide)

  Implements the exact concrete 640-bit (`10 × UInt64` bitplane) 16-round
  `IronCA-640 v3` forward and inverse permutations in Lean 4 and proves in
  Lean 4's kernel:

  1. `ironca640_v3_round_indexed_bijective`: Generic round-indexed bijectivity
     for `R_{15} ∘ ... ∘ R_0` vs. `R_0⁻¹ ∘ ... ∘ R_15⁻¹`.
  2. `sbox5Half_universal_bijective`: Universal `2^320`-state left & right
     bijectivity of the concrete bitsliced 7-AND `sbox5Half` and degree-3 ANF
     `sbox5InvHalf` via `bv_decide` (LRAT).
  3. `sbox5InvHalf_matches_scalar_lut`: Exhaustive 32-entry equivalence bridge
     proving `sbox5InvHalf` agrees bit-for-bit with the canonical scalar
     `S5⁻¹` lookup table (`IronCA640v3Theorems.S5_inv`).
  4. `evenMds_and_shift_universal_bijective`: Universal `2^640`-state proof
     that `evenMds` is self-inverse (`evenMds (evenMds s) = s`) and
     `shiftGridM1` / `shiftGridP1` are mutual inverses via `bv_decide`.
  5. `shearRot_universal_bijective`: Universal `2^640`-state left & right
     bijectivity of `shearRotFwd` and `shearRotInv` via `bv_decide`.
  6. `ironca640_v3_concrete_16r_bijective`: **Unconditional universal
     bijectivity of the concrete 640-bit 16-round `IronCA-640 v3` permutation
     over ALL `2^640` states** (`∀ s : State640, P⁻¹(P(s)) = s ∧ P(P⁻¹(s)) = s`).
  7–9. `ironca640_v3_kat0_full_640b`, `ironca640_v3_kat1_full_640b`,
     `ironca640_v3_kat2_full_640b`: Concrete 16-round `IronCA-640 v3` evaluated
     on `KAT0_ALL_ZERO`, `KAT1_BIT0_SET`, and `KAT2_AFFINE_7I_PLUS_3` (alias
     `KAT2_INCR_MOD32`) matches ALL 5 output bitplanes (`640` bits each).
  10. `ironca640_v3_kat_inverse_recovery`: Exact inverse recovery
     `P⁻¹(kat*Out) = kat*In` and both-direction round-trips
     `P⁻¹(P(kat*In)) = kat*In` and `P(P⁻¹(kat*In)) = kat*In` on all 3 KATs.
-/

namespace IronCA640v3FullPerm

/-- Exact 640-bit bitsliced state: 5 bitplanes × (rows 0..3 in `lo`, rows 4..7 in `hi`). -/
structure State640 where
  lo0 : UInt64
  lo1 : UInt64
  lo2 : UInt64
  lo3 : UInt64
  lo4 : UInt64
  hi0 : UInt64
  hi1 : UInt64
  hi2 : UInt64
  hi3 : UInt64
  hi4 : UInt64
  deriving BEq, DecidableEq, Repr

/-- Exact `IronCA-640 v3` 5-bit round constant for `(rnd, r, c)`. -/
def rcCell (rnd r c : Nat) : Nat :=
  let v := (rnd + 1) * 29 + r * 11 + c * 7 + 13
  (v ^^^ (v >>> 5)) &&& 31

def rcWordLoop (rnd b rBase : Nat) : Nat → UInt64 → UInt64
  | 0, acc => acc
  | k + 1, acc =>
    let r := rBase + k / 16
    let c := k % 16
    let bit := ((rcCell rnd r c) >>> b) &&& 1
    let acc' := if bit == 1 then acc ||| ((1 : UInt64) <<< k.toUInt64) else acc
    rcWordLoop rnd b rBase k acc'

def rcWord (rnd b rBase : Nat) : UInt64 :=
  rcWordLoop rnd b rBase 64 0

/-- AddRC layer for round `rnd ∈ {0..15}`. -/
def addRC (rnd : Nat) (s : State640) : State640 :=
  { lo0 := s.lo0 ^^^ rcWord rnd 0 0
    lo1 := s.lo1 ^^^ rcWord rnd 1 0
    lo2 := s.lo2 ^^^ rcWord rnd 2 0
    lo3 := s.lo3 ^^^ rcWord rnd 3 0
    lo4 := s.lo4 ^^^ rcWord rnd 4 0
    hi0 := s.hi0 ^^^ rcWord rnd 0 4
    hi1 := s.hi1 ^^^ rcWord rnd 1 4
    hi2 := s.hi2 ^^^ rcWord rnd 2 4
    hi3 := s.hi3 ^^^ rcWord rnd 3 4
    hi4 := s.hi4 ^^^ rcWord rnd 4 4 }

/-- Exact 7-AND depth-1 Gold APN S-box `S5` on a 64-cell half (bitsliced). -/
def sbox5Half (c0 c1 c2 c3 c4 : UInt64) : UInt64 × UInt64 × UInt64 × UInt64 × UInt64 :=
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
  let p0  := ~~~(c01 ^^^ a3 ^^^ a1)
  let p1  := c2 ^^^ c3 ^^^ c4 ^^^ a0 ^^^ a5
  let p2  := ~~~(c4 ^^^ c2 ^^^ a2 ^^^ a6)
  let p3  := c13 ^^^ c4 ^^^ c0 ^^^ a6 ^^^ a5
  let p4  := ~~~(c3 ^^^ c01 ^^^ a4 ^^^ a5)
  (p0, p1, p2, p3, p4)

/-- Exact bitsliced ANF of `S5⁻¹` on a 64-cell half (algebraic degree 3). -/
def sbox5InvHalf (y0 y1 y2 y3 y4 : UInt64) : UInt64 × UInt64 × UInt64 × UInt64 × UInt64 :=
  let y01  := y0 &&& y1
  let y02  := y0 &&& y2
  let y12  := y1 &&& y2
  let y03  := y0 &&& y3
  let y13  := y1 &&& y3
  let y23  := y2 &&& y3
  let y04  := y0 &&& y4
  let y14  := y1 &&& y4
  let y24  := y2 &&& y4
  let y34  := y3 &&& y4
  let y012 := y01 &&& y2
  let y013 := y01 &&& y3
  let y023 := y02 &&& y3
  let y123 := y12 &&& y3
  let y014 := y01 &&& y4
  let y024 := y02 &&& y4
  let y124 := y12 &&& y4
  let y034 := y03 &&& y4
  let y134 := y13 &&& y4
  let y234 := y23 &&& y4
  let x0 := y0 ^^^ y01 ^^^ y12 ^^^ y3 ^^^ y03 ^^^ y013 ^^^ y023 ^^^ y123 ^^^ y14 ^^^ y24 ^^^ y124 ^^^ y34 ^^^ y034 ^^^ y234
  let x1 := ~~~(y02 ^^^ y03 ^^^ y13 ^^^ y013 ^^^ y23 ^^^ y14 ^^^ y014 ^^^ y24 ^^^ y024 ^^^ y34 ^^^ y134)
  let x2 := ~~~(y01 ^^^ y12 ^^^ y012 ^^^ y03 ^^^ y23 ^^^ y24 ^^^ y124 ^^^ y134)
  let x3 := y0 ^^^ y01 ^^^ y2 ^^^ y012 ^^^ y3 ^^^ y03 ^^^ y13 ^^^ y23 ^^^ y023 ^^^ y4 ^^^ y024 ^^^ y124 ^^^ y34 ^^^ y034
  let x4 := ~~~(y0 ^^^ y1 ^^^ y02 ^^^ y12 ^^^ y03 ^^^ y23 ^^^ y123 ^^^ y4 ^^^ y04 ^^^ y014 ^^^ y024 ^^^ y34 ^^^ y034)
  (x0, x1, x2, x3, x4)

/-- Canonical scalar `S5⁻¹` lookup table (matches `IronCA640v3Theorems.S5_inv`). -/
def s5InvScalarLut (y : Nat) : Nat :=
  match y with
  | 0  => 22 | 1  => 15 | 2  => 6  | 3  => 18
  | 4  => 30 | 5  => 21 | 6  => 27 | 7  => 17
  | 8  => 31 | 9  => 25 | 10 => 5  | 11 => 13
  | 12 => 9  | 13 => 20 | 14 => 23 | 15 => 8
  | 16 => 14 | 17 => 7  | 18 => 29 | 19 => 11
  | 20 => 1  | 21 => 0  | 22 => 10 | 23 => 24
  | 24 => 28 | 25 => 19 | 26 => 3  | 27 => 16
  | 28 => 12 | 29 => 2  | 30 => 26 | _  => 4

def subCellsFwd (s : State640) : State640 :=
  let (l0, l1, l2, l3, l4) := sbox5Half s.lo0 s.lo1 s.lo2 s.lo3 s.lo4
  let (h0, h1, h2, h3, h4) := sbox5Half s.hi0 s.hi1 s.hi2 s.hi3 s.hi4
  { lo0 := l0, lo1 := l1, lo2 := l2, lo3 := l3, lo4 := l4
    hi0 := h0, hi1 := h1, hi2 := h2, hi3 := h3, hi4 := h4 }

def subCellsInv (s : State640) : State640 :=
  let (l0, l1, l2, l3, l4) := sbox5InvHalf s.lo0 s.lo1 s.lo2 s.lo3 s.lo4
  let (h0, h1, h2, h3, h4) := sbox5InvHalf s.hi0 s.hi1 s.hi2 s.hi3 s.hi4
  { lo0 := l0, lo1 := l1, lo2 := l2, lo3 := l3, lo4 := l4
    hi0 := h0, hi1 := h1, hi2 := h2, hi3 := h3, hi4 := h4 }

/-- Exact 2×2 Hadamard-MDS `H(1, 2, 16, 18)` over `GF(2^5)/(x^5 + x^2 + 1)` on a 64-cell half. -/
def mdsPair (x : UInt64) : UInt64 × UInt64 :=
  let ec : UInt64 := 0x5555555555555555
  let er : UInt64 := 0x0000FFFF0000FFFF
  let vt := (x ^^^ (x >>> 16)) &&& er
  let vf := vt ||| (vt <<< 16)
  let u  := ((vf &&& ec) <<< 1) ||| ((vf >>> 1) &&& ec)
  let ht := (x ^^^ (x >>> 1)) &&& ec
  let hf := ht ||| (ht <<< 1)
  let q  := ((hf &&& er) <<< 16) ||| ((hf >>> 16) &&& er)
  (u, q)

def evenMdsHalf (p0 p1 p2 p3 p4 : UInt64) : UInt64 × UInt64 × UInt64 × UInt64 × UInt64 :=
  let (u0, q0) := mdsPair p0
  let (u1, q1) := mdsPair p1
  let (u2, q2) := mdsPair p2
  let (u3, q3) := mdsPair p3
  let (u4, q4) := mdsPair p4
  let o0 := p0 ^^^ u4 ^^^ (q1 ^^^ q4)
  let o1 := p1 ^^^ u0 ^^^ q2
  let o2 := p2 ^^^ (u1 ^^^ u4) ^^^ (q1 ^^^ q3 ^^^ q4)
  let o3 := p3 ^^^ u2 ^^^ (q2 ^^^ q4)
  let o4 := p4 ^^^ u3 ^^^ (q0 ^^^ q3)
  (o0, o1, o2, o3, o4)

def evenMds (s : State640) : State640 :=
  let (l0, l1, l2, l3, l4) := evenMdsHalf s.lo0 s.lo1 s.lo2 s.lo3 s.lo4
  let (h0, h1, h2, h3, h4) := evenMdsHalf s.hi0 s.hi1 s.hi2 s.hi3 s.hi4
  { lo0 := l0, lo1 := l1, lo2 := l2, lo3 := l3, lo4 := l4
    hi0 := h0, hi1 := h1, hi2 := h2, hi3 := h3, hi4 := h4 }

def shiftPlaneM1 (lo hi : UInt64) : UInt64 × UInt64 :=
  let m0 := UInt64.ofBitVec 0xFFFF#64
  let m1 := UInt64.ofBitVec 0x7FFF7FFF7FFF7FFF#64
  let m2 := UInt64.ofBitVec 0x0001000100010001#64
  let nlo := (lo >>> 16) ||| ((hi &&& m0) <<< 48)
  let nhi := (hi >>> 16) ||| ((lo &&& m0) <<< 48)
  let olo := ((nlo >>> 1) &&& m1) ||| ((nlo &&& m2) <<< 15)
  let ohi := ((nhi >>> 1) &&& m1) ||| ((nhi &&& m2) <<< 15)
  (olo, ohi)

def shiftGridM1 (s : State640) : State640 :=
  let (l0, h0) := shiftPlaneM1 s.lo0 s.hi0
  let (l1, h1) := shiftPlaneM1 s.lo1 s.hi1
  let (l2, h2) := shiftPlaneM1 s.lo2 s.hi2
  let (l3, h3) := shiftPlaneM1 s.lo3 s.hi3
  let (l4, h4) := shiftPlaneM1 s.lo4 s.hi4
  { lo0 := l0, lo1 := l1, lo2 := l2, lo3 := l3, lo4 := l4
    hi0 := h0, hi1 := h1, hi2 := h2, hi3 := h3, hi4 := h4 }

def shiftPlaneP1 (lo hi : UInt64) : UInt64 × UInt64 :=
  let m1 := UInt64.ofBitVec 0xFFFEFFFEFFFEFFFE#64
  let m2 := UInt64.ofBitVec 0x0001000100010001#64
  let tlo := ((lo <<< 1) &&& m1) ||| ((lo >>> 15) &&& m2)
  let thi := ((hi <<< 1) &&& m1) ||| ((hi >>> 15) &&& m2)
  ((tlo <<< 16) ||| (thi >>> 48), (thi <<< 16) ||| (tlo >>> 48))

def shiftGridP1 (s : State640) : State640 :=
  let (l0, h0) := shiftPlaneP1 s.lo0 s.hi0
  let (l1, h1) := shiftPlaneP1 s.lo1 s.hi1
  let (l2, h2) := shiftPlaneP1 s.lo2 s.hi2
  let (l3, h3) := shiftPlaneP1 s.lo3 s.hi3
  let (l4, h4) := shiftPlaneP1 s.lo4 s.hi4
  { lo0 := l0, lo1 := l1, lo2 := l2, lo3 := l3, lo4 := l4
    hi0 := h0, hi1 := h1, hi2 := h2, hi3 := h3, hi4 := h4 }

def shearPlaneFwd (lo hi : UInt64) : UInt64 × UInt64 :=
  let ec := UInt64.ofBitVec 0x5555555555555555#64
  let oc := UInt64.ofBitVec 0xAAAAAAAAAAAAAAAA#64
  ((lo &&& ec) ||| ((lo &&& oc) <<< 16) ||| ((hi &&& oc) >>> 48),
   (hi &&& ec) ||| ((hi &&& oc) <<< 16) ||| ((lo &&& oc) >>> 48))

def shearPlaneInv (lo hi : UInt64) : UInt64 × UInt64 :=
  let ec := UInt64.ofBitVec 0x5555555555555555#64
  let oc := UInt64.ofBitVec 0xAAAAAAAAAAAAAAAA#64
  let m0 := UInt64.ofBitVec 0xFFFF#64
  ((lo &&& ec) ||| ((lo &&& oc) >>> 16) ||| (((hi &&& oc) &&& m0) <<< 48),
   (hi &&& ec) ||| ((hi &&& oc) >>> 16) ||| (((lo &&& oc) &&& m0) <<< 48))

def rotHalfFwd (p0 p1 p2 p3 p4 : UInt64) : UInt64 × UInt64 × UInt64 × UInt64 × UInt64 :=
  let c0 := UInt64.ofBitVec 0x1111111111111111#64
  let c1 := UInt64.ofBitVec 0x2222222222222222#64
  let c2 := UInt64.ofBitVec 0x4444444444444444#64
  let c3 := UInt64.ofBitVec 0x8888888888888888#64
  ((p0 &&& c0) ||| (p4 &&& c1) ||| (p3 &&& c2) ||| (p2 &&& c3),
   (p1 &&& c0) ||| (p0 &&& c1) ||| (p4 &&& c2) ||| (p3 &&& c3),
   (p2 &&& c0) ||| (p1 &&& c1) ||| (p0 &&& c2) ||| (p4 &&& c3),
   (p3 &&& c0) ||| (p2 &&& c1) ||| (p1 &&& c2) ||| (p0 &&& c3),
   (p4 &&& c0) ||| (p3 &&& c1) ||| (p2 &&& c2) ||| (p1 &&& c3))

def rotHalfInv (p0 p1 p2 p3 p4 : UInt64) : UInt64 × UInt64 × UInt64 × UInt64 × UInt64 :=
  let c0 := UInt64.ofBitVec 0x1111111111111111#64
  let c1 := UInt64.ofBitVec 0x2222222222222222#64
  let c2 := UInt64.ofBitVec 0x4444444444444444#64
  let c3 := UInt64.ofBitVec 0x8888888888888888#64
  ((p0 &&& c0) ||| (p1 &&& c1) ||| (p2 &&& c2) ||| (p3 &&& c3),
   (p1 &&& c0) ||| (p2 &&& c1) ||| (p3 &&& c2) ||| (p4 &&& c3),
   (p2 &&& c0) ||| (p3 &&& c1) ||| (p4 &&& c2) ||| (p0 &&& c3),
   (p3 &&& c0) ||| (p4 &&& c1) ||| (p0 &&& c2) ||| (p1 &&& c3),
   (p4 &&& c0) ||| (p0 &&& c1) ||| (p1 &&& c2) ||| (p2 &&& c3))

def shearColsFwd (s : State640) : State640 :=
  let (sl0, sh0) := shearPlaneFwd s.lo0 s.hi0
  let (sl1, sh1) := shearPlaneFwd s.lo1 s.hi1
  let (sl2, sh2) := shearPlaneFwd s.lo2 s.hi2
  let (sl3, sh3) := shearPlaneFwd s.lo3 s.hi3
  let (sl4, sh4) := shearPlaneFwd s.lo4 s.hi4
  { lo0 := sl0, lo1 := sl1, lo2 := sl2, lo3 := sl3, lo4 := sl4
    hi0 := sh0, hi1 := sh1, hi2 := sh2, hi3 := sh3, hi4 := sh4 }

def shearColsInv (s : State640) : State640 :=
  let (sl0, sh0) := shearPlaneInv s.lo0 s.hi0
  let (sl1, sh1) := shearPlaneInv s.lo1 s.hi1
  let (sl2, sh2) := shearPlaneInv s.lo2 s.hi2
  let (sl3, sh3) := shearPlaneInv s.lo3 s.hi3
  let (sl4, sh4) := shearPlaneInv s.lo4 s.hi4
  { lo0 := sl0, lo1 := sl1, lo2 := sl2, lo3 := sl3, lo4 := sl4
    hi0 := sh0, hi1 := sh1, hi2 := sh2, hi3 := sh3, hi4 := sh4 }

def rotColsFwd (s : State640) : State640 :=
  let (l0, l1, l2, l3, l4) := rotHalfFwd s.lo0 s.lo1 s.lo2 s.lo3 s.lo4
  let (h0, h1, h2, h3, h4) := rotHalfFwd s.hi0 s.hi1 s.hi2 s.hi3 s.hi4
  { lo0 := l0, lo1 := l1, lo2 := l2, lo3 := l3, lo4 := l4
    hi0 := h0, hi1 := h1, hi2 := h2, hi3 := h3, hi4 := h4 }

def rotColsInv (s : State640) : State640 :=
  let (l0, l1, l2, l3, l4) := rotHalfInv s.lo0 s.lo1 s.lo2 s.lo3 s.lo4
  let (h0, h1, h2, h3, h4) := rotHalfInv s.hi0 s.hi1 s.hi2 s.hi3 s.hi4
  { lo0 := l0, lo1 := l1, lo2 := l2, lo3 := l3, lo4 := l4
    hi0 := h0, hi1 := h1, hi2 := h2, hi3 := h3, hi4 := h4 }

def shearRotFwd (s : State640) : State640 := rotColsFwd (shearColsFwd s)
def shearRotInv (s : State640) : State640 := shearColsInv (rotColsInv s)

/-- Single concrete forward round `R_rnd` of `IronCA-640 v3`. -/
def ironcaV3RoundFwd (rnd : Nat) (s : State640) : State640 :=
  shearRotFwd (shiftGridP1 (evenMds (shiftGridM1 (evenMds (subCellsFwd (addRC rnd s))))))

/-- Single concrete inverse round `R_rnd⁻¹` of `IronCA-640 v3`. -/
def ironcaV3RoundInv (rnd : Nat) (s : State640) : State640 :=
  addRC rnd (subCellsInv (evenMds (shiftGridP1 (evenMds (shiftGridM1 (shearRotInv s))))))

/-- Round-indexed forward composition `f_{n-1} ∘ ... ∘ f_0`. -/
def applyRoundsFwd {α : Type} (f : Nat → α → α) : Nat → α → α
  | 0, x => x
  | n + 1, x => f n (applyRoundsFwd f n x)

/-- Round-indexed inverse composition `g_0 ∘ ... ∘ g_{n-1}`. -/
def applyRoundsInv {α : Type} (g : Nat → α → α) : Nat → α → α
  | 0, x => x
  | n + 1, x => applyRoundsInv g n (g n x)

/-- Full 16-round `IronCA-640 v3` forward permutation (`R_15 ∘ ... ∘ R_0`). -/
def ironcaV3Fwd16 (s : State640) : State640 :=
  applyRoundsFwd ironcaV3RoundFwd 16 s

/-- Full 16-round `IronCA-640 v3` inverse permutation (`R_0⁻¹ ∘ ... ∘ R_15⁻¹`). -/
def ironcaV3Inv16 (s : State640) : State640 :=
  applyRoundsInv ironcaV3RoundInv 16 s

/-- Theorem 101 (Class E): Generic Round-Indexed Bijectivity —
    For any round-indexed family `(rFwd r, rInv r)` where each round `r` is
    invertible, the 16-round forward composition `R_15 ∘ ... ∘ R_0` and
    reverse-order inverse `R_0⁻¹ ∘ ... ∘ R_15⁻¹` are mutual inverses. -/
theorem ironca640_v3_round_indexed_bijective {α : Type}
    (rFwd rInv : Nat → α → α)
    (hfg : ∀ r x, rFwd r (rInv r x) = x)
    (hgf : ∀ r x, rInv r (rFwd r x) = x) :
    (∀ x, applyRoundsInv rInv 16 (applyRoundsFwd rFwd 16 x) = x) ∧
    (∀ x, applyRoundsFwd rFwd 16 (applyRoundsInv rInv 16 x) = x) := by
  have leftInv : ∀ n x, applyRoundsInv rInv n (applyRoundsFwd rFwd n x) = x := by
    intro n
    induction n with
    | zero => intro x; rfl
    | succ k ih =>
      intro x
      simp only [applyRoundsFwd, applyRoundsInv, hgf, ih]
  have rightInv : ∀ n x, applyRoundsFwd rFwd n (applyRoundsInv rInv n x) = x := by
    intro n
    induction n with
    | zero => intro x; rfl
    | succ k ih =>
      intro x
      simp only [applyRoundsFwd, applyRoundsInv, ih, hfg]
  exact ⟨leftInv 16, rightInv 16⟩

private theorem u64_xor_cancel (x c : UInt64) : (x ^^^ c) ^^^ c = x := by
  bv_decide

private theorem addRC_involutive (rnd : Nat) (s : State640) :
    addRC rnd (addRC rnd s) = s := by
  cases s
  simp only [addRC, u64_xor_cancel]

/-- Theorem 102 (Class A): Universal `2^320`-State Bitsliced `S5` / `S5⁻¹` Bijectivity —
    Proves via LRAT `bv_decide` that the concrete bitsliced 7-AND Gold APN
    circuit `sbox5Half` and the degree-3 ANF `sbox5InvHalf` are exact left
    and right inverses across ALL `2^320` 64-cell half-states. -/
theorem sbox5Half_universal_bijective (c0 c1 c2 c3 c4 : UInt64) :
    (let t := sbox5Half c0 c1 c2 c3 c4
     sbox5InvHalf t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2 = (c0, c1, c2, c3, c4)) ∧
    (let t := sbox5InvHalf c0 c1 c2 c3 c4
     sbox5Half t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2 = (c0, c1, c2, c3, c4)) := by
  dsimp only [sbox5Half, sbox5InvHalf]
  simp only [Prod.mk.injEq]
  refine ⟨⟨?_, ?_, ?_, ?_, ?_⟩, ⟨?_, ?_, ?_, ?_, ?_⟩⟩ <;> bv_decide

/-- Theorem 103 (Class A): Concrete Bitsliced `sbox5InvHalf` ↔ Scalar `S5⁻¹` LUT Bridge —
    Exhaustively proves on all 32 elements of `GF(2^5)` that lane 0 of
    `sbox5InvHalf` evaluates identically to the verified scalar LUT
    `s5InvScalarLut` (closing Codex MEDIUM A-05). -/
theorem sbox5InvHalf_matches_scalar_lut :
    (List.finRange 32).all (fun i =>
      let y := i.val
      let b0 : UInt64 := ((y >>> 0) &&& 1).toUInt64
      let b1 : UInt64 := ((y >>> 1) &&& 1).toUInt64
      let b2 : UInt64 := ((y >>> 2) &&& 1).toUInt64
      let b3 : UInt64 := ((y >>> 3) &&& 1).toUInt64
      let b4 : UInt64 := ((y >>> 4) &&& 1).toUInt64
      let (x0, x1, x2, x3, x4) := sbox5InvHalf b0 b1 b2 b3 b4
      let out := (x0 &&& 1).toNat
              ||| ((x1 &&& 1).toNat <<< 1)
              ||| ((x2 &&& 1).toNat <<< 2)
              ||| ((x3 &&& 1).toNat <<< 3)
              ||| ((x4 &&& 1).toNat <<< 4)
      out == s5InvScalarLut y) = true := by
  decide

private theorem evenMdsHalf_involutive (p0 p1 p2 p3 p4 : UInt64) :
    let t := evenMdsHalf p0 p1 p2 p3 p4
    evenMdsHalf t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2 = (p0, p1, p2, p3, p4) := by
  dsimp only [evenMdsHalf, mdsPair]
  simp only [Prod.mk.injEq]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> bv_decide

private theorem shiftPlane_bijective (lo hi : UInt64) :
    (let t := shiftPlaneM1 lo hi; shiftPlaneP1 t.1 t.2 = (lo, hi)) ∧
    (let t := shiftPlaneP1 lo hi; shiftPlaneM1 t.1 t.2 = (lo, hi)) := by
  dsimp only [shiftPlaneM1, shiftPlaneP1]
  simp only [Prod.mk.injEq]
  refine ⟨⟨?_, ?_⟩, ⟨?_, ?_⟩⟩ <;> bv_decide

/-- Theorem 104 (Class A): Universal `2^640`-State `evenMds` Involution & Torus Shift Bijectivity —
    Proves via LRAT `bv_decide` over arbitrary `State640` that `evenMds` is
    strictly self-inverse and `shiftGridM1` / `shiftGridP1` are exact mutual inverses. -/
theorem evenMds_and_shift_universal_bijective (s : State640) :
    evenMds (evenMds s) = s ∧
    shiftGridP1 (shiftGridM1 s) = s ∧
    shiftGridM1 (shiftGridP1 s) = s := by
  cases s with
  | mk lo0 lo1 lo2 lo3 lo4 hi0 hi1 hi2 hi3 hi4 =>
    have hml := evenMdsHalf_involutive lo0 lo1 lo2 lo3 lo4
    have hmh := evenMdsHalf_involutive hi0 hi1 hi2 hi3 hi4
    have hs0 := shiftPlane_bijective lo0 hi0
    have hs1 := shiftPlane_bijective lo1 hi1
    have hs2 := shiftPlane_bijective lo2 hi2
    have hs3 := shiftPlane_bijective lo3 hi3
    have hs4 := shiftPlane_bijective lo4 hi4
    refine ⟨?_, ?_, ?_⟩
    · dsimp only [evenMds]; rw [hml, hmh]
    · dsimp only [shiftGridM1, shiftGridP1]; rw [hs0.1, hs1.1, hs2.1, hs3.1, hs4.1]
    · dsimp only [shiftGridM1, shiftGridP1]; rw [hs0.2, hs1.2, hs2.2, hs3.2, hs4.2]

private theorem shearPlane_bijective (lo hi : UInt64) :
    (let t := shearPlaneFwd lo hi; shearPlaneInv t.1 t.2 = (lo, hi)) ∧
    (let t := shearPlaneInv lo hi; shearPlaneFwd t.1 t.2 = (lo, hi)) := by
  dsimp only [shearPlaneFwd, shearPlaneInv]
  simp only [Prod.mk.injEq]
  refine ⟨⟨?_, ?_⟩, ⟨?_, ?_⟩⟩ <;> bv_decide

private theorem rotHalf_bijective (p0 p1 p2 p3 p4 : UInt64) :
    (let t := rotHalfFwd p0 p1 p2 p3 p4
     rotHalfInv t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2 = (p0, p1, p2, p3, p4)) ∧
    (let t := rotHalfInv p0 p1 p2 p3 p4
     rotHalfFwd t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2 = (p0, p1, p2, p3, p4)) := by
  dsimp only [rotHalfFwd, rotHalfInv]
  simp only [Prod.mk.injEq]
  refine ⟨⟨?_, ?_, ?_, ?_, ?_⟩, ⟨?_, ?_, ?_, ?_, ?_⟩⟩ <;> bv_decide

private theorem shearCols_bijective (s : State640) :
    shearColsInv (shearColsFwd s) = s ∧ shearColsFwd (shearColsInv s) = s := by
  cases s with
  | mk lo0 lo1 lo2 lo3 lo4 hi0 hi1 hi2 hi3 hi4 =>
    have h0 := shearPlane_bijective lo0 hi0
    have h1 := shearPlane_bijective lo1 hi1
    have h2 := shearPlane_bijective lo2 hi2
    have h3 := shearPlane_bijective lo3 hi3
    have h4 := shearPlane_bijective lo4 hi4
    constructor
    · dsimp only [shearColsFwd, shearColsInv]; rw [h0.1, h1.1, h2.1, h3.1, h4.1]
    · dsimp only [shearColsFwd, shearColsInv]; rw [h0.2, h1.2, h2.2, h3.2, h4.2]

private theorem rotCols_bijective (s : State640) :
    rotColsInv (rotColsFwd s) = s ∧ rotColsFwd (rotColsInv s) = s := by
  cases s with
  | mk lo0 lo1 lo2 lo3 lo4 hi0 hi1 hi2 hi3 hi4 =>
    have hl := rotHalf_bijective lo0 lo1 lo2 lo3 lo4
    have hh := rotHalf_bijective hi0 hi1 hi2 hi3 hi4
    constructor
    · dsimp only [rotColsFwd, rotColsInv]; rw [hl.1, hh.1]
    · dsimp only [rotColsFwd, rotColsInv]; rw [hl.2, hh.2]

/-- Theorem 105 (Class A): Universal `2^640`-State `ShearRot` Bijectivity —
    Proves via LRAT `bv_decide` across all `2^640` states that `shearRotFwd`
    and `shearRotInv` are exact left and right inverses. -/
theorem shearRot_universal_bijective (s : State640) :
    shearRotInv (shearRotFwd s) = s ∧
    shearRotFwd (shearRotInv s) = s := by
  constructor
  · simp only [shearRotFwd, shearRotInv, (rotCols_bijective _).1, (shearCols_bijective _).1]
  · simp only [shearRotFwd, shearRotInv, (shearCols_bijective _).2, (rotCols_bijective _).2]

private theorem subCells_bijective (s : State640) :
    subCellsInv (subCellsFwd s) = s ∧ subCellsFwd (subCellsInv s) = s := by
  cases s with
  | mk lo0 lo1 lo2 lo3 lo4 hi0 hi1 hi2 hi3 hi4 =>
    have hl := sbox5Half_universal_bijective lo0 lo1 lo2 lo3 lo4
    have hh := sbox5Half_universal_bijective hi0 hi1 hi2 hi3 hi4
    constructor
    · dsimp only [subCellsFwd, subCellsInv]; rw [hl.1, hh.1]
    · dsimp only [subCellsFwd, subCellsInv]; rw [hl.2, hh.2]

private theorem ironcaV3Round_bijective (rnd : Nat) (s : State640) :
    ironcaV3RoundInv rnd (ironcaV3RoundFwd rnd s) = s ∧
    ironcaV3RoundFwd rnd (ironcaV3RoundInv rnd s) = s := by
  constructor
  · simp only [ironcaV3RoundFwd, ironcaV3RoundInv,
      (shearRot_universal_bijective _).1,
      (evenMds_and_shift_universal_bijective _).2.2,
      (evenMds_and_shift_universal_bijective _).1,
      (evenMds_and_shift_universal_bijective _).2.1,
      (subCells_bijective _).1,
      addRC_involutive]
  · simp only [ironcaV3RoundFwd, ironcaV3RoundInv,
      addRC_involutive,
      (subCells_bijective _).2,
      (evenMds_and_shift_universal_bijective _).1,
      (evenMds_and_shift_universal_bijective _).2.1,
      (evenMds_and_shift_universal_bijective _).2.2,
      (shearRot_universal_bijective _).2]

/-- Theorem 106 (Class A): **UNCONDITIONAL UNIVERSAL 640-BIT 16-ROUND BIJECTIVITY** —
    Instantiates `ironca640_v3_round_indexed_bijective` on the concrete
    640-bit `ironcaV3RoundFwd` / `ironcaV3RoundInv` functions, proving over
    ALL `2^640` states that `ironcaV3Fwd16` and `ironcaV3Inv16` are exact
    mutual inverses (closing Codex HIGH A-01). -/
theorem ironca640_v3_concrete_16r_bijective :
    (∀ s : State640, ironcaV3Inv16 (ironcaV3Fwd16 s) = s) ∧
    (∀ s : State640, ironcaV3Fwd16 (ironcaV3Inv16 s) = s) :=
  ironca640_v3_round_indexed_bijective ironcaV3RoundFwd ironcaV3RoundInv
    (fun r s => (ironcaV3Round_bijective r s).2)
    (fun r s => (ironcaV3Round_bijective r s).1)

-- Canonical 640-bit Known-Answer Test inputs & expected full 5-bitplane outputs
def kat0In : State640 :=
  { lo0 := 0, lo1 := 0, lo2 := 0, lo3 := 0, lo4 := 0
    hi0 := 0, hi1 := 0, hi2 := 0, hi3 := 0, hi4 := 0 }

def kat0Out : State640 :=
  { lo0 := 0xaa4ecc27a11a8aaa, hi0 := 0xcf991c1ae0ea831b
    lo1 := 0xd564c03bda2e7314, hi1 := 0x4c5a6a288e3780bf
    lo2 := 0x7faeca075d89cd9b, hi2 := 0xa8fa6cc48c92703d
    lo3 := 0x17a5e21c4f444d69, hi3 := 0x7b293bc5c7ff4276
    lo4 := 0xd582c4e025cfac45, hi4 := 0xa01b56fb933d6f43 }

def kat1In : State640 :=
  { lo0 := 1, lo1 := 0, lo2 := 0, lo3 := 0, lo4 := 0
    hi0 := 0, hi1 := 0, hi2 := 0, hi3 := 0, hi4 := 0 }

def kat1Out : State640 :=
  { lo0 := 0xde659fabc96ce71a, hi0 := 0x12d39a6cad5601f6
    lo1 := 0xab766fcca560f9d1, hi1 := 0xa147cba8088c8b55
    lo2 := 0x6a73fa35849d28c7, hi2 := 0xc985cc14f16ba217
    lo3 := 0x5cce81afc4a6e0cf, hi3 := 0x0b3ef642eccb281b
    lo4 := 0x8e05c95d0637750b, hi4 := 0x73cb4b57fa02394e }

def kat2WordLoop (b iBase : Nat) : Nat → UInt64 → UInt64
  | 0, acc => acc
  | k + 1, acc =>
    let cell := (7 * (iBase + k) + 3) % 32
    let bit := (cell >>> b) &&& 1
    let acc' := if bit == 1 then acc ||| ((1 : UInt64) <<< k.toUInt64) else acc
    kat2WordLoop b iBase k acc'

def kat2In : State640 :=
  { lo0 := kat2WordLoop 0 0 64 0,  hi0 := kat2WordLoop 0 64 64 0
    lo1 := kat2WordLoop 1 0 64 0,  hi1 := kat2WordLoop 1 64 64 0
    lo2 := kat2WordLoop 2 0 64 0,  hi2 := kat2WordLoop 2 64 64 0
    lo3 := kat2WordLoop 3 0 64 0,  hi3 := kat2WordLoop 3 64 64 0
    lo4 := kat2WordLoop 4 0 64 0,  hi4 := kat2WordLoop 4 64 64 0 }

def kat2Out : State640 :=
  { lo0 := 0x1e5a2187ce895b80, hi0 := 0xf447ce64b720deda
    lo1 := 0xe5c26ced6d25b7a0, hi1 := 0x97f3c75712d7176b
    lo2 := 0x56898f49dbd8f24f, hi2 := 0x3a6ec79714fcc9c1
    lo3 := 0xe2258ce948e94d2d, hi3 := 0xa5f2237c094c2a72
    lo4 := 0x31a4d52d5f07feae, hi4 := 0x64aa7a101ced3d26 }

set_option maxRecDepth 2000000 in
/-- Theorem 107 (Class A): Concrete Full-640-Bit `KAT0_ALL_ZERO` —
    All 5 output bitplanes (640 bits) of 16-round `IronCA-640 v3` evaluated on
    the all-zero input match `kat0Out` bit-for-bit. -/
theorem ironca640_v3_kat0_full_640b :
    ironcaV3Fwd16 kat0In = kat0Out := by
  decide

set_option maxRecDepth 2000000 in
/-- Theorem 108 (Class A): Concrete Full-640-Bit `KAT1_BIT0_SET` —
    All 5 output bitplanes (640 bits) of 16-round `IronCA-640 v3` evaluated on
    `cell[0] = 1` match `kat1Out` bit-for-bit. -/
theorem ironca640_v3_kat1_full_640b :
    ironcaV3Fwd16 kat1In = kat1Out := by
  decide

set_option maxRecDepth 2000000 in
/-- Theorem 109 (Class A): Concrete Full-640-Bit `KAT2_AFFINE_7I_PLUS_3`
    (historical alias `KAT2_INCR_MOD32`) — All 5 output bitplanes (640 bits)
    of 16-round `IronCA-640 v3` evaluated on `cell[i] = (7*i + 3) mod 32`
    match `kat2Out` bit-for-bit. -/
theorem ironca640_v3_kat2_full_640b :
    ironcaV3Fwd16 kat2In = kat2Out := by
  decide

/-- Theorem 110 (Class A): Concrete Full-640-Bit Canonical KAT Inverse Recovery
    & Both-Direction Round-Trips — Directly proves `P⁻¹(kat*Out) = kat*In`,
    `P⁻¹(P(kat*In)) = kat*In`, and `P(P⁻¹(kat*In)) = kat*In` across all three
    canonical KAT states (closing Codex HIGH A-02). -/
theorem ironca640_v3_kat_inverse_recovery :
    ironcaV3Inv16 kat0Out = kat0In ∧
    ironcaV3Inv16 kat1Out = kat1In ∧
    ironcaV3Inv16 kat2Out = kat2In ∧
    ironcaV3Inv16 (ironcaV3Fwd16 kat0In) = kat0In ∧
    ironcaV3Fwd16 (ironcaV3Inv16 kat0In) = kat0In ∧
    ironcaV3Inv16 (ironcaV3Fwd16 kat1In) = kat1In ∧
    ironcaV3Fwd16 (ironcaV3Inv16 kat1In) = kat1In ∧
    ironcaV3Inv16 (ironcaV3Fwd16 kat2In) = kat2In ∧
    ironcaV3Fwd16 (ironcaV3Inv16 kat2In) = kat2In := by
  have hbij := ironca640_v3_concrete_16r_bijective
  refine ⟨?_, ?_, ?_, hbij.1 kat0In, hbij.2 kat0In,
          hbij.1 kat1In, hbij.2 kat1In, hbij.1 kat2In, hbij.2 kat2In⟩
  · rw [← ironca640_v3_kat0_full_640b]; exact hbij.1 kat0In
  · rw [← ironca640_v3_kat1_full_640b]; exact hbij.1 kat1In
  · rw [← ironca640_v3_kat2_full_640b]; exact hbij.1 kat2In

end IronCA640v3FullPerm
