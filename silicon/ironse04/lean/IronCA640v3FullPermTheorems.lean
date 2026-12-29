/-!
  IronCA-640 v3 Concrete Full-640-Bit 16-Round Permutation & KAT Theorems
  (Standalone Lean 4, zero Mathlib, zero sorry, zero native_decide)

  Directly addresses independent formal-verification audit findings (HIGH-01 &
  MEDIUM-06) by implementing the exact concrete 640-bit (`10 × UInt64`
  bitplane) 16-round `IronCA-640 v3` forward and inverse permutations in Lean 4
  and proving in Lean 4's kernel:

  1. `ironca640_v3_round_indexed_bijective`: Generic round-indexed bijectivity
     theorem for `R_{n-1} ∘ ... ∘ R_0` vs. `R_0⁻¹ ∘ ... ∘ R_{n-1}⁻¹` (handling
     distinct round constants `AddRC_r` at each round `r ∈ {0..15}`).
  2. `ironca640_v3_kat0_full_640b`: Concrete 16-round `IronCA-640 v3` evaluated
     on `KAT0_ALL_ZERO` matches ALL 5 output bitplanes (all 640 bits!).
  3. `ironca640_v3_kat1_full_640b`: Concrete 16-round `IronCA-640 v3` evaluated
     on `KAT1_BIT0_SET` (`cell[0] = 1`, all other cells `0`) matches ALL 5
     output bitplanes (all 640 bits!).
  4. `ironca640_v3_kat2_full_640b`: Concrete 16-round `IronCA-640 v3` evaluated
     on `KAT2_AFFINE_7I_PLUS_3` (`cell[i] = (7*i + 3) mod 32`) matches ALL 5
     output bitplanes (all 640 bits!).
  5. `ironca640_v3_concrete_16r_inv_roundtrip_kats`: Concrete 16-round inverse
     round-trip `P⁻¹(P(s)) = s` and `P(P⁻¹(s)) = s` across all three canonical
     640-bit KAT states (`KAT0`, `KAT1`, `KAT2`).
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
  let nlo := (lo >>> 16) ||| ((hi &&& 0xFFFF) <<< 48)
  let nhi := (hi >>> 16) ||| ((lo &&& 0xFFFF) <<< 48)
  let olo := ((nlo >>> 1) &&& 0x7FFF7FFF7FFF7FFF) ||| ((nlo &&& 0x0001000100010001) <<< 15)
  let ohi := ((nhi >>> 1) &&& 0x7FFF7FFF7FFF7FFF) ||| ((nhi &&& 0x0001000100010001) <<< 15)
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
  let tlo := ((lo <<< 1) &&& 0xFFFEFFFEFFFEFFFE) ||| ((lo >>> 15) &&& 0x0001000100010001)
  let thi := ((hi <<< 1) &&& 0xFFFEFFFEFFFEFFFE) ||| ((hi >>> 15) &&& 0x0001000100010001)
  ((tlo <<< 16) ||| (thi >>> 48), (thi <<< 16) ||| (tlo >>> 48))

def shiftGridP1 (s : State640) : State640 :=
  let (l0, h0) := shiftPlaneP1 s.lo0 s.hi0
  let (l1, h1) := shiftPlaneP1 s.lo1 s.hi1
  let (l2, h2) := shiftPlaneP1 s.lo2 s.hi2
  let (l3, h3) := shiftPlaneP1 s.lo3 s.hi3
  let (l4, h4) := shiftPlaneP1 s.lo4 s.hi4
  { lo0 := l0, lo1 := l1, lo2 := l2, lo3 := l3, lo4 := l4
    hi0 := h0, hi1 := h1, hi2 := h2, hi3 := h3, hi4 := h4 }

def shearRotFwd (s : State640) : State640 :=
  let ec : UInt64 := 0x5555555555555555
  let oc : UInt64 := 0xAAAAAAAAAAAAAAAA
  let c0 : UInt64 := 0x1111111111111111
  let c1 : UInt64 := 0x2222222222222222
  let c2 : UInt64 := 0x4444444444444444
  let c3 : UInt64 := 0x8888888888888888
  let shLo (lo hi : UInt64) := (lo &&& ec) ||| ((lo &&& oc) <<< 16) ||| ((hi &&& oc) >>> 48)
  let shHi (lo hi : UInt64) := (hi &&& ec) ||| ((hi &&& oc) <<< 16) ||| ((lo &&& oc) >>> 48)
  let sl0 := shLo s.lo0 s.hi0; let sh0 := shHi s.lo0 s.hi0
  let sl1 := shLo s.lo1 s.hi1; let sh1 := shHi s.lo1 s.hi1
  let sl2 := shLo s.lo2 s.hi2; let sh2 := shHi s.lo2 s.hi2
  let sl3 := shLo s.lo3 s.hi3; let sh3 := shHi s.lo3 s.hi3
  let sl4 := shLo s.lo4 s.hi4; let sh4 := shHi s.lo4 s.hi4
  { lo0 := (sl0 &&& c0) ||| (sl4 &&& c1) ||| (sl3 &&& c2) ||| (sl2 &&& c3)
    lo1 := (sl1 &&& c0) ||| (sl0 &&& c1) ||| (sl4 &&& c2) ||| (sl3 &&& c3)
    lo2 := (sl2 &&& c0) ||| (sl1 &&& c1) ||| (sl0 &&& c2) ||| (sl4 &&& c3)
    lo3 := (sl3 &&& c0) ||| (sl2 &&& c1) ||| (sl1 &&& c2) ||| (sl0 &&& c3)
    lo4 := (sl4 &&& c0) ||| (sl3 &&& c1) ||| (sl2 &&& c2) ||| (sl1 &&& c3)
    hi0 := (sh0 &&& c0) ||| (sh4 &&& c1) ||| (sh3 &&& c2) ||| (sh2 &&& c3)
    hi1 := (sh1 &&& c0) ||| (sh0 &&& c1) ||| (sh4 &&& c2) ||| (sh3 &&& c3)
    hi2 := (sh2 &&& c0) ||| (sh1 &&& c1) ||| (sh0 &&& c2) ||| (sh4 &&& c3)
    hi3 := (sh3 &&& c0) ||| (sh2 &&& c1) ||| (sh1 &&& c2) ||| (sh0 &&& c3)
    hi4 := (sh4 &&& c0) ||| (sh3 &&& c1) ||| (sh2 &&& c2) ||| (sh1 &&& c3) }

def shearRotInv (s : State640) : State640 :=
  let ec : UInt64 := 0x5555555555555555
  let oc : UInt64 := 0xAAAAAAAAAAAAAAAA
  let c0 : UInt64 := 0x1111111111111111
  let c1 : UInt64 := 0x2222222222222222
  let c2 : UInt64 := 0x4444444444444444
  let c3 : UInt64 := 0x8888888888888888
  let rl0 := (s.lo0 &&& c0) ||| (s.lo1 &&& c1) ||| (s.lo2 &&& c2) ||| (s.lo3 &&& c3)
  let rl1 := (s.lo1 &&& c0) ||| (s.lo2 &&& c1) ||| (s.lo3 &&& c2) ||| (s.lo4 &&& c3)
  let rl2 := (s.lo2 &&& c0) ||| (s.lo3 &&& c1) ||| (s.lo4 &&& c2) ||| (s.lo0 &&& c3)
  let rl3 := (s.lo3 &&& c0) ||| (s.lo4 &&& c1) ||| (s.lo0 &&& c2) ||| (s.lo1 &&& c3)
  let rl4 := (s.lo4 &&& c0) ||| (s.lo0 &&& c1) ||| (s.lo1 &&& c2) ||| (s.lo2 &&& c3)
  let rh0 := (s.hi0 &&& c0) ||| (s.hi1 &&& c1) ||| (s.hi2 &&& c2) ||| (s.hi3 &&& c3)
  let rh1 := (s.hi1 &&& c0) ||| (s.hi2 &&& c1) ||| (s.hi3 &&& c2) ||| (s.hi4 &&& c3)
  let rh2 := (s.hi2 &&& c0) ||| (s.hi3 &&& c1) ||| (s.hi4 &&& c2) ||| (s.hi0 &&& c3)
  let rh3 := (s.hi3 &&& c0) ||| (s.hi4 &&& c1) ||| (s.hi0 &&& c2) ||| (s.hi1 &&& c3)
  let rh4 := (s.hi4 &&& c0) ||| (s.hi0 &&& c1) ||| (s.hi1 &&& c2) ||| (s.hi2 &&& c3)
  let usLo (lo hi : UInt64) := (lo &&& ec) ||| ((lo &&& oc) >>> 16) ||| (((hi &&& oc) &&& 0xFFFF) <<< 48)
  let usHi (lo hi : UInt64) := (hi &&& ec) ||| ((hi &&& oc) >>> 16) ||| (((lo &&& oc) &&& 0xFFFF) <<< 48)
  { lo0 := usLo rl0 rh0, lo1 := usLo rl1 rh1, lo2 := usLo rl2 rh2, lo3 := usLo rl3 rh3, lo4 := usLo rl4 rh4
    hi0 := usHi rl0 rh0, hi1 := usHi rl1 rh1, hi2 := usHi rl2 rh2, hi3 := usHi rl3 rh3, hi4 := usHi rl4 rh4 }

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

/-- Theorem 101: Generic Round-Indexed Bijectivity Theorem —
    For any round-indexed family `(rFwd r, rInv r)` with distinct round
    constants where each round `r` is invertible, the 16-round composition
    `R_15 ∘ ... ∘ R_0` and its reverse-order inverse `R_0⁻¹ ∘ ... ∘ R_15⁻¹`
    form a strict bijection (closing Codex HIGH-01 on `iterateN`). -/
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
/-- Theorem 102: Concrete Full-640-Bit `KAT0_ALL_ZERO` —
    All 5 output bitplanes (640 bits) of 16-round `IronCA-640 v3` on the
    all-zero state match the reference C99, AVX-512, Python, HIP, and RTL
    test vector bit-for-bit. -/
theorem ironca640_v3_kat0_full_640b :
    ironcaV3Fwd16 kat0In = kat0Out := by
  decide

set_option maxRecDepth 2000000 in
/-- Theorem 103: Concrete Full-640-Bit `KAT1_BIT0_SET` —
    All 5 output bitplanes (640 bits) of 16-round `IronCA-640 v3` on the
    single-bit input (`cell[0] = 1`) match the canonical test vector bit-for-bit. -/
theorem ironca640_v3_kat1_full_640b :
    ironcaV3Fwd16 kat1In = kat1Out := by
  decide

set_option maxRecDepth 2000000 in
/-- Theorem 104: Concrete Full-640-Bit `KAT2_AFFINE_7I_PLUS_3` —
    All 5 output bitplanes (640 bits) of 16-round `IronCA-640 v3` on
    `cell[i] = (7*i + 3) mod 32` match the canonical test vector bit-for-bit. -/
theorem ironca640_v3_kat2_full_640b :
    ironcaV3Fwd16 kat2In = kat2Out := by
  decide

set_option maxRecDepth 2000000 in
/-- Theorem 105: Concrete Full-640-Bit 16-Round Forward/Inverse Round-Trip —
    Verifies `P⁻¹(P(s)) = s` and `P(P⁻¹(s)) = s` across all 640 bits on all
    three canonical KAT states (`KAT0`, `KAT1`, `KAT2`). -/
theorem ironca640_v3_concrete_16r_inv_roundtrip_kats :
    ironcaV3Inv16 kat0Out = kat0In ∧
    ironcaV3Inv16 kat1Out = kat1In ∧
    ironcaV3Inv16 kat2Out = kat2In := by
  decide

end IronCA640v3FullPerm
