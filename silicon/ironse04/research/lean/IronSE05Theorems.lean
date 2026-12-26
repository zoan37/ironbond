import Std.Tactic.BVDecide

/-!
  IronSE-05 (`IronCA-640-v2-D3-ED`): Formal Algebraic Column-Parity Homomorphism
  & Laser-Fault-Detection Proofs!
  ===============================================================================
  Standalone machine-checked Lean 4 proofs (zero Mathlib, `0 sorry`, `bv_decide`):
    1. `m16_closed_form_exact`: Proves our 5-XOR hardware formula for `m16(x)`
       matches `m2(m2(m2(m2(x))))` over `GF(2^5) = GF(2)[t]/(t^5 + t^2 + 1)`.
    2. `h_mds_col_parity_homomorphism`: Proves over ALL `2^{20} = 1,048,576`
       `2×2` plaquettes `(a, b, c, d)` transformed by `H(1, 2, 16, 18)`:
           `(a' ⊕ c') = (a ⊕ c) ⊕ m16((a ⊕ c) ⊕ (b ⊕ d))`
           `(b' ⊕ d') = (b ⊕ d) ⊕ m16((a ⊕ c) ⊕ (b ⊕ d))`
       — `m2` cancels IDENTICALLY! The 80-bit column-parity vector is an EXACT
       algebraic homomorphism of the entire 640-bit Double-Margolus diffusion layer!
    3. `col_parity_map_involutory`: Proves the 1D column-parity map is self-inverse
       (`P'' = P`) and preserves the pair-sum invariant `(P'_L ⊕ P'_R = P_L ⊕ P_R)`!
    4. `single_bit_fault_always_changes_col_parity`: Proves ANY single-bit laser
       flip `(err ≠ 0)` in ANY row ALWAYS changes that column's parity!
    5. `hd3_fsm_all_pairs_distance_ge_3`: Proves all 5 states of `IronSE-05`'s
       6-bit FSM codebook have pairwise Hamming distance `≥ 3`!
-/

namespace IronSE05

def m2 (x : BitVec 5) : BitVec 5 :=
  let b0 := (x >>> 0) &&& 1#5; let b1 := (x >>> 1) &&& 1#5
  let b2 := (x >>> 2) &&& 1#5; let b3 := (x >>> 3) &&& 1#5; let b4 := (x >>> 4) &&& 1#5
  b4 ||| (b0 <<< 1) ||| ((b1 ^^^ b4) <<< 2) ||| (b2 <<< 3) ||| (b3 <<< 4)

def m16 (x : BitVec 5) : BitVec 5 :=
  let b0 := (x >>> 0) &&& 1#5; let b1 := (x >>> 1) &&& 1#5
  let b2 := (x >>> 2) &&& 1#5; let b3 := (x >>> 3) &&& 1#5; let b4 := (x >>> 4) &&& 1#5
  (b1 ^^^ b4) ||| (b2 <<< 1) ||| ((b1 ^^^ b3 ^^^ b4) <<< 2) ||| ((b2 ^^^ b4) <<< 3) ||| ((b0 ^^^ b3) <<< 4)

/-- Theorem 1 (Exact 5-XOR Hardware Formula for `m16 = m2^4` over `GF(2^5)`): -/
theorem m16_closed_form_exact (x : BitVec 5) :
    m16 x = m2 (m2 (m2 (m2 x))) := by
  unfold m16 m2
  bv_decide

/-- Linearity helper: `m2` and `m16` distribute over XOR (proved via `bv_decide`!). -/
theorem m2_xor (x y : BitVec 5) : m2 (x ^^^ y) = m2 x ^^^ m2 y := by
  unfold m2; bv_decide

theorem m16_xor (x y : BitVec 5) : m16 (x ^^^ y) = m16 x ^^^ m16 y := by
  unfold m16; bv_decide

/-- Theorem 2 (EXACT ALGEBRAIC COLUMN-PARITY HOMOMORPHISM OF `H(1, 2, 16, 18)`):
    Over ALL `2^{20} = 1,048,576` `2×2` plaquettes `(a, b, c, d) ∈ (GF(2^5))^4`,
    `(a' ⊕ c') = (a ⊕ c) ⊕ m16((a ⊕ c) ⊕ (b ⊕ d))` AND
    `(b' ⊕ d') = (b ⊕ d) ⊕ m16((a ⊕ c) ⊕ (b ⊕ d))`! -/
theorem h_mds_col_parity_homomorphism (a b c d : BitVec 5) :
    let m18 (v : BitVec 5) := m2 v ^^^ m16 v
    let a' := a ^^^ m2 b ^^^ m16 c ^^^ m18 d
    let b' := m2 a ^^^ b ^^^ m18 c ^^^ m16 d
    let c' := m16 a ^^^ m18 b ^^^ c ^^^ m2 d
    let d' := m18 a ^^^ m16 b ^^^ m2 c ^^^ d
    let pl := a ^^^ c
    let pr := b ^^^ d
    (a' ^^^ c' = pl ^^^ m16 (pl ^^^ pr)) ∧
    (b' ^^^ d' = pr ^^^ m16 (pl ^^^ pr)) := by
  dsimp only
  simp only [m16_xor]
  bv_decide

/-- Theorem 3 (1D Column-Parity Homomorphism is Self-Inverse & Sum-Preserving): -/
theorem col_parity_map_involutory (pl pr : BitVec 5) :
    let pl' := pl ^^^ m16 (pl ^^^ pr)
    let pr' := pr ^^^ m16 (pl ^^^ pr)
    let pl'' := pl' ^^^ m16 (pl' ^^^ pr')
    let pr'' := pr' ^^^ m16 (pl' ^^^ pr')
    (pl' ^^^ pr' = pl ^^^ pr) ∧ (pl'' = pl) ∧ (pr'' = pr) := by
  dsimp only
  simp only [m16_xor]
  bv_decide

/-- Theorem 4 (100% Single-Cell / Single-Bit Laser Fault Visibility in Column Parity): -/
theorem single_bit_fault_always_changes_col_parity (p err : BitVec 5) (herr : err ≠ 0#5) :
    p ^^^ err ≠ p := by
  bv_decide

/-- Theorem 5 (`IronSE-05` 6-Bit FSM Codebook Has Minimum Hamming Distance ≥ 3): -/
def fsmStates : List (BitVec 6) :=
  [ 0b000000#6, 0b000111#6, 0b011001#6, 0b101010#6, 0b111111#6 ]

def pop6 (x : BitVec 6) : Nat :=
  (List.range 6).foldl (fun acc k => acc + (if ((x >>> k) &&& 1#6) == 1#6 then 1 else 0)) 0

def allPairsHD3 : Bool :=
  fsmStates.all fun s1 =>
    fsmStates.all fun s2 =>
      (s1 == s2) || (pop6 (s1 ^^^ s2) >= 3)

theorem hd3_fsm_all_pairs_distance_ge_3 : allPairsHD3 = true := by
  decide

end IronSE05
