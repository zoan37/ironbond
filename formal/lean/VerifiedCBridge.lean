import IronbondProtocol

set_option maxHeartbeats 800000

/-!
# Verified Lean 4 -> C99 Specification Bridge (`VerifiedCBridge.lean`)

Provides a machine-checked formal link between Ironbond's Lean 4 security theorems
(`IronbondProtocol.lean`) and CBMC symbolic equivalence proofs on the actual shipping
C firmware (`formal/cbmc/proof_lean_equivalence.c`).

Architecture:
1. `CExpr` is a minimal, pure, side-effect-free C99 expression AST (booleans,
   unsigned integers, comparisons, arithmetic, conditionals).
2. `eval` gives the formal operational semantics of `CExpr` inside Lean 4.
3. For each core firmware security decision (`feeGuard`, `signStep`, `fsSelectBank`,
   `fwVerify`, `rbAdvance`, `seaportAccept`, `permitAccept`, `hlSpotValid`,
   `entropyGate`, `slip10Step`), we construct a `CExpr` AST and **formally prove
   inside Lean 4 (`0 sorry`)** that `eval ast env` equals the exact Lean specification
   function over **all** inputs (`*_sound` theorems).
4. A minimal pretty-printer (`emitHeader`) prints those exact proved `CExpr` ASTs
   to `formal/cbmc/lean_spec_gen.h`.
5. CBMC (`formal/cbmc/proof_lean_equivalence.c`) then proves via SAT solving that
   for ALL symbolic inputs, the real shipping C firmware returns the exact same
   result as `lean_spec_gen.h` (translation-validation / bisimulation proof).
-/

namespace Ironbond.Bridge

open Ironbond

inductive CVal where
  | nv (n : Nat)
  | bv (b : Bool)
  deriving DecidableEq

def CVal.asNat : CVal -> Nat
  | .nv n => n
  | .bv b => if b then 1 else 0

def CVal.asBool : CVal -> Bool
  | .bv b => b
  | .nv n => n != 0

inductive CExpr where
  | var  (name : String)
  | u64  (n : Nat)
  | bool (b : Bool)
  | not  (e : CExpr)
  | and  (a b : CExpr)
  | or   (a b : CExpr)
  | eq   (a b : CExpr)
  | ne   (a b : CExpr)
  | lt   (a b : CExpr)
  | le   (a b : CExpr)
  | gt   (a b : CExpr)
  | ge   (a b : CExpr)
  | add  (a b : CExpr)
  | sub  (a b : CExpr)
  | mul  (a b : CExpr)
  | div  (a b : CExpr)
  | ite  (c t f : CExpr)

abbrev Env := String -> CVal

@[simp] def eval (env : Env) : CExpr -> CVal
  | .var x     => env x
  | .u64 n     => .nv n
  | .bool b    => .bv b
  | .not e     => .bv (!(eval env e).asBool)
  | .and a b   => .bv ((eval env a).asBool && (eval env b).asBool)
  | .or  a b   => .bv ((eval env a).asBool || (eval env b).asBool)
  | .eq  a b   => .bv ((eval env a).asNat == (eval env b).asNat)
  | .ne  a b   => .bv ((eval env a).asNat != (eval env b).asNat)
  | .lt  a b   => .bv (decide ((eval env a).asNat < (eval env b).asNat))
  | .le  a b   => .bv (decide ((eval env a).asNat <= (eval env b).asNat))
  | .gt  a b   => .bv (decide ((eval env a).asNat > (eval env b).asNat))
  | .ge  a b   => .bv (decide ((eval env a).asNat >= (eval env b).asNat))
  | .add a b   => .nv ((eval env a).asNat + (eval env b).asNat)
  | .sub a b   => .nv ((eval env a).asNat - (eval env b).asNat)
  | .mul a b   => .nv ((eval env a).asNat * (eval env b).asNat)
  | .div a b   => .nv ((eval env a).asNat / (eval env b).asNat)
  | .ite c t f => if (eval env c).asBool then eval env t else eval env f

-- Helpers to encode Lean domain types cleanly into uint64_t return codes for C.
-- Option Risk: 0 = none (refused), 1 = some .none, 2 = some .warn, 3 = some .danger
def encodeOptRisk : Option Risk -> Nat
  | none         => 0
  | some .none   => 1
  | some .warn   => 2
  | some .danger => 3

def encodeRisk : Risk -> Nat
  | .none   => 0
  | .warn   => 1
  | .danger => 2

def encodeConduit : ConduitKind -> Nat
  | .direct  => 0
  | .opensea => 1
  | .unknown => 2

def encodePermitKind : PermitKind -> Nat
  | .eip2612 => 0
  | .permit2 => 1
  | .unknown => 2

def encodeBankStatus : BankStatus -> Nat
  | .none     => 0
  | .partialP => 1
  | .valid    => 2
  | .damagedM => 3

def encodeOptBank : Option Nat -> Nat
  | none   => 255
  | some b => b

def encodeStageKind : Stage -> Nat
  | .refused     => 0
  | .warning     => 1
  | .review _    => 2
  | .holding _ _ => 3
  | .approved    => 4
  | .rejected    => 5

-- ============================================================================
-- 1. Fee Guard AST (`feeguard.c` <-> `Ironbond.feeGuard`)
-- ============================================================================

def ast_feeGuard : CExpr :=
  let cur    := CExpr.var "cur"
  let fee    := CExpr.var "fee"
  let sent   := CExpr.var "sent"
  let warn   := CExpr.var "warn"
  let danger := CExpr.var "danger"
  let refuse := CExpr.var "refuse"
  let isRefuse := CExpr.and (CExpr.gt refuse (.u64 0)) (CExpr.gt fee refuse)
  let isDanger := CExpr.or (CExpr.and (CExpr.gt danger (.u64 0)) (CExpr.gt fee danger))
                           (CExpr.and (CExpr.gt sent (.u64 0)) (CExpr.gt fee sent))
  let isWarn   := CExpr.or (CExpr.and (CExpr.gt warn (.u64 0)) (CExpr.gt fee warn))
                           (CExpr.and (CExpr.gt sent (.u64 0)) (CExpr.gt fee (CExpr.div sent (.u64 10))))
  let maxWarn  := CExpr.ite (CExpr.ge cur (.u64 1)) (CExpr.add cur (.u64 1)) (.u64 2)
  CExpr.ite isRefuse (.u64 0)
    (CExpr.ite isDanger (.u64 3)
      (CExpr.ite isWarn maxWarn (CExpr.add cur (.u64 1))))

def env_feeGuard (cur : Risk) (fee sent : Nat) (lim : FeeLimits) : Env
  | "cur"    => .nv (encodeRisk cur)
  | "fee"    => .nv fee
  | "sent"   => .nv sent
  | "warn"   => .nv lim.warn
  | "danger" => .nv lim.danger
  | "refuse" => .nv lim.refuse
  | _        => .nv 0

/-- Soundness Theorem B1: `ast_feeGuard` evaluates identically to `Ironbond.feeGuard`
    for EVERY `cur`, `fee`, `sent`, and `FeeLimits`! -/
theorem ast_feeGuard_sound (cur : Risk) (fee sent : Nat) (lim : FeeLimits) :
    (eval (env_feeGuard cur fee sent lim) ast_feeGuard).asNat =
    encodeOptRisk (feeGuard cur fee sent lim) := by
  unfold ast_feeGuard feeGuard env_feeGuard
  simp only [eval, CVal.asNat, CVal.asBool]
  by_cases h1 : lim.refuse > 0 ∧ fee > lim.refuse
  · simp [h1, encodeOptRisk]
  · have h1b : (decide (lim.refuse > 0) && decide (fee > lim.refuse)) = false := by
      cases h : (decide (lim.refuse > 0) && decide (fee > lim.refuse))
      · rfl
      · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact h1 h
    simp only [h1b, Bool.false_eq_true, ↓reduceIte]
    by_cases h2 : (lim.danger > 0 ∧ fee > lim.danger) ∨ (sent > 0 ∧ fee > sent)
    · have h2b : ((decide (lim.danger > 0) && decide (fee > lim.danger)) || (decide (sent > 0) && decide (fee > sent))) = true := by
        simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]; exact h2
      simp only [h2b, ↓reduceIte, maxRisk, riskRank]
      cases cur <;> rfl
    · have h2b : ((decide (lim.danger > 0) && decide (fee > lim.danger)) || (decide (sent > 0) && decide (fee > sent))) = false := by
        cases h : ((decide (lim.danger > 0) && decide (fee > lim.danger)) || (decide (sent > 0) && decide (fee > sent)))
        · rfl
        · exfalso; simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h; exact h2 h
      simp only [h2b, Bool.false_eq_true, ↓reduceIte]
      by_cases h3 : (lim.warn > 0 ∧ fee > lim.warn) ∨ (sent > 0 ∧ fee > sent / 10)
      · have h3b : ((decide (lim.warn > 0) && decide (fee > lim.warn)) || (decide (sent > 0) && decide (fee > sent / 10))) = true := by
          simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]; exact h3
        simp only [h3b, ↓reduceIte, maxRisk, riskRank]
        cases cur <;> rfl
      · have h3b : ((decide (lim.warn > 0) && decide (fee > lim.warn)) || (decide (sent > 0) && decide (fee > sent / 10))) = false := by
          cases h : ((decide (lim.warn > 0) && decide (fee > lim.warn)) || (decide (sent > 0) && decide (fee > sent / 10)))
          · rfl
          · exfalso; simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h; exact h3 h
        simp only [h3b, Bool.false_eq_true, ↓reduceIte]
        cases cur <;> rfl

-- ============================================================================
-- 2. Seaport 1.6 Anti-Drainer AST (`seaport.c` <-> `Ironbond.seaportAccept`)
-- ============================================================================

def ast_seaportAccept : CExpr :=
  let bad :=
    CExpr.or (CExpr.not (.var "offererOk"))
      (CExpr.or (CExpr.eq (.var "conduit") (.u64 2))
        (CExpr.or (CExpr.not (.var "zoneHashZero"))
          (CExpr.eq (.var "nOffer") (.u64 0))))
  let danger := CExpr.or (CExpr.not (.var "sellerPaid")) (.var "longLived")
  CExpr.ite bad (.u64 0) (CExpr.ite danger (.u64 3) (.u64 2))

def env_seaport (o : SeaportOrder) : Env
  | "offererOk"    => .bv o.offererMatches
  | "conduit"      => .nv (encodeConduit o.conduit)
  | "zoneHashZero" => .bv o.zoneHashZero
  | "nOffer"       => .nv o.nOffer
  | "sellerPaid"   => .bv o.sellerPaid
  | "longLived"    => .bv o.longLived
  | _              => .nv 0

/-- Soundness Theorem B2: `ast_seaportAccept` equals `Ironbond.seaportAccept` on ALL orders. -/
theorem ast_seaportAccept_sound (o : SeaportOrder) :
    (eval (env_seaport o) ast_seaportAccept).asNat = encodeOptRisk (seaportAccept o) := by
  unfold ast_seaportAccept seaportAccept env_seaport
  cases o with
  | mk off cond zh noff paid ll =>
    cases off <;> cases cond <;> cases zh <;> cases paid <;> cases ll <;>
      cases noff <;> rfl

-- ============================================================================
-- 3. Permit Anti-Drainer AST (`permit.c` <-> `Ironbond.permitAccept`)
-- ============================================================================

def ast_permitAccept : CExpr :=
  let kind := CExpr.var "kind"
  let commonBad := CExpr.or (CExpr.not (.var "knownChain")) (CExpr.not (.var "knownToken"))
  let eipBad := CExpr.or commonBad (CExpr.not (.var "ownerMatches"))
  let p2Bad  := CExpr.or commonBad (CExpr.not (.var "p2BoundsOk"))
  let danger := CExpr.or (.var "unlimited") (.var "longLived")
  let riskCode := CExpr.ite danger (.u64 3) (.u64 2)
  CExpr.ite (CExpr.eq kind (.u64 0))
    (CExpr.ite eipBad (.u64 0) riskCode)
    (CExpr.ite (CExpr.eq kind (.u64 1))
      (CExpr.ite p2Bad (.u64 0) riskCode)
      (.u64 0))

def env_permit (p : PermitReq) : Env
  | "kind"         => .nv (encodePermitKind p.kind)
  | "knownChain"   => .bv p.knownChain
  | "knownToken"   => .bv p.knownToken
  | "ownerMatches" => .bv p.ownerMatches
  | "p2BoundsOk"   => .bv p.p2BoundsOk
  | "unlimited"    => .bv p.unlimited
  | "longLived"    => .bv p.longLived
  | _              => .nv 0

/-- Soundness Theorem B3: `ast_permitAccept` equals `Ironbond.permitAccept` on ALL permits. -/
theorem ast_permitAccept_sound (p : PermitReq) :
    (eval (env_permit p) ast_permitAccept).asNat = encodeOptRisk (permitAccept p) := by
  unfold ast_permitAccept permitAccept env_permit
  cases p with
  | mk k ch tok own p2 unl ll =>
    cases k <;> cases ch <;> cases tok <;> cases own <;> cases p2 <;> cases unl <;> cases ll <;> rfl

-- ============================================================================
-- 4. Flashstore Anti-Rollback AST (`flashstore.c` <-> `Ironbond.fsSelectBank`)
-- ============================================================================

def ast_fsSelectBank : CExpr :=
  let s0 := CExpr.var "s0"
  let s1 := CExpr.var "s1"
  let g0 := CExpr.var "g0"
  let g1 := CExpr.var "g1"
  let v0 := CExpr.eq s0 (.u64 2)
  let v1 := CExpr.eq s1 (.u64 2)
  let d0 := CExpr.eq s0 (.u64 3)
  let d1 := CExpr.eq s1 (.u64 3)
  CExpr.ite (CExpr.and v0 v1)
    (CExpr.ite (CExpr.eq g0 g1) (.u64 255)
      (CExpr.ite (CExpr.gt g0 g1) (.u64 0) (.u64 1)))
    (CExpr.ite v0
      (CExpr.ite (CExpr.and d1 (CExpr.gt g1 g0)) (.u64 255) (.u64 0))
      (CExpr.ite v1
        (CExpr.ite (CExpr.and d0 (CExpr.gt g0 g1)) (.u64 255) (.u64 1))
        (.u64 255)))

def env_fs (s0 s1 : BankStatus) (g0 g1 : Nat) : Env
  | "s0" => .nv (encodeBankStatus s0)
  | "s1" => .nv (encodeBankStatus s1)
  | "g0" => .nv g0
  | "g1" => .nv g1
  | _    => .nv 0

/-- Soundness Theorem B4: `ast_fsSelectBank` equals `Ironbond.fsSelectBank` on ALL bank states & gens. -/
theorem ast_fsSelectBank_sound (s0 s1 : BankStatus) (g0 g1 : Nat) :
    (eval (env_fs s0 s1 g0 g1) ast_fsSelectBank).asNat = encodeOptBank (fsSelectBank s0 s1 g0 g1) := by
  unfold ast_fsSelectBank fsSelectBank env_fs
  cases s0 <;> cases s1 <;>
    by_cases heq : g0 = g1 <;> by_cases hgt : g0 > g1 <;> by_cases hlt : g1 > g0 <;>
    simp [encodeBankStatus, encodeOptBank, eval, CVal.asNat, CVal.asBool, heq, hgt, hlt]

-- ============================================================================
-- 5. 2-of-3 Hybrid PQ Bootloader AST (`fwimage.c` <-> `Ironbond.fwVerify`)
-- ============================================================================

def ast_fwVerify : CExpr :=
  let slotOk (p s m z : String) :=
    CExpr.ite (.var p) (CExpr.and (.var s) (.var m)) (.var z)
  let slotCnt (p s m : String) :=
    CExpr.ite (CExpr.and (.var p) (CExpr.and (.var s) (.var m))) (.u64 1) (.u64 0)
  let allSlotsClean :=
    CExpr.and (slotOk "p0" "s0" "m0" "z0")
      (CExpr.and (slotOk "p1" "s1" "m1" "z1") (slotOk "p2" "s2" "m2" "z2"))
  let cnt :=
    CExpr.add (slotCnt "p0" "s0" "m0")
      (CExpr.add (slotCnt "p1" "s1" "m1") (slotCnt "p2" "s2" "m2"))
  CExpr.and (.var "headerOk")
    (CExpr.and (.var "hashOk")
      (CExpr.and (.var "keysDistinct")
        (CExpr.and allSlotsClean
          (CExpr.and (CExpr.ge cnt (.u64 2))
            (CExpr.ge (.var "version") (.var "minVersion"))))))

def env_fw (c : FwImageCheck) : Env
  | "headerOk"     => .bv c.headerOk
  | "hashOk"       => .bv c.hashOk
  | "keysDistinct" => .bv c.keys.pairwiseDistinct
  | "p0" => .bv c.s0.present   | "s0" => .bv c.s0.schnorrOk | "m0" => .bv c.s0.mldsaOk | "z0" => .bv c.s0.zeroBytes
  | "p1" => .bv c.s1.present   | "s1" => .bv c.s1.schnorrOk | "m1" => .bv c.s1.mldsaOk | "z1" => .bv c.s1.zeroBytes
  | "p2" => .bv c.s2.present   | "s2" => .bv c.s2.schnorrOk | "m2" => .bv c.s2.mldsaOk | "z2" => .bv c.s2.zeroBytes
  | "version"      => .nv c.version
  | "minVersion"   => .nv c.minVersion
  | _              => .nv 0

private def slotCleanB (s : SlotStatus) : Bool :=
  if s.present then s.schnorrOk && s.mldsaOk else s.zeroBytes

private def slotCntN (s : SlotStatus) : Nat :=
  if s.present && s.schnorrOk && s.mldsaOk then 1 else 0

private theorem slotScore_eq_clean (s : SlotStatus) :
    slotScore s = if slotCleanB s then (slotCntN s : Int) else -100 := by
  cases s with | mk p sc m z => cases p <;> cases sc <;> cases m <;> cases z <;> decide

private theorem slotCntN_le_one (s : SlotStatus) : slotCntN s <= 1 := by
  cases s with | mk p sc m z => cases p <;> cases sc <;> cases m <;> cases z <;> decide

@[simp] theorem CVal.asBool_bv (b : Bool) : (CVal.bv b).asBool = b := rfl
@[simp] theorem CVal.asNat_nv (n : Nat) : (CVal.nv n).asNat = n := rfl

@[simp] theorem CVal.asBool_ite_bv (p : Prop) [Decidable p] (c d : Bool) :
    (if p then CVal.bv c else CVal.bv d).asBool = if p then c else d := by
  by_cases h : p <;> simp [h, CVal.asBool]

@[simp] theorem CVal.asNat_ite_nv (p : Prop) [Decidable p] (x y : Nat) :
    (if p then CVal.nv x else CVal.nv y).asNat = if p then x else y := by
  by_cases h : p <;> simp [h, CVal.asNat]

/-- Soundness Theorem B5: `ast_fwVerify` equals `Ironbond.fwVerify` on ALL 2-of-3 hybrid boot checks! -/
theorem ast_fwVerify_sound (c : FwImageCheck) :
    (eval (env_fw c) ast_fwVerify).asBool = fwVerify c := by
  unfold ast_fwVerify fwVerify env_fw
  simp only [eval, CVal.asBool_bv, CVal.asNat_nv, CVal.asBool_ite_bv, CVal.asNat_ite_nv]
  have hclean (s : SlotStatus) : (if s.present = true then s.schnorrOk && s.mldsaOk else s.zeroBytes) = slotCleanB s := rfl
  have hcnt (s : SlotStatus) : (if (s.present && (s.schnorrOk && s.mldsaOk)) = true then 1 else 0) = slotCntN s := by
    cases s with | mk p sc m z => cases p <;> cases sc <;> cases m <;> rfl
  rw [hclean c.s0, hclean c.s1, hclean c.s2, hcnt c.s0, hcnt c.s1, hcnt c.s2]
  have h0 := slotScore_eq_clean c.s0
  have h1 := slotScore_eq_clean c.s1
  have h2 := slotScore_eq_clean c.s2
  have hl0 := slotCntN_le_one c.s0
  have hl1 := slotCntN_le_one c.s1
  have hl2 := slotCntN_le_one c.s2
  have hiff :
      (slotCleanB c.s0 && (slotCleanB c.s1 && slotCleanB c.s2) && decide (slotCntN c.s0 + (slotCntN c.s1 + slotCntN c.s2) >= 2)) =
      decide (slotScore c.s0 + slotScore c.s1 + slotScore c.s2 >= 2) := by
    rw [h0, h1, h2]
    cases slotCleanB c.s0 <;> cases slotCleanB c.s1 <;> cases slotCleanB c.s2 <;> simp <;> omega
  cases c.headerOk <;> cases c.hashOk <;> cases c.keys.pairwiseDistinct <;>
    by_cases hv : c.version >= c.minVersion <;> simp [hv, ← hiff, Bool.and_assoc]

-- ============================================================================
-- 6. Rollback Monotonicity AST (`rollback.c` <-> `Ironbond.rbAdvance`)
-- ============================================================================

def ast_rbAdvanceOk : CExpr :=
  CExpr.ge (.var "newVer") (.var "curFloor")

def env_rb (curFloor newVer : Nat) : Env
  | "curFloor" => .nv curFloor
  | "newVer"   => .nv newVer
  | _          => .nv 0

/-- Soundness Theorem B6: `ast_rbAdvanceOk` equals `(rbAdvance curFloor newVer).isSome` on ALL versions. -/
theorem ast_rbAdvanceOk_sound (curFloor newVer : Nat) :
    (eval (env_rb curFloor newVer) ast_rbAdvanceOk).asBool = (rbAdvance curFloor newVer).isSome := by
  unfold ast_rbAdvanceOk rbAdvance env_rb
  simp only [eval, CVal.asNat, CVal.asBool]
  by_cases h : newVer < curFloor
  · have hge : ¬(newVer >= curFloor) := by omega
    simp [h, hge]
  · have hge : newVer >= curFloor := by omega
    simp [h, hge]

-- ============================================================================
-- 7. 4x TRNG + 99+ Dice Gate AST (`entropy.c` <-> `Ironbond.seedGenPreimage`)
-- ============================================================================

def ast_entropyGate : CExpr :=
  let ateccOk := CExpr.or (CExpr.not (.var "ateccPresent")) (.var "ateccHealthy")
  CExpr.and (.var "mcuHealthy")
    (CExpr.and (.var "tropicHealthy")
      (CExpr.and (.var "optigaHealthy")
        (CExpr.and ateccOk
          (CExpr.and (CExpr.ge (.var "diceLen") (.u64 99))
            (CExpr.and (.var "allRollsValid") (.var "diceSane"))))))

def env_entropy (inp : SeedInputs) : Env
  | "mcuHealthy"    => .bv inp.mcu.healthy
  | "tropicHealthy" => .bv inp.tropic01.healthy
  | "optigaHealthy" => .bv inp.optiga.healthy
  | "ateccPresent"  => .bv inp.atecc.isSome
  | "ateccHealthy"  => .bv (match inp.atecc with | none => false | some a => a.healthy)
  | "diceLen"       => .nv inp.dice.length
  | "allRollsValid" => .bv (allRollsValid inp.dice)
  | "diceSane"      => .bv inp.diceSane
  | _               => .nv 0

/-- Soundness Theorem B7: `ast_entropyGate` equals `(seedGenPreimage inp).isSome` on ALL inputs! -/
theorem ast_entropyGate_sound (inp : SeedInputs) :
    (eval (env_entropy inp) ast_entropyGate).asBool = (seedGenPreimage inp).isSome := by
  rcases inp with ⟨⟨mn, mb, mh⟩, ⟨tn, tb, th⟩, ⟨on, ob, oh⟩, atc, dice, ds⟩
  unfold ast_entropyGate seedGenPreimage chipSources env_entropy
  cases atc with
  | none =>
    simp only [Option.isSome, List.all_cons, List.all_nil, eval, CVal.asBool, CVal.asNat]
    cases mh <;> cases th <;> cases oh <;> cases allRollsValid dice <;> cases ds <;>
      by_cases hlen : dice.length >= 99 <;> simp [hlen]
  | some a =>
    rcases a with ⟨an, ab, ah⟩
    simp only [Option.isSome, List.all_cons, List.all_nil, eval, CVal.asBool, CVal.asNat]
    cases mh <;> cases th <;> cases oh <;> cases ah <;> cases allRollsValid dice <;> cases ds <;>
      by_cases hlen : dice.length >= 99 <;> simp [hlen]

-- ============================================================================
-- 8. Clear-Signing Single-Step Bisimulation AST (`signflow.c` <-> `Ironbond.signStep`)
-- ============================================================================

private def signReleased : CExpr :=
  CExpr.or (.var "sawOkRelease") (CExpr.not (.var "okHeld"))

private def signOkReady : CExpr :=
  CExpr.and signReleased (CExpr.ge (.var "now") (CExpr.add (.var "reviewSince") (.u64 500)))

private def signHoldNeed : CExpr :=
  CExpr.ite (CExpr.eq (.var "risk") (.u64 2)) (.u64 3000)
    (CExpr.ite (CExpr.eq (.var "risk") (.u64 1)) (.u64 1500) (.u64 0))

/-- Next stage code (`0=refused, 1=warning, 2=review, 3=holding, 4=approved, 5=rejected`) for `signStep`. -/
def ast_signStep_stage : CExpr :=
  let st := CExpr.var "stage"
  let p  := CExpr.var "page"
  let pages := CExpr.var "pages"
  let isTerm := CExpr.or (CExpr.eq st (.u64 4)) (CExpr.eq st (.u64 5))
  let reviewNext :=
    CExpr.ite (CExpr.and (.var "prevPage") (CExpr.gt p (.u64 0))) (.u64 2)
      (CExpr.ite (CExpr.and (.var "nextPage") (CExpr.lt (CExpr.add p (.u64 1)) pages)) (.u64 2)
        (CExpr.ite (CExpr.and (.var "okPressed") signOkReady)
          (CExpr.ite (CExpr.lt (CExpr.add p (.u64 1)) pages) (.u64 2)
            (CExpr.ite (CExpr.eq (.var "risk") (.u64 0)) (.u64 4) (.u64 3)))
          (.u64 2)))
  let holdingNext :=
    CExpr.ite (CExpr.not (.var "okHeld")) (.u64 2)
      (CExpr.ite (CExpr.ge (.var "now") (CExpr.add (.var "holdStart") signHoldNeed)) (.u64 4) (.u64 3))
  CExpr.ite isTerm st
    (CExpr.ite (.var "reject") (.u64 5)
      (CExpr.ite (CExpr.eq st (.u64 0)) (.u64 0)
        (CExpr.ite (CExpr.eq st (.u64 1))
          (CExpr.ite (CExpr.and (.var "okPressed") signOkReady) (.u64 2) (.u64 1))
          (CExpr.ite (CExpr.eq st (.u64 2)) reviewNext holdingNext))))

def stagePage : Stage -> Nat
  | .review p    => p
  | .holding p _ => p
  | _            => 0

def stageHoldStart : Stage -> Nat
  | .holding _ hs => hs
  | _             => 0

def env_sign (s : SignState) (e : InputEvent) : Env
  | "risk"         => .nv (encodeRisk s.risk)
  | "stage"        => .nv (encodeStageKind s.stage)
  | "page"         => .nv (stagePage s.stage)
  | "pages"        => .nv s.pages
  | "reviewSince"  => .nv s.reviewSince
  | "holdStart"    => .nv (stageHoldStart s.stage)
  | "sawOkRelease" => .bv s.sawOkRelease
  | "now"          => .nv e.now
  | "okPressed"    => .bv e.okPressed
  | "okHeld"       => .bv e.okHeld
  | "reject"       => .bv e.reject
  | "nextPage"     => .bv e.nextPage
  | "prevPage"     => .bv e.prevPage
  | _              => .nv 0

/-- Soundness Theorem B8 (Single-Step Bisimulation Soundness):
    For EVERY `SignState` `s` and EVERY `InputEvent` `e`, `ast_signStep_stage`
    evaluates to the EXACT stage code of `Ironbond.signStep s e`! -/
theorem ast_signStep_stage_sound (s : SignState) (e : InputEvent) :
    (eval (env_sign s e) ast_signStep_stage).asNat = encodeStageKind (signStep s e).stage := by
  rcases s with ⟨risk, pages, st, rs, sawRel, sawW, heldE⟩
  rcases e with ⟨now, okP, okH, rej, nxt, prv⟩
  cases st with
  | approved =>
    simp [ast_signStep_stage, signStep, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | rejected =>
    simp [ast_signStep_stage, signStep, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | refused =>
    cases rej <;>
      simp [ast_signStep_stage, signStep, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | warning =>
    cases rej <;> cases okP <;> cases sawRel <;> cases okH <;>
      by_cases h : now >= rs + 500 <;>
      simp [h, ast_signStep_stage, signStep, signReleased, signOkReady, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool, guardMs]
  | review p =>
    simp only [ast_signStep_stage, signStep, signReleased, signOkReady, env_sign, encodeStageKind, stagePage, eval,
               CVal.asBool_bv, CVal.asNat_nv, guardMs]
    cases rej
    · simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.and_eq_true,
                 decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true', ge_iff_le]
      by_cases h1 : prv = true ∧ 0 < p
      · simp [h1]
      · by_cases h2 : nxt = true ∧ p + 1 < pages
        · simp [h1, h2]
        · by_cases h3 : okP = true ∧ (sawRel = true ∨ okH = false) ∧ rs + 500 ≤ now
          · by_cases h4 : p + 1 < pages
            · simp [h1, h3, h4]
            · cases risk <;> simp [h1, h3, h4, encodeRisk]
          · simp [h1, h2, h3]
    · simp
  | holding p hs =>
    simp only [ast_signStep_stage, signStep, signHoldNeed, env_sign, encodeStageKind, stagePage, stageHoldStart, eval, holdMs]
    cases rej
    · cases okH
      · simp [CVal.asNat, CVal.asBool]
      · cases risk with
        | none   => by_cases h : hs <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
        | warn   => by_cases h : hs + 1500 <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
        | danger => by_cases h : hs + 3000 <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
    · simp [CVal.asNat, CVal.asBool]

-- ============================================================================
-- 9. Hyperliquid Spot & Message Blind-Sign ASTs
-- ============================================================================

def ast_hlSpotValid : CExpr :=
  CExpr.ite (CExpr.and (.var "mainnet") (.var "hasCanonical"))
    (CExpr.eq (.var "suppliedName") (.var "expectedName"))
    (.bool true)

def env_hlSpot (mainnet : Bool) (canon : Option Nat) (supplied : Nat) : Env
  | "mainnet"      => .bv mainnet
  | "hasCanonical" => .bv canon.isSome
  | "expectedName" => .nv (canon.getD 0)
  | "suppliedName" => .nv supplied
  | _              => .nv 0

/-- Soundness Theorem B9: `ast_hlSpotValid` equals `Ironbond.hlSpotValid` on ALL inputs. -/
theorem ast_hlSpotValid_sound (mainnet : Bool) (canon : Option Nat) (supplied : Nat) :
    (eval (env_hlSpot mainnet canon supplied) ast_hlSpotValid).asBool =
    hlSpotValid mainnet canon supplied := by
  unfold ast_hlSpotValid hlSpotValid env_hlSpot
  cases mainnet <;> cases canon <;> simp [eval, CVal.asBool, CVal.asNat]

def ast_msgPolicyValid : CExpr :=
  CExpr.and (.var "allPrintableOrNl") (CExpr.not (.var "isBareHex40"))

def env_msg (p hex : Bool) : Env
  | "allPrintableOrNl" => .bv p
  | "isBareHex40"      => .bv hex
  | _                  => .nv 0

/-- Soundness Theorem B10: `ast_msgPolicyValid` equals `Ironbond.msgPolicyValid` on ALL inputs. -/
theorem ast_msgPolicyValid_sound (p hex : Bool) :
    (eval (env_msg p hex) ast_msgPolicyValid).asBool = msgPolicyValid p hex := by
  unfold ast_msgPolicyValid msgPolicyValid env_msg
  cases p <;> cases hex <;> rfl

-- ============================================================================
-- 10. Full-State Signflow Bisimulation ASTs (page, reviewSince, holdStart, sawOkRelease)
-- ============================================================================

def ast_signStep_page : CExpr :=
  let st := CExpr.var "stage"
  let p  := CExpr.var "page"
  let pages := CExpr.var "pages"
  let isTerm := CExpr.or (CExpr.eq st (.u64 4)) (CExpr.eq st (.u64 5))
  let reviewPage :=
    CExpr.ite (CExpr.and (.var "prevPage") (CExpr.gt p (.u64 0))) (CExpr.sub p (.u64 1))
      (CExpr.ite (CExpr.and (.var "nextPage") (CExpr.lt (CExpr.add p (.u64 1)) pages)) (CExpr.add p (.u64 1))
        (CExpr.ite (CExpr.and (.var "okPressed") signOkReady)
          (CExpr.ite (CExpr.lt (CExpr.add p (.u64 1)) pages) (CExpr.add p (.u64 1))
            (CExpr.ite (CExpr.eq (.var "risk") (.u64 0)) (.u64 0) p))
          p))
  let holdingPage :=
    CExpr.ite (CExpr.not (.var "okHeld")) p
      (CExpr.ite (CExpr.ge (.var "now") (CExpr.add (.var "holdStart") signHoldNeed)) (.u64 0) p)
  CExpr.ite isTerm (.u64 0)
    (CExpr.ite (.var "reject") (.u64 0)
      (CExpr.ite (CExpr.eq st (.u64 0)) (.u64 0)
        (CExpr.ite (CExpr.eq st (.u64 1)) (.u64 0)
          (CExpr.ite (CExpr.eq st (.u64 2)) reviewPage holdingPage))))

/-- Soundness Theorem B11: `ast_signStep_page` equals `stagePage (signStep s e).stage` on ALL inputs. -/
theorem ast_signStep_page_sound (s : SignState) (e : InputEvent) :
    (eval (env_sign s e) ast_signStep_page).asNat = stagePage (signStep s e).stage := by
  rcases s with ⟨risk, pages, st, rs, sawRel, sawW, heldE⟩
  rcases e with ⟨now, okP, okH, rej, nxt, prv⟩
  cases st with
  | approved =>
    simp [ast_signStep_page, signStep, env_sign, encodeStageKind, stagePage, eval, CVal.asNat, CVal.asBool]
  | rejected =>
    simp [ast_signStep_page, signStep, env_sign, encodeStageKind, stagePage, eval, CVal.asNat, CVal.asBool]
  | refused =>
    cases rej <;>
      simp [ast_signStep_page, signStep, env_sign, encodeStageKind, stagePage, eval, CVal.asNat, CVal.asBool]
  | warning =>
    cases rej <;> cases okP <;> cases sawRel <;> cases okH <;>
      by_cases h : now >= rs + 500 <;>
      simp [h, ast_signStep_page, signStep, signReleased, signOkReady, env_sign, encodeStageKind, stagePage, eval, CVal.asNat, CVal.asBool, guardMs]
  | review p =>
    simp only [ast_signStep_page, signStep, signReleased, signOkReady, env_sign, encodeStageKind, stagePage, eval,
               CVal.asBool_bv, CVal.asNat_nv, guardMs]
    cases rej
    · simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.and_eq_true,
                 decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true', ge_iff_le]
      by_cases h1 : prv = true ∧ 0 < p
      · simp [h1]
      · by_cases h2 : nxt = true ∧ p + 1 < pages
        · simp [h1, h2]
        · by_cases h3 : okP = true ∧ (sawRel = true ∨ okH = false) ∧ rs + 500 ≤ now
          · by_cases h4 : p + 1 < pages
            · simp [h1, h3, h4]
            · cases risk <;> simp [h1, h3, h4, encodeRisk]
          · simp [h1, h2, h3]
    · simp
  | holding p hs =>
    simp only [ast_signStep_page, signStep, signHoldNeed, env_sign, encodeStageKind, stagePage, stageHoldStart, eval, holdMs]
    cases rej
    · cases okH
      · simp [CVal.asNat, CVal.asBool]
      · cases risk with
        | none   => by_cases h : hs <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
        | warn   => by_cases h : hs + 1500 <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
        | danger => by_cases h : hs + 3000 <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
    · simp [CVal.asNat, CVal.asBool]

def ast_signStep_reviewSince : CExpr :=
  let st := CExpr.var "stage"
  let p  := CExpr.var "page"
  let pages := CExpr.var "pages"
  let rs := CExpr.var "reviewSince"
  let now := CExpr.var "now"
  let isTerm := CExpr.or (CExpr.eq st (.u64 4)) (CExpr.eq st (.u64 5))
  let reviewRs :=
    CExpr.ite (CExpr.and (.var "prevPage") (CExpr.gt p (.u64 0))) now
      (CExpr.ite (CExpr.and (.var "nextPage") (CExpr.lt (CExpr.add p (.u64 1)) pages)) now
        (CExpr.ite (CExpr.and (.var "okPressed") signOkReady)
          (CExpr.ite (CExpr.lt (CExpr.add p (.u64 1)) pages) now rs)
          rs))
  CExpr.ite isTerm rs
    (CExpr.ite (.var "reject") rs
      (CExpr.ite (CExpr.eq st (.u64 1))
        (CExpr.ite (CExpr.and (.var "okPressed") signOkReady) now rs)
        (CExpr.ite (CExpr.eq st (.u64 2)) reviewRs rs)))

/-- Soundness Theorem B12: `ast_signStep_reviewSince` equals `(signStep s e).reviewSince` on ALL inputs. -/
theorem ast_signStep_reviewSince_sound (s : SignState) (e : InputEvent) :
    (eval (env_sign s e) ast_signStep_reviewSince).asNat = (signStep s e).reviewSince := by
  rcases s with ⟨risk, pages, st, rs, sawRel, sawW, heldE⟩
  rcases e with ⟨now, okP, okH, rej, nxt, prv⟩
  cases st with
  | approved =>
    simp [ast_signStep_reviewSince, signStep, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | rejected =>
    simp [ast_signStep_reviewSince, signStep, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | refused =>
    cases rej <;>
      simp [ast_signStep_reviewSince, signStep, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | warning =>
    cases rej <;> cases okP <;> cases sawRel <;> cases okH <;>
      by_cases h : now >= rs + 500 <;>
      simp [h, ast_signStep_reviewSince, signStep, signReleased, signOkReady, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool, guardMs]
  | review p =>
    simp only [ast_signStep_reviewSince, signStep, signReleased, signOkReady, env_sign, encodeStageKind, stagePage, eval,
               CVal.asBool_bv, CVal.asNat_nv, guardMs]
    cases rej
    · simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.and_eq_true,
                 decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true', ge_iff_le]
      by_cases h1 : prv = true ∧ 0 < p
      · simp [h1]
      · by_cases h2 : nxt = true ∧ p + 1 < pages
        · simp [h1, h2]
        · by_cases h3 : okP = true ∧ (sawRel = true ∨ okH = false) ∧ rs + 500 ≤ now
          · by_cases h4 : p + 1 < pages
            · simp [h1, h3, h4]
            · cases risk <;> simp [h1, h3, h4]
          · simp [h1, h2, h3]
    · simp
  | holding p hs =>
    simp only [ast_signStep_reviewSince, signStep, env_sign, encodeStageKind, eval, CVal.asBool_bv, CVal.asNat_nv, holdMs]
    cases rej
    · cases okH
      · simp
      · cases risk with
        | none   => by_cases h : hs <= now <;> simp [h]
        | warn   => by_cases h : hs + 1500 <= now <;> simp [h]
        | danger => by_cases h : hs + 3000 <= now <;> simp [h]
    · simp

def ast_signStep_holdStart : CExpr :=
  let st := CExpr.var "stage"
  let p  := CExpr.var "page"
  let pages := CExpr.var "pages"
  let isTerm := CExpr.or (CExpr.eq st (.u64 4)) (CExpr.eq st (.u64 5))
  let reviewHs :=
    CExpr.ite (CExpr.and (.var "prevPage") (CExpr.gt p (.u64 0))) (.u64 0)
      (CExpr.ite (CExpr.and (.var "nextPage") (CExpr.lt (CExpr.add p (.u64 1)) pages)) (.u64 0)
        (CExpr.ite (CExpr.and (.var "okPressed") signOkReady)
          (CExpr.ite (CExpr.lt (CExpr.add p (.u64 1)) pages) (.u64 0)
            (CExpr.ite (CExpr.eq (.var "risk") (.u64 0)) (.u64 0) (.var "now")))
          (.u64 0)))
  let holdingHs :=
    CExpr.ite (CExpr.not (.var "okHeld")) (.u64 0)
      (CExpr.ite (CExpr.ge (.var "now") (CExpr.add (.var "holdStart") signHoldNeed)) (.u64 0) (.var "holdStart"))
  CExpr.ite isTerm (.u64 0)
    (CExpr.ite (.var "reject") (.u64 0)
      (CExpr.ite (CExpr.eq st (.u64 2)) reviewHs
        (CExpr.ite (CExpr.eq st (.u64 3)) holdingHs (.u64 0))))

/-- Soundness Theorem B13: `ast_signStep_holdStart` equals `stageHoldStart (signStep s e).stage` on ALL inputs. -/
theorem ast_signStep_holdStart_sound (s : SignState) (e : InputEvent) :
    (eval (env_sign s e) ast_signStep_holdStart).asNat = stageHoldStart (signStep s e).stage := by
  rcases s with ⟨risk, pages, st, rs, sawRel, sawW, heldE⟩
  rcases e with ⟨now, okP, okH, rej, nxt, prv⟩
  cases st with
  | approved =>
    simp [ast_signStep_holdStart, signStep, env_sign, encodeStageKind, stageHoldStart, eval, CVal.asNat, CVal.asBool]
  | rejected =>
    simp [ast_signStep_holdStart, signStep, env_sign, encodeStageKind, stageHoldStart, eval, CVal.asNat, CVal.asBool]
  | refused =>
    cases rej <;>
      simp [ast_signStep_holdStart, signStep, env_sign, encodeStageKind, stageHoldStart, eval, CVal.asNat, CVal.asBool]
  | warning =>
    cases rej <;> cases okP <;> cases sawRel <;> cases okH <;>
      by_cases h : now >= rs + 500 <;>
      simp [h, ast_signStep_holdStart, signStep, signReleased, signOkReady, env_sign, encodeStageKind, stageHoldStart, eval, CVal.asNat, CVal.asBool, guardMs]
  | review p =>
    simp only [ast_signStep_holdStart, signStep, signReleased, signOkReady, env_sign, encodeStageKind, stagePage, stageHoldStart, eval,
               CVal.asBool_bv, CVal.asNat_nv, guardMs]
    cases rej
    · simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.and_eq_true,
                 decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true', ge_iff_le]
      by_cases h1 : prv = true ∧ 0 < p
      · simp [h1]
      · by_cases h2 : nxt = true ∧ p + 1 < pages
        · simp [h1, h2]
        · by_cases h3 : okP = true ∧ (sawRel = true ∨ okH = false) ∧ rs + 500 ≤ now
          · by_cases h4 : p + 1 < pages
            · simp [h1, h3, h4]
            · cases risk <;> simp [h1, h3, h4, encodeRisk]
          · simp [h1, h2, h3]
    · simp
  | holding p hs =>
    simp only [ast_signStep_holdStart, signStep, signHoldNeed, env_sign, encodeStageKind, stageHoldStart, eval, holdMs]
    cases rej
    · cases okH
      · simp [CVal.asNat, CVal.asBool]
      · cases risk with
        | none   => by_cases h : hs <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
        | warn   => by_cases h : hs + 1500 <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
        | danger => by_cases h : hs + 3000 <= now <;> simp [h, encodeRisk, CVal.asNat, CVal.asBool]
    · simp [CVal.asNat, CVal.asBool]

def ast_signStep_sawOkRelease : CExpr :=
  let st := CExpr.var "stage"
  let p  := CExpr.var "page"
  let pages := CExpr.var "pages"
  let isTerm := CExpr.or (CExpr.eq st (.u64 4)) (CExpr.eq st (.u64 5))
  let reviewRel :=
    CExpr.ite (CExpr.and (.var "prevPage") (CExpr.gt p (.u64 0))) (.bool false)
      (CExpr.ite (CExpr.and (.var "nextPage") (CExpr.lt (CExpr.add p (.u64 1)) pages)) (.bool false)
        (CExpr.ite (CExpr.and (.var "okPressed") signOkReady)
          (CExpr.ite (CExpr.lt (CExpr.add p (.u64 1)) pages) (.bool false) signReleased)
          signReleased))
  CExpr.ite isTerm signReleased
    (CExpr.ite (.var "reject") signReleased
      (CExpr.ite (CExpr.eq st (.u64 1))
        (CExpr.ite (CExpr.and (.var "okPressed") signOkReady) (.bool false) signReleased)
        (CExpr.ite (CExpr.eq st (.u64 2)) reviewRel signReleased)))

/-- Soundness Theorem B14: `ast_signStep_sawOkRelease` equals `(signStep s e).sawOkRelease` on ALL inputs. -/
theorem ast_signStep_sawOkRelease_sound (s : SignState) (e : InputEvent) :
    (eval (env_sign s e) ast_signStep_sawOkRelease).asBool = (signStep s e).sawOkRelease := by
  rcases s with ⟨risk, pages, st, rs, sawRel, sawW, heldE⟩
  rcases e with ⟨now, okP, okH, rej, nxt, prv⟩
  cases st with
  | approved =>
    simp [ast_signStep_sawOkRelease, signStep, signReleased, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | rejected =>
    simp [ast_signStep_sawOkRelease, signStep, signReleased, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | refused =>
    cases rej <;>
      simp [ast_signStep_sawOkRelease, signStep, signReleased, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool]
  | warning =>
    cases rej <;> cases okP <;> cases sawRel <;> cases okH <;>
      by_cases h : now >= rs + 500 <;>
      simp [h, ast_signStep_sawOkRelease, signStep, signReleased, signOkReady, env_sign, encodeStageKind, eval, CVal.asNat, CVal.asBool, guardMs]
  | review p =>
    simp only [ast_signStep_sawOkRelease, signStep, signReleased, signOkReady, env_sign, encodeStageKind, stagePage, eval,
               CVal.asBool_bv, CVal.asNat_nv, guardMs]
    cases rej
    · simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.and_eq_true,
                 decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true', ge_iff_le]
      by_cases h1 : prv = true ∧ 0 < p
      · simp [h1]
      · by_cases h2 : nxt = true ∧ p + 1 < pages
        · simp [h1, h2]
        · by_cases h3 : okP = true ∧ (sawRel = true ∨ okH = false) ∧ rs + 500 ≤ now
          · by_cases h4 : p + 1 < pages
            · simp [h1, h3, h4]
            · cases risk <;> simp [h1, h3, h4]
          · simp [h1, h2, h3]
    · simp
  | holding p hs =>
    simp only [ast_signStep_sawOkRelease, signStep, signReleased, env_sign, encodeStageKind, eval, CVal.asBool_bv, CVal.asNat_nv, holdMs]
    cases rej
    · cases okH
      · simp
      · cases risk with
        | none   => by_cases h : hs <= now <;> simp [h]
        | warn   => by_cases h : hs + 1500 <= now <;> simp [h]
        | danger => by_cases h : hs + 3000 <= now <;> simp [h]
    · simp

-- ============================================================================
-- 11. Solana Never-Blind-Sign & SLIP-10 Hardened-Only ASTs (`sol.c`, `slip10.c`)
-- ============================================================================

def ast_solMsgValid : CExpr :=
  CExpr.and (CExpr.and (CExpr.eq (.var "nsig") (.u64 1)) (CExpr.eq (.var "v0AltCount") (.u64 0)))
    (.var "programAllowlisted")

def env_sol (nsig alt : Nat) (progOk : Bool) : Env
  | "nsig"               => .nv nsig
  | "v0AltCount"         => .nv alt
  | "programAllowlisted" => .bv progOk
  | _                    => .nv 0

/-- Soundness Theorem B15: `ast_solMsgValid` equals `Ironbond.solMsgValid` on ALL inputs. -/
theorem ast_solMsgValid_sound (nsig alt : Nat) (progOk : Bool) :
    (eval (env_sol nsig alt progOk) ast_solMsgValid).asBool = solMsgValid nsig alt progOk := by
  unfold ast_solMsgValid solMsgValid env_sol
  simp [eval, CVal.asBool, CVal.asNat]

def ast_slip10PathValid4 : CExpr :=
  let n := CExpr.var "n"
  let ok0 := CExpr.ite (CExpr.lt (.u64 0) n) (.var "h0") (.bool true)
  let ok1 := CExpr.ite (CExpr.lt (.u64 1) n) (.var "h1") (.bool true)
  let ok2 := CExpr.ite (CExpr.lt (.u64 2) n) (.var "h2") (.bool true)
  let ok3 := CExpr.ite (CExpr.lt (.u64 3) n) (.var "h3") (.bool true)
  CExpr.and ok0 (CExpr.and ok1 (CExpr.and ok2 ok3))

def env_slip10 (n : Nat) (h0 h1 h2 h3 : Bool) : Env
  | "n"  => .nv n
  | "h0" => .bv h0
  | "h1" => .bv h1
  | "h2" => .bv h2
  | "h3" => .bv h3
  | _    => .nv 0

/-- Soundness Theorem B16: `ast_slip10PathValid4` equals `Ironbond.slip10PathValid ([h0,h1,h2,h3].take n)`
    for ALL lengths `n ≤ 4` and ALL hardened-bit combinations! -/
theorem ast_slip10PathValid4_sound (n : Nat) (hn : n ≤ 4) (h0 h1 h2 h3 : Bool) :
    (eval (env_slip10 n h0 h1 h2 h3) ast_slip10PathValid4).asBool =
    slip10PathValid ([h0, h1, h2, h3].take n) := by
  have : n = 0 ∨ n = 1 ∨ n = 2 ∨ n = 3 ∨ n = 4 := by omega
  rcases this with rfl | rfl | rfl | rfl | rfl <;>
    cases h0 <;> cases h1 <;> cases h2 <;> cases h3 <;> rfl

-- ============================================================================
-- 12. Keystore Vault Unlock & Flash-First Erase ASTs (`keystore.c`)
-- ============================================================================

def encodeKsRc : KsUnlockRc -> Nat
  | .ok          => 0
  | .wrongPin    => 1
  | .wiped       => 2
  | .interrupted => 3
  | .error       => 4

def env_vault (v : VaultState) (pinOk flashEraseOk : Bool) : Env
  | "ksPend"       => .bv v.ksPend
  | "blobExists"   => .bv v.blobExists
  | "se1Attempts"  => .nv v.se1Attempts
  | "seWiped"      => .bv v.seWiped
  | "pinCorrect"   => .bv pinOk
  | "flashEraseOk" => .bv flashEraseOk
  | _              => .nv 0

private def vaultErrCond : CExpr :=
  CExpr.or (CExpr.not (.var "blobExists"))
    (CExpr.or (.var "seWiped") (CExpr.eq (.var "se1Attempts") (.u64 0)))

def ast_vaultUnlock_rc : CExpr :=
  CExpr.ite (.var "ksPend") (.u64 3)
    (CExpr.ite vaultErrCond (.u64 4)
      (CExpr.ite (.var "pinCorrect") (.u64 0)
        (CExpr.ite (CExpr.eq (.var "se1Attempts") (.u64 1)) (.u64 2) (.u64 1))))

def ast_vaultUnlock_attempts : CExpr :=
  CExpr.ite (.var "ksPend") (.var "se1Attempts")
    (CExpr.ite vaultErrCond (.var "se1Attempts")
      (CExpr.ite (.var "pinCorrect") (.u64 10)
        (CExpr.ite (CExpr.eq (.var "se1Attempts") (.u64 1)) (.u64 0)
          (CExpr.sub (.var "se1Attempts") (.u64 1)))))

def ast_vaultUnlock_wiped : CExpr :=
  CExpr.ite (.var "ksPend") (.var "seWiped")
    (CExpr.ite vaultErrCond (.var "seWiped")
      (CExpr.ite (.var "pinCorrect") (.var "seWiped")
        (CExpr.ite (CExpr.eq (.var "se1Attempts") (.u64 1)) (.bool true) (.var "seWiped"))))

def ast_vaultUnlock_blob : CExpr :=
  CExpr.ite (.var "ksPend") (.var "blobExists")
    (CExpr.ite vaultErrCond (.var "blobExists")
      (CExpr.ite (.var "pinCorrect") (.var "blobExists")
        (CExpr.ite (CExpr.eq (.var "se1Attempts") (.u64 1)) (.bool false) (.var "blobExists"))))

def ast_vaultErase_ok : CExpr :=
  .var "flashEraseOk"

def ast_vaultErase_wiped : CExpr :=
  CExpr.ite (CExpr.not (.var "flashEraseOk")) (.var "seWiped") (.bool true)

/-- Soundness Theorem B17: `ast_vaultUnlock_rc` equals `encodeKsRc (vaultUnlock v pinOk).2`. -/
theorem ast_vaultUnlock_rc_sound (v : VaultState) (pinOk flashOk : Bool) :
    (eval (env_vault v pinOk flashOk) ast_vaultUnlock_rc).asNat =
    encodeKsRc (vaultUnlock v pinOk).2 := by
  rcases v with ⟨kp, be, att, sw⟩
  cases kp <;> cases be <;> cases sw <;> cases pinOk <;>
    by_cases h0 : att = 0 <;> by_cases h1 : att = 1 <;>
    simp [h0, h1, ast_vaultUnlock_rc, vaultErrCond, vaultUnlock, encodeKsRc, env_vault, eval, CVal.asNat, CVal.asBool]

/-- Soundness Theorem B18: `ast_vaultUnlock_attempts` equals `(vaultUnlock v pinOk).1.se1Attempts`. -/
theorem ast_vaultUnlock_attempts_sound (v : VaultState) (pinOk flashOk : Bool) :
    (eval (env_vault v pinOk flashOk) ast_vaultUnlock_attempts).asNat =
    (vaultUnlock v pinOk).1.se1Attempts := by
  rcases v with ⟨kp, be, att, sw⟩
  cases kp <;> cases be <;> cases sw <;> cases pinOk <;>
    by_cases h0 : att = 0 <;> by_cases h1 : att = 1 <;>
    simp [h0, h1, ast_vaultUnlock_attempts, vaultErrCond, vaultUnlock, env_vault, eval, CVal.asNat, CVal.asBool]

/-- Soundness Theorem B19: `ast_vaultUnlock_wiped` equals `(vaultUnlock v pinOk).1.seWiped`. -/
theorem ast_vaultUnlock_wiped_sound (v : VaultState) (pinOk flashOk : Bool) :
    (eval (env_vault v pinOk flashOk) ast_vaultUnlock_wiped).asBool =
    (vaultUnlock v pinOk).1.seWiped := by
  rcases v with ⟨kp, be, att, sw⟩
  cases kp <;> cases be <;> cases sw <;> cases pinOk <;>
    by_cases h0 : att = 0 <;> by_cases h1 : att = 1 <;>
    simp [h0, h1, ast_vaultUnlock_wiped, vaultErrCond, vaultUnlock, env_vault, eval, CVal.asNat, CVal.asBool]

/-- Soundness Theorem B20: `ast_vaultUnlock_blob` equals `(vaultUnlock v pinOk).1.blobExists`. -/
theorem ast_vaultUnlock_blob_sound (v : VaultState) (pinOk flashOk : Bool) :
    (eval (env_vault v pinOk flashOk) ast_vaultUnlock_blob).asBool =
    (vaultUnlock v pinOk).1.blobExists := by
  rcases v with ⟨kp, be, att, sw⟩
  cases kp <;> cases be <;> cases sw <;> cases pinOk <;>
    by_cases h0 : att = 0 <;> by_cases h1 : att = 1 <;>
    simp [h0, h1, ast_vaultUnlock_blob, vaultErrCond, vaultUnlock, env_vault, eval, CVal.asNat, CVal.asBool]

/-- Soundness Theorem B21: `ast_vaultErase_ok` equals `(vaultErase v flashOk).2`. -/
theorem ast_vaultErase_ok_sound (v : VaultState) (pinOk flashOk : Bool) :
    (eval (env_vault v pinOk flashOk) ast_vaultErase_ok).asBool =
    (vaultErase v flashOk).2 := by
  cases flashOk <;> rfl

/-- Soundness Theorem B22: `ast_vaultErase_wiped` equals `(vaultErase v flashOk).1.seWiped`. -/
theorem ast_vaultErase_wiped_sound (v : VaultState) (pinOk flashOk : Bool) :
    (eval (env_vault v pinOk flashOk) ast_vaultErase_wiped).asBool =
    (vaultErase v flashOk).1.seWiped := by
  cases flashOk <;> cases v.seWiped <;> rfl

def env_vaultReset (v : VaultState) (seBound pinOk flashOk : Bool) : Env
  | "ksPend"       => .bv v.ksPend
  | "blobExists"   => .bv v.blobExists
  | "se1Attempts"  => .nv v.se1Attempts
  | "seWiped"      => .bv v.seWiped
  | "seBound"      => .bv seBound
  | "pinCorrect"   => .bv pinOk
  | "flashEraseOk" => .bv flashOk
  | _              => .nv 0

def vaultResetAuthOk : CExpr :=
  CExpr.and (CExpr.not (.var "ksPend"))
    (CExpr.and (CExpr.not vaultErrCond) (.var "pinCorrect"))

def vaultResetWipeFail : CExpr :=
  CExpr.and (CExpr.not (.var "ksPend"))
    (CExpr.and (CExpr.not vaultErrCond)
      (CExpr.and (CExpr.not (.var "pinCorrect"))
        (CExpr.and (CExpr.eq (.var "se1Attempts") (.u64 1)) (CExpr.not (.var "flashEraseOk")))))

def ast_vaultFactoryReset_rc : CExpr :=
  CExpr.ite vaultResetAuthOk
    (CExpr.ite (.var "flashEraseOk") (.u64 0) (.u64 4))
    (CExpr.ite vaultResetWipeFail (.u64 4) ast_vaultUnlock_rc)

def ast_vaultFactoryReset_wiped : CExpr :=
  CExpr.ite vaultResetAuthOk
    (CExpr.ite (.var "flashEraseOk") (.bool true) (.var "seWiped"))
    ast_vaultUnlock_wiped

def ast_vaultFactoryReset_blob : CExpr :=
  CExpr.ite vaultResetAuthOk
    (CExpr.ite (.var "flashEraseOk") (.bool false) (.var "blobExists"))
    (CExpr.ite vaultResetWipeFail (.var "blobExists") ast_vaultUnlock_blob)

def ast_vaultFactoryReset_bound : CExpr :=
  .var "seBound"

/-- Soundness Theorem B22a: `ast_vaultFactoryReset_rc` equals `encodeKsRc (vaultFactoryReset ...).2.2`. -/
theorem ast_vaultFactoryReset_rc_sound (v : VaultState) (seBound pinOk flashOk : Bool) :
    (eval (env_vaultReset v seBound pinOk flashOk) ast_vaultFactoryReset_rc).asNat =
    encodeKsRc (vaultFactoryReset v seBound pinOk flashOk).2.2 := by
  rcases v with ⟨kp, be, att, sw⟩
  cases kp <;> cases be <;> cases sw <;> cases seBound <;> cases pinOk <;> cases flashOk <;>
    by_cases h0 : att = 0 <;> by_cases h1 : att = 1 <;>
    simp [h0, h1, ast_vaultFactoryReset_rc, vaultResetAuthOk, vaultResetWipeFail, ast_vaultUnlock_rc, vaultErrCond,
          vaultFactoryReset, vaultUnlock, encodeKsRc, env_vaultReset, eval, CVal.asNat, CVal.asBool]

/-- Soundness Theorem B22b: `ast_vaultFactoryReset_wiped` equals `(vaultFactoryReset ...).1.seWiped`. -/
theorem ast_vaultFactoryReset_wiped_sound (v : VaultState) (seBound pinOk flashOk : Bool) :
    (eval (env_vaultReset v seBound pinOk flashOk) ast_vaultFactoryReset_wiped).asBool =
    (vaultFactoryReset v seBound pinOk flashOk).1.seWiped := by
  rcases v with ⟨kp, be, att, sw⟩
  cases kp <;> cases be <;> cases sw <;> cases seBound <;> cases pinOk <;> cases flashOk <;>
    by_cases h0 : att = 0 <;> by_cases h1 : att = 1 <;>
    simp [h0, h1, ast_vaultFactoryReset_wiped, vaultResetAuthOk, ast_vaultUnlock_wiped, vaultErrCond,
          vaultFactoryReset, vaultUnlock, env_vaultReset, eval, CVal.asNat, CVal.asBool]

/-- Soundness Theorem B22c: `ast_vaultFactoryReset_blob` equals `(vaultFactoryReset ...).1.blobExists`. -/
theorem ast_vaultFactoryReset_blob_sound (v : VaultState) (seBound pinOk flashOk : Bool) :
    (eval (env_vaultReset v seBound pinOk flashOk) ast_vaultFactoryReset_blob).asBool =
    (vaultFactoryReset v seBound pinOk flashOk).1.blobExists := by
  rcases v with ⟨kp, be, att, sw⟩
  cases kp <;> cases be <;> cases sw <;> cases seBound <;> cases pinOk <;> cases flashOk <;>
    by_cases h0 : att = 0 <;> by_cases h1 : att = 1 <;>
    simp [h0, h1, ast_vaultFactoryReset_blob, vaultResetAuthOk, vaultResetWipeFail, ast_vaultUnlock_blob, vaultErrCond,
          vaultFactoryReset, vaultUnlock, env_vaultReset, eval, CVal.asNat, CVal.asBool]

/-- Soundness Theorem B22d: `ast_vaultFactoryReset_bound` equals `(vaultFactoryReset ...).2.1`. -/
theorem ast_vaultFactoryReset_bound_sound (v : VaultState) (seBound pinOk flashOk : Bool) :
    (eval (env_vaultReset v seBound pinOk flashOk) ast_vaultFactoryReset_bound).asBool =
    (vaultFactoryReset v seBound pinOk flashOk).2.1 := by
  rcases v with ⟨kp, be, att, sw⟩
  cases kp <;> cases be <;> cases sw <;> cases seBound <;> cases pinOk <;> cases flashOk <;>
    by_cases h0 : att = 0 <;> by_cases h1 : att = 1 <;>
    simp [h0, h1, ast_vaultFactoryReset_bound,
          vaultFactoryReset, vaultUnlock, env_vaultReset, eval, CVal.asBool]

-- ============================================================================
-- 13. 25th-Word Plausible Deniability Policy AST (`policy.c`)
-- ============================================================================

def ast_policySave_flashDelta : CExpr :=
  CExpr.ite (.var "hasPassphrase") (.u64 0) (.u64 1)

def env_policy (hasPass : Bool) : Env
  | "hasPassphrase" => .bv hasPass
  | _               => .nv 0

/-- Soundness Theorem B23: `ast_policySave_flashDelta` equals the exact flash-write delta
    `(policySave st hasPass fp addr).flashBooks.length - st.flashBooks.length` on ALL inputs. -/
theorem ast_policySave_flashDelta_sound (st : PolicyStore) (hasPass : Bool) (fp addr : Nat) :
    (eval (env_policy hasPass) ast_policySave_flashDelta).asNat =
    (policySave st hasPass fp addr).flashBooks.length - st.flashBooks.length := by
  cases hasPass <;> simp [ast_policySave_flashDelta, policySave, env_policy, eval, CVal.asNat, CVal.asBool]

-- ============================================================================
-- 14. USB Host Protocol State Machine Bisimulation ASTs (`host.c`)
-- ============================================================================

def encodeHostUI : HostUIState -> Nat
  | .idle     => 0
  | .signing  => 1
  | .showAddr => 2
  | .aeWait   => 3

def encodeHostReply : HostReply -> Nat
  | .none      => 0
  | .ok        => 1
  | .busy      => 2
  | .refused   => 3
  | .signature => 4
  | .keyImage  => 5

def encodeHostEvent : HostEvent -> Nat
  | .setBlocked true  => 0
  | .setBlocked false => 1
  | .clearRam         => 2
  | .requestSign      => 3
  | .approve          => 4
  | .reject           => 5
  | .fetchSig         => 6
  | .fetchKeyImage    => 7

def env_host (s : HostState) (e : HostEvent) : Env
  | "blocked"   => .bv s.blocked
  | "ui"        => .nv (encodeHostUI s.ui)
  | "sigsReady" => .bv s.sigsReady
  | "xmrKiLeft" => .nv s.xmrKiLeft
  | "event"     => .nv (encodeHostEvent e)
  | _           => .nv 0

private def hostBusyNow : CExpr :=
  CExpr.or (.var "blocked")
    (CExpr.or (CExpr.eq (.var "ui") (.u64 1)) (CExpr.eq (.var "ui") (.u64 2)))

def ast_hostStep_blocked : CExpr :=
  CExpr.ite (CExpr.eq (.var "event") (.u64 0)) (.bool true)
    (CExpr.ite (CExpr.eq (.var "event") (.u64 1)) (.bool false) (.var "blocked"))

def ast_hostStep_ui : CExpr :=
  let ev := CExpr.var "event"
  let ui := CExpr.var "ui"
  CExpr.ite (CExpr.eq ev (.u64 0)) (.u64 0)
    (CExpr.ite (CExpr.eq ev (.u64 1)) ui
      (CExpr.ite (CExpr.eq ev (.u64 2)) (.u64 0)
        (CExpr.ite (CExpr.eq ev (.u64 3))
          (CExpr.ite hostBusyNow ui (.u64 1))
          (CExpr.ite (CExpr.eq ev (.u64 4))
            (CExpr.ite (.var "blocked") ui
              (CExpr.ite (CExpr.eq ui (.u64 1)) (.u64 0) ui))
            (CExpr.ite (CExpr.eq ev (.u64 5))
              (CExpr.ite (.var "blocked") ui (.u64 0))
              (CExpr.ite hostBusyNow ui (.u64 0)))))))

def ast_hostStep_sigsReady : CExpr :=
  let ev := CExpr.var "event"
  let sr := CExpr.var "sigsReady"
  CExpr.ite (CExpr.eq ev (.u64 0)) (.bool false)
    (CExpr.ite (CExpr.eq ev (.u64 2)) (.bool false)
      (CExpr.ite (CExpr.eq ev (.u64 3))
        (CExpr.ite hostBusyNow sr (.bool false))
        (CExpr.ite (CExpr.eq ev (.u64 4))
          (CExpr.ite (.var "blocked") sr
            (CExpr.ite (CExpr.eq (.var "ui") (.u64 1)) (.bool true) sr))
          (CExpr.ite (CExpr.eq ev (.u64 7))
            (CExpr.ite hostBusyNow sr (.bool false))
            sr))))

def ast_hostStep_xmrKiLeft : CExpr :=
  let ev := CExpr.var "event"
  let ki := CExpr.var "xmrKiLeft"
  CExpr.ite (CExpr.eq ev (.u64 0)) (.u64 0)
    (CExpr.ite (CExpr.eq ev (.u64 2)) (.u64 0)
      (CExpr.ite (CExpr.eq ev (.u64 3))
        (CExpr.ite hostBusyNow ki (.u64 0))
        (CExpr.ite (CExpr.eq ev (.u64 6))
          (CExpr.ite hostBusyNow ki (.u64 0))
          (CExpr.ite (CExpr.eq ev (.u64 7))
            (CExpr.ite hostBusyNow ki
              (CExpr.ite (CExpr.gt ki (.u64 0)) (CExpr.sub ki (.u64 1)) ki))
            ki))))

def ast_hostStep_reply : CExpr :=
  let ev := CExpr.var "event"
  let ui := CExpr.var "ui"
  CExpr.ite (CExpr.eq ev (.u64 3))
    (CExpr.ite hostBusyNow (.u64 2) (.u64 0))
    (CExpr.ite (CExpr.eq ev (.u64 4))
      (CExpr.ite (.var "blocked") (.u64 0)
        (CExpr.ite (CExpr.eq ui (.u64 1)) (.u64 4) (.u64 0)))
      (CExpr.ite (CExpr.eq ev (.u64 5))
        (CExpr.ite (.var "blocked") (.u64 0)
          (CExpr.ite (CExpr.or (CExpr.eq ui (.u64 1)) (CExpr.eq ui (.u64 2))) (.u64 3) (.u64 0)))
        (CExpr.ite (CExpr.eq ev (.u64 6))
          (CExpr.ite hostBusyNow (.u64 2)
            (CExpr.ite (.var "sigsReady") (.u64 4) (.u64 3)))
          (CExpr.ite (CExpr.eq ev (.u64 7))
            (CExpr.ite hostBusyNow (.u64 2)
              (CExpr.ite (CExpr.gt (.var "xmrKiLeft") (.u64 0)) (.u64 5) (.u64 3)))
            (.u64 0)))))

/-- Soundness Theorem B24: `ast_hostStep_blocked` equals `(hostStep s e).1.blocked`. -/
theorem ast_hostStep_blocked_sound (s : HostState) (e : HostEvent) :
    (eval (env_host s e) ast_hostStep_blocked).asBool = (hostStep s e).1.blocked := by
  rcases s with ⟨blk, ui, sr, ki⟩
  cases e with
  | setBlocked b => cases b <;> rfl
  | clearRam => rfl
  | requestSign =>
    cases blk <;> cases ui <;> rfl
  | approve =>
    cases blk <;> cases ui <;> rfl
  | reject =>
    cases blk <;> cases ui <;> rfl
  | fetchSig =>
    cases blk <;> cases ui <;> cases sr <;> rfl
  | fetchKeyImage =>
    cases blk <;> cases ui <;> by_cases h : ki > 0 <;>
      simp [h, ast_hostStep_blocked, hostStep, env_host, encodeHostEvent, eval, CVal.asBool, CVal.asNat]

/-- Soundness Theorem B25: `ast_hostStep_ui` equals `encodeHostUI (hostStep s e).1.ui`. -/
theorem ast_hostStep_ui_sound (s : HostState) (e : HostEvent) :
    (eval (env_host s e) ast_hostStep_ui).asNat = encodeHostUI (hostStep s e).1.ui := by
  rcases s with ⟨blk, ui, sr, ki⟩
  cases e with
  | setBlocked b => cases b <;> cases ui <;> rfl
  | clearRam => cases ui <;> rfl
  | requestSign => cases blk <;> cases ui <;> rfl
  | approve => cases blk <;> cases ui <;> rfl
  | reject => cases blk <;> cases ui <;> rfl
  | fetchSig => cases blk <;> cases ui <;> cases sr <;> rfl
  | fetchKeyImage =>
    cases blk <;> cases ui <;> by_cases h : ki > 0 <;>
      simp [h, ast_hostStep_ui, hostBusyNow, hostStep, env_host, encodeHostEvent, encodeHostUI, eval, CVal.asBool, CVal.asNat]

/-- Soundness Theorem B26: `ast_hostStep_sigsReady` equals `(hostStep s e).1.sigsReady`. -/
theorem ast_hostStep_sigsReady_sound (s : HostState) (e : HostEvent) :
    (eval (env_host s e) ast_hostStep_sigsReady).asBool = (hostStep s e).1.sigsReady := by
  rcases s with ⟨blk, ui, sr, ki⟩
  cases e with
  | setBlocked b => cases b <;> cases sr <;> rfl
  | clearRam => cases sr <;> rfl
  | requestSign => cases blk <;> cases ui <;> cases sr <;> rfl
  | approve => cases blk <;> cases ui <;> cases sr <;> rfl
  | reject => cases blk <;> cases ui <;> cases sr <;> rfl
  | fetchSig => cases blk <;> cases ui <;> cases sr <;> rfl
  | fetchKeyImage =>
    cases blk <;> cases ui <;> cases sr <;> by_cases h : ki > 0 <;>
      simp [h, ast_hostStep_sigsReady, hostBusyNow, hostStep, env_host, encodeHostEvent, encodeHostUI, eval, CVal.asBool, CVal.asNat]

/-- Soundness Theorem B27: `ast_hostStep_xmrKiLeft` equals `(hostStep s e).1.xmrKiLeft`. -/
theorem ast_hostStep_xmrKiLeft_sound (s : HostState) (e : HostEvent) :
    (eval (env_host s e) ast_hostStep_xmrKiLeft).asNat = (hostStep s e).1.xmrKiLeft := by
  rcases s with ⟨blk, ui, sr, ki⟩
  cases e with
  | setBlocked b => cases b <;> rfl
  | clearRam => rfl
  | requestSign => cases blk <;> cases ui <;> rfl
  | approve => cases blk <;> cases ui <;> rfl
  | reject => cases blk <;> cases ui <;> rfl
  | fetchSig => cases blk <;> cases ui <;> cases sr <;> rfl
  | fetchKeyImage =>
    cases blk <;> cases ui <;> by_cases h : ki > 0 <;>
      simp [h, ast_hostStep_xmrKiLeft, hostBusyNow, hostStep, env_host, encodeHostEvent, encodeHostUI, eval, CVal.asBool, CVal.asNat]

/-- Soundness Theorem B28: `ast_hostStep_reply` equals `encodeHostReply (hostStep s e).2`. -/
theorem ast_hostStep_reply_sound (s : HostState) (e : HostEvent) :
    (eval (env_host s e) ast_hostStep_reply).asNat = encodeHostReply (hostStep s e).2 := by
  rcases s with ⟨blk, ui, sr, ki⟩
  cases e with
  | setBlocked b => cases b <;> rfl
  | clearRam => rfl
  | requestSign => cases blk <;> cases ui <;> rfl
  | approve => cases blk <;> cases ui <;> rfl
  | reject => cases blk <;> cases ui <;> rfl
  | fetchSig => cases blk <;> cases ui <;> cases sr <;> rfl
  | fetchKeyImage =>
    cases blk <;> cases ui <;> by_cases h : ki > 0 <;>
      simp [h, ast_hostStep_reply, hostBusyNow, hostStep, env_host, encodeHostEvent, encodeHostUI, encodeHostReply, eval, CVal.asBool, CVal.asNat]

-- ============================================================================
-- 15. Bitcoin Mainnet, STM32U585 Boot WRP / USB Session & Extension Isolation
-- ============================================================================

def ast_btcMainAccept : CExpr :=
  let totalIn  := CExpr.var "totalIn"
  let totalOut := CExpr.var "totalOut"
  let sent     := CExpr.var "sent"
  let vsize    := CExpr.var "vsize"
  let fee      := CExpr.sub totalIn totalOut
  let rate10   := CExpr.div (CExpr.mul fee (.u64 10)) vsize
  let badBase  := CExpr.or (CExpr.gt totalOut totalIn)
                    (CExpr.or (CExpr.not (.var "scriptsOk")) (CExpr.eq vsize (.u64 0)))
  let isRefuse := CExpr.gt fee (.u64 1000000)
  let isDanger := CExpr.or (CExpr.gt fee (.u64 200000))
                    (CExpr.or (CExpr.and (CExpr.gt sent (.u64 0)) (CExpr.gt fee sent))
                              (CExpr.gt rate10 (.u64 10000)))
  let isWarn   := CExpr.or (CExpr.gt fee (.u64 50000))
                    (CExpr.or (CExpr.and (CExpr.gt sent (.u64 0)) (CExpr.gt fee (CExpr.div sent (.u64 10))))
                              (CExpr.gt rate10 (.u64 3000)))
  CExpr.ite (CExpr.or badBase isRefuse) (.u64 0)
    (CExpr.ite isDanger (.u64 3)
      (CExpr.ite isWarn (.u64 2) (.u64 1)))

def env_btcMain (totalIn totalOut sent vsize : Nat) (scriptsOk : Bool) : Env
  | "totalIn"   => .nv totalIn
  | "totalOut"  => .nv totalOut
  | "sent"      => .nv sent
  | "vsize"     => .nv vsize
  | "scriptsOk" => .bv scriptsOk
  | _           => .nv 0

/-- Soundness Theorem B29: `ast_btcMainAccept` equals `encodeOptRisk (btcMainAccept ...)` on ALL inputs. -/
theorem ast_btcMainAccept_sound (totalIn totalOut sent vsize : Nat) (scriptsOk : Bool) :
    (eval (env_btcMain totalIn totalOut sent vsize scriptsOk) ast_btcMainAccept).asNat =
    encodeOptRisk (btcMainAccept totalIn totalOut sent vsize scriptsOk) := by
  unfold ast_btcMainAccept btcMainAccept feeGuard env_btcMain
  simp only [eval, CVal.asBool_bv, CVal.asNat_nv, maxRisk, riskRank]
  by_cases h1 : totalOut > totalIn
  · simp [h1, encodeOptRisk]
  · cases scriptsOk
    · simp [h1, encodeOptRisk]
    · by_cases h2 : vsize = 0
      · simp [h1, h2, encodeOptRisk]
      · by_cases h3 : totalIn - totalOut > 1000000
        · simp [h1, h2, h3, encodeOptRisk]
        · by_cases h4 : totalIn - totalOut > 200000
          · simp [h1, h2, h3, h4, encodeOptRisk]
          · by_cases h5 : sent > 0 ∧ totalIn - totalOut > sent
            · simp [h1, h2, h3, h4, h5.1, h5.2, encodeOptRisk]
            · by_cases h6 : ((totalIn - totalOut) * 10) / vsize > 10000
              · by_cases h7 : totalIn - totalOut > 50000
                · simp [h1, h2, h3, h4, h5, h6, h7, encodeOptRisk]
                · by_cases h8 : sent > 0 ∧ totalIn - totalOut > sent / 10
                  · have h5' : ¬(totalIn - totalOut > sent) := fun hm => h5 ⟨h8.1, hm⟩
                    simp [h1, h2, h3, h4, h5', h6, h7, h8.1, h8.2, encodeOptRisk]
                  · simp [h1, h2, h3, h4, h5, h6, h7, h8, encodeOptRisk]
              · by_cases h7 : totalIn - totalOut > 50000
                · simp [h1, h2, h3, h4, h5, h6, h7, encodeOptRisk]
                · by_cases h8 : sent > 0 ∧ totalIn - totalOut > sent / 10
                  · have h5' : ¬(totalIn - totalOut > sent) := fun hm => h5 ⟨h8.1, hm⟩
                    by_cases h9 : ((totalIn - totalOut) * 10) / vsize > 3000 <;>
                      simp [h1, h2, h3, h4, h5', h6, h7, h8.1, h8.2, h9, encodeOptRisk]
                  · by_cases h9 : ((totalIn - totalOut) * 10) / vsize > 3000
                    · simp [h1, h2, h3, h4, h5, h6, h7, h8, h9, encodeOptRisk]
                    · simp [h1, h2, h3, h4, h5, h6, h7, h8, h9, encodeOptRisk]

def ast_bootWrpProvisioned : CExpr :=
  CExpr.and (CExpr.not (.var "wrpUnlocked"))
    (CExpr.and (CExpr.eq (.var "wrpStart") (.u64 0))
      (CExpr.and (CExpr.eq (.var "wrpEnd") (.u64 14))
        (CExpr.and (CExpr.not (.var "sramRstHigh"))
          (CExpr.and (CExpr.not (.var "sram2RstHigh")) (CExpr.not (.var "swapBank"))))))

def env_bootWrp (p : BootProvision) : Env
  | "wrpUnlocked"  => .bv p.wrpUnlocked
  | "wrpStart"     => .nv p.wrpStart
  | "wrpEnd"       => .nv p.wrpEnd
  | "sramRstHigh"  => .bv p.sramRstHigh
  | "sram2RstHigh" => .bv p.sram2RstHigh
  | "swapBank"     => .bv p.swapBank
  | _              => .nv 0

/-- Soundness Theorem B30: `ast_bootWrpProvisioned` equals `Ironbond.bootWrpProvisioned` on ALL inputs. -/
theorem ast_bootWrpProvisioned_sound (p : BootProvision) :
    (eval (env_bootWrp p) ast_bootWrpProvisioned).asBool = bootWrpProvisioned p := by
  rcases p with ⟨u, st, en, s1, s2, sb⟩
  unfold ast_bootWrpProvisioned bootWrpProvisioned env_bootWrp
  cases u <;> cases s1 <;> cases s2 <;> cases sb <;> simp [eval, CVal.asBool, CVal.asNat]

def ast_usbPacketAllowed : CExpr :=
  CExpr.and (.var "configured")
    (CExpr.and (CExpr.not (.var "halted"))
      (CExpr.eq (.var "curSession") (.var "expectedSession")))

def env_usbSession (cfg halt : Bool) (cur exp : Nat) : Env
  | "configured"      => .bv cfg
  | "halted"          => .bv halt
  | "curSession"      => .nv cur
  | "expectedSession" => .nv exp
  | _                 => .nv 0

/-- Soundness Theorem B31: `ast_usbPacketAllowed` equals `Ironbond.usbPacketAllowed` on ALL inputs. -/
theorem ast_usbPacketAllowed_sound (cfg halt : Bool) (cur exp : Nat) :
    (eval (env_usbSession cfg halt cur exp) ast_usbPacketAllowed).asBool =
    usbPacketAllowed cfg halt cur exp := by
  unfold ast_usbPacketAllowed usbPacketAllowed env_usbSession
  cases cfg <;> cases halt <;> simp [eval, CVal.asBool, CVal.asNat]

def ast_extAccountsExposed : CExpr :=
  CExpr.and (.var "hasBinding") (CExpr.eq (.var "boundAddr") (.var "activeAddr"))

def ast_extCanSign : CExpr :=
  CExpr.and (.var "hasBinding") (CExpr.eq (.var "boundAddr") (.var "activeAddr"))

def ast_extCanSwitchChain : CExpr :=
  .var "hasBinding"

def env_ext (bound : Option Nat) (activeAddr : Nat) : Env
  | "hasBinding" => .bv bound.isSome
  | "boundAddr"  => .nv (bound.getD 0)
  | "activeAddr" => .nv activeAddr
  | _            => .nv 0

/-- Soundness Theorem B32: `ast_extAccountsExposed` equals `!(extEthAccounts b origin activeAddr).isEmpty`. -/
theorem ast_extAccountsExposed_sound (b : OriginBindings) (origin activeAddr : Nat) :
    (eval (env_ext (b origin) activeAddr) ast_extAccountsExposed).asBool =
    !(extEthAccounts b origin activeAddr).isEmpty := by
  unfold ast_extAccountsExposed extEthAccounts env_ext
  cases hb : b origin with
  | none => rfl
  | some a =>
    by_cases h : a = activeAddr
    · subst h; simp [eval, CVal.asBool, CVal.asNat]
    · simp [h, Ne.symm h, eval, CVal.asBool, CVal.asNat]

/-- Soundness Theorem B33: `ast_extCanSign` equals `Ironbond.extCanSign b origin activeAddr`. -/
theorem ast_extCanSign_sound (b : OriginBindings) (origin activeAddr : Nat) :
    (eval (env_ext (b origin) activeAddr) ast_extCanSign).asBool =
    extCanSign b origin activeAddr := by
  unfold ast_extCanSign extCanSign env_ext
  cases hb : b origin with
  | none => rfl
  | some a =>
    by_cases h : a = activeAddr
    · subst h; simp [eval, CVal.asBool, CVal.asNat]
    · simp [beq_false_of_ne h, beq_false_of_ne (Ne.symm h), eval, CVal.asBool, CVal.asNat]

/-- Soundness Theorem B34: `ast_extCanSwitchChain` equals `Ironbond.extCanSwitchChain b origin`. -/
theorem ast_extCanSwitchChain_sound (b : OriginBindings) (origin activeAddr : Nat) :
    (eval (env_ext (b origin) activeAddr) ast_extCanSwitchChain).asBool =
    extCanSwitchChain b origin := by
  unfold ast_extCanSwitchChain extCanSwitchChain env_ext
  cases hb : b origin <;> rfl

def ast_bootStageInstallOk : CExpr :=
  CExpr.and (.var "commitMatches")
    (CExpr.and (.var "stageFwValid")
      (CExpr.and (.var "stageVecOk")
        (CExpr.and (CExpr.not (.var "stageEccErr"))
          (CExpr.and (.var "rbHasRoom")
            (CExpr.ge (.var "stageVer") (.var "minVer"))))))

def env_bootStage (cm fw vec ecc rb : Bool) (sv mv : Nat) : Env
  | "commitMatches" => .bv cm
  | "stageFwValid"  => .bv fw
  | "stageVecOk"    => .bv vec
  | "stageEccErr"   => .bv ecc
  | "rbHasRoom"     => .bv rb
  | "stageVer"      => .nv sv
  | "minVer"        => .nv mv
  | _               => .nv 0

/-- Soundness Theorem B35: `ast_bootStageInstallOk` equals `Ironbond.bootStageInstallOk` on ALL inputs. -/
theorem ast_bootStageInstallOk_sound (cm fw vec ecc rb : Bool) (sv mv : Nat) :
    (eval (env_bootStage cm fw vec ecc rb sv mv) ast_bootStageInstallOk).asBool =
    bootStageInstallOk cm fw vec ecc rb sv mv := by
  unfold ast_bootStageInstallOk bootStageInstallOk env_bootStage
  cases cm <;> cases fw <;> cases vec <;> cases ecc <;> cases rb <;> simp [eval, CVal.asBool, CVal.asNat]

-- ============================================================================
-- 16. Monero Path, Mainnet Address Decode & RingCT Spend Policy ASTs
--     (`monero_wallet.c`, `monero_tx.c`)
-- ============================================================================

def encodeOptXmrAddrKind : Option XmrAddrKind -> Nat
  | none             => 0
  | some .standard   => 1
  | some .subaddress => 2
  | some .integrated => 3

def ast_xmrPathValid : CExpr :=
  CExpr.and (CExpr.eq (.var "n") (.u64 3))
    (CExpr.and (CExpr.eq (.var "p0") (.u64 (44 + BIP32_HARDENED)))
      (CExpr.and (CExpr.eq (.var "p1") (.u64 (128 + BIP32_HARDENED)))
        (CExpr.and (CExpr.ge (.var "p2") (.u64 BIP32_HARDENED))
          (CExpr.lt (.var "p2") (.u64 (100 + BIP32_HARDENED))))))

def env_xmrPath (n p0 p1 p2 : Nat) : Env
  | "n"  => .nv n
  | "p0" => .nv p0
  | "p1" => .nv p1
  | "p2" => .nv p2
  | _    => .nv 0

/-- Soundness Theorem B36: `ast_xmrPathValid` equals `Ironbond.xmrPathValid` on ALL inputs. -/
theorem ast_xmrPathValid_sound (n p0 p1 p2 : Nat) :
    (eval (env_xmrPath n p0 p1 p2) ast_xmrPathValid).asBool = xmrPathValid n p0 p1 p2 := by
  unfold ast_xmrPathValid xmrPathValid env_xmrPath
  simp [eval, CVal.asBool, CVal.asNat, Bool.and_assoc]

def ast_xmrAddrDecodeKind : CExpr :=
  let bad := CExpr.or (CExpr.not (.var "checksumOk")) (CExpr.not (.var "pointsValid"))
  let isStd := CExpr.and (CExpr.eq (.var "prefixByte") (.u64 0x12)) (CExpr.eq (.var "rawLen") (.u64 69))
  let isSub := CExpr.and (CExpr.eq (.var "prefixByte") (.u64 0x2a)) (CExpr.eq (.var "rawLen") (.u64 69))
  let isInt := CExpr.and (CExpr.eq (.var "prefixByte") (.u64 0x13)) (CExpr.eq (.var "rawLen") (.u64 77))
  CExpr.ite bad (.u64 0)
    (CExpr.ite isStd (.u64 1)
      (CExpr.ite isSub (.u64 2)
        (CExpr.ite isInt (.u64 3) (.u64 0))))

def env_xmrAddr (pfx rawLen : Nat) (chk pts : Bool) : Env
  | "prefixByte"  => .nv pfx
  | "rawLen"      => .nv rawLen
  | "checksumOk"  => .bv chk
  | "pointsValid" => .bv pts
  | _             => .nv 0

/-- Soundness Theorem B37: `ast_xmrAddrDecodeKind` equals `encodeOptXmrAddrKind (xmrAddrDecodeKind ...)` on ALL inputs. -/
theorem ast_xmrAddrDecodeKind_sound (pfx rawLen : Nat) (chk pts : Bool) :
    (eval (env_xmrAddr pfx rawLen chk pts) ast_xmrAddrDecodeKind).asNat =
    encodeOptXmrAddrKind (xmrAddrDecodeKind pfx rawLen chk pts) := by
  unfold ast_xmrAddrDecodeKind xmrAddrDecodeKind env_xmrAddr
  cases chk <;> cases pts <;>
    by_cases h1 : pfx = 0x12 ∧ rawLen = 69 <;>
    by_cases h2 : pfx = 0x2a ∧ rawLen = 69 <;>
    by_cases h3 : pfx = 0x13 ∧ rawLen = 77 <;>
    simp [h1, h2, h3, encodeOptXmrAddrKind, eval, CVal.asBool, CVal.asNat]

def ast_xmrTxMainAccept : CExpr :=
  let fee  := CExpr.var "fee"
  let sent := CExpr.var "sent"
  let badStruct :=
    CExpr.or (CExpr.not (.var "magicOk"))
      (CExpr.or (CExpr.lt (.var "nOut") (.u64 2))
        (CExpr.or (CExpr.gt (.var "nOut") (.u64 16))
          (CExpr.or (CExpr.lt (.var "nIn") (.u64 1))
            (CExpr.or (CExpr.gt (.var "nIn") (.u64 16))
              (CExpr.or (CExpr.gt (.var "changes") (.u64 1))
                (CExpr.or (CExpr.lt (.var "shown") (.u64 1))
                  (CExpr.or (CExpr.gt (.var "shown") (.u64 5))
                    (CExpr.or (CExpr.and (CExpr.gt (.var "integrated") (.u64 0)) (CExpr.ne (.var "shown") (.u64 1)))
                      (CExpr.or (CExpr.ge (.var "changeMajor") (.u64 50))
                        (CExpr.or (CExpr.ge (.var "changeMinor") (.u64 200))
                          (CExpr.or (CExpr.not (.var "coinbaseOk"))
                            (CExpr.or (CExpr.not (.var "ringOk"))
                              (CExpr.or (CExpr.not (.var "offsetsStrict"))
                                (CExpr.or (CExpr.not (.var "inputsVerified"))
                                  (CExpr.or (CExpr.not (.var "kiDescending"))
                                    (CExpr.or (CExpr.not (.var "noTrailing"))
                                      (CExpr.ne (CExpr.add (.var "sumOut") fee) (.var "sumIn"))))))))))))))))))
  let isRefuse := CExpr.gt fee (.u64 100000000000)
  let isDanger := CExpr.or (CExpr.gt fee (.u64 10000000000))
                    (CExpr.and (CExpr.gt sent (.u64 0)) (CExpr.gt fee sent))
  let isWarn   := CExpr.or (CExpr.gt fee (.u64 1000000000))
                    (CExpr.and (CExpr.gt sent (.u64 0)) (CExpr.gt fee (CExpr.div sent (.u64 10))))
  CExpr.ite (CExpr.or badStruct isRefuse) (.u64 0)
    (CExpr.ite isDanger (.u64 3)
      (CExpr.ite isWarn (.u64 2) (.u64 1)))

def env_xmrTx
    (magicOk : Bool) (nOut nIn changes shown integrated changeMajor changeMinor : Nat)
    (coinbaseOk ringOk offsetsStrict inputsVerified kiDescending noTrailing : Bool)
    (sumIn sumOut sent fee : Nat) : Env
  | "magicOk"        => .bv magicOk
  | "nOut"           => .nv nOut
  | "nIn"            => .nv nIn
  | "changes"        => .nv changes
  | "shown"          => .nv shown
  | "integrated"     => .nv integrated
  | "changeMajor"    => .nv changeMajor
  | "changeMinor"    => .nv changeMinor
  | "coinbaseOk"     => .bv coinbaseOk
  | "ringOk"         => .bv ringOk
  | "offsetsStrict"  => .bv offsetsStrict
  | "inputsVerified" => .bv inputsVerified
  | "kiDescending"   => .bv kiDescending
  | "noTrailing"     => .bv noTrailing
  | "sumIn"          => .nv sumIn
  | "sumOut"         => .nv sumOut
  | "sent"           => .nv sent
  | "fee"            => .nv fee
  | _                => .nv 0

/-- Soundness Theorem B38: `ast_xmrTxMainAccept` equals `encodeOptRisk (xmrTxMainAccept ...)` on ALL inputs! -/
theorem ast_xmrTxMainAccept_sound
    (magicOk : Bool) (nOut nIn changes shown integrated changeMajor changeMinor : Nat)
    (coinbaseOk ringOk offsetsStrict inputsVerified kiDescending noTrailing : Bool)
    (sumIn sumOut sent fee : Nat) :
    (eval (env_xmrTx magicOk nOut nIn changes shown integrated changeMajor changeMinor
            coinbaseOk ringOk offsetsStrict inputsVerified kiDescending noTrailing
            sumIn sumOut sent fee) ast_xmrTxMainAccept).asNat =
    encodeOptRisk (xmrTxMainAccept magicOk nOut nIn changes shown integrated changeMajor changeMinor
            coinbaseOk ringOk offsetsStrict inputsVerified kiDescending noTrailing
            sumIn sumOut sent fee) := by
  unfold ast_xmrTxMainAccept xmrTxMainAccept feeGuard env_xmrTx
  simp only [eval, CVal.asBool_bv, CVal.asNat_nv, maxRisk, riskRank]
  have hbEq :
      (!magicOk || (decide (nOut < 2) || (decide (nOut > 16) || (decide (nIn < 1) || (decide (nIn > 16) ||
       (decide (changes > 1) || (decide (shown < 1) || (decide (shown > 5) ||
       ((decide (integrated > 0) && (shown != 1)) || (decide (changeMajor ≥ 50) || (decide (changeMinor ≥ 200) ||
       (!coinbaseOk || (!ringOk || (!offsetsStrict || (!inputsVerified || (!kiDescending || (!noTrailing ||
       (sumOut + fee != sumIn)))))))))))))))))) =
      (!magicOk || decide (nOut < 2) || decide (nOut > 16) || decide (nIn < 1) || decide (nIn > 16) ||
       decide (changes > 1) || decide (shown < 1) || decide (shown > 5) ||
       (decide (integrated > 0) && (shown != 1)) || decide (changeMajor ≥ 50) || decide (changeMinor ≥ 200) ||
       !coinbaseOk || !ringOk || !offsetsStrict || !inputsVerified || !kiDescending || !noTrailing ||
       (sumOut + fee != sumIn)) := by
    simp only [Bool.or_assoc]
  rw [hbEq]
  cases hb : (!magicOk || decide (nOut < 2) || decide (nOut > 16) || decide (nIn < 1) || decide (nIn > 16) ||
       decide (changes > 1) || decide (shown < 1) || decide (shown > 5) ||
       (decide (integrated > 0) && (shown != 1)) || decide (changeMajor ≥ 50) || decide (changeMinor ≥ 200) ||
       !coinbaseOk || !ringOk || !offsetsStrict || !inputsVerified || !kiDescending || !noTrailing ||
       (sumOut + fee != sumIn))
  · by_cases h1 : fee > 100000000000
    · simp [h1, encodeOptRisk]
    · by_cases h2 : fee > 10000000000
      · simp [h1, h2, encodeOptRisk]
      · by_cases h3 : sent > 0 ∧ fee > sent
        · simp [h1, h2, h3.1, h3.2, encodeOptRisk]
        · by_cases h4 : fee > 1000000000
          · simp [h1, h2, h3, h4, encodeOptRisk]
          · by_cases h5 : sent > 0 ∧ fee > sent / 10
            · have h3' : ¬(fee > sent) := fun hm => h3 ⟨h5.1, hm⟩
              simp [h1, h2, h3', h4, h5.1, h5.2, encodeOptRisk]
            · simp [h1, h2, h3, h4, h5, encodeOptRisk]
  · simp [encodeOptRisk]

-- ============================================================================
-- Minimal Deterministic C99 Pretty-Printer (~30 lines TCB)
-- ============================================================================

def emitExpr : CExpr -> String
  | .var x     => x
  | .u64 n     => s!"{n}ULL"
  | .bool b    => if b then "true" else "false"
  | .not e     => s!"(!({emitExpr e}))"
  | .and a b   => s!"(({emitExpr a}) && ({emitExpr b}))"
  | .or  a b   => s!"(({emitExpr a}) || ({emitExpr b}))"
  | .eq  a b   => s!"(({emitExpr a}) == ({emitExpr b}))"
  | .ne  a b   => s!"(({emitExpr a}) != ({emitExpr b}))"
  | .lt  a b   => s!"(({emitExpr a}) < ({emitExpr b}))"
  | .le  a b   => s!"(({emitExpr a}) <= ({emitExpr b}))"
  | .gt  a b   => s!"(({emitExpr a}) > ({emitExpr b}))"
  | .ge  a b   => s!"(({emitExpr a}) >= ({emitExpr b}))"
  | .add a b   => s!"(({emitExpr a}) + ({emitExpr b}))"
  | .sub a b   => s!"(({emitExpr a}) - ({emitExpr b}))"
  | .mul a b   => s!"(({emitExpr a}) * ({emitExpr b}))"
  | .div a b   => s!"(({emitExpr a}) / ({emitExpr b}))"
  | .ite c t f => s!"(({emitExpr c}) ? ({emitExpr t}) : ({emitExpr f}))"

def emitHeader : String :=
  String.intercalate "\n" [
    "// AUTO-GENERATED BY LEAN 4 (formal/lean/VerifiedCBridge.lean). DO NOT EDIT BY HAND.",
    "// Every function below was pretty-printed directly from a CExpr AST whose",
    "// operational semantics are machine-checked (`0 sorry`) equal to IronbondProtocol.lean.",
    "#pragma once",
    "#include <stdbool.h>",
    "#include <stdint.h>",
    "",
    "static inline uint64_t lean_spec_fee_guard(uint64_t cur, uint64_t fee, uint64_t sent, uint64_t warn, uint64_t danger, uint64_t refuse) {",
    s!"    return {emitExpr ast_feeGuard};",
    "}",
    "",
    "static inline uint64_t lean_spec_seaport_accept(bool offererOk, uint64_t conduit, bool zoneHashZero, uint64_t nOffer, bool sellerPaid, bool longLived) {",
    s!"    return {emitExpr ast_seaportAccept};",
    "}",
    "",
    "static inline uint64_t lean_spec_permit_accept(uint64_t kind, bool knownChain, bool knownToken, bool ownerMatches, bool p2BoundsOk, bool unlimited, bool longLived) {",
    s!"    return {emitExpr ast_permitAccept};",
    "}",
    "",
    "static inline uint64_t lean_spec_fs_select_bank(uint64_t s0, uint64_t s1, uint64_t g0, uint64_t g1) {",
    s!"    return {emitExpr ast_fsSelectBank};",
    "}",
    "",
    "static inline bool lean_spec_fw_verify(bool headerOk, bool hashOk, bool keysDistinct, bool p0, bool s0, bool m0, bool z0, bool p1, bool s1, bool m1, bool z1, bool p2, bool s2, bool m2, bool z2, uint64_t version, uint64_t minVersion) {",
    s!"    return {emitExpr ast_fwVerify};",
    "}",
    "",
    "static inline bool lean_spec_rb_advance_ok(uint64_t curFloor, uint64_t newVer) {",
    s!"    return {emitExpr ast_rbAdvanceOk};",
    "}",
    "",
    "static inline bool lean_spec_entropy_gate(bool mcuHealthy, bool tropicHealthy, bool optigaHealthy, bool ateccPresent, bool ateccHealthy, uint64_t diceLen, bool allRollsValid, bool diceSane) {",
    s!"    return {emitExpr ast_entropyGate};",
    "}",
    "",
    "static inline uint64_t lean_spec_sign_step_stage(uint64_t risk, uint64_t stage, uint64_t page, uint64_t pages, uint64_t reviewSince, uint64_t holdStart, bool sawOkRelease, uint64_t now, bool okPressed, bool okHeld, bool reject, bool nextPage, bool prevPage) {",
    s!"    return {emitExpr ast_signStep_stage};",
    "}",
    "",
    "static inline bool lean_spec_hl_spot_valid(bool mainnet, bool hasCanonical, uint64_t expectedName, uint64_t suppliedName) {",
    s!"    return {emitExpr ast_hlSpotValid};",
    "}",
    "",
    "static inline bool lean_spec_msg_policy_valid(bool allPrintableOrNl, bool isBareHex40) {",
    s!"    return {emitExpr ast_msgPolicyValid};",
    "}",
    "",
    "static inline uint64_t lean_spec_sign_step_page(uint64_t risk, uint64_t stage, uint64_t page, uint64_t pages, uint64_t reviewSince, uint64_t holdStart, bool sawOkRelease, uint64_t now, bool okPressed, bool okHeld, bool reject, bool nextPage, bool prevPage) {",
    s!"    return {emitExpr ast_signStep_page};",
    "}",
    "",
    "static inline uint64_t lean_spec_sign_step_review_since(uint64_t risk, uint64_t stage, uint64_t page, uint64_t pages, uint64_t reviewSince, uint64_t holdStart, bool sawOkRelease, uint64_t now, bool okPressed, bool okHeld, bool reject, bool nextPage, bool prevPage) {",
    s!"    return {emitExpr ast_signStep_reviewSince};",
    "}",
    "",
    "static inline uint64_t lean_spec_sign_step_hold_start(uint64_t risk, uint64_t stage, uint64_t page, uint64_t pages, uint64_t reviewSince, uint64_t holdStart, bool sawOkRelease, uint64_t now, bool okPressed, bool okHeld, bool reject, bool nextPage, bool prevPage) {",
    s!"    return {emitExpr ast_signStep_holdStart};",
    "}",
    "",
    "static inline bool lean_spec_sign_step_saw_ok_release(uint64_t risk, uint64_t stage, uint64_t page, uint64_t pages, uint64_t reviewSince, uint64_t holdStart, bool sawOkRelease, uint64_t now, bool okPressed, bool okHeld, bool reject, bool nextPage, bool prevPage) {",
    s!"    return {emitExpr ast_signStep_sawOkRelease};",
    "}",
    "",
    "static inline bool lean_spec_sol_msg_valid(uint64_t nsig, uint64_t v0AltCount, bool programAllowlisted) {",
    s!"    return {emitExpr ast_solMsgValid};",
    "}",
    "",
    "static inline bool lean_spec_slip10_path_valid4(uint64_t n, bool h0, bool h1, bool h2, bool h3) {",
    s!"    return {emitExpr ast_slip10PathValid4};",
    "}",
    "",
    "static inline uint64_t lean_spec_vault_unlock_rc(bool ksPend, bool blobExists, uint64_t se1Attempts, bool seWiped, bool pinCorrect) {",
    s!"    return {emitExpr ast_vaultUnlock_rc};",
    "}",
    "",
    "static inline uint64_t lean_spec_vault_unlock_attempts(bool ksPend, bool blobExists, uint64_t se1Attempts, bool seWiped, bool pinCorrect) {",
    s!"    return {emitExpr ast_vaultUnlock_attempts};",
    "}",
    "",
    "static inline bool lean_spec_vault_unlock_wiped(bool ksPend, bool blobExists, uint64_t se1Attempts, bool seWiped, bool pinCorrect) {",
    s!"    return {emitExpr ast_vaultUnlock_wiped};",
    "}",
    "",
    "static inline bool lean_spec_vault_unlock_blob(bool ksPend, bool blobExists, uint64_t se1Attempts, bool seWiped, bool pinCorrect) {",
    s!"    return {emitExpr ast_vaultUnlock_blob};",
    "}",
    "",
    "static inline bool lean_spec_vault_erase_ok(bool flashEraseOk) {",
    s!"    return {emitExpr ast_vaultErase_ok};",
    "}",
    "",
    "static inline bool lean_spec_vault_erase_wiped(bool seWiped, bool flashEraseOk) {",
    s!"    return {emitExpr ast_vaultErase_wiped};",
    "}",
    "",
    "static inline uint64_t lean_spec_vault_factory_reset_rc(bool ksPend, bool blobExists, uint64_t se1Attempts, bool seWiped, bool seBound, bool pinCorrect, bool flashEraseOk) {",
    s!"    (void)seBound; return {emitExpr ast_vaultFactoryReset_rc};",
    "}",
    "",
    "static inline bool lean_spec_vault_factory_reset_wiped(bool ksPend, bool blobExists, uint64_t se1Attempts, bool seWiped, bool seBound, bool pinCorrect, bool flashEraseOk) {",
    s!"    (void)seBound; return {emitExpr ast_vaultFactoryReset_wiped};",
    "}",
    "",
    "static inline bool lean_spec_vault_factory_reset_blob(bool ksPend, bool blobExists, uint64_t se1Attempts, bool seWiped, bool seBound, bool pinCorrect, bool flashEraseOk) {",
    s!"    (void)seBound; return {emitExpr ast_vaultFactoryReset_blob};",
    "}",
    "",
    "static inline bool lean_spec_vault_factory_reset_bound(bool ksPend, bool blobExists, uint64_t se1Attempts, bool seWiped, bool seBound, bool pinCorrect, bool flashEraseOk) {",
    s!"    (void)ksPend; (void)blobExists; (void)se1Attempts; (void)seWiped; (void)pinCorrect; (void)flashEraseOk; return {emitExpr ast_vaultFactoryReset_bound};",
    "}",
    "",
    "static inline uint64_t lean_spec_policy_flash_delta(bool hasPassphrase) {",
    s!"    return {emitExpr ast_policySave_flashDelta};",
    "}",
    "",
    "static inline bool lean_spec_host_step_blocked(bool blocked, uint64_t ui, bool sigsReady, uint64_t xmrKiLeft, uint64_t event) {",
    s!"    return {emitExpr ast_hostStep_blocked};",
    "}",
    "",
    "static inline uint64_t lean_spec_host_step_ui(bool blocked, uint64_t ui, bool sigsReady, uint64_t xmrKiLeft, uint64_t event) {",
    s!"    return {emitExpr ast_hostStep_ui};",
    "}",
    "",
    "static inline bool lean_spec_host_step_sigs_ready(bool blocked, uint64_t ui, bool sigsReady, uint64_t xmrKiLeft, uint64_t event) {",
    s!"    return {emitExpr ast_hostStep_sigsReady};",
    "}",
    "",
    "static inline uint64_t lean_spec_host_step_xmr_ki_left(bool blocked, uint64_t ui, bool sigsReady, uint64_t xmrKiLeft, uint64_t event) {",
    s!"    return {emitExpr ast_hostStep_xmrKiLeft};",
    "}",
    "",
    "static inline uint64_t lean_spec_host_step_reply(bool blocked, uint64_t ui, bool sigsReady, uint64_t xmrKiLeft, uint64_t event) {",
    s!"    return {emitExpr ast_hostStep_reply};",
    "}",
    "",
    "static inline uint64_t lean_spec_btc_main_accept(uint64_t totalIn, uint64_t totalOut, uint64_t sent, uint64_t vsize, bool scriptsOk) {",
    s!"    return {emitExpr ast_btcMainAccept};",
    "}",
    "",
    "static inline bool lean_spec_boot_wrp_provisioned(bool wrpUnlocked, uint64_t wrpStart, uint64_t wrpEnd, bool sramRstHigh, bool sram2RstHigh, bool swapBank) {",
    s!"    return {emitExpr ast_bootWrpProvisioned};",
    "}",
    "",
    "static inline bool lean_spec_usb_packet_allowed(bool configured, bool halted, uint64_t curSession, uint64_t expectedSession) {",
    s!"    return {emitExpr ast_usbPacketAllowed};",
    "}",
    "",
    "static inline bool lean_spec_boot_stage_install_ok(bool commitMatches, bool stageFwValid, bool stageVecOk, bool stageEccErr, bool rbHasRoom, uint64_t stageVer, uint64_t minVer) {",
    s!"    return {emitExpr ast_bootStageInstallOk};",
    "}",
    "",
    "static inline bool lean_spec_xmr_path_valid(uint64_t n, uint64_t p0, uint64_t p1, uint64_t p2) {",
    s!"    return {emitExpr ast_xmrPathValid};",
    "}",
    "",
    "static inline uint64_t lean_spec_xmr_addr_decode_kind(uint64_t prefixByte, uint64_t rawLen, bool checksumOk, bool pointsValid) {",
    s!"    return {emitExpr ast_xmrAddrDecodeKind};",
    "}",
    "",
    "static inline uint64_t lean_spec_xmr_tx_main_accept(bool magicOk, uint64_t nOut, uint64_t nIn, uint64_t changes, uint64_t shown, uint64_t integrated, uint64_t changeMajor, uint64_t changeMinor, bool coinbaseOk, bool ringOk, bool offsetsStrict, bool inputsVerified, bool kiDescending, bool noTrailing, uint64_t sumIn, uint64_t sumOut, uint64_t sent, uint64_t fee) {",
    s!"    return {emitExpr ast_xmrTxMainAccept};",
    "}",
    ""
  ]

def emitJsExpr : CExpr -> String
  | .var x     => x
  | .u64 n     => s!"{n}n"
  | .bool b    => if b then "true" else "false"
  | .not e     => s!"(!({emitJsExpr e}))"
  | .and a b   => s!"(({emitJsExpr a}) && ({emitJsExpr b}))"
  | .or  a b   => s!"(({emitJsExpr a}) || ({emitJsExpr b}))"
  | .eq  a b   => s!"(({emitJsExpr a}) === ({emitJsExpr b}))"
  | .ne  a b   => s!"(({emitJsExpr a}) !== ({emitJsExpr b}))"
  | .lt  a b   => s!"(({emitJsExpr a}) < ({emitJsExpr b}))"
  | .le  a b   => s!"(({emitJsExpr a}) <= ({emitJsExpr b}))"
  | .gt  a b   => s!"(({emitJsExpr a}) > ({emitJsExpr b}))"
  | .ge  a b   => s!"(({emitJsExpr a}) >= ({emitJsExpr b}))"
  | .add a b   => s!"(({emitJsExpr a}) + ({emitJsExpr b}))"
  | .sub a b   => s!"(({emitJsExpr a}) - ({emitJsExpr b}))"
  | .mul a b   => s!"(({emitJsExpr a}) * ({emitJsExpr b}))"
  | .div a b   => s!"(({emitJsExpr a}) / ({emitJsExpr b}))"
  | .ite c t f => s!"(({emitJsExpr c}) ? ({emitJsExpr t}) : ({emitJsExpr f}))"

def emitJsModule : String :=
  String.intercalate "\n" [
    "// AUTO-GENERATED BY LEAN 4 (formal/lean/VerifiedCBridge.lean). DO NOT EDIT BY HAND.",
    "// Pretty-printed directly from proved CExpr ASTs (extEthAccounts / extCanSign / extCanSwitchChain).",
    s!"export const leanSpecExtAccountsExposed = (hasBinding, boundAddr, activeAddr) => {emitJsExpr ast_extAccountsExposed};",
    s!"export const leanSpecExtCanSign = (hasBinding, boundAddr, activeAddr) => {emitJsExpr ast_extCanSign};",
    s!"export const leanSpecExtCanSwitchChain = (hasBinding) => {emitJsExpr ast_extCanSwitchChain};",
    ""
  ]

end Ironbond.Bridge
