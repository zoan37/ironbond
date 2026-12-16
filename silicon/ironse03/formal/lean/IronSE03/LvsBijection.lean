/-
  IronSE-03 / IronGPU-EDA Formal Proof #3:
  `IronGPU-LVS` Graph-Bijection Soundness Theorem

  Models the Layout-vs-Schematic (LVS) bipartite netlist graph verified by
  `irongpu_lvs.hip` (devices + nets + pin-incidence relation):
  Proves with ZERO `sorry` that if `IronGPU-LVS` produces a verified forward/inverse
  certificate `(fDev, gDev, fNet, gNet)` satisfying:
    1. Two-sided inverse on devices (`gDev (fDev d) = d` and `fDev (gDev d') = d'`)
    2. Two-sided inverse on nets (`gNet (fNet n) = n` and `fNet (gNet n') = n'`)
    3. Device-type preservation (`sch.devType (fDev d) = lay.devType d`)
    4. Exact pin-to-net incidence preservation (`sch.pinNet (fDev d) p = fNet (lay.pinNet d p)`)
  then the extracted silicon layout and golden Verilog schematic are STRICTLY
  GRAPH-ISOMORPHIC (bijective on both devices and nets, with exact inverse incidence
  preservation `lay.pinNet (gDev d') p = gNet (sch.pinNet d' p)` and identical
  device-type & connectivity equivalence)!
-/

namespace IronSE03.LvsBijection

/-- Bipartite netlist graph (layout or schematic) with `numDevs` devices and `numNets` nets. -/
structure NetlistGraph where
  numDevs : Nat
  numNets : Nat
  devType : Fin numDevs → Nat           -- Device class (NMOS, PMOS, cell master ID)
  pinNet  : Fin numDevs → Nat → Fin numNets -- Pin `p` of device `d` connects to net `n`

/-- An LVS bijection certificate emitted by `IronGPU-LVS`. -/
structure LvsCert (lay sch : NetlistGraph) where
  fDev : Fin lay.numDevs → Fin sch.numDevs
  gDev : Fin sch.numDevs → Fin lay.numDevs
  fNet : Fin lay.numNets → Fin sch.numNets
  gNet : Fin sch.numNets → Fin lay.numNets
  devLeftInv  : ∀ d, gDev (fDev d) = d
  devRightInv : ∀ d', fDev (gDev d') = d'
  netLeftInv  : ∀ n, gNet (fNet n) = n
  netRightInv : ∀ n', fNet (gNet n') = n'
  typePres    : ∀ d, sch.devType (fDev d) = lay.devType d
  pinPres     : ∀ d p, sch.pinNet (fDev d) p = fNet (lay.pinNet d p)

/-- Theorem 1: A valid `IronGPU-LVS` certificate guarantees `fDev` is strictly injective & surjective (bijective). -/
theorem lvs_dev_bijective {lay sch : NetlistGraph} (cert : LvsCert lay sch) :
    (∀ d1 d2, cert.fDev d1 = cert.fDev d2 → d1 = d2) ∧
    (∀ d', ∃ d, cert.fDev d = d') := by
  constructor
  · intro d1 d2 h
    have := congrArg cert.gDev h
    rw [cert.devLeftInv, cert.devLeftInv] at this
    exact this
  · intro d'
    exact ⟨cert.gDev d', cert.devRightInv d'⟩

/-- Theorem 2: A valid `IronGPU-LVS` certificate guarantees `fNet` is strictly injective & surjective (bijective). -/
theorem lvs_net_bijective {lay sch : NetlistGraph} (cert : LvsCert lay sch) :
    (∀ n1 n2, cert.fNet n1 = cert.fNet n2 → n1 = n2) ∧
    (∀ n', ∃ n, cert.fNet n = n') := by
  constructor
  · intro n1 n2 h
    have := congrArg cert.gNet h
    rw [cert.netLeftInv, cert.netLeftInv] at this
    exact this
  · intro n'
    exact ⟨cert.gNet n', cert.netRightInv n'⟩

/-- Theorem 3 (Inverse Connectivity & Type Preservation — Full Isomorphism):
    For EVERY schematic device `d'` and EVERY pin `p`, mapping backward through `gDev` / `gNet`
    preserves device type AND exact pin-to-net connectivity! -/
theorem lvs_inverse_isomorphism {lay sch : NetlistGraph} (cert : LvsCert lay sch) :
    (∀ d', lay.devType (cert.gDev d') = sch.devType d') ∧
    (∀ d' p, lay.pinNet (cert.gDev d') p = cert.gNet (sch.pinNet d' p)) := by
  constructor
  · intro d'
    have h := cert.typePres (cert.gDev d')
    rw [cert.devRightInv] at h
    exact h.symm
  · intro d' p
    have h := cert.pinPres (cert.gDev d') p
    rw [cert.devRightInv] at h
    have h2 := congrArg cert.gNet h
    rw [cert.netLeftInv] at h2
    exact h2.symm

/-- Theorem 4 (No Shorted or Split Nets):
    Two device pins `(d1, p1)` and `(d2, p2)` share a net in the silicon layout
    IF AND ONLY IF their matched schematic pins `(fDev d1, p1)` and `(fDev d2, p2)`
    share a net in the golden schematic! (Zero false merges, zero open circuits!) -/
theorem lvs_no_shorts_no_opens {lay sch : NetlistGraph} (cert : LvsCert lay sch)
    (d1 d2 : Fin lay.numDevs) (p1 p2 : Nat) :
    lay.pinNet d1 p1 = lay.pinNet d2 p2 ↔
    sch.pinNet (cert.fDev d1) p1 = sch.pinNet (cert.fDev d2) p2 := by
  rw [cert.pinPres d1 p1, cert.pinPres d2 p2]
  constructor
  · intro h; exact congrArg cert.fNet h
  · intro h
    have h2 := congrArg cert.gNet h
    rw [cert.netLeftInv, cert.netLeftInv] at h2
    exact h2

end IronSE03.LvsBijection
