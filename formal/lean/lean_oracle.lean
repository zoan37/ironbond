import IronbondProtocol

/-!
# Ironbond Executable Lean 4 Conformance Oracle

Directly imports the proven `IronbondProtocol` module (zero external dependencies)
and evaluates its exact formally-verified functions over line-oriented queries from
`stdin`, so `formal/lean/conformance.py` can cross-check thousands of randomized
and exhaustive inputs against the real compiled C firmware (`lean_c_oracle`).
-/

open Ironbond

private def parseNat (s : String) : Nat :=
  s.toNat?.getD 0

private def parseBool (s : String) : Bool :=
  s == "1" || s == "true"

private def parseRisk : String -> Risk
  | "1" => .warn
  | "2" => .danger
  | _   => .none

private def riskToNat : Risk -> Nat
  | .none   => 0
  | .warn   => 1
  | .danger => 2

private def parseConduit : String -> ConduitKind
  | "0" => .direct
  | "1" => .opensea
  | _   => .unknown

private def parsePermitKind : String -> PermitKind
  | "0" => .eip2612
  | "1" => .permit2
  | _   => .unknown

private def parseBankStatus : String -> BankStatus
  | "0" => .none
  | "1" => .partialP
  | "2" => .valid
  | _   => .damagedM

private def parseDigits (s : String) : List Nat :=
  if s == "-" then []
  else s.toList.map (fun c => c.toNat - '0'.toNat)

private def stripLine (s : String) : String :=
  let cs := s.toList.dropWhile (fun c => c == ' ' || c == '\t' || c == '\r' || c == '\n')
  let cs2 := cs.reverse.dropWhile (fun c => c == ' ' || c == '\t' || c == '\r' || c == '\n') |>.reverse
  String.ofList cs2

private def handleLine (line : String) : String :=
  let parts := (stripLine line |>.splitOn " ").filter (fun s => !s.isEmpty)
  match parts with
  | ["CONSTS"] =>
    s!"guardMs={guardMs} holdWarn={holdMs .warn} holdDanger={holdMs .danger} fwValid={FW_VALID_CONST} diceMin=99 ksAttempts=10"
  | ["FEE", curS, feeS, sentS, warnS, dangerS, refuseS] =>
    let lim : FeeLimits := { warn := parseNat warnS, danger := parseNat dangerS, refuse := parseNat refuseS }
    match feeGuard (parseRisk curS) (parseNat feeS) (parseNat sentS) lim with
    | none   => "NONE"
    | some r => s!"OK {riskToNat r}"
  | "SIGN" :: riskS :: pagesS :: refusedS :: now0S :: evs =>
    let risk := parseRisk riskS
    let pages := parseNat pagesS
    let isRefused := parseBool refusedS
    let now0 := parseNat now0S
    let initStage : Stage :=
      if isRefused then .refused
      else if risk != Risk.none then .warning
      else .review 0
    let st0 : SignState := {
      risk := risk, pages := pages, stage := initStage,
      reviewSince := now0, sawOkRelease := false, sawWarning := false, heldEnough := false
    }
    let parseEv (tok : String) : InputEvent :=
      let f := tok.splitOn ","
      match f with
      | [tS, okP, okH, rej, nxt, prv] =>
        { now := parseNat tS, okPressed := parseBool okP, okHeld := parseBool okH,
          reject := parseBool rej, nextPage := parseBool nxt, prevPage := parseBool prv }
      | _ => { now := now0, okPressed := false, okHeld := false, reject := false, nextPage := false, prevPage := false }
    let stepAll (s0 : SignState) (xs : List InputEvent) : List String :=
      let rec go (s : SignState) : List InputEvent -> List String
        | [] => []
        | e :: rest =>
          let s' := signStep s e
          let code := match s'.stage with
            | .approved => "APPROVED"
            | .rejected => "REJECTED"
            | _         => "ACTIVE"
          code :: go s' rest
      go s0 xs
    String.intercalate "," (stepAll st0 (evs.map parseEv))
  | ["ENTROPY", mcuOk, tr01Ok, optOk, ateccPres, ateccOk, diceSane, diceStr] =>
    let mkSample (nm : String) (ok : Bool) : TrngSample :=
      { name := nm.toList.map Char.toNat, bytes := [1, 2, 3], healthy := ok }
    let inp : SeedInputs := {
      mcu := mkSample "mcu" (parseBool mcuOk),
      tropic01 := mkSample "tropic01" (parseBool tr01Ok),
      optiga := mkSample "optiga" (parseBool optOk),
      atecc := if parseBool ateccPres then some (mkSample "atecc608" (parseBool ateccOk)) else none,
      dice := parseDigits diceStr,
      diceSane := parseBool diceSane
    }
    match seedGenPreimage inp with
    | none   => "NONE"
    | some _ => "OK"
  | ["SEAPORT", offOk, condS, zhZero, nOff, paid, longL] =>
    let o : SeaportOrder := {
      offererMatches := parseBool offOk,
      conduit := parseConduit condS,
      zoneHashZero := parseBool zhZero,
      nOffer := parseNat nOff,
      sellerPaid := parseBool paid,
      longLived := parseBool longL
    }
    match seaportAccept o with
    | none   => "NONE"
    | some r => s!"OK {riskToNat r}"
  | ["PERMIT", kindS, chOk, tokOk, ownOk, p2Ok, unlim, longL] =>
    let p : PermitReq := {
      kind := parsePermitKind kindS,
      knownChain := parseBool chOk,
      knownToken := parseBool tokOk,
      ownerMatches := parseBool ownOk,
      p2BoundsOk := parseBool p2Ok,
      unlimited := parseBool unlim,
      longLived := parseBool longL
    }
    match permitAccept p with
    | none   => "NONE"
    | some r => s!"OK {riskToNat r}"
  | "KS" :: attS :: wipedS :: truePinS :: guesses =>
    let ks0 : KeystoreState := {
      attemptsLeft := parseNat attS,
      wiped := parseBool wipedS,
      truePin := parseNat truePinS
    }
    let rec goKs (ks : KeystoreState) : List String -> List String
      | [] => []
      | g :: gs =>
        let (ks', ok) := tryUnlock ks (parseNat g)
        let r := s!"{if ok then 1 else 0}:{ks'.attemptsLeft}:{if ks'.wiped then 1 else 0}"
        r :: goKs ks' gs
    String.intercalate "," (goKs ks0 guesses)
  | ["VAULT", pendS, blobS, attS, pinOkS] =>
    let v : VaultState := {
      ksPend := parseBool pendS,
      blobExists := parseBool blobS,
      se1Attempts := parseNat attS,
      seWiped := false
    }
    let (v', rc) := vaultUnlock v (parseBool pinOkS)
    let rcStr := match rc with
      | .ok          => "OK"
      | .wrongPin    => "WRONG_PIN"
      | .wiped       => "WIPED"
      | .interrupted => "INTERRUPTED"
      | .error       => "ERROR"
    s!"{rcStr} {v'.se1Attempts}"
  | ["POLICY", hasPassS, nWritesS] =>
    let n := parseNat nWritesS
    let addrs := (List.range n).map (fun i => i + 1)
    let st := runPolicySaves { flashBooks := [], ramBooks := [] } (parseBool hasPassS) 42 addrs
    s!"{st.flashBooks.length} {st.ramBooks.length}"
  | ["FLASH", s0S, s1S, g0S, g1S] =>
    match fsSelectBank (parseBankStatus s0S) (parseBankStatus s1S) (parseNat g0S) (parseNat g1S) with
    | none   => "NONE"
    | some b => s!"BANK {b}"
  | "SLIP10" :: bs =>
    let flags := bs.filter (fun s => s != "-") |>.map parseBool
    if slip10PathValid flags then "OK" else "ERR"
  | ["MSG", printS, hexS] =>
    if msgPolicyValid (parseBool printS) (parseBool hexS) then "OK" else "ERR"
  | ["HLSPOT", mainS, canonS, supS] =>
    let canon : Option Nat := if canonS == "-" then none else some (parseNat canonS)
    if hlSpotValid (parseBool mainS) canon (parseNat supS) then "OK" else "ERR"
  | ["XMRPATH", nS, p0S, p1S, p2S] =>
    if xmrPathValid (parseNat nS) (parseNat p0S) (parseNat p1S) (parseNat p2S) then "OK" else "ERR"
  | ["XMRADDR", pfxS, lenS, chkS, ptsS] =>
    match xmrAddrDecodeKind (parseNat pfxS) (parseNat lenS) (parseBool chkS) (parseBool ptsS) with
    | none             => "NONE"
    | some .standard   => "STD"
    | some .subaddress => "SUB"
    | some .integrated => "INT"
  | _ => "ERR_CMD"

partial def loop (stdin stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then
    return ()
  let trimmed := stripLine line
  if trimmed == "QUIT" then
    return ()
  if !trimmed.isEmpty then
    stdout.putStrLn (handleLine trimmed)
    stdout.flush
  loop stdin stdout

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  loop stdin stdout
