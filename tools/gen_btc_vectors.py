#!/usr/bin/env python3
"""Bitcoin test vectors for firmware/tests/btc_vectors.h.

Official vectors are read from the vendored, hash-pinned BIP documents
(firmware/third_party/bips): BIP350 addresses, BIP84 keys/addresses, the BIP143
native P2WPKH sighash. PSBTs are built and signed by embit (the library behind
Specter/SeedSigner), as a reference implementation only:

    python3 -m venv /tmp/vec && /tmp/vec/bin/pip install embit==0.8.0
    /tmp/vec/bin/python tools/gen_btc_vectors.py > firmware/tests/btc_vectors.h
"""
import hashlib
import os
import re

from embit import base58, bip32, bip39
from embit.psbt import PSBT, DerivationPath
from embit.script import Script, p2pkh, p2tr, p2wpkh
from embit.transaction import Transaction, TransactionInput, TransactionOutput

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIPS = os.path.join(ROOT, "firmware/third_party/bips")
bip = lambda n: open(os.path.join(BIPS, f"bip-{n:04d}.mediawiki")).read()

# ---- BIP350 addresses ----
b350 = bip(350)
valid_sec = b350.split("The following list gives valid segwit addresses")[1].split("The following list gives invalid")[0]
invalid_sec = b350.split("The following list gives invalid segwit addresses")[1].split("==Appendix")[0]
valid = re.findall(r"\* <tt>(\w+)</tt>: <tt>([0-9a-f]+)</tt>", valid_sec)
invalid = re.findall(r"\* <tt>([^<]+)</tt>:", invalid_sec)
assert len(valid) == 8 and len(invalid) == 15, (len(valid), len(invalid))

# ---- BIP84 ----
b84 = bip(84)
assert "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" in b84
zpub = re.search(r"Account 0, root = m/84'/0'/0'\n.*?xpub\s+=\s+(\w+)", b84, re.S).group(1)
raw = base58.decode_check(zpub)
xpub = base58.encode_check(bytes.fromhex("0488b21e") + raw[4:])  # same key, "xpub" version bytes
addrs = re.findall(r"// Account 0, (first receiving|second receiving|first change) address = (m/84'/0'/0'/[01]/[01])\n(?:.*\n){2}\s+address = (\w+)", b84)
assert len(addrs) == 3, addrs

# ---- BIP86 (Taproot keys and addresses) ----
b86 = bip(86)
assert "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" in b86
xpub86 = re.search(r"// Account 0, root = m/86'/0'/0'\n.*?\nxpub = (\w+)", b86, re.S).group(1)
tr_addrs = re.findall(r"// Account 0, (?:first|second) (?:receiving|change) address = (m/86'/0'/0'/[01]/[01])\n(?:.*\n){2}"
                      r"internal_key = (\w+)\noutput_key\s+= (\w+)\n.*\naddress\s+= (\w+)", b86)
assert len(tr_addrs) == 3, tr_addrs

# ---- BIP341 key-path sighash vectors (SIGHASH_DEFAULT / ALL, no script tree) ----
import json
w341 = json.load(open(os.path.join(BIPS, "bip-0341/wallet-test-vectors.json")))["keyPathSpending"][0]
sig341 = [(x["given"]["txinIndex"], x["given"]["internalPrivkey"], x["given"]["hashType"], x["intermediary"]["internalPubkey"],
           x["intermediary"]["tweakedPrivkey"], x["intermediary"]["sigHash"], x["expected"]["witness"][0])
          for x in w341["inputSpending"] if x["given"]["merkleRoot"] is None]
tweaks341 = [(x["given"]["internalPrivkey"], x["intermediary"]["internalPubkey"], x["intermediary"]["tweakedPrivkey"])
             for x in w341["inputSpending"]]

# ---- BIP143 native P2WPKH ----
b143 = bip(143)
B143 = dict(
    tx="0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
    pkh="1d0f172a0ecb48aee1be1f2687d2963ae33f71a1", amount=600000000,
    sighash="c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670")
for v in (B143["tx"], B143["pkh"], B143["sighash"]):
    assert v in b143, v  # taken verbatim from the pinned BIP

# ---- PSBTs, signed by embit ----
seed = bip39.mnemonic_to_seed("abandon " * 11 + "about")
root = bip32.HDKey.from_seed(seed)
FP = root.my_fingerprint
H = 0x80000000


def path(s):
    return [int(p[:-1]) + H if p.endswith("h") else int(p) for p in s.split("/")[1:]]


def pub(p):
    """Public key at path p (the private side stays in `root`, used only by sign_with)."""
    return root.derive(path(p)).to_public().key


def funding(to_script, amount, salt):
    """A previous transaction paying `amount` to `to_script` (plus an unrelated output)."""
    tin = TransactionInput(hashlib.sha256(salt.encode()).digest(), 0)
    return Transaction(version=2, vin=[tin], vout=[TransactionOutput(123456, p2wpkh(pub("m/84h/0h/0h/0/99"))),
                                                   TransactionOutput(amount, to_script)])


def build(ins, outs, locktime=0, coin=0):
    prevs = [funding(p2wpkh(pub(p)), amt, p) for p, amt in ins]
    tx = Transaction(version=2, vin=[TransactionInput(pv.txid(), 1, sequence=0xfffffffd) for pv in prevs],
                     vout=[TransactionOutput(amt, sc) for sc, amt, _ in outs], locktime=locktime)
    ps = PSBT(tx)
    for i, (p, _) in enumerate(ins):
        ps.inputs[i].non_witness_utxo = prevs[i]
        ps.inputs[i].witness_utxo = prevs[i].vout[1]
        ps.inputs[i].bip32_derivations[pub(p)] = DerivationPath(FP, path(p))
    for i, (_, _, p) in enumerate(outs):
        if p:
            ps.outputs[i].bip32_derivations[pub(p)] = DerivationPath(FP, path(p))
    return ps


def build_tr(ins, outs, sighash=None, tr_full_prevtx=False):
    """Taproot inputs (WITNESS_UTXO only unless tr_full_prevtx) and optional P2WPKH ones (full prev tx)."""
    from embit.script import p2tr as _p2tr
    prevs, vin = [], []
    for p, amt in ins:
        spk = _p2tr(pub(p)) if p.startswith("m/86") else p2wpkh(pub(p))
        pv = funding(spk, amt, p)
        prevs.append(pv)
        vin.append(TransactionInput(pv.txid(), 1, sequence=0xfffffffd))
    tx = Transaction(version=2, vin=vin, vout=[TransactionOutput(amt, sc) for sc, amt, _ in outs])
    ps = PSBT(tx)
    for i, (p, _) in enumerate(ins):
        ps.inputs[i].witness_utxo = prevs[i].vout[1]
        if p.startswith("m/86"):
            if tr_full_prevtx:
                ps.inputs[i].non_witness_utxo = prevs[i]
            ps.inputs[i].taproot_bip32_derivations[pub(p)] = ([], DerivationPath(FP, path(p)))
            ps.inputs[i].taproot_internal_key = pub(p)
            if sighash is not None:
                ps.inputs[i].sighash_type = sighash
        else:
            ps.inputs[i].non_witness_utxo = prevs[i]
            ps.inputs[i].bip32_derivations[pub(p)] = DerivationPath(FP, path(p))
    for i, (_, _, p) in enumerate(outs):
        if p and p.startswith("m/86"):
            ps.outputs[i].taproot_bip32_derivations[pub(p)] = ([], DerivationPath(FP, path(p)))
            ps.outputs[i].taproot_internal_key = pub(p)
        elif p:
            ps.outputs[i].bip32_derivations[pub(p)] = DerivationPath(FP, path(p))
    return ps


EXT = p2wpkh(pub("m/84h/0h/7h/0/0"))  # someone else's (other account)
TR = p2tr(pub("m/86h/0h/0h/0/0"))
LEGACY = p2pkh(pub("m/44h/0h/0h/0/0"))
psbts = []


def add(name, ps, expect, why=""):
    sigs = []
    if expect != "REFUSE":
        signer = PSBT.parse(ps.serialize())
        assert signer.sign_with(root) == len(signer.inputs)
        for inp in signer.inputs:
            if inp.partial_sigs:
                (_pub, der), = inp.partial_sigs.items()
                sigs.append(_rs(der[:-1]))
            else:  # Taproot: BIP340 with random aux, so tests verify instead of comparing
                sigs.append(b"")
    psbts.append((name, ps.serialize().hex(), expect, why, sigs))


def _rs(der):
    """DER -> r||s (32+32)."""
    assert der[0] == 0x30
    rl = der[3]
    r = int.from_bytes(der[4:4 + rl], "big")
    sl = der[5 + rl]
    s = int.from_bytes(der[6 + rl:6 + rl + sl], "big")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


add("send_with_change", build([("m/84h/0h/0h/0/0", 1_000_000)],
                              [(EXT, 400_000, None), (p2wpkh(pub("m/84h/0h/0h/1/0")), 590_000, "m/84h/0h/0h/1/0")]), "OK")
add("two_inputs_tr_and_legacy", build([("m/84h/0h/0h/0/0", 500_000), ("m/84h/0h/0h/0/5", 700_000)],
                                      [(TR, 300_000, None), (LEGACY, 250_000, None),
                                       (p2wpkh(pub("m/84h/0h/0h/1/2")), 640_000, "m/84h/0h/0h/1/2")],
                                      locktime=860000), "OK")
add("consolidate_to_self", build([("m/84h/0h/0h/0/1", 200_000), ("m/84h/0h/0h/0/2", 300_000)],
                                 [(p2wpkh(pub("m/84h/0h/0h/1/3")), 499_000, "m/84h/0h/0h/1/3")]), "OK")
add("fee_more_than_sent", build([("m/84h/0h/0h/0/0", 1_000_000)],
                                [(EXT, 10_000, None), (p2wpkh(pub("m/84h/0h/0h/1/0")), 900_000, "m/84h/0h/0h/1/0")]), "DANGER")

from embit.script import p2tr as P2TR
add("taproot_send", build_tr([("m/86h/0h/0h/0/0", 800_000)],
                             [(EXT, 300_000, None), (P2TR(pub("m/86h/0h/0h/1/0")), 499_000, "m/86h/0h/0h/1/0")]), "OK")
add("taproot_and_segwit_inputs_witness_only", build_tr([("m/86h/0h/0h/0/1", 400_000), ("m/84h/0h/0h/0/3", 600_000)],
                                          [(LEGACY, 250_000, None), (P2TR(pub("m/86h/0h/0h/1/1")), 748_000, "m/86h/0h/0h/1/1")]),
    "REFUSE", "Mixed SegWit/Taproot")
add("taproot_and_segwit_inputs", build_tr([("m/86h/0h/0h/0/1", 400_000), ("m/84h/0h/0h/0/3", 600_000)],
                                          [(LEGACY, 250_000, None), (P2TR(pub("m/86h/0h/0h/1/1")), 748_000, "m/86h/0h/0h/1/1")],
                                          tr_full_prevtx=True), "OK")
add("taproot_sighash_all", build_tr([("m/86h/0h/0h/0/2", 500_000)], [(EXT, 499_000, None)], sighash=1), "OK")

# Dogecoin: legacy P2PKH (BIP44 m/44'/3'/...), full previous transactions.
from embit.hashes import hash160 as H160
def doge_addr(p):
    return base58.encode_check(b"\x1e" + H160(pub(p).sec()))
doge_addrs = [(p, doge_addr(p)) for p in ("m/44h/3h/0h/0/0", "m/44h/3h/0h/0/1", "m/44h/3h/0h/1/0")]
doge_xpub = root.derive("m/44h/3h/0h").to_public().to_base58(version=bytes.fromhex("02facafd"))


def build_doge(ins, outs):
    prevs = [funding(p2pkh(pub(p)), amt, p) for p, amt in ins]
    tx = Transaction(version=1, vin=[TransactionInput(pv.txid(), 1, sequence=0xffffffff) for pv in prevs],
                     vout=[TransactionOutput(amt, sc) for sc, amt, _ in outs])
    ps = PSBT(tx)
    for i, (p, _) in enumerate(ins):
        ps.inputs[i].non_witness_utxo = prevs[i]
        ps.inputs[i].bip32_derivations[pub(p)] = DerivationPath(FP, path(p))
    for i, (_, _, p) in enumerate(outs):
        if p:
            ps.outputs[i].bip32_derivations[pub(p)] = DerivationPath(FP, path(p))
    return ps


DOGE_EXT = p2pkh(pub("m/44h/3h/9h/0/0"))  # someone else's
add("doge_send", build_doge([("m/44h/3h/0h/0/0", 50_000_000_000)],
                            [(DOGE_EXT, 12_345_000_000, None), (p2pkh(pub("m/44h/3h/0h/1/0")), 37_650_000_000, "m/44h/3h/0h/1/0")]), "OK")
add("doge_two_inputs", build_doge([("m/44h/3h/0h/0/1", 1_000_000_000), ("m/44h/3h/0h/0/2", 2_500_000_000)],
                                  [(DOGE_EXT, 3_400_000_000, None)]), "OK")
add("doge_segwit_output", build_doge([("m/44h/3h/0h/0/0", 50_000_000_000)], [(EXT, 49_000_000_000, None)]),
    "REFUSE", "can't show as an address")
ps = build_doge([("m/44h/3h/0h/0/0", 50_000_000_000)], [(DOGE_EXT, 40_000_000_000, None)])
add("doge_huge_fee", ps, "DANGER")  # 100 DOGE fee: above the 20 DOGE danger limit
ps = build_doge([("m/44h/3h/0h/0/0", 50_000_000_000)], [(DOGE_EXT, 19_000_000_000, None)])
add("doge_fee_refused", ps, "REFUSE", "far above normal")  # 310 DOGE fee
ps = build([("m/84h/0h/0h/0/0", 1_000_000)], [(EXT, 990_000, None)])
psd = build_doge([("m/44h/3h/0h/0/0", 50_000_000_000)], [(DOGE_EXT, 49_000_000_000, None)])
mixed = PSBT(Transaction(version=2, vin=ps.tx.vin + psd.tx.vin, vout=ps.tx.vout))
mixed.inputs[0], mixed.inputs[1] = ps.inputs[0], psd.inputs[0]
add("btc_doge_mixed", mixed, "REFUSE", "mix coins")

# Fee guard: 0.02 BTC fee is refused outright; 0.003 BTC is DANGER.
add("btc_fee_refused", build([("m/84h/0h/0h/0/0", 5_000_000)], [(EXT, 2_000_000, None),
    (p2wpkh(pub("m/84h/0h/0h/1/0")), 1_000_000, "m/84h/0h/0h/1/0")]), "REFUSE", "far above normal")
add("btc_fee_danger", build([("m/84h/0h/0h/0/0", 5_000_000)], [(EXT, 4_000_000, None),
    (p2wpkh(pub("m/84h/0h/0h/1/0")), 700_000, "m/84h/0h/0h/1/0")]), "DANGER")

# Refusals: each breaks one rule.
ps = build([("m/84h/0h/0h/0/0", 1_000_000)], [(EXT, 990_000, None)])
ps.inputs[0].non_witness_utxo = None
add("missing_prev_tx", ps, "REFUSE", "previous transaction")
ps = build([("m/84h/0h/0h/0/0", 1_000_000)], [(EXT, 990_000, None)])
ps.inputs[0].non_witness_utxo.vout[1].value = 50_000_000  # host lies about the amount
ps.inputs[0].witness_utxo = None
add("prev_tx_amount_lie", ps, "REFUSE", "txid")
ps = build([("m/84h/0h/0h/0/0", 1_000_000)], [(EXT, 400_000, None), (p2wpkh(pub("m/84h/0h/0h/1/0")), 590_000, None)])
ps.outputs[1].bip32_derivations[pub("m/84h/0h/0h/1/1")] = DerivationPath(FP, path("m/84h/0h/0h/1/1"))
add("change_key_lie", ps, "REFUSE", "change output")
ps = build([("m/84h/0h/0h/0/0", 1_000_000)], [(EXT, 990_000, None)])
ps.inputs[0].bip32_derivations = {}
add("foreign_input", ps, "REFUSE", "not from this wallet")
ps = build([("m/84h/0h/0h/0/0", 1_000_000)], [(EXT, 990_000, None)])
ps.inputs[0].sighash_type = 2
add("sighash_none", ps, "REFUSE", "SIGHASH_ALL")
ps = build([("m/84h/0h/0h/0/0", 1_000_000)], [(Script(b"\x6a\x04test"), 0, None), (EXT, 990_000, None)])
add("op_return", ps, "REFUSE", "OP_RETURN")
ps = build_tr([("m/86h/0h/0h/0/0", 800_000)], [(EXT, 790_000, None)])
ps.inputs[0].taproot_bip32_derivations = {pub("m/86h/0h/0h/0/0"): ([], DerivationPath(FP, path("m/86h/0h/0h/0/7")))}
add("taproot_path_lie", ps, "REFUSE", "doesn't match")
ps = build_tr([("m/86h/0h/0h/0/0", 800_000)], [(EXT, 790_000, None)], sighash=0x83)
add("taproot_sighash_anyonecanpay", ps, "REFUSE", "SIGHASH")
ps = build_tr([("m/86h/0h/0h/0/0", 800_000)], [(EXT, 400_000, None), (P2TR(pub("m/86h/0h/0h/1/0")), 390_000, "m/86h/0h/0h/1/5")])
add("taproot_change_lie", ps, "REFUSE", "change output")
ps = build([("m/84h/0h/0h/0/0", 1_000_000)], [(EXT, 990_000, None)])
ps.inputs[0].bip32_derivations = {pub("m/84h/0h/0h/0/0"): DerivationPath(FP, path("m/84h/0h/0h/0/0"))}
ps.inputs[0].bip32_derivations[pub("m/84h/0h/0h/0/0")] = DerivationPath(FP, path("m/84h/0h/0h/0/1"))
add("input_path_lie", ps, "REFUSE", "doesn't match")


def c(s):
    return '"' + s + '"'


print("// Generated by tools/gen_btc_vectors.py (BIP documents + embit 0.8.0). Do not edit.")
print("#pragma once\n")
print("static const char *const bip350_valid[][2] = {")
for a, s in valid:
    print(f"    {{{c(a)}, {c(s)}}},")
print("};")
print("static const char *const bip350_invalid[] = {")
for a in invalid:
    print(f"    {c(a)},")
print("};\n")
print(f"static const char bip84_account0_xpub[] = {c(xpub)};  // BIP84 zpub, xpub version bytes")
print("static const struct { const char *path, *address; } bip84_addresses[] = {")
for _, p, a in addrs:
    print(f"    {{{c(p)}, {c(a)}}},")
print("};\n")
print(f"static const char bip143_tx[] = {c(B143['tx'])};")
print(f"static const char bip143_pkh[] = {c(B143['pkh'])};")
print(f"static const unsigned long long bip143_amount = {B143['amount']}ULL;")
print(f"static const char bip143_sighash[] = {c(B143['sighash'])};\n")
print(f"static const char bip86_account0_xpub[] = {c(xpub86)};")
print("static const struct { const char *path, *internal, *output, *address; } bip86_addresses[] = {")
for p_, ik, ok, a in tr_addrs:
    print(f"    {{{c(p_)}, {c(ik)}, {c(ok)}, {c(a)}}},")
print("};\n")
print(f"static const char bip341_tx[] = {c(w341['given']['rawUnsignedTx'])};")
print("static const struct { unsigned long long amount; const char *spk; } bip341_utxos[] = {")
for u in w341["given"]["utxosSpent"]:
    print(f"    {{{u['amountSats']}ULL, {c(u['scriptPubKey'])}}},")
print("};")
print("static const struct { int index; const char *priv; int hash_type; const char *internal, *tweaked_priv, *sighash, *sig; } bip341_spends[] = {")
for idx, pk, ht, ip, tp, sh, sg in sig341:
    print(f"    {{{idx}, {c(pk)}, {ht}, {c(ip)}, {c(tp)}, {c(sh)}, {c(sg)}}},")
print("};")
print("static const struct { const char *priv, *internal, *tweaked_priv; } bip341_tweaks[] = {")
for pk, ip, tp in tweaks341:
    print(f"    {{{c(pk)}, {c(ip)}, {c(tp)}}},")
print("};\n")
print(f"static const char doge_account0_xpub[] = {c(doge_xpub)};  // m/44'/3'/0', dgub")
print("static const struct { const char *path, *address; } doge_addresses[] = {")
for p_, a in doge_addrs:
    print(f"    {{{c(p_.replace('h', chr(39)))}, {c(a)}}},")
print("};\n")
print("typedef struct { const char *name, *psbt, *expect, *why; int nsigs; const char *sigs[3]; } psbt_vector_t;")
print("static const psbt_vector_t psbt_vectors[] = {")
for name, hx, exp, why, sigs in psbts:
    ss = ", ".join(c(s.hex()) for s in sigs) or c("")
    print(f"    {{{c(name)}, {c(hx)}, {c(exp)}, {c(why)}, {len(sigs)}, {{{ss}}}}},")
print("};")
