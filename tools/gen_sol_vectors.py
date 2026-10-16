#!/usr/bin/env python3
"""Solana test vectors for firmware/tests/sol_vectors.h.

SLIP-10 Ed25519 vectors are read from the vendored, hash-pinned spec
(firmware/third_party/slips/slip-0010.md). Messages are built and signed by
solders (the library behind solana-py), as a reference only:

    /tmp/vec/bin/pip install solders==0.29.0 embit==0.8.0
    /tmp/vec/bin/python tools/gen_sol_vectors.py > firmware/tests/sol_vectors.h
"""
import os
import re

from embit import bip39
from solders.address_lookup_table_account import AddressLookupTableAccount
from solders.compute_budget import set_compute_unit_limit, set_compute_unit_price
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import Message, MessageV0, to_bytes_versioned
from solders.pubkey import Pubkey
from solders.system_program import (AdvanceNonceAccountParams, TransferParams, advance_nonce_account, transfer)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = open(os.path.join(ROOT, "firmware/third_party/slips/slip-0010.md")).read()
slip10 = []
for vec in ("Test vector 1 for ed25519", "Test vector 2 for ed25519"):
    sec = spec.split("### " + vec)[1].split("###")[0]
    seed = re.search(r"Seed \(hex\): (\w+)", sec).group(1)
    for chain, priv, pub in re.findall(r"\* Chain (m[^\n]*)\n(?:.*\n){2}\s+\* private: (\w+)\n\s+\* public: (\w+)", sec):
        path = chain.replace("<sub>H</sub>", "'")
        slip10.append((seed, path, priv, pub[2:]))  # public: 00 || ed25519 key
assert len(slip10) == 12, len(slip10)

seed = bip39.mnemonic_to_seed("abandon " * 11 + "about")
me = Keypair.from_seed_and_derivation_path(seed, "m/44'/501'/0'/0'")
acct1 = Keypair.from_seed_and_derivation_path(seed, "m/44'/501'/1'/0'")
assert str(me.pubkey()) == "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"  # Phantom, abandon x11 about
BOB = Pubkey.from_string("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM")
CAROL = Pubkey.from_string("7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU")
BH = Hash.from_string("EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N")
pay = me.pubkey()
msgs = []


def add(name, msg, expect, why="", owners=()):
    raw = to_bytes_versioned(msg) if isinstance(msg, MessageV0) else bytes(msg)  # what wallets sign
    sig = bytes(me.sign_message(raw)) if expect != "REFUSE" else b""
    msgs.append((name, raw.hex(), expect, why, sig.hex(), b"".join(bytes(o) for o in owners).hex()))


send = transfer(TransferParams(from_pubkey=pay, to_pubkey=BOB, lamports=12_345_678))
add("transfer", Message.new_with_blockhash([send], pay, BH), "OK")
add("transfer_with_priority", Message.new_with_blockhash(
    [set_compute_unit_limit(450), set_compute_unit_price(50_000), send], pay, BH), "OK")
add("two_transfers_v0", MessageV0.try_compile(pay, [send, transfer(TransferParams(
    from_pubkey=pay, to_pubkey=CAROL, lamports=1_000_000_000))], [], BH), "OK")
add("huge_priority_fee", Message.new_with_blockhash(
    [set_compute_unit_limit(200_000), set_compute_unit_price(100_000_000), send], pay, BH), "DANGER")  # fee > amount sent
add("priority_fee_refused", Message.new_with_blockhash(
    [set_compute_unit_limit(1_400_000), set_compute_unit_price(1_000_000_000), send], pay, BH), "REFUSE", "far above normal")
add("priority_fee_overflow", Message.new_with_blockhash(
    [set_compute_unit_limit(1_400_000), set_compute_unit_price(2**64 - 1), send], pay, BH), "REFUSE", "absurdly high")

# Refusals.
add("lookup_table", MessageV0.try_compile(pay, [transfer(TransferParams(from_pubkey=pay, to_pubkey=CAROL, lamports=5))],
                                          [AddressLookupTableAccount(BOB, [CAROL])], BH), "REFUSE", "lookup tables")
add("other_fee_payer", Message.new_with_blockhash([send], acct1.pubkey(), BH), "REFUSE", "Multi-signer")
add("from_someone_else", Message.new_with_blockhash(
    [transfer(TransferParams(from_pubkey=acct1.pubkey(), to_pubkey=BOB, lamports=1))], pay, BH), "REFUSE", "Multi-signer")
add("durable_nonce", Message.new_with_blockhash(
    [advance_nonce_account(AdvanceNonceAccountParams(nonce_pubkey=CAROL, authorized_pubkey=pay)), send], pay, BH),
    "REFUSE", "Durable-nonce")
TOKEN = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
add("token_program", Message.new_with_blockhash(
    [Instruction(TOKEN, bytes([12]) + (5).to_bytes(8, "little") + bytes([6]),
                 [AccountMeta(BOB, False, True), AccountMeta(CAROL, False, False), AccountMeta(BOB, False, True),
                  AccountMeta(pay, True, False)])], pay, BH), "REFUSE", "Unknown token")
# SPL tokens: TransferChecked from our associated token account; recipients proven by
# a CreateAssociatedTokenAccount in the same transaction or by an owner hint.
from solders.token.associated import get_associated_token_address as ata
SYSP = Pubkey.from_string("11111111111111111111111111111111")
ATA_P = Pubkey.from_string("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
USDC = Pubkey.from_string("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
USDT = Pubkey.from_string("Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB")


def transfer_checked(src, mint, dst, amount, decimals, owner=None):
    return Instruction(TOKEN, bytes([12]) + amount.to_bytes(8, "little") + bytes([decimals]),
                       [AccountMeta(src, False, True), AccountMeta(mint, False, False), AccountMeta(dst, False, True),
                        AccountMeta(owner or pay, True, False)])


def create_ata(owner, mint, account=None):
    return Instruction(ATA_P, bytes([1]), [AccountMeta(pay, True, True), AccountMeta(account or ata(owner, mint), False, True),
                                           AccountMeta(owner, False, False), AccountMeta(mint, False, False),
                                           AccountMeta(SYSP, False, False), AccountMeta(TOKEN, False, False)])


add("usdc_with_create", Message.new_with_blockhash(
    [set_compute_unit_price(20_000), create_ata(BOB, USDC),
     transfer_checked(ata(pay, USDC), USDC, ata(BOB, USDC), 25_500_000, 6)], pay, BH), "OK")
add("usdt_owner_hint", Message.new_with_blockhash(
    [transfer_checked(ata(pay, USDT), USDT, ata(CAROL, USDT), 1_000_000, 6)], pay, BH), "OK", owners=[BOB, CAROL])
add("usdt_no_hint", Message.new_with_blockhash(
    [transfer_checked(ata(pay, USDT), USDT, ata(CAROL, USDT), 1_000_000, 6)], pay, BH), "WARN")
add("token_wrong_source", Message.new_with_blockhash(
    [transfer_checked(ata(BOB, USDC), USDC, ata(CAROL, USDC), 5, 6)], pay, BH), "REFUSE", "not from this wallet's token account")
add("token_bad_decimals", Message.new_with_blockhash(
    [transfer_checked(ata(pay, USDC), USDC, ata(CAROL, USDC), 5, 9)], pay, BH), "REFUSE", "decimals")
add("ata_create_mismatch", Message.new_with_blockhash(
    [create_ata(BOB, USDC, account=ata(CAROL, USDC)), transfer_checked(ata(pay, USDC), USDC, ata(CAROL, USDC), 5, 6)], pay, BH),
    "REFUSE", "doesn't match its owner")
add("only_compute_budget", Message.new_with_blockhash([set_compute_unit_price(1)], pay, BH), "REFUSE", "no transfer")


def c(s):
    return '"' + s + '"'


print("// Generated by tools/gen_sol_vectors.py (SLIP-10 spec + solders 0.29.0). Do not edit.")
print("#pragma once\n")
print("static const struct { const char *seed, *path, *priv, *pub; } slip10_vectors[] = {")
for s_, p, k, pub in slip10:
    print(f"    {{{c(s_)}, {c(p)}, {c(k)}, {c(pub)}}},")
print("};\n")
print(f'static const char sol_address0[] = {c(str(me.pubkey()))};  // m/44\'/501\'/0\'/0\' (Phantom)')
print(f'static const char sol_address1[] = {c(str(acct1.pubkey()))};  // m/44\'/501\'/1\'/0\'\n')
print("typedef struct { const char *name, *msg, *expect, *why, *sig, *owners; } sol_vector_t;")
print("static const sol_vector_t sol_vectors[] = {")
for n, m, e, w, s_, o in msgs:
    print(f"    {{{c(n)}, {c(m)}, {c(e)}, {c(w)}, {c(s_)}, {c(o)}}},")
print("};")
