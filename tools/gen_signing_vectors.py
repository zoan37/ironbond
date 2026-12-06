#!/usr/bin/env python3
"""Generate EVM + Hyperliquid signing test vectors from reference implementations.

Ground truth comes from eth-account (EIP-1559 transactions, EIP-712) and the
official hyperliquid-python-sdk (user-signed actions). The output header is
committed, so normal test builds need neither package:

    python3 -m venv /tmp/vec && /tmp/vec/bin/pip install eth-account==0.13.7 hyperliquid-python-sdk==0.24.0
    /tmp/vec/bin/python tools/gen_signing_vectors.py > firmware/tests/signing_vectors.h

Key: the public BIP39 test mnemonic "abandon x11 about", m/44'/60'/0'/0/0.
"""
import rlp
from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_keys import keys
from eth_utils import keccak, to_bytes

from hyperliquid.utils import signing as hl

Account.enable_unaudited_hdwallet_features()
MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
acct = Account.from_mnemonic(MNEMONIC, account_path="m/44'/60'/0'/0/0")
PRIV = acct.key

PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
VITALIK = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
DEST = "0x7a16fF8270133F063aAb6C9977183D9e72835428"
USDC_ARB = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
NFT = "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D"
GWEI = 10**9


def selector(sig):
    return keccak(text=sig)[:4]


def word_addr(a):
    return b"\x00" * 12 + to_bytes(hexstr=a)


def word_uint(v):
    return v.to_bytes(32, "big")


def eip1559(chain_id, nonce, prio, max_fee, gas, to, value, data):
    """Unsigned type-2 payload, its digest, and eth-account's signature."""
    fields = [chain_id, nonce, prio, max_fee, gas, to_bytes(hexstr=to), value, data, []]
    raw = b"\x02" + rlp.encode(fields)
    tx = {"type": 2, "chainId": chain_id, "nonce": nonce, "maxPriorityFeePerGas": prio,
          "maxFeePerGas": max_fee, "gas": gas, "to": to, "value": value, "data": data, "accessList": []}
    signed = Account.sign_transaction(tx, PRIV)
    digest = keccak(raw)
    sig = keys.Signature(vrs=(signed.v, signed.r, signed.s))
    assert sig.recover_public_key_from_msg_hash(digest).to_checksum_address() == acct.address
    return raw, digest, signed


def c_hex(b):
    return b.hex()


evm = []
raw, d, s = eip1559(1, 7, int(1.5 * GWEI), 30 * GWEI, 21000, VITALIK, 5 * 10**16, b"")
evm.append(("eth_send", raw, d, s, "OK"))
data = selector("transfer(address,uint256)") + word_addr(DEST) + word_uint(250 * 10**6)
raw, d, s = eip1559(42161, 3, 0, 10**8, 90000, USDC_ARB, 0, data)
evm.append(("usdc_transfer_arb", raw, d, s, "OK"))
data = selector("approve(address,uint256)") + word_addr(PERMIT2) + word_uint(2**256 - 1)
raw, d, s = eip1559(8453, 11, 10**6, 10**8, 60000, USDC_BASE, 0, data)
evm.append(("usdc_approve_unlimited_base", raw, d, s, "DANGER"))
data = selector("approve(address,uint256)") + word_addr(PERMIT2) + word_uint(100 * 10**6)
raw, d, s = eip1559(8453, 12, 10**6, 10**8, 60000, USDC_BASE, 0, data)
evm.append(("usdc_approve_100_base", raw, d, s, "WARN"))
data = selector("setApprovalForAll(address,bool)") + word_addr(DEST) + word_uint(1)
raw, d, s = eip1559(1, 9, GWEI, 20 * GWEI, 80000, NFT, 0, data)
evm.append(("nft_approval_for_all", raw, d, s, "DANGER"))
data = bytes.fromhex("3593564c") + b"\x00" * 64  # Uniswap Universal Router execute(): not decodable here
raw, d, s = eip1559(1, 10, GWEI, 20 * GWEI, 300000, "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", 0, data)
evm.append(("unknown_contract_call", raw, d, s, "REFUSE"))

# Fee guard: mainnet max fee 21000 x 10000 gwei = 0.21 ETH is refused; an L2 send with
# a 0.0063 ETH max fee is DANGER; a fee larger than the value sent is DANGER.
raw, d, s = eip1559(1, 11, GWEI, 10_000 * GWEI, 21000, VITALIK, 5 * 10**16, b"")
evm.append(("fee_refused_mainnet", raw, d, s, "REFUSE"))
raw, d, s = eip1559(8453, 13, GWEI, 300 * GWEI, 21000, VITALIK, 5 * 10**16, b"")
evm.append(("fee_danger_l2", raw, d, s, "DANGER"))
raw, d, s = eip1559(1, 12, GWEI, 100 * GWEI, 21000, VITALIK, 10**15, b"")
evm.append(("fee_more_than_value", raw, d, s, "DANGER"))

hl_actions = []


def hl_vec(name, fn, action, types, primary):
    a = dict(action)
    sig = fn(acct, dict(a), True)
    a["signatureChainId"] = "0x66eee"
    a["hyperliquidChain"] = "Mainnet"
    typed = hl.user_signed_payload(primary, types, a)
    digest = keccak(b"\x19\x01" + encode_typed_data(full_message=typed).header + encode_typed_data(full_message=typed).body)
    s = keys.Signature(vrs=(sig["v"] - 27, int(sig["r"], 16), int(sig["s"], 16)))
    assert s.recover_public_key_from_msg_hash(digest).to_checksum_address() == acct.address
    hl_actions.append((name, a, digest, sig))


T = 1760536800000  # 2025-10-15 14:00:00 UTC, in ms
hl_vec("withdraw", hl.sign_withdraw_from_bridge_action,
       {"type": "withdraw3", "destination": DEST.lower(), "amount": "250.5", "time": T},
       hl.WITHDRAW_SIGN_TYPES, "HyperliquidTransaction:Withdraw")
hl_vec("usd_send", hl.sign_usd_transfer_action,
       {"type": "usdSend", "destination": DEST.lower(), "amount": "1000", "time": T + 1},
       hl.USD_SEND_SIGN_TYPES, "HyperliquidTransaction:UsdSend")
hl_vec("spot_send", hl.sign_spot_transfer_action,
       {"type": "spotSend", "destination": DEST.lower(), "token": "PURR:0xc1fb593aeffbeb02f85e0308e9956a90",
        "amount": "42", "time": T + 2},
       hl.SPOT_TRANSFER_SIGN_TYPES, "HyperliquidTransaction:SpotSend")
hl_vec("approve_agent", hl.sign_agent,
       {"type": "approveAgent", "agentAddress": VITALIK.lower(), "agentName": "bot1", "nonce": T + 3},
       [{"name": "hyperliquidChain", "type": "string"}, {"name": "agentAddress", "type": "address"},
        {"name": "agentName", "type": "string"}, {"name": "nonce", "type": "uint64"}],
       "HyperliquidTransaction:ApproveAgent")

# Permits (EIP-2612 and Uniswap Permit2 PermitSingle), signed by eth-account as a dapp would request.
PERMIT2_ADDR = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
USDC_ETH = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
SPENDER = "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD"
permits = []


def permit_vec(name, typed, fields):
    sm = Account.sign_message(encode_typed_data(full_message=typed), PRIV)
    permits.append((name, fields, sm.r, sm.s, sm.v))


permit_vec("usdc_permit_100", {
    "domain": {"name": "USD Coin", "version": "2", "chainId": 1, "verifyingContract": USDC_ETH},
    "types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                               {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
              "Permit": [{"name": "owner", "type": "address"}, {"name": "spender", "type": "address"},
                         {"name": "value", "type": "uint256"}, {"name": "nonce", "type": "uint256"},
                         {"name": "deadline", "type": "uint256"}]},
    "primaryType": "Permit",
    "message": {"owner": acct.address, "spender": SPENDER, "value": 100 * 10**6, "nonce": 0, "deadline": 1760540400}},
    dict(kind=0, chain=1, token=USDC_ETH, name="USD Coin", version="2", spender=SPENDER, value=100 * 10**6,
         nonce=0, deadline=1760540400, expect="WARN"))
permit_vec("permit2_unlimited_base", {
    "domain": {"name": "Permit2", "chainId": 8453, "verifyingContract": PERMIT2_ADDR},
    "types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"},
                               {"name": "verifyingContract", "type": "address"}],
              "PermitSingle": [{"name": "details", "type": "PermitDetails"}, {"name": "spender", "type": "address"},
                               {"name": "sigDeadline", "type": "uint256"}],
              "PermitDetails": [{"name": "token", "type": "address"}, {"name": "amount", "type": "uint160"},
                                {"name": "expiration", "type": "uint48"}, {"name": "nonce", "type": "uint48"}]},
    "primaryType": "PermitSingle",
    "message": {"details": {"token": USDC_BASE, "amount": 2**160 - 1, "expiration": 1792072800, "nonce": 3},
                "spender": SPENDER, "sigDeadline": 1760538600}},
    dict(kind=1, chain=8453, token=USDC_BASE, name="Permit2", version="", spender=SPENDER, value=2**160 - 1,
         nonce=3, deadline=1760538600, expiration=1792072800, expect="DANGER"))

# personal_sign (EIP-191): Sign-In-With-Ethereum (EIP-4361) and plain text, as dapps send them.
from eth_account.messages import encode_defunct
ADDR = acct.address
messages = [
    ("siwe_basic", "app.example.com wants you to sign in with your Ethereum account:\n" + ADDR + "\n\n"
     "Sign in to Example.\n\nURI: https://app.example.com/login\nVersion: 1\nChain ID: 1\nNonce: 32891756\n"
     "Issued At: 2026-10-15T14:00:00Z\nExpiration Time: 2026-10-15T14:10:00Z", "NONE"),
    ("siwe_no_statement", "https://app.example.com wants you to sign in with your Ethereum account:\n" + ADDR + "\n\n"
     "URI: https://app.example.com\nVersion: 1\nChain ID: 8453\nNonce: abc123XYZ\nIssued At: 2026-10-15T14:00:00Z", "NONE"),
    ("siwe_uri_mismatch", "app.example.com wants you to sign in with your Ethereum account:\n" + ADDR + "\n\n"
     "URI: https://evil.example.net/login\nVersion: 1\nChain ID: 1\nNonce: 32891756\nIssued At: 2026-10-15T14:00:00Z", "WARN"),
    ("plain_text", "Welcome to Example!\n\nClick to sign in and accept the Terms of Service.\n\n"
     "This request will not trigger a blockchain transaction or cost any gas fees.\n\nNonce: 9f2c1a", "WARN"),
]
msg_vectors = []
for name, text, expect in messages:
    sm = Account.sign_message(encode_defunct(text=text), PRIV)
    msg_vectors.append((name, text, sm.message_hash, sm.r, sm.s, sm.v, expect))


def c_str(t):
    return '"' + t.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


print("// Generated by tools/gen_signing_vectors.py (eth-account 0.13.7, hyperliquid-python-sdk 0.24.0).")
print("// Do not edit. Key: abandon x11 about, m/44'/60'/0'/0/0 -> %s" % acct.address)
print("#pragma once\n")
print("typedef struct { const char *name, *raw, *digest, *r, *s; int y_parity; const char *expect; } evm_vector_t;")
print("static const evm_vector_t evm_vectors[] = {")
for name, raw, d, s, exp in evm:
    print('    {"%s", "%s", "%s", "%064x", "%064x", %d, "%s"},' % (name, c_hex(raw), c_hex(d), s.r, s.s, s.v, exp))
print("};\n")
print("// Fully signed raw transactions (eth-account), same order as evm_vectors.")
print("static const char *const evm_signed_raw[] = {")
for name, raw, d, sgn, exp in evm:
    print('    "%s",' % sgn.raw_transaction.hex().removeprefix("0x"))
print("};\n")
print("typedef struct { const char *name; int kind; unsigned long long chain; const char *token, *dname, *dversion,")
print("                 *spender, *value, *nonce; unsigned long long deadline, expiration; const char *expect, *r, *s; int v; } permit_vector_t;")
print("static const permit_vector_t permit_vectors[] = {")
for name, f, r, s_, v in permits:
    print('    {"%s", %d, %dULL, "%s", "%s", "%s", "%s", "%064x", "%064x", %dULL, %dULL, "%s", "%064x", "%064x", %d},' % (
        name, f["kind"], f["chain"], f["token"], f["name"], f["version"], f["spender"], f["value"], f["nonce"],
        f["deadline"], f.get("expiration", 0), f["expect"], r, s_, v))
print("};\n")
print("typedef struct { const char *name, *text, *digest, *r, *s; int v; const char *expect; } msg_vector_t;")
print("static const msg_vector_t msg_vectors[] = {")
for name, text, d, r, s_, v, exp in msg_vectors:
    print('    {"%s", %s, "%s", "%064x", "%064x", %d, "%s"},' % (name, c_str(text), d.hex(), r, s_, v, exp))
print("};\n")
print("typedef struct { const char *name, *kind, *destination, *amount, *token, *agent_address, *agent_name;")
print("                 unsigned long long time_or_nonce; const char *digest, *r, *s; int v; } hl_vector_t;")
print("static const hl_vector_t hl_vectors[] = {")
for name, a, d, sig in hl_actions:
    print('    {"%s", "%s", "%s", "%s", "%s", "%s", "%s", %dULL, "%s", "%s", "%s", %d},' % (
        name, a["type"], a.get("destination", ""), a.get("amount", ""), a.get("token", ""),
        a.get("agentAddress", ""), a.get("agentName", ""), a.get("time", a.get("nonce")), c_hex(d),
        sig["r"][2:].rjust(64, "0"), sig["s"][2:].rjust(64, "0"), sig["v"]))
print("};")
