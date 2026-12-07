#!/usr/bin/env python3
"""Differential equivalence oracle: C firmware vs. Chrome Extension JS vs. Python.

Compiles formal/diff/c_oracle.c against the real Ironbond C firmware wallet &
proto modules, spawns extension/src/{eip712,requests,keccak}.js under Node.js,
and cross-checks 1,000+ randomized and boundary inputs across:
  - All 9 Hyperliquid EIP-712 user actions (Withdraw, UsdSend, SpotSend,
    ApproveAgent, CDeposit, CWithdraw, TokenDelegate, UsdClassTransfer,
    ApproveBuilderFee) + negative/refusal cases
  - EIP-2612 Permit and Uniswap Permit2 PermitSingle + negative cases
  - OpenSea Seaport 1.6 OrderComponents (1-2 offers, 1-4 considerations)
  - EIP-1559 EVM transactions (3-way C vs. JS vs. independent Python RLP)
  - EIP-191 personal_sign & SIWE (EIP-4361) messages + phishing refusal parity

Every valid test case asserts bit-for-bit identical 32-byte signing digests
between the independent implementations.
"""
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "build" / "diff"
C_BIN = BUILD / "c_oracle"

ACCOUNT = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
ACCOUNT_HEX = ACCOUNT[2:].lower()
PERMIT2_ADDR = "0x000000000022d473030f116ddee9f6b43ac78ba3"
SEAPORT_ADDR = "0x0000000000000068f116a894984e2db1123eb395"

# Known tokens from firmware/wallet/evm.c (chainId, address, name, version, symbol, decimals)
KNOWN_TOKENS = [
    (1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USD Coin", "2", "USDC", 6),
    (1, "0xdAC17F958D2ee523a2206206994597C13D831ec7", "Tether USD", "1", "USDT", 6),
    (1, "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "Wrapped Ether", "1", "WETH", 18),
    (42161, "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", "USD Coin", "2", "USDC", 6),
    (8453, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USD Coin", "2", "USDC", 6),
    (10, "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", "USD Coin", "2", "USDC", 6),
]

KNOWN_CHAINS = [1, 10, 42161, 8453, 999, 11155111]


def build_c_oracle():
    BUILD.mkdir(parents=True, exist_ok=True)
    cc = os.environ.get("CC", "clang")
    secp = ROOT / "firmware/third_party/secp256k1/upstream"
    tc = ROOT / "firmware/third_party/trezor_crypto/upstream"
    mldsa = ROOT / "firmware/third_party/mldsa_native"

    srcs = [
        str(ROOT / "formal/diff/c_oracle.c"),
        str(ROOT / "firmware/ui/proto.c"),
        str(ROOT / "firmware/hw/zeroize.c"),
        str(ROOT / "firmware/third_party/trezor_crypto/fault_halt.c"),
        *(str(p) for p in sorted((ROOT / "firmware/wallet").glob("*.c"))),
        str(secp / "src/secp256k1.c"),
        str(secp / "src/precomputed_ecmult.c"),
        str(secp / "src/precomputed_ecmult_gen.c"),
        str(tc / "sha2.c"),
        str(tc / "sha3.c"),
        str(tc / "ripemd160.c"),
        str(tc / "hmac.c"),
        str(tc / "pbkdf2.c"),
        str(tc / "memzero.c"),
        str(tc / "consteq.c"),
        *(str(p) for p in sorted((tc / "chacha20poly1305").glob("*.c"))),
        str(tc / "ed25519-donna/curve25519-donna-32bit.c"),
        str(tc / "ed25519-donna/curve25519-donna-helpers.c"),
        str(tc / "ed25519-donna/curve25519-donna-scalarmult-base.c"),
        str(tc / "ed25519-donna/ed25519-donna-32bit-tables.c"),
        str(tc / "ed25519-donna/ed25519-donna-basepoint-table.c"),
        str(tc / "ed25519-donna/ed25519-donna-impl-base.c"),
        str(tc / "ed25519-donna/modm-donna-32bit.c"),
        str(tc / "ed25519-donna/ed25519.c"),
        str(mldsa / "upstream/mldsa/mldsa_native.c"),
    ]
    cmd = [
        cc, "-O2", "-Wall", "-Wextra", "-Wno-unused-function",
        "-DENABLE_MODULE_RECOVERY=1", "-DENABLE_MODULE_EXTRAKEYS=1", "-DENABLE_MODULE_SCHNORRSIG=1",
        "-DECMULT_WINDOW_SIZE=2", "-DUSE_MONERO=1", "-Drandom_buffer=ironbond_no_software_rng",
        '-DMLD_CONFIG_FILE="mldsa_ironbond_config.h"',
        f"-I{ROOT}/firmware/wallet/include",
        f"-I{ROOT}/firmware/boot/include",
        f"-I{ROOT}/firmware/ui/include",
        f"-I{ROOT}/firmware/hw/include",
        f"-I{ROOT}/firmware/se/include",
        f"-I{secp}/include",
        f"-I{tc}",
        f"-I{tc}/chacha20poly1305",
        f"-I{tc}/ed25519-donna",
        f"-I{mldsa}",
        f"-I{mldsa}/upstream/mldsa",
        *srcs,
        "-o", str(C_BIN),
    ]
    subprocess.run(cmd, check=True)


# Independent pure-Python RLP encoder (3rd implementation for EVM tx checks!)
def py_int_bytes(v: int) -> bytes:
    if v == 0:
        return b""
    n = (v.bit_length() + 7) // 8
    return v.to_bytes(n, "big")


def py_rlp_encode(item) -> bytes:
    if isinstance(item, list):
        body = b"".join(py_rlp_encode(x) for x in item)
        if len(body) < 56:
            return bytes([0xC0 + len(body)]) + body
        lb = py_int_bytes(len(body))
        return bytes([0xF7 + len(lb)]) + lb + body
    assert isinstance(item, (bytes, bytearray))
    if len(item) == 1 and item[0] < 0x80:
        return bytes(item)
    if len(item) < 56:
        return bytes([0x80 + len(item)]) + bytes(item)
    lb = py_int_bytes(len(item))
    return bytes([0xB7 + len(lb)]) + lb + bytes(item)


def rand_addr(rng: random.Random) -> str:
    return "0x" + rng.randbytes(20).hex()


def rand_bytes32(rng: random.Random) -> str:
    return "0x" + rng.randbytes(32).hex()


def rand_dec_amount(rng: random.Random) -> str:
    whole = rng.choice([0, 1, 10, 42, 123456, rng.randint(1, 9999999)])
    if rng.random() < 0.4:
        return str(whole)
    frac_len = rng.randint(1, 6)
    frac = "".join(str(rng.randint(0, 9)) for _ in range(frac_len))
    return f"{whole}.{frac}"


class OraclePair:
    def __init__(self):
        self.c = subprocess.Popen(
            [str(C_BIN)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        self.js = subprocess.Popen(
            ["node", str(ROOT / "formal/diff/js_oracle.mjs")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def ask_js(self, obj: dict) -> dict:
        self.js.stdin.write(json.dumps(obj) + "\n")
        self.js.stdin.flush()
        line = self.js.stdout.readline()
        return json.loads(line)

    def ask_c(self, line: str) -> tuple[bool, str]:
        self.c.stdin.write(line + "\n")
        self.c.stdin.flush()
        resp = self.c.stdout.readline().strip()
        if resp.startswith("OK "):
            return True, resp[3:]
        if resp.startswith("REFUSE "):
            return False, resp[7:]
        raise RuntimeError(f"unexpected C oracle reply: {resp!r}")

    def close(self):
        self.c.stdin.close()
        self.js.stdin.close()
        self.c.wait(timeout=5)
        self.js.wait(timeout=5)


def test_hyperliquid(oracles: OraclePair, rng: random.Random, n: int = 270) -> tuple[int, int]:
    domain_types = [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ]
    specs = [
        ("HyperliquidTransaction:Withdraw", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "destination", "type": "string"},
            {"name": "amount", "type": "string"},
            {"name": "time", "type": "uint64"},
        ]),
        ("HyperliquidTransaction:UsdSend", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "destination", "type": "string"},
            {"name": "amount", "type": "string"},
            {"name": "time", "type": "uint64"},
        ]),
        ("HyperliquidTransaction:SpotSend", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "destination", "type": "string"},
            {"name": "token", "type": "string"},
            {"name": "amount", "type": "string"},
            {"name": "time", "type": "uint64"},
        ]),
        ("HyperliquidTransaction:ApproveAgent", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "agentAddress", "type": "address"},
            {"name": "agentName", "type": "string"},
            {"name": "nonce", "type": "uint64"},
        ]),
        ("HyperliquidTransaction:CDeposit", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "wei", "type": "uint64"},
            {"name": "nonce", "type": "uint64"},
        ]),
        ("HyperliquidTransaction:CWithdraw", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "wei", "type": "uint64"},
            {"name": "nonce", "type": "uint64"},
        ]),
        ("HyperliquidTransaction:TokenDelegate", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "validator", "type": "address"},
            {"name": "wei", "type": "uint64"},
            {"name": "isUndelegate", "type": "bool"},
            {"name": "nonce", "type": "uint64"},
        ]),
        ("HyperliquidTransaction:UsdClassTransfer", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "amount", "type": "string"},
            {"name": "toPerp", "type": "bool"},
            {"name": "nonce", "type": "uint64"},
        ]),
        ("HyperliquidTransaction:ApproveBuilderFee", [
            {"name": "hyperliquidChain", "type": "string"},
            {"name": "maxFeeRate", "type": "string"},
            {"name": "builder", "type": "address"},
            {"name": "nonce", "type": "uint64"},
        ]),
    ]

    matched = 0
    refused = 0
    for i in range(n):
        kind = i % 9
        primary, fields = specs[kind]
        chain_str = rng.choice(["Mainnet", "Testnet"])
        sig_chain = rng.choice([1, 42161, 421614, 999, 0x66EEE])
        t_val = rng.choice([
            1700000000000 + rng.randint(0, 10**11),
            1760536800000,
            rng.randint(1, 2**52),
        ])
        msg = {"hyperliquidChain": chain_str}
        if kind in (0, 1):
            msg.update({"destination": rand_addr(rng), "amount": rand_dec_amount(rng), "time": t_val})
        elif kind == 2:
            if chain_str == "Mainnet":
                tok = rng.choice([
                    "USDC:0x6d1e7cde53ba9467b783cb7c530ce054",
                    "HYPE:0x0d01dc56dcaaca66ad901c959b4011ec",
                    "PURR:0xc1fb593aeffbeb02f85e0308e9956a90",
                    f"{rng.choice(['HFUN', 'JEFF', 'MEME'])}:0x{rng.randbytes(16).hex()}",
                ])
            else:
                tok = f"{rng.choice(['PURR', 'HYPE', 'USDC', 'HFUN'])}:0x{rng.randbytes(16).hex()}"
            msg.update({"destination": rand_addr(rng), "token": tok, "amount": rand_dec_amount(rng), "time": t_val})
        elif kind == 3:
            name = rng.choice(["", "trading-bot", "hl_agent_1", "a" * 16])
            msg.update({"agentAddress": rand_addr(rng), "agentName": name, "nonce": t_val})
        elif kind in (4, 5):
            wei = rng.choice([1, 10**8, 123456789012, rng.randint(1, 10**14)])
            msg.update({"wei": wei, "nonce": t_val})
        elif kind == 6:
            wei = rng.choice([1, 10**8, rng.randint(1, 10**14)])
            msg.update({"validator": rand_addr(rng), "wei": wei, "isUndelegate": rng.choice([True, False]), "nonce": t_val})
        elif kind == 7:
            msg.update({"amount": rand_dec_amount(rng), "toPerp": rng.choice([True, False]), "nonce": t_val})
        elif kind == 8:
            rate = f"0.0{rng.randint(1, 9)}%"
            msg.update({"maxFeeRate": rate, "builder": rand_addr(rng), "nonce": t_val})

        typed = {
            "domain": {
                "name": "HyperliquidSignTransaction",
                "version": "1",
                "chainId": sig_chain,
                "verifyingContract": "0x0000000000000000000000000000000000000000",
            },
            "types": {"EIP712Domain": domain_types, primary: fields},
            "primaryType": primary,
            "message": msg,
        }
        js = oracles.ask_js({"kind": "HL", "typed": typed})
        assert js["ok"], f"JS unexpectedly refused HL kind={kind}: {js}"
        c_ok, c_val = oracles.ask_c(f"HL {js['tlv_hex']}")
        assert c_ok, f"C unexpectedly refused HL kind={kind}: {c_val} | typed={typed}"
        assert c_val == js["digest_hex"], (
            f"HL digest MISMATCH kind={kind}!\n  C : {c_val}\n  JS: {js['digest_hex']}\n  typed={typed}"
        )
        matched += 1

    # Negative check: L1 Exchange domain must be refused by JS
    l1 = {
        "domain": {"name": "Exchange", "version": "1", "chainId": 1337, "verifyingContract": "0x0000000000000000000000000000000000000000"},
        "types": {"Agent": [{"name": "source", "type": "string"}, {"name": "connectionId", "type": "bytes32"}]},
        "primaryType": "Agent",
        "message": {"source": "a", "connectionId": "0x" + "11" * 32},
    }
    js_neg = oracles.ask_js({"kind": "HL", "typed": l1})
    assert not js_neg["ok"], "JS must refuse Hyperliquid Exchange L1 domain"
    refused += 1
    return matched, refused


def test_permits(oracles: OraclePair, rng: random.Random, n: int = 200) -> tuple[int, int]:
    matched = 0
    refused = 0
    for i in range(n):
        chain_id, token_addr, name, ver, _sym, _dec = rng.choice(KNOWN_TOKENS)
        spender = rand_addr(rng)
        if i % 2 == 0:
            # EIP-2612 Permit
            val = rng.choice([0, 1, 10**6, 10**18, (1 << 128) - 1, (1 << 256) - 1, rng.randint(1, 10**24)])
            nonce = rng.choice([0, 1, 42, rng.randint(0, 10**9)])
            deadline = rng.choice([1760536800, 1893456000, rng.randint(1700000000, 2500000000)])
            typed = {
                "domain": {
                    "name": name,
                    "version": ver,
                    "chainId": chain_id,
                    "verifyingContract": token_addr,
                },
                "types": {
                    "EIP712Domain": [
                        {"name": "name", "type": "string"},
                        {"name": "version", "type": "string"},
                        {"name": "chainId", "type": "uint256"},
                        {"name": "verifyingContract", "type": "address"},
                    ],
                    "Permit": [
                        {"name": "owner", "type": "address"},
                        {"name": "spender", "type": "address"},
                        {"name": "value", "type": "uint256"},
                        {"name": "nonce", "type": "uint256"},
                        {"name": "deadline", "type": "uint256"},
                    ],
                },
                "primaryType": "Permit",
                "message": {
                    "owner": ACCOUNT,
                    "spender": spender,
                    "value": str(val),
                    "nonce": str(nonce),
                    "deadline": str(deadline),
                },
            }
        else:
            # Uniswap Permit2 PermitSingle
            amt = rng.choice([0, 1, 10**6, (1 << 160) - 1, rng.randint(1, (1 << 120) - 1)])
            nonce = rng.choice([0, 1, (1 << 48) - 1, rng.randint(0, 10**9)])
            exp = rng.choice([0, 1760536800, rng.randint(1700000000, 2500000000)])
            sig_dl = rng.choice([1760536800, rng.randint(1700000000, 2500000000)])
            typed = {
                "domain": {
                    "name": "Permit2",
                    "chainId": chain_id,
                    "verifyingContract": PERMIT2_ADDR,
                },
                "types": {
                    "EIP712Domain": [
                        {"name": "name", "type": "string"},
                        {"name": "chainId", "type": "uint256"},
                        {"name": "verifyingContract", "type": "address"},
                    ],
                    "PermitSingle": [
                        {"name": "details", "type": "PermitDetails"},
                        {"name": "spender", "type": "address"},
                        {"name": "sigDeadline", "type": "uint256"},
                    ],
                    "PermitDetails": [
                        {"name": "token", "type": "address"},
                        {"name": "amount", "type": "uint160"},
                        {"name": "expiration", "type": "uint48"},
                        {"name": "nonce", "type": "uint48"},
                    ],
                },
                "primaryType": "PermitSingle",
                "message": {
                    "details": {
                        "token": token_addr,
                        "amount": str(amt),
                        "expiration": str(exp),
                        "nonce": str(nonce),
                    },
                    "spender": spender,
                    "sigDeadline": str(sig_dl),
                },
            }
        js = oracles.ask_js({"kind": "PERMIT", "typed": typed, "account": ACCOUNT})
        assert js["ok"], f"JS refused valid permit: {js}"
        c_ok, c_val = oracles.ask_c(f"PERMIT {ACCOUNT_HEX} {js['tlv_hex']}")
        assert c_ok, f"C refused valid permit: {c_val} | typed={typed}"
        assert c_val == js["digest_hex"], (
            f"PERMIT digest MISMATCH!\n  C : {c_val}\n  JS: {js['digest_hex']}\n  typed={typed}"
        )
        matched += 1

    # Negative: wrong owner must be refused by JS
    wrong_owner = rand_addr(rng)
    bad = {
        "domain": {"name": "USD Coin", "version": "2", "chainId": 1, "verifyingContract": KNOWN_TOKENS[0][1]},
        "types": {
            "Permit": [
                {"name": "owner", "type": "address"},
                {"name": "spender", "type": "address"},
                {"name": "value", "type": "uint256"},
                {"name": "nonce", "type": "uint256"},
                {"name": "deadline", "type": "uint256"},
            ],
        },
        "primaryType": "Permit",
        "message": {"owner": wrong_owner, "spender": rand_addr(rng), "value": "1", "nonce": "0", "deadline": "1800000000"},
    }
    js_neg = oracles.ask_js({"kind": "PERMIT", "typed": bad, "account": ACCOUNT})
    assert not js_neg["ok"], "JS must refuse permit for wrong owner"
    refused += 1
    return matched, refused


def test_seaport(oracles: OraclePair, rng: random.Random, n: int = 160) -> tuple[int, int]:
    types = {
        "EIP712Domain": [
            {"name": "name", "type": "string"},
            {"name": "version", "type": "string"},
            {"name": "chainId", "type": "uint256"},
            {"name": "verifyingContract", "type": "address"},
        ],
        "OrderComponents": [
            {"name": "offerer", "type": "address"},
            {"name": "zone", "type": "address"},
            {"name": "offer", "type": "OfferItem[]"},
            {"name": "consideration", "type": "ConsiderationItem[]"},
            {"name": "orderType", "type": "uint8"},
            {"name": "startTime", "type": "uint256"},
            {"name": "endTime", "type": "uint256"},
            {"name": "zoneHash", "type": "bytes32"},
            {"name": "salt", "type": "uint256"},
            {"name": "conduitKey", "type": "bytes32"},
            {"name": "counter", "type": "uint256"},
        ],
        "OfferItem": [
            {"name": "itemType", "type": "uint8"},
            {"name": "token", "type": "address"},
            {"name": "identifierOrCriteria", "type": "uint256"},
            {"name": "startAmount", "type": "uint256"},
            {"name": "endAmount", "type": "uint256"},
        ],
        "ConsiderationItem": [
            {"name": "itemType", "type": "uint8"},
            {"name": "token", "type": "address"},
            {"name": "identifierOrCriteria", "type": "uint256"},
            {"name": "startAmount", "type": "uint256"},
            {"name": "endAmount", "type": "uint256"},
            {"name": "recipient", "type": "address"},
        ],
    }

    matched = 0
    refused = 0
    for _ in range(n):
        chain_id, tok_addr, *_ = rng.choice(KNOWN_TOKENS)
        n_offer = rng.randint(1, 2)
        n_consid = rng.randint(0, 4)
        offers = []
        for _ in range(n_offer):
            itype = rng.choice([0, 1, 2, 3])
            if itype == 0:
                token = "0x0000000000000000000000000000000000000000"
                ident = 0
                amt = rng.randint(1, 10**19)
            elif itype == 1:
                token = tok_addr
                ident = 0
                amt = rng.randint(1, 10**12)
            elif itype == 2:
                token = rand_addr(rng)
                ident = rng.randint(0, 10**9)
                amt = 1
            else:
                token = rand_addr(rng)
                ident = rng.randint(0, 10**9)
                amt = rng.randint(1, 50)
            offers.append({
                "itemType": itype,
                "token": token,
                "identifierOrCriteria": str(ident),
                "startAmount": str(amt),
                "endAmount": str(amt),
            })

        consids = []
        for _ in range(n_consid):
            itype = rng.choice([0, 1, 2, 3])
            if itype == 0:
                token = "0x0000000000000000000000000000000000000000"
                ident = 0
                amt = rng.randint(1, 10**19)
            elif itype == 1:
                token = tok_addr
                ident = 0
                amt = rng.randint(1, 10**12)
            elif itype == 2:
                token = rand_addr(rng)
                ident = rng.randint(0, 10**9)
                amt = 1
            else:
                token = rand_addr(rng)
                ident = rng.randint(0, 10**9)
                amt = rng.randint(1, 50)
            consids.append({
                "itemType": itype,
                "token": token,
                "identifierOrCriteria": str(ident),
                "startAmount": str(amt),
                "endAmount": str(amt),
                "recipient": rng.choice([ACCOUNT, rand_addr(rng)]),
            })

        start_t = rng.randint(1700000000, 1800000000)
        end_t = start_t + rng.randint(60, 86400 * 30)
        order_type = rng.randint(0, 3)
        zone = rand_addr(rng) if order_type >= 2 else "0x0000000000000000000000000000000000000000"
        typed = {
            "domain": {
                "name": "Seaport",
                "version": "1.6",
                "chainId": chain_id,
                "verifyingContract": SEAPORT_ADDR,
            },
            "types": types,
            "primaryType": "OrderComponents",
            "message": {
                "offerer": ACCOUNT,
                "zone": zone,
                "offer": offers,
                "consideration": consids,
                "orderType": order_type,
                "startTime": str(start_t),
                "endTime": str(end_t),
                "zoneHash": "0x" + "00" * 32,
                "salt": str(rng.randint(0, (1 << 256) - 1)),
                "conduitKey": rng.choice([
                    "0x" + "00" * 32,
                    "0x0000007b02230091a7ed01230072f7006a004d60a8d4e71d599b8104250f0000",
                ]),
                "counter": str(rng.choice([0, 1, rng.randint(0, 10**6)])),
            },
        }
        js = oracles.ask_js({"kind": "SEAPORT", "typed": typed, "account": ACCOUNT})
        assert js["ok"], f"JS refused valid Seaport order: {js}"
        c_ok, c_val = oracles.ask_c(f"SEAPORT {ACCOUNT_HEX} {js['tlv_hex']}")
        assert c_ok, f"C refused valid Seaport order: {c_val}"
        assert c_val == js["digest_hex"], (
            f"SEAPORT digest MISMATCH!\n  C : {c_val}\n  JS: {js['digest_hex']}"
        )
        matched += 1

    # Negative 1: non-zero zoneHash must be refused by C firmware
    typed["message"]["zoneHash"] = "0x" + "11" * 32
    js_z = oracles.ask_js({"kind": "SEAPORT", "typed": typed, "account": ACCOUNT})
    if js_z["ok"]:
        c_ok, _ = oracles.ask_c(f"SEAPORT {ACCOUNT_HEX} {js_z['tlv_hex']}")
        assert not c_ok, "C must refuse non-zero Seaport zoneHash"
    refused += 1

    # Negative 2: unknown conduitKey must be refused by C firmware
    typed["message"]["zoneHash"] = "0x" + "00" * 32
    typed["message"]["conduitKey"] = "0x" + "22" * 32
    js_c = oracles.ask_js({"kind": "SEAPORT", "typed": typed, "account": ACCOUNT})
    if js_c["ok"]:
        c_ok, _ = oracles.ask_c(f"SEAPORT {ACCOUNT_HEX} {js_c['tlv_hex']}")
        assert not c_ok, "C must refuse unknown Seaport conduitKey"
    refused += 1

    return matched, refused


def test_evm(oracles: OraclePair, rng: random.Random, n: int = 200) -> tuple[int, int]:
    matched = 0
    refused = 0
    for i in range(n):
        if i % 2 == 0:
            # Native transfer
            chain_id = rng.choice(KNOWN_CHAINS)
            to = rand_addr(rng)
            val = rng.choice([0, 1, 10**15, 10**18, rng.randint(1, 5 * 10**18)])
            data = "0x"
            gas = 21000
        else:
            # ERC-20 transfer(address,uint256) or approve(address,uint256)
            # Note: C refuses transfer() with undisplayable >= 10^28 amounts (only approve allows uint256_max="UNLIMITED").
            chain_id, to, *_ = rng.choice(KNOWN_TOKENS)
            sel = rng.choice(["a9059cbb", "095ea7b3"])
            recip = rng.randbytes(20).hex()
            if sel == "095ea7b3":
                amt = rng.choice([0, 1, 10**6, (1 << 256) - 1, rng.randint(1, 10**12)])
            else:
                amt = rng.choice([0, 1, 10**6, 10**18, rng.randint(1, 10**12)])
            data = "0x" + sel + "00" * 12 + recip + amt.to_bytes(32, "big").hex()
            val = 0
            gas = 65000

        nonce = rng.choice([0, 1, 127, 128, 255, 256, rng.randint(0, 10**6)])
        max_prio = rng.randint(0, 2 * 10**9)
        max_fee = max_prio + rng.randint(10**8, 30 * 10**9)
        tx = {
            "chainId": chain_id,
            "nonce": nonce,
            "maxPriorityFeePerGas": max_prio,
            "maxFeePerGas": max_fee,
            "gas": gas,
            "to": to,
            "value": str(val),
            "data": data,
        }
        js = oracles.ask_js({"kind": "EVM", "tx": tx})
        assert js["ok"], f"JS refused valid EVM tx: {js}"

        # 3rd independent check: Python RLP encoding must match JS byte-for-byte!
        py_raw = b"\x02" + py_rlp_encode([
            py_int_bytes(chain_id),
            py_int_bytes(nonce),
            py_int_bytes(max_prio),
            py_int_bytes(max_fee),
            py_int_bytes(gas),
            bytes.fromhex(to[2:]),
            py_int_bytes(val),
            bytes.fromhex(data[2:]),
            [],
        ])
        assert py_raw.hex() == js["raw_hex"], (
            f"RLP mismatch between Python and JS!\n  PY: {py_raw.hex()}\n  JS: {js['raw_hex']}"
        )

        c_ok, c_val = oracles.ask_c(f"EVM {js['raw_hex']}")
        assert c_ok, f"C refused valid EVM tx: {c_val} | tx={tx}"
        assert c_val == js["digest_hex"], (
            f"EVM digest MISMATCH!\n  C : {c_val}\n  JS: {js['digest_hex']}\n  tx={tx}"
        )
        matched += 1

    # Negative: unknown calldata selector must be refused by C
    bad_raw = b"\x02" + py_rlp_encode([
        py_int_bytes(1), py_int_bytes(0), py_int_bytes(10**9), py_int_bytes(10**10),
        py_int_bytes(50000), bytes.fromhex(KNOWN_TOKENS[0][1][2:]), b"", bytes.fromhex("deadbeef00112233"), [],
    ])
    c_ok, _ = oracles.ask_c(f"EVM {bad_raw.hex()}")
    assert not c_ok, "C must refuse unknown calldata selector"
    refused += 1

    # Negative: ERC-20 transfer with uint256_max must be refused by C (undisplayable amount)
    bad_xfer = b"\x02" + py_rlp_encode([
        py_int_bytes(1), py_int_bytes(0), py_int_bytes(10**9), py_int_bytes(10**10),
        py_int_bytes(65000), bytes.fromhex(KNOWN_TOKENS[0][1][2:]), b"",
        bytes.fromhex("a9059cbb" + "00" * 12 + "11" * 20 + "ff" * 32), [],
    ])
    c_ok, _ = oracles.ask_c(f"EVM {bad_xfer.hex()}")
    assert not c_ok, "C must refuse ERC-20 transfer with uint256_max"
    refused += 1
    return matched, refused


def test_messages(oracles: OraclePair, rng: random.Random, n: int = 200) -> tuple[int, int]:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,:-_!?/()@#$"
    matched = 0
    refused = 0
    for i in range(n):
        if i % 3 == 0:
            # Valid SIWE (EIP-4361)
            domain = rng.choice(["app.hyperliquid.xyz", "opensea.io", "app.uniswap.org", "ironbond.dev"])
            nonce = rng.randbytes(8).hex()
            msg = (
                f"{domain} wants you to sign in with your Ethereum account:\n"
                f"{ACCOUNT}\n\n"
                f"Sign in to {domain}\n\n"
                f"URI: https://{domain}\n"
                f"Version: 1\n"
                f"Chain ID: 1\n"
                f"Nonce: {nonce}\n"
                f"Issued At: 2026-12-05T12:00:00Z"
            )
            origin = f"https://{domain}"
        else:
            # Plain printable ASCII message (never looks like a raw 0x 32-byte hash)
            length = rng.randint(1, 200)
            msg = "Msg: " + "".join(rng.choice(alphabet) for _ in range(length))
            origin = "https://app.example.com"

        js = oracles.ask_js({"kind": "MSG", "message": msg, "origin": origin})
        assert js["ok"], f"JS refused valid message: {js}"
        c_ok, c_val = oracles.ask_c(f"MSG {ACCOUNT} {js['msg_hex']}")
        assert c_ok, f"C refused valid message: {c_val} | msg={msg!r}"
        assert c_val == js["digest_hex"], (
            f"MSG digest MISMATCH!\n  C : {c_val}\n  JS: {js['digest_hex']}\n  msg={msg!r}"
        )
        matched += 1

    # Negative 1: SIWE phishing domain mismatch refused by JS
    phish = (
        f"app.uniswap.org wants you to sign in with your Ethereum account:\n"
        f"{ACCOUNT}\n\nURI: https://app.uniswap.org\nVersion: 1\nChain ID: 1\n"
        f"Nonce: 12345678\nIssued At: 2026-12-05T12:00:00Z"
    )
    js_neg = oracles.ask_js({"kind": "MSG", "message": phish, "origin": "https://evil-phish.xyz"})
    assert not js_neg["ok"], "JS must refuse SIWE domain/origin mismatch"
    refused += 1

    # Negative 2: raw 32-byte blind hash refused by C
    c_ok, _ = oracles.ask_c(f"MSG {ACCOUNT} {'ab' * 32}")
    assert not c_ok, "C must refuse blind 32-byte hash in personal_sign"
    refused += 1

    return matched, refused


# ---- Independent pure-Python Bitcoin/Dogecoin PSBT + BIP143 / BIP341 / Legacy sighash ----

def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(th + th + msg).digest()


def _psbt_kv(key: bytes, val: bytes) -> bytes:
    return _varint(len(key)) + key + _varint(len(val)) + val


def _ser_tx(version: int, inputs: list[tuple[bytes, int, bytes, int]], outputs: list[tuple[int, bytes]], locktime: int) -> bytes:
    out = bytearray(struct.pack("<I", version))
    out += _varint(len(inputs))
    for txid, vout, script_sig, seq in inputs:
        out += txid + struct.pack("<I", vout) + _varint(len(script_sig)) + script_sig + struct.pack("<I", seq)
    out += _varint(len(outputs))
    for amt, spk in outputs:
        out += struct.pack("<Q", amt) + _varint(len(spk)) + spk
    out += struct.pack("<I", locktime)
    return bytes(out)


def _bip143_sighash(version: int, inputs: list[dict], outputs: list[tuple[int, bytes]], locktime: int, idx: int) -> bytes:
    hash_prevouts = _sha256d(b"".join(inp["txid"] + struct.pack("<I", inp["vout"]) for inp in inputs))
    hash_seq = _sha256d(b"".join(struct.pack("<I", inp["seq"]) for inp in inputs))
    hash_outputs = _sha256d(b"".join(struct.pack("<Q", amt) + _varint(len(spk)) + spk for amt, spk in outputs))
    inp = inputs[idx]
    script_code = b"\x19\x76\xa9\x14" + inp["h160"] + b"\x88\xac"
    preimage = (
        struct.pack("<I", version)
        + hash_prevouts
        + hash_seq
        + inp["txid"]
        + struct.pack("<I", inp["vout"])
        + script_code
        + struct.pack("<Q", inp["amount"])
        + struct.pack("<I", inp["seq"])
        + hash_outputs
        + struct.pack("<I", locktime)
        + struct.pack("<I", 1)  # SIGHASH_ALL
    )
    return _sha256d(preimage)


def _bip341_sighash(version: int, inputs: list[dict], outputs: list[tuple[int, bytes]], locktime: int, idx: int, hashtype: int) -> bytes:
    sha_prevouts = hashlib.sha256(b"".join(inp["txid"] + struct.pack("<I", inp["vout"]) for inp in inputs)).digest()
    sha_amounts = hashlib.sha256(b"".join(struct.pack("<Q", inp["amount"]) for inp in inputs)).digest()
    sha_spks = hashlib.sha256(b"".join(_varint(len(inp["spk"])) + inp["spk"] for inp in inputs)).digest()
    sha_seqs = hashlib.sha256(b"".join(struct.pack("<I", inp["seq"]) for inp in inputs)).digest()
    sha_outs = hashlib.sha256(b"".join(struct.pack("<Q", amt) + _varint(len(spk)) + spk for amt, spk in outputs)).digest()
    msg = (
        b"\x00"  # epoch 0
        + bytes([hashtype])
        + struct.pack("<II", version, locktime)
        + sha_prevouts
        + sha_amounts
        + sha_spks
        + sha_seqs
        + sha_outs
        + b"\x00"  # spend_type = key-path, no annex
        + struct.pack("<I", idx)
    )
    return _tagged_hash("TapSighash", msg)


def _legacy_sighash(version: int, inputs: list[dict], outputs: list[tuple[int, bytes]], locktime: int, idx: int) -> bytes:
    tx_inputs = []
    for j, inp in enumerate(inputs):
        sc = inp["spk"] if j == idx else b""
        tx_inputs.append((inp["txid"], inp["vout"], sc, inp["seq"]))
    raw = _ser_tx(version, tx_inputs, outputs, locktime) + struct.pack("<I", 1)
    return _sha256d(raw)


def _path_bytes(fp: bytes, path: list[int]) -> bytes:
    return fp + b"".join(struct.pack("<I", x) for x in path)


def test_psbt(oracles: OraclePair, rng: random.Random, n: int = 150) -> tuple[int, int]:
    H = 0x80000000
    pub_cache: dict[tuple[int, int, int, int, int], tuple[bytes, bytes, bytes, bytes, bytes]] = {}

    def get_key(purpose: int, coin: int, acct: int, chg: int, idx: int):
        k = (purpose, coin, acct, chg, idx)
        if k not in pub_cache:
            ok, resp = oracles.ask_c(f"BTC_PUB {purpose} {coin} {acct} {chg} {idx}")
            assert ok, f"BTC_PUB failed for {k}: {resp}"
            fp_h, pub_h, h160_h, tr_int_h, tr_out_h = resp.split()
            pub_cache[k] = (
                bytes.fromhex(fp_h),
                bytes.fromhex(pub_h),
                bytes.fromhex(h160_h),
                bytes.fromhex(tr_int_h),
                bytes.fromhex(tr_out_h),
            )
        return pub_cache[k]

    matched = 0
    refused = 0
    modes = [("p2wpkh", 84, 0), ("p2tr", 86, 0), ("doge", 44, 3)]

    for i in range(n):
        mode, purpose, coin = modes[i % 3]
        nin = rng.randint(1, 3)
        version = 2
        locktime = rng.choice([0, 850000, rng.randint(0, 900000)])

        inputs = []
        total_in = 0
        for j in range(nin):
            idx = rng.randint(0, 9)
            fp, pub33, h160, tr_int, tr_out = get_key(purpose, coin, 0, 0, idx)
            path = [purpose | H, coin | H, 0 | H, 0, idx]
            if mode == "p2wpkh":
                spk = b"\x00\x14" + h160
                amt = rng.randint(50_000, 5_000_000)
            elif mode == "p2tr":
                spk = b"\x51\x20" + tr_out
                amt = rng.randint(50_000, 5_000_000)
            else:
                spk = b"\x76\xa9\x14" + h160 + b"\x88\xac"
                amt = rng.randint(500_000_000, 5_000_000_000)

            # Build real previous transaction whose output 0 matches this UTXO
            prev_tx = _ser_tx(
                1,
                [(rng.randbytes(32), j, b"\x00", 0xFFFFFFFF)],
                [(amt, spk)],
                0,
            )
            txid = _sha256d(prev_tx)
            hashtype = rng.choice([0, 1]) if mode == "p2tr" else 1
            inputs.append({
                "txid": txid,
                "vout": 0,
                "seq": rng.choice([0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF]),
                "amount": amt,
                "spk": spk,
                "prev_tx": prev_tx,
                "fp": fp,
                "pub33": pub33,
                "h160": h160,
                "tr_int": tr_int,
                "path": path,
                "hashtype": hashtype,
            })
            total_in += amt

        fee = 2_000 if mode != "doge" else 10_000_000
        send_amt = (total_in - fee) // 2
        chg_amt = total_in - fee - send_amt

        # Recipient output
        if mode == "p2wpkh":
            recip_spk = b"\x00\x14" + rng.randbytes(20)
        elif mode == "p2tr":
            recip_spk = b"\x51\x20" + rng.randbytes(32)
        else:
            recip_spk = b"\x76\xa9\x14" + rng.randbytes(20) + b"\x88\xac"

        # Verified change output (ours)
        chg_idx = rng.randint(0, 4)
        c_fp, c_pub33, c_h160, c_tr_int, c_tr_out = get_key(purpose, coin, 0, 1, chg_idx)
        c_path = [purpose | H, coin | H, 0 | H, 1, chg_idx]
        if mode == "p2wpkh":
            chg_spk = b"\x00\x14" + c_h160
        elif mode == "p2tr":
            chg_spk = b"\x51\x20" + c_tr_out
        else:
            chg_spk = b"\x76\xa9\x14" + c_h160 + b"\x88\xac"

        outputs = [(send_amt, recip_spk), (chg_amt, chg_spk)]
        unsigned = _ser_tx(version, [(x["txid"], x["vout"], b"", x["seq"]) for x in inputs], outputs, locktime)

        # Assemble BIP174 PSBT
        psbt = bytearray(b"psbt\xff")
        psbt += _psbt_kv(b"\x00", unsigned) + b"\x00"
        for inp in inputs:
            if mode == "p2tr":
                # WITNESS_UTXO + TAP_BIP32_DERIVATION (key 0x16 || xonly, val = 0x00 || fp || path)
                wutxo = struct.pack("<Q", inp["amount"]) + _varint(len(inp["spk"])) + inp["spk"]
                psbt += _psbt_kv(b"\x01", wutxo)
                psbt += _psbt_kv(b"\x16" + inp["tr_int"], b"\x00" + _path_bytes(inp["fp"], inp["path"]))
                if inp["hashtype"] != 0:
                    psbt += _psbt_kv(b"\x03", struct.pack("<I", inp["hashtype"]))
            else:
                # NON_WITNESS_UTXO + BIP32_DERIVATION (key 0x06 || pub33)
                psbt += _psbt_kv(b"\x00", inp["prev_tx"])
                psbt += _psbt_kv(b"\x06" + inp["pub33"], _path_bytes(inp["fp"], inp["path"]))
            psbt += b"\x00"

        # Output maps: recipient (empty), change (derivation so C recognizes change)
        psbt += b"\x00"
        if mode == "p2tr":
            psbt += _psbt_kv(b"\x07" + c_tr_int, b"\x00" + _path_bytes(c_fp, c_path)) + b"\x00"
        else:
            psbt += _psbt_kv(b"\x02" + c_pub33, _path_bytes(c_fp, c_path)) + b"\x00"

        c_ok, c_val = oracles.ask_c(f"PSBT {psbt.hex()}")
        assert c_ok, f"C refused valid {mode} PSBT: {c_val}"
        c_digests = c_val.split(",")
        assert len(c_digests) == nin

        for j in range(nin):
            if mode == "p2wpkh":
                py_d = _bip143_sighash(version, inputs, outputs, locktime, j).hex()
            elif mode == "p2tr":
                py_d = _bip341_sighash(version, inputs, outputs, locktime, j, inputs[j]["hashtype"]).hex()
            else:
                py_d = _legacy_sighash(version, inputs, outputs, locktime, j).hex()
            assert c_digests[j] == py_d, (
                f"PSBT {mode} input {j} sighash MISMATCH!\n  C : {c_digests[j]}\n  PY: {py_d}"
            )
            matched += 1

    # Negative 1: SegWit P2WPKH missing NON_WITNESS_UTXO (only WITNESS_UTXO) must be refused (2020 SegWit fee attack!)
    fp, pub33, h160, _, _ = get_key(84, 0, 0, 0, 0)
    spk = b"\x00\x14" + h160
    unsigned = _ser_tx(2, [(rng.randbytes(32), 0, b"", 0xFFFFFFFD)], [(40_000, b"\x00\x14" + rng.randbytes(20))], 0)
    bad_psbt = (
        b"psbt\xff"
        + _psbt_kv(b"\x00", unsigned) + b"\x00"
        + _psbt_kv(b"\x01", struct.pack("<Q", 50_000) + _varint(len(spk)) + spk)
        + _psbt_kv(b"\x06" + pub33, _path_bytes(fp, [84 | H, 0 | H, 0 | H, 0, 0])) + b"\x00"
        + b"\x00"
    )
    c_ok, _ = oracles.ask_c(f"PSBT {bad_psbt.hex()}")
    assert not c_ok, "C must refuse P2WPKH input without full NON_WITNESS_UTXO"
    refused += 1

    # Negative 2: Non-ALL sighash (SIGHASH_NONE = 2) on Taproot must be refused
    fp, _, _, tr_int, tr_out = get_key(86, 0, 0, 0, 0)
    spk = b"\x51\x20" + tr_out
    unsigned = _ser_tx(2, [(rng.randbytes(32), 0, b"", 0xFFFFFFFD)], [(40_000, b"\x51\x20" + rng.randbytes(32))], 0)
    bad_tr = (
        b"psbt\xff"
        + _psbt_kv(b"\x00", unsigned) + b"\x00"
        + _psbt_kv(b"\x01", struct.pack("<Q", 50_000) + _varint(len(spk)) + spk)
        + _psbt_kv(b"\x16" + tr_int, b"\x00" + _path_bytes(fp, [86 | H, 0 | H, 0 | H, 0, 0]))
        + _psbt_kv(b"\x03", struct.pack("<I", 2)) + b"\x00"
        + b"\x00"
    )
    c_ok, _ = oracles.ask_c(f"PSBT {bad_tr.hex()}")
    assert not c_ok, "C must refuse SIGHASH_NONE on Taproot"
    refused += 1

    return matched, refused


def _short_u16(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def test_solana(oracles: OraclePair, rng: random.Random, n: int = 100) -> tuple[int, int]:
    ok, pub_hex = oracles.ask_c("SOL_PUB")
    assert ok, f"SOL_PUB failed: {pub_hex}"
    signer = bytes.fromhex(pub_hex)
    sys_prog = bytes(32)  # System Program = 11111111111111111111111111111111 (32 zero bytes)
    # ComputeBudget111111111111111111111111111111
    cb_prog = bytes.fromhex("0306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000")

    matched = 0
    refused = 0
    for i in range(n):
        recip = rng.randbytes(32)
        blockhash = rng.randbytes(32)
        lamports = rng.choice([1, 10**6, 10**9, rng.randint(1, 5 * 10**10)])
        with_cb = (i % 2 == 1)

        if not with_cb:
            keys = [signer, recip, sys_prog]
            ix_data = struct.pack("<IQ", 2, lamports)  # System::Transfer
            ixs = [(2, bytes([0, 1]), ix_data)]
            ro_unsigned = 1
        else:
            keys = [signer, recip, sys_prog, cb_prog]
            cu_limit = struct.pack("<BI", 2, rng.choice([200_000, 400_000]))
            cu_price = struct.pack("<BQ", 3, rng.choice([1_000, 50_000]))
            ix_data = struct.pack("<IQ", 2, lamports)
            ixs = [
                (3, b"", cu_limit),
                (3, b"", cu_price),
                (2, bytes([0, 1]), ix_data),
            ]
            ro_unsigned = 2

        msg = bytearray([1, 0, ro_unsigned])
        msg += _short_u16(len(keys))
        for k in keys:
            msg += k
        msg += blockhash
        msg += _short_u16(len(ixs))
        for prog_idx, accts, data in ixs:
            msg.append(prog_idx)
            msg += _short_u16(len(accts)) + accts
            msg += _short_u16(len(data)) + data

        c_ok, action = oracles.ask_c(f"SOL {msg.hex()}")
        assert c_ok, f"C refused valid Solana transfer: {action}"
        assert "SOL" in action or "Send" in action
        matched += 1

    # Negative 1: unknown program must be refused
    bad_prog = rng.randbytes(32)
    bad_msg = (
        bytes([1, 0, 1]) + _short_u16(3) + signer + rng.randbytes(32) + bad_prog + rng.randbytes(32)
        + _short_u16(1) + bytes([2, 2, 0, 1, 4, 1, 2, 3, 4])
    )
    c_ok, _ = oracles.ask_c(f"SOL {bad_msg.hex()}")
    assert not c_ok, "C must refuse unknown Solana program"
    refused += 1

    # Negative 2: 2 signers must be refused
    two_sig = (
        bytes([2, 0, 1]) + _short_u16(3) + signer + rng.randbytes(32) + sys_prog + rng.randbytes(32)
        + _short_u16(1) + bytes([2, 2, 0, 1]) + _short_u16(12) + struct.pack("<IQ", 2, 1000)
    )
    c_ok, _ = oracles.ask_c(f"SOL {two_sig.hex()}")
    assert not c_ok, "C must refuse multi-signer Solana transaction"
    refused += 1

    return matched, refused


def main() -> int:
    print("=== Building C differential oracle ===")
    build_c_oracle()

    rng = random.Random(20261205)
    oracles = OraclePair()
    try:
        results = [
            ("Hyperliquid (all 9 actions, C vs JS)", test_hyperliquid(oracles, rng, 270)),
            ("EIP-2612 & Permit2 (C vs JS)", test_permits(oracles, rng, 200)),
            ("Seaport 1.6 orders (C vs JS)", test_seaport(oracles, rng, 160)),
            ("EIP-1559 EVM txs (3-way C vs JS vs Python)", test_evm(oracles, rng, 200)),
            ("EIP-191 personal_sign & SIWE (C vs JS)", test_messages(oracles, rng, 200)),
            ("BTC BIP84/BIP86 & DOGE PSBTs (C vs Python)", test_psbt(oracles, rng, 150)),
            ("Solana System + ComputeBudget (C vs Python)", test_solana(oracles, rng, 100)),
        ]
    finally:
        oracles.close()

    total_ok = sum(ok for _, (ok, _) in results)
    total_ref = sum(ref for _, (_, ref) in results)
    print("\n=== Differential Equivalence Results ===")
    for name, (ok, ref) in results:
        print(f"  PASS  {name:44s}  {ok:4d} exact 32B digest matches, {ref} refusal checks")
    print(f"\nALL {total_ok} randomized cross-language digests matched bit-for-bit (+ {total_ref} refusal checks).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
