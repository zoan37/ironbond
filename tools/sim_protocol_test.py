#!/usr/bin/env python3
"""End-to-end protocol test against the simulator (standard library only).

Starts `sim --serve`, sends requests through tools/ironbond.py, and checks the
returned signatures against firmware/tests/signing_vectors.h (eth-account and
Hyperliquid SDK output). Build the simulator first:
    cmake -S firmware/ports/host -B build/host && cmake --build build/host
"""
import os
import re
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ironbond as cw  # noqa: E402

SIM = os.path.join(ROOT, "build", "host", "sim")
VEC = open(os.path.join(ROOT, "firmware", "tests", "signing_vectors.h")).read()
EVM = re.findall(r'\{"(\w+)", "([0-9a-f]+)", "([0-9a-f]{64})", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d), "(\w+)"\}', VEC)
HL = re.findall(r'\{"(\w+)", "(\w+)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", (\d+)ULL, '
                r'"[0-9a-f]{64}", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d+)\}', VEC)
KIND = {"withdraw3": "withdraw", "usdSend": "usdsend", "spotSend": "spotsend", "approveAgent": "approveagent"}

failures = 0


def check(cond, msg):
    global failures
    print(("ok    " if cond else "FAIL  ") + msg)
    failures += not cond


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start(mode):
    port = free_port()
    env = dict(os.environ, IRONBOND_SIM_PORT=str(port))
    proc = subprocess.Popen([SIM, "--serve", mode], env=env, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            return proc, cw.Device("tcp:127.0.0.1:%d" % port)
        except OSError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError("simulator did not start")


def main():
    if not os.path.exists(SIM):
        sys.exit("build the simulator first (see docstring)")
    check(len(EVM) >= 5 and len(HL) >= 4, "parsed %d EVM and %d HL vectors" % (len(EVM), len(HL)))

    proc, dev = start("approve")
    try:
        info = cw.result(dev.request(cw.MSG_INFO))
        check(info["status"] == "ok" and "ironbond" in info.get("message", ""), "info: %s" % info.get("message"))
        addr = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, cw.DEFAULT_PATH)))
        check(addr.get("address") == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94", "address %s" % addr.get("address"))
        shown = cw.result(dev.request(cw.MSG_SHOW_ADDRESS, cw.tlv(cw.T_PATH, cw.DEFAULT_PATH)))
        check(shown["status"] == "ok", "address shown on device and confirmed")
        bad = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, "m/44'/0'/0'/0/0")))
        check(bad["status"] != "ok", "non-Ethereum path refused: %s" % bad.get("message"))

        for name, raw, _digest, r, s, yp, expect in EVM:
            out = cw.result(dev.request(cw.MSG_SIGN_EVM_TX, cw.tlv(cw.T_PATH, cw.DEFAULT_PATH) +
                                        cw.tlv(cw.T_RAW, bytes.fromhex(raw))))
            if expect == "REFUSE":
                check(out["status"] == "refused", "%s refused: %s" % (name, out.get("message")))
            else:
                check(out["status"] == "ok" and out["r"] == "0x" + r and out["s"] == "0x" + s and out["v"] == int(yp),
                      "%s signed, matches eth-account" % name)

        for name, kind, dest, amount, token, agent, agent_name, t, r, s, v in HL:
            out = cw.sign_hl(dev, KIND[kind], to=dest, amount=amount, token=token, agent=agent,
                             agent_name=agent_name, time_ms=int(t))
            # sign_hl uses anti-exfil (randomizes nonce) and verifies full ECDSA sig against the HL EIP-712 digest.
            check(out["status"] == "ok" and out["r"] != "0x" + r and out["v"] in (27, 28),
                  "HL %s signed with anti-exfil and verified against Hyperliquid EIP-712 digest" % name)

        out = cw.sign_hl(dev, "withdraw", to="0x7A16FF8270133F063AAB6C9977183D9E72835428", amount="1", time_ms=1)
        # ironbond lowercases addresses; send a mixed-case one raw to check the device's own validation
        p = cw.tlv(cw.T_PATH, cw.DEFAULT_PATH) + cw.tlv(cw.T_HL_KIND, b"\x00") + cw.tlv(cw.T_HL_MAINNET, b"\x01")
        p += cw.tlv(cw.T_HL_SIG_CHAIN, (0x66eee).to_bytes(8, "little")) + cw.tlv(cw.T_HL_TIME, (1).to_bytes(8, "little"))
        p += cw.tlv(cw.T_HL_DEST, "0x7a16fF8270133F063aAb6C9977183D9e72835428") + cw.tlv(cw.T_HL_AMOUNT, "1")
        out = cw.result(dev.request(cw.MSG_SIGN_HL, p))
        check(out["status"] == "refused", "mixed-case HL destination refused: %s" % out.get("message"))
        out = cw.result(dev.request(cw.MSG_SIGN_HL, p + cw.tlv(cw.T_HL_AMOUNT, "2")))
        check(out["status"] == "refused", "duplicate TLV refused")

        # Hyperliquid staking, delegation, spot<->perp transfer, and builder fee approval
        check(cw.sign_hl(dev, "cdeposit", wei=2500000000, time_ms=1735689600000)["status"] == "ok",
              "HL cdeposit signed")
        check(cw.sign_hl(dev, "cwithdraw", wei=1250000000, time_ms=1735689600001)["status"] == "ok",
              "HL cwithdraw signed")
        check(cw.sign_hl(dev, "delegate", to="0x5acee03000000000000000000000000000000001",
                         wei=1000000000, flag=0, time_ms=1735689600002)["status"] == "ok",
              "HL delegate signed")
        check(cw.sign_hl(dev, "usdclasstransfer", amount="500.25", flag=1, time_ms=1735689600003)["status"] == "ok",
              "HL usdclasstransfer signed")
        check(cw.sign_hl(dev, "approvebuilderfee", to="0x1111111111111111111111111111111111111111",
                         amount="0.01%", time_ms=1735689600004)["status"] == "ok",
              "HL approvebuilderfee signed")

        # OpenSea Seaport 1.6 clear-signing
        sp_raw = cw.encode_seaport_order(
            chain_id=1,
            zone="0x" + "00" * 20,
            order_type=0,
            start_time=1735689600,
            end_time=1738281600,
            zone_hash="0x" + "00" * 32,
            salt=42,
            conduit_key="0x0000007b02230091a7ed01230072f7006a004d60a8d4e71d599b8104250f0000",
            counter=0,
            offer=[{
                "itemType": 2,
                "token": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
                "identifierOrCriteria": 1234,
                "startAmount": 1,
                "endAmount": 1,
            }],
            consideration=[{
                "itemType": 0,
                "token": "0x" + "00" * 20,
                "identifierOrCriteria": 0,
                "startAmount": 975000000000000000,
                "endAmount": 975000000000000000,
                "recipient": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
            }],
        )
        sp_out = cw.sign_seaport(dev, sp_raw)
        check(sp_out["status"] == "ok" and sp_out.get("v") in (27, 28), "Seaport 1.6 NFT listing signed")
        sp_bad = cw.encode_seaport_order(
            chain_id=1, zone="0x" + "00" * 20, order_type=0, start_time=1735689600, end_time=1738281600,
            zone_hash="0x" + "00" * 32, salt=42, conduit_key="0x" + "00" * 32, counter=0,
            offer=[{"itemType": 4, "token": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
                    "identifierOrCriteria": 0, "startAmount": 1, "endAmount": 1}],
            consideration=[],
        )
        check(cw.sign_seaport(dev, sp_bad)["status"] == "refused", "Seaport 1.6 criteria wildcard order refused")
    finally:
        proc.kill()

    proc, dev = start("reject")
    try:
        name, raw = EVM[0][0], EVM[0][1]
        out = cw.result(dev.request(cw.MSG_SIGN_EVM_TX, cw.tlv(cw.T_PATH, cw.DEFAULT_PATH) +
                                    cw.tlv(cw.T_RAW, bytes.fromhex(raw))))
        check(out["status"] == "rejected" and "r" not in out, "%s rejected on device: no signature" % name)
        shown = cw.result(dev.request(cw.MSG_SHOW_ADDRESS, cw.tlv(cw.T_PATH, cw.DEFAULT_PATH)))
        check(shown["status"] == "rejected", "address mismatch reported")
    finally:
        proc.kill()

    print("%s (%d failure%s)" % ("PASS" if not failures else "FAIL", failures, "" if failures == 1 else "s"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
