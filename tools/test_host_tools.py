#!/usr/bin/env python3
"""Unit tests for Python host tools (tools/ironbond.py, tools/xmr_tx.py).
Runs with Python stdlib only (extracts pure helpers from xmr_tx.py when PyNaCl isn't installed)."""
import ast
import pathlib
import random
import socket
import struct
import sys
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import ironbond  # noqa: E402


def _load_xmr_pure():
    """Load xmr_tx directly if PyNaCl is available, otherwise load its pure planning/parsing helpers."""
    try:
        import xmr_tx
        return xmr_tx
    except ImportError:
        src = (ROOT / "tools" / "xmr_tx.py").read_text()
        tree = ast.parse(src)
        want = {
            "varint", "_read_varint", "parse_extra_all", "parse_extra", "b58decode_monero", "extra_len",
            "tx_weight", "_quantize_fee", "make_srcs", "plan_transfer",
        }
        body = [
            n for n in tree.body
            if (isinstance(n, ast.FunctionDef) and n.name in want)
            or (isinstance(n, ast.Assign) and any(getattr(t, "id", None) == "B58" for t in n.targets))
        ]
        ns = {"random": random}
        exec(compile(ast.Module(body=body, type_ignores=[]), "tools/xmr_tx.py", "exec"), ns)

        class _Mod:
            pass

        m = _Mod()
        for k, v in ns.items():
            setattr(m, k, v)
        return m


def _b58encode_monero(data: bytes) -> str:
    B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    sizes = {1: 2, 2: 3, 3: 5, 4: 6, 5: 7, 6: 9, 7: 10, 8: 11}
    out = []
    for i in range(0, len(data), 8):
        blk = data[i:i + 8]
        n = int.from_bytes(blk, "big")
        s = []
        while n:
            n, r = divmod(n, 58)
            s.append(B58[r])
        out.append("".join(reversed(s)).rjust(sizes[len(blk)], "1"))
    return "".join(out)


class HostToolsTests(unittest.TestCase):
    def test_parse_tlv_rejects_duplicate_tags(self):
        dup = ironbond.tlv(ironbond.T_STATUS, b"\x01") + ironbond.tlv(ironbond.T_STATUS, b"\x00")
        with self.assertRaises(ValueError):
            ironbond.parse_tlv(dup)

    def test_device_request_enforces_timeout(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        accepted = []

        def accept_one():
            conn, _ = srv.accept()
            accepted.append(conn)

        t = threading.Thread(target=accept_one, daemon=True)
        t.start()
        dev = ironbond.Device(f"tcp:127.0.0.1:{port}", connect_timeout=2)
        t.join(timeout=2)
        t0 = time.monotonic()
        with self.assertRaises(TimeoutError):
            dev.request(ironbond.MSG_INFO, timeout=0.05)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5)
        dev.sock.close()
        for c in accepted:
            c.close()
        srv.close()

    def test_xmr_parse_extra_varint_nonce_and_padding(self):
        xt = _load_xmr_pure()
        tx_pub = bytes([0xAA] * 32)
        add1 = bytes([0xBB] * 32)
        add2 = bytes([0xCC] * 32)
        # 128-byte extra nonce (2-byte varint 0x80 0x01) + padding + tx pubkey + 2 additional pubkeys
        extra = (
            b"\x02" + xt.varint(128) + b"\x55" * 128
            + b"\x00\x00"
            + b"\x01" + tx_pub
            + b"\x04" + xt.varint(2) + add1 + add2
        )
        main, adds = xt.parse_extra(extra)
        self.assertEqual(main, tx_pub)
        self.assertEqual(adds, [add1, add2])
        # Merge-mining (0x03), minergate (0xde), and multiple 0x01 pubkeys must all parse cleanly
        tx_pub2 = bytes([0xDD] * 32)
        extra2 = (
            b"\x03" + xt.varint(33) + b"\x01" + b"\x22" * 32
            + b"\xde" + xt.varint(4) + b"abcd"
            + b"\x01" + tx_pub
            + b"\x01" + tx_pub2
        )
        mains2, _ = xt.parse_extra_all(extra2)
        self.assertEqual(mains2, [tx_pub, tx_pub2])

    def test_xmr_plan_transfer_no_repeat_ring_queries_and_no_frozen(self):
        xt = _load_xmr_pure()
        queried = []

        def fake_ring_for(daemon, gid):
            queried.append(gid)
            idx = list(range(gid, gid + 16))
            P = [bytes([gid & 0xFF]) * 32] + [b"\x01" * 32] * 15
            C = [b"\x02" * 32] * 16
            return idx, P, C

        g = xt.make_srcs.__globals__
        orig = g.get("ring_for")
        g["ring_for"] = fake_ring_for
        try:
            class FakeDaemon:
                def rpc(self, method, params=None):
                    assert method == "get_fee_estimate"
                    return {"fee": 20000, "quantization_mask": 10000}

            sub_addr = _b58encode_monero(bytes([42]) + bytes([7] * 32) + bytes([8] * 32) + b"\x00\x00\x00\x00")
            avail = [
                # Frozen huge output MUST be ignored!
                {"global": 99, "amount": 50_000_000_000_000, "P": bytes([99]) * 32, "spent": False,
                 "unlocked": True, "frozen": True, "key_image": bytes([99]) * 32},
                {"global": 10, "amount": 400_000_000_000, "P": bytes([10]) * 32, "spent": False,
                 "unlocked": True, "frozen": False, "key_image": bytes([10]) * 32},
                {"global": 20, "amount": 400_000_000_000, "P": bytes([20]) * 32, "spent": False,
                 "unlocked": True, "frozen": False, "key_image": bytes([20]) * 32},
                {"global": 30, "amount": 400_000_000_000, "P": bytes([30]) * 32, "spent": False,
                 "unlocked": True, "frozen": False, "key_image": bytes([30]) * 32},
            ]
            # Pay the SAME subaddress twice -> deduplicated (n_sub=1, n_std=0 => n_add=0), needs 3 inputs
            srcs, dests, fee = xt.plan_transfer(FakeDaemon(), avail, [(sub_addr, 500_000_000_000), (sub_addr, 500_000_000_000)])
            self.assertEqual(len(srcs), 3)
            self.assertNotIn(99, [s["global"] for s in srcs], "frozen output must never be selected")
            # CRITICAL PRIVACY INVARIANT: every selected input queried AT MOST ONCE!
            self.assertEqual(len(queried), len(set(queried)), f"repeated ring_for queries: {queried}")
            self.assertEqual(sorted(queried), [10, 20, 30])
            # Quantization mask applied
            self.assertEqual(fee % 10000, 0)
            # Duplicate subaddress destination does NOT inflate extra_len with additional tx pubkeys
            expected_w = xt.tx_weight([s["ring_idx"] for s in srcs], 3, xt.extra_len(3, 0, False), fee)
            self.assertEqual(fee, xt._quantize_fee(expected_w * 20000, 10000))
        finally:
            if orig is not None:
                g["ring_for"] = orig
            else:
                g.pop("ring_for", None)


if __name__ == "__main__":
    unittest.main()
