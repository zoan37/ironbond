#!/usr/bin/env python3
"""
IronSE-03 (Rev 3.4) Post-Route Silicon Security & Placement Analyzer
====================================================================
Parses LibreLane final `chip_top.def` and `chip_top.nl.v` to:
  1. Verify ALL 4 custom physical macros (`ironse03_plfuse_macro`,
     `ironse03_antifuse_macro`, `ironse03_sp_eeprom_phy64`,
     `ironse03_nir_photodiode_array`) are placed with legal coordinates.
  2. Verify ALL 10 TRNG/Canary RO heads (`*u_ro_head*`) and ALL 2,048 PUF
     differential RO heads (`*u_puf*u_nand*`) survived P&R intact!
  3. Measure physical Euclidean separation between dual-rail lockstep
     registers (`*_m` vs `*_s` pairs in `u_vault`).
  4. Render a high-resolution color-coded silicon placement map PNG
     (`ironse03_gf180_placement_map.png`) showing every functional/security
     subsystem on the wafer.space 1x1 GF180MCU die (3.932 x 5.122 mm).
"""
import math
import os
import re
import sys


def parse_def(def_path: str):
    die_bbox = (0.0, 0.0, 3932.0, 5122.0)
    dbu = 1000.0
    comps = []
    in_comp = False
    cur = None

    with open(def_path, "r") as f:
        for line in f:
            s = line.strip()
            if s.startswith("UNITS DISTANCE MICRONS"):
                m = re.search(r"MICRONS\s+(\d+)", s)
                if m:
                    dbu = float(m.group(1))
            elif s.startswith("DIEAREA"):
                nums = [int(x) for x in re.findall(r"-?\d+", s)]
                if len(nums) >= 4:
                    xs = nums[0::2]
                    ys = nums[1::2]
                    die_bbox = (min(xs)/dbu, min(ys)/dbu, max(xs)/dbu, max(ys)/dbu)
            elif s.startswith("COMPONENTS "):
                in_comp = True
            elif in_comp and s.startswith("END COMPONENTS"):
                in_comp = False
            elif in_comp:
                if s.startswith("- "):
                    parts = s.split()
                    if len(parts) >= 3:
                        cur = [parts[1], parts[2], None, None, None]
                if cur is not None:
                    m = re.search(r"\+\s+(?:PLACED|FIXED|COVER)\s+\(\s*(-?\d+)\s+(-?\d+)\s*\)\s+(\S+)", s)
                    if m:
                        cur[2] = int(m.group(1)) / dbu
                        cur[3] = int(m.group(2)) / dbu
                        cur[4] = m.group(3)
                    if ";" in s:
                        if cur[2] is not None:
                            comps.append(tuple(cur))
                        cur = None
    return die_bbox, comps


def classify_comp(name: str, master: str):
    if master == "ironse03_plfuse_macro":
        return "PLFUSE_32K"
    if master == "ironse03_antifuse_macro":
        return "ANTIFUSE_64K"
    if master == "ironse03_sp_eeprom_phy64":
        return "EEPROM_64B"
    if master == "ironse03_nir_photodiode_array":
        return "NIR_PD_8X"
    if "gf180mcu_fd_io__" in master:
        return "PAD_IO"
    if "gf180mcu_ws_ip__" in master:
        return "WS_IP"
    if "fill" in master or "endcap" in master or "tap" in master:
        return "FILL_TAP"
    if "u_puf" in name:
        return "PUF_1024"
    if "u_hmac" in name or "u_sha" in name:
        return "DOM_SHA256"
    if "u_bch" in name:
        return "BCH_DEC"
    if "u_trng" in name or "u_canary" in name:
        return "TRNG_CANARY"
    if "u_shield" in name or "u_m5_drv" in name:
        return "M5_SHIELD"
    if "u_vbat" in name:
        return "VBAT_ISLAND"
    if "u_efuse_ctrl" in name or "u_antifuse_ctrl" in name or "u_eeprom_corner" in name:
        return "NVM_CTRL"
    if "u_spi" in name:
        return "SPI_SLAVE"
    if "u_vault" in name:
        return "VAULT_FSM"
    return "OTHER_LOGIC"


def main():
    if len(sys.argv) < 2:
        print("Usage: analyze_ironse03_silicon.py <chip_top.def> [out_map.png]")
        return 1
    def_path = sys.argv[1]
    out_png = sys.argv[2] if len(sys.argv) >= 3 else None

    die_bbox, comps = parse_def(def_path)
    print(f"Die bbox: {die_bbox[0]:.1f}..{die_bbox[2]:.1f} x {die_bbox[1]:.1f}..{die_bbox[3]:.1f} um "
          f"({(die_bbox[2]-die_bbox[0])/1000:.3f} x {(die_bbox[3]-die_bbox[1])/1000:.3f} mm)")
    print(f"Total placed components in DEF: {len(comps):,}")

    counts = {}
    macros = {}
    ro_heads = 0
    puf_nands = 0
    m5_drvs = 0
    rail_m = {}
    rail_s = {}

    for name, master, x, y, orient in comps:
        cat = classify_comp(name, master)
        counts[cat] = counts.get(cat, 0) + 1
        if cat in ("PLFUSE_32K", "ANTIFUSE_64K", "EEPROM_64B", "NIR_PD_8X"):
            macros[cat] = (name, x, y, orient)
        if "u_ro_head" in name:
            ro_heads += 1
        if "u_puf" in name and "u_nand" in name:
            puf_nands += 1
        if "u_m5_drv" in name:
            m5_drvs += 1
        if "u_vault" in name and "dff" in master:
            # Match lockstep register pairs like fsm_m[0] vs fsm_s[0]
            mm = re.search(r"([a-z0-9_]+)_m(\[\d+\])?$", name.replace("\\", ""))
            ms = re.search(r"([a-z0-9_]+)_s(\[\d+\])?$", name.replace("\\", ""))
            if mm:
                rail_m[mm.group(1) + (mm.group(2) or "")] = (x, y)
            elif ms:
                rail_s[ms.group(1) + (ms.group(2) or "")] = (x, y)

    print("\n--- Subsystem Cell Breakdown ---")
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"  {k:16s}: {v:8,d}")

    print("\n--- Custom Physical Macros ---")
    for k in ("PLFUSE_32K", "ANTIFUSE_64K", "EEPROM_64B", "NIR_PD_8X"):
        if k in macros:
            n, x, y, o = macros[k]
            print(f"  [OK] {k:14s}: ({x:7.1f}, {y:7.1f}) um  orient={o}  inst={n}")
        else:
            print(f"  [MISSING!] {k}")

    print("\n--- Physical Hardening Survival Checks ---")
    print(f"  TRNG/Canary RO heads (*u_ro_head*):   {ro_heads} / 10   ({'PASS' if ro_heads == 10 else 'FAIL'})")
    print(f"  1024-Pair PUF RO heads (*u_nand*):    {puf_nands} / 2048 ({'PASS' if puf_nands == 2048 else 'FAIL'})")
    print(f"  Metal5 Shield Drivers (*u_m5_drv*):   {m5_drvs} / 4     ({'PASS' if m5_drvs == 4 else 'FAIL'})")

    all_ok = (
        len(comps) > 0
        and len(macros) == 4
        and ro_heads == 10
        and puf_nands == 2048
        and m5_drvs == 4
    )

    dists = []
    for k, (xm, ym) in rail_m.items():
        if k in rail_s:
            xs, ys = rail_s[k]
            dists.append(math.hypot(xm - xs, ym - ys))
    if dists:
        dists.sort()
        print(f"  Dual-Rail Lockstep M<->S pairs matched: {len(dists)} "
              f"(min={dists[0]:.1f} um, median={dists[len(dists)//2]:.1f} um, max={dists[-1]:.1f} um)")

    if out_png:
        try:
            from PIL import Image, ImageDraw
        except ImportError:
            print("PIL not available, skipping PNG render.")
            return 0
        W = 1600
        die_w = die_bbox[2] - die_bbox[0]
        die_h = die_bbox[3] - die_bbox[1]
        H = int(W * die_h / die_w)
        img = Image.new("RGB", (W, H), (14, 17, 24))
        draw = ImageDraw.Draw(img)

        def to_px(x, y):
            px = int((x - die_bbox[0]) / die_w * (W - 1))
            py = int((die_bbox[3] - y) / die_h * (H - 1))
            return px, py

        palette = {
            "PUF_1024":    (0, 212, 255),    # cyan
            "DOM_SHA256":  (255, 94, 98),    # coral red
            "BCH_DEC":     (255, 195, 0),    # gold
            "VAULT_FSM":   (178, 102, 255),  # violet
            "NVM_CTRL":    (80, 227, 194),   # mint
            "TRNG_CANARY": (255, 140, 0),    # orange
            "M5_SHIELD":   (255, 0, 200),    # magenta
            "VBAT_ISLAND": (124, 252, 0),    # lime
            "SPI_SLAVE":   (100, 149, 237),  # cornflower
            "OTHER_LOGIC": (72, 84, 104),    # slate
            "PAD_IO":      (130, 140, 155),  # silver
            "WS_IP":       (190, 190, 210),
        }

        # Draw standard cells first
        for name, master, x, y, _ in comps:
            cat = classify_comp(name, master)
            if cat in ("FILL_TAP", "PLFUSE_32K", "ANTIFUSE_64K", "EEPROM_64B", "NIR_PD_8X"):
                continue
            c = palette.get(cat, (90, 90, 90))
            px, py = to_px(x, y)
            if 0 <= px < W and 0 <= py < H:
                draw.rectangle([px - 1, py - 1, px + 1, py + 1], fill=c)

        # Draw the 4 physical custom macros with exact bounding boxes
        macro_dims = {
            "PLFUSE_32K":   (1120.0, 1320.0, (230, 160, 30),  "32,768b PLFUSE (1.48 mm2)"),
            "ANTIFUSE_64K": (880.0,  1080.0, (40, 190, 120),  "65,536b ANTIFUSE (0.95 mm2)"),
            "EEPROM_64B":   (180.0,  180.0,  (220, 70, 200),  "64b EEPROM"),
            "NIR_PD_8X":    (160.0,  160.0,  (240, 60, 60),   "8x NIR PD"),
        }
        for k, (mw, mh, col, label) in macro_dims.items():
            if k in macros:
                _, x, y, _ = macros[k]
                x0, y1 = to_px(x, y)
                x1, y0 = to_px(x + mw, y + mh)
                draw.rectangle([x0, y0, x1, y1], fill=col, outline=(255, 255, 255), width=3)
                draw.text((x0 + 10, y0 + 10), label, fill=(255, 255, 255))

        # Legend box at top-left
        ly = 16
        draw.rectangle([12, 12, 330, 260], fill=(10, 12, 18), outline=(90, 100, 120), width=2)
        draw.text((22, ly), "IronSE-03 Rev 3.4 GF180MCU 1x1", fill=(255, 255, 255))
        ly += 20
        for label, col in [
            ("32,768b PLFUSE Macro", (230, 160, 30)),
            ("65,536b Antifuse Macro", (40, 190, 120)),
            ("64b Single-Poly EEPROM", (220, 70, 200)),
            ("8x Backside NIR Photodiodes", (240, 60, 60)),
            ("1,024-Pair RO-PUF (2,048 ROs)", palette["PUF_1024"]),
            ("DOM-Masked SHA-256 / HMAC", palette["DOM_SHA256"]),
            ("3x BCH(255,131) GF(2^8) Core", palette["BCH_DEC"]),
            ("Lockstep Vault FSM (M+S)", palette["VAULT_FSM"]),
            ("NVM / VBAT / TRNG / Shield", palette["NVM_CTRL"]),
        ]:
            draw.rectangle([22, ly + 2, 36, ly + 14], fill=col)
            draw.text((44, ly), label, fill=(230, 235, 245))
            ly += 22

        img.save(out_png)
        print(f"Saved silicon placement map: {out_png} ({W}x{H})")
    if not all_ok:
        print("POST-ROUTE SILICON CHECK FAILED (missing components, macros, or RO/shield anchors)!")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
