# ATECC608B Configuration Zone Layout

The ATECC608B Config Zone (128 bytes) and Data Zone locks are **permanent OTP**.
Always write all configurable bytes (`16..83`, `88..127`), read all 128 bytes back,
compare byte-for-byte, and only then issue `Lock(Config)` followed by Data Zone
initialization and `Lock(Data)`.

## Slot Map

| Slot | Role | `SlotConfig` (LE) | `KeyConfig` (LE) | Enforcement |
|---|---|---|---|---|
| 1 | `pair_write` (`atecc_pair`) | `0x80, 0x45` (`0x4580`) | `0x5C, 0x00` (`0x005C`) | `IsSecret=1`, `WriteConfig=4 (Enc)`, `WriteKey=5`, `ReqRandom=1`. Keys encrypted writes to slot 4 (provision & wipe work even when locked out). |
| 2 | `pair_read` (`atc_read_key(pair)`) | `0x80, 0x45` (`0x4580`) | `0xDC, 0x03` (`0x03DC`) | `IsSecret=1`, `WriteConfig=4 (Enc)`, `WriteKey=5`, `ReqRandom=1`, **`ReqAuth=1, AuthKey=3`**. `GenDig(slot 2)` succeeds ONLY after `CheckMac(slot 3)`. |
| 3 | `PIN proof` | `0xA0, 0x45` (`0x45A0`) | `0x5C, 0x00` (`0x005C`) | `IsSecret=1`, **`LimitedUse=1`** (gated by Counter 0 < slot 6), `WriteConfig=4 (Enc)`, `WriteKey=5`, `ReqRandom=1`. |
| 4 | `secret` (32B vault share) | `0xC2, 0x41` (`0x41C2`) | `0x5C, 0x00` (`0x005C`) | `IsSecret=1`, **`EncryptRead=1, ReadKey=2`** (enforces `slot 2 ReqAuth`), `WriteConfig=4 (Enc), WriteKey=1`, `ReqRandom=1`. |
| 5 | `reset_key` (from 24 words) | `0x80, 0x45` (`0x4580`) | `0x5C, 0x00` (`0x005C`) | `IsSecret=1`, `WriteConfig=4 (Enc)`, **`WriteKey=5`** (self-referential: only current holder can rewrite slots 1, 2, 3, 5, 6), `ReqRandom=1`. |
| 6 | `Counter Match` + `max` | `0x00, 0x45` (`0x4500`) | `0x5C, 0x00` (`0x005C`) | `IsSecret=0` (cleartext readable), `WriteConfig=4 (Enc)`, `WriteKey=5`, `ReqRandom=1`. Bytes `0..7`: match limit (multiple of 32, repeated twice); byte `8`: `max_attempts`. |
| 0, 7..15 | Unused | `0x80, 0x80` (`0x8080`) | `0x1C, 0x00` (`0x001C`) | `IsSecret=1`, `WriteConfig=8 (Never)`, `KeyType=7`. |

## Control Bytes

- **Byte 16 (`I2C_Address`):** `0xC0` (7-bit address `0x60 << 1`, factory default).
- **Byte 17 (`Reserved`):** `0x00`.
- **Byte 18 (`CountMatch`):** `0x61` (`CountMatchEnable = 1` in bit 0; `CountMatchKey = 6` in bits 4..7).
- **Byte 19 (`ChipMode`):** `0x00` (standard I2C, 1.3 s watchdog).
- **Bytes 52..67 (`Counter[0]`, `Counter[1]`):** factory `FF FF FF FF 00 00 00 00` (0).
- **Bytes 68..83:** `0x00` × 16.
- **Bytes 88..89 (`SlotLocked`):** `0xFF, 0xFF` (no individual slot locks; slots 1–6 stay protected by `WriteKey`).
- **Bytes 90..91 (`ChipOptions`):** `0x00, 0x00`.
- **Bytes 92..95 (`X509Format`):** `0x00` × 4.

## Why Split `Slot 1` (`WriteKey`) and `Slot 2` (`ReadKey`)?

Putting `ReqAuth = 1, AuthKey = 3` on `Slot 2` (the `ReadKey` of `Slot 4`) rather than on `Slot 4` itself guarantees:
1. Encrypted reads of `Slot 4` require `GenDig(Slot 2)`, which in hardware strictly demands a prior `CheckMac(Slot 3)` (gated by `Counter 0 < Slot 6`).
2. Encrypted writes to `Slot 4` use `GenDig(Slot 1)` (no `ReqAuth`), so `atc_wipe()` and `atc_provision()` always work even after a 10-attempt lockout.
3. Because `Slot 1` and `Slot 2` both have `WriteKey = 5` (`reset_key`), an STM32U585 mass erase / RDP regression never bricks the ATECC608B: the owner's 24 recovery words can re-pair `Slot 1` & `Slot 2` via `atc_repair()`, while an attacker without the words can neither read nor modify them.

## Bring-Up Initialization Order

1. Verify `LockConfig == 0x55` and `LockValue == 0x55` (factory-unlocked).
2. Write Config Zone words `4..20` (bytes `16..83`) and `22..31` (bytes `88..127`), skipping read-only bytes `0..15` and lock bytes `84..87`.
3. Read back all 128 bytes of Config Zone and verify exact match on every writable byte.
4. Send `Lock(Config)` (`op=0x17, p1=0x80` no-CRC or `p1=0x00` with 16-bit Config CRC).
5. Write initial Data Zone slots (cleartext while `LockValue == 0x55`):
   - `Slot 1` = `pair`
   - `Slot 2` = `atc_read_key(pair)`
   - `Slot 3` = 32 zero bytes
   - `Slot 4` = 32 zero bytes
   - `Slot 5` = `atc_bootstrap_key(pair)` (never zeros!)
   - `Slot 6` = `atecc_calc_match(32)` + byte `8` = `10`
6. Advance `Counter 0` from `0` to `22` (leaving `32 - 22 = 10` initial attempts).
7. Send `Lock(Data)` (`op=0x17, p1=0x81`).
8. Verify `LockConfig == 0x00`, `LockValue == 0x00`, real TRNG output (`Random != FFFF0000...`), and full `CheckMac` / `ReqAuth` / `LimitedUse` / `Counter 0` / `Slot 5` self-write / wipe cycle.
