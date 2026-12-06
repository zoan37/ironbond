#!/usr/bin/env python3
"""Recompute a ironbond seed offline from its two inputs. Standard library only.

During setup you enter at least 99 dice rolls, and the device mixes its
hardware TRNGs into 24 "device words" before hashing both together:

    device  = the 32 bytes behind the device words
    entropy = SHA-256("ironbond/seed-entropy/v2" || device || u32_be(rolls) || dice)
    seed    = BIP39 words of entropy (24 words)

Run this on an offline computer with the device words and your dice rolls. If the
result differs from what the device showed, the device did not mix your dice
into the displayed device words as claimed: don't use that seed.

    verify_seed.py --device-words "word1 ... word24" --dice 3615243...
    verify_seed.py --selftest
"""
import argparse
import getpass
import hashlib
import os
import sys

WORDLIST = os.path.join(os.path.dirname(__file__), "..", "firmware", "third_party", "bips", "bip-0039", "english.txt")
CANONICAL = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
TAG = b"ironbond/seed-entropy/v2"


def wordlist():
    data = open(WORDLIST, "rb").read()
    if hashlib.sha256(data).hexdigest() != CANONICAL:
        sys.exit("english.txt is not the canonical BIP39 wordlist")
    return data.decode().split()


def words_to_entropy(words, wl):
    idx = {w: i for i, w in enumerate(wl)}
    if len(words) != 24 or any(w not in idx for w in words):
        raise ValueError("need 24 valid BIP39 words")
    bits = "".join(format(idx[w], "011b") for w in words)
    ent = int(bits[:256], 2).to_bytes(32, "big")
    if bits[256:] != format(hashlib.sha256(ent).digest()[0], "08b"):
        raise ValueError("checksum mismatch: a word is wrong")
    return ent


def entropy_to_words(ent, wl):
    bits = format(int.from_bytes(ent, "big"), "0256b") + format(hashlib.sha256(ent).digest()[0], "08b")
    return [wl[int(bits[i:i + 11], 2)] for i in range(0, 264, 11)]


def normalize_words(raw):
    return [w.lower() for w in raw.strip().split()]


def normalize_dice(raw):
    # Strip spaces, newlines, tabs, hyphens, and commas people add when grouping rolls.
    return "".join(c for c in raw if c not in " \t\r\n-,")


def final_entropy(device, dice):
    dice = normalize_dice(dice)
    if len(dice) < 99 or any(c not in "123456" for c in dice):
        raise ValueError("dice must be at least 99 rolls of 1-6")
    return hashlib.sha256(TAG + device + len(dice).to_bytes(4, "big") + dice.encode()).digest()


# Known answer shared with firmware/tests/test_wallet.c (test_seedgen).
SELFTEST_DEVICE = hashlib.sha256(b"ironbond selftest device entropy").digest()
SELFTEST_DICE = ("6243156142335165432612534621456315264135462153"
                 "42615436215634125361423561243652145632145632165432516")
SELFTEST_WORDS = ("news better surround attitude excuse weekend chunk negative decrease mercy viable hand trust soda allow brown forum civil leaf horror fiction acoustic require chef")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--device-words")
    ap.add_argument("--dice")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    wl = wordlist()
    if args.selftest:
        dev_words = entropy_to_words(SELFTEST_DEVICE, wl)
        assert words_to_entropy(dev_words, wl) == SELFTEST_DEVICE
        assert words_to_entropy(normalize_words("  " + "  ".join(w.upper() for w in dev_words) + "\n"), wl) == SELFTEST_DEVICE
        spaced_dice = " - ".join(SELFTEST_DICE[i:i + 5] for i in range(0, len(SELFTEST_DICE), 5))
        assert final_entropy(SELFTEST_DEVICE, spaced_dice) == final_entropy(SELFTEST_DEVICE, SELFTEST_DICE)
        got = " ".join(entropy_to_words(final_entropy(SELFTEST_DEVICE, SELFTEST_DICE), wl))
        print("selftest", "ok" if got == SELFTEST_WORDS else "FAILED: " + got)
        return 0 if got == SELFTEST_WORDS else 1
    if not args.device_words and not args.dice:
        print("WARNING: device words + dice rolls together reconstruct your full recovery phrase.", file=sys.stderr)
        print("Run only on an offline machine. Inputs are hidden from screen & shell history.", file=sys.stderr)
        dev_in = getpass.getpass("24 device words (space-separated): ")
        dice_in = getpass.getpass("Dice rolls (99+ digits 1-6): ")
    elif args.device_words and args.dice:
        print("WARNING: passing secrets via CLI arguments exposes them in shell history/ps; prefer interactive mode.",
              file=sys.stderr)
        dev_in, dice_in = args.device_words, args.dice
    else:
        ap.error("provide both --device-words and --dice, or omit both for hidden interactive prompts")
    device = words_to_entropy(normalize_words(dev_in), wl)
    clean_dice = normalize_dice(dice_in)
    seed = entropy_to_words(final_entropy(device, clean_dice), wl)
    print(f"Verified {len(clean_dice)} dice rolls -> 24-word seed:", file=sys.stderr)
    for i in range(0, 24, 6):
        print("  ".join("%2d. %-8s" % (i + j + 1, w) for j, w in enumerate(seed[i:i + 6])))
    print("REMINDER: destroy any paper holding BOTH your dice rolls and device words.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
