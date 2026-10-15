# Fuzzing

libFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer on everything that
parses untrusted input. Needs clang.

| Target | What it feeds | Checks |
|---|---|---|
| `fuzz_host` | the whole device: framed requests (any type, any TLVs) and button presses, through the real receive path, decoders, policy, review screens, signing and anti-exfil | no crash or UB; **never more signatures than approve presses**; every frame the device sends is well-formed |
| `fuzz_frames` | raw bytes into the frame reader (noise, bad CRCs, oversized lengths) | no crash; TLVs stay inside the payload; received frames re-encode identically |
| `fuzz_evm` | raw bytes into the EIP-1559 decoder and intent builder | no crash; refusals always say why; unknown chains, deployments and access lists never accepted |

```sh
CC=clang cmake -S firmware/fuzz -B build/fuzz && cmake --build build/fuzz
python3 tools/gen_fuzz_corpus.py build/fuzz/seeds           # valid requests from the signing vectors
build/fuzz/fuzz_host build/fuzz/corpus-host build/fuzz/seeds/host -max_len=2048 -max_total_time=3600
build/fuzz/fuzz_frames build/fuzz/corpus-frames build/fuzz/seeds/frames -max_total_time=600
build/fuzz/fuzz_evm build/fuzz/corpus-evm build/fuzz/seeds/evm -max_total_time=600
FUZZ_VERBOSE=1 build/fuzz/fuzz_host crash-<hash>             # replay one input: what the device said
```

`fuzz_host` is slow (tens of inputs per second, since every input boots the whole
device) and is meant for long runs on a spare machine, e.g. with `-fork=6`.
