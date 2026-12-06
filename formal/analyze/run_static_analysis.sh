#!/usr/bin/env bash
# Ironbond static analysis + ARM Cortex-M33 worst-case stack frame audit.
#
# Runs:
#   1. Clang Static Analyzer (clang --analyze) across all first-party Ironbond
#      C sources (boot/, hw/, lcd/, se/, ui/, wallet/) using exact CMake
#      compile_commands.json include paths and defines. Zero warnings allowed.
#   2. ARM Cortex-M33 -fstack-usage build of firmware/ports/stm32u585, checking
#      that no single function frame exceeds MAX_STACK_FRAME_BYTES (20,480 B)
#      out of ~497 KB free SRAM.
#
# Usage:
#   ./formal/analyze/run_static_analysis.sh          # run both checks
#   ./formal/analyze/run_static_analysis.sh clang    # Clang Static Analyzer only
#   ./formal/analyze/run_static_analysis.sh stack    # ARM stack-usage audit only
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="${1:-all}"
MAX_FRAME="${MAX_STACK_FRAME_BYTES:-20480}"

run_clang_analyzer() {
    echo "=== [1/2] Clang Static Analyzer (first-party firmware C files) ==="
    command -v clang >/dev/null || { echo "clang not found"; exit 1; }

    local build_tests="$ROOT/build/analyze-tests"
    cmake -S "$ROOT/firmware/tests" -B "$build_tests" \
        -DCMAKE_C_COMPILER=clang \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DCMAKE_BUILD_TYPE=Debug >/dev/null

    python3 - "$ROOT" "$build_tests/compile_commands.json" <<'PY'
import concurrent.futures
import json
import os
import shlex
import subprocess
import sys

root = os.path.realpath(sys.argv[1])
cc_path = sys.argv[2]
with open(cc_path) as f:
    entries = json.load(f)

seen = {}
for e in entries:
    src = os.path.realpath(e["file"])
    rel = os.path.relpath(src, root)
    if not rel.startswith("firmware/"):
        continue
    if rel.startswith(("firmware/third_party/", "firmware/tests/", "firmware/fuzz/", "firmware/faultsim/")):
        continue
    if not rel.endswith(".c"):
        continue
    if rel in seen:
        continue
    args = shlex.split(e["command"])
    # Extract only -I, -isystem, -D, -std flags for clang --analyze
    flags = []
    i = 1
    while i < len(args):
        a = args[i]
        if a in ("-I", "-isystem", "-D", "-include") and i + 1 < len(args):
            flags.extend([a, args[i + 1]])
            i += 2
        elif a.startswith(("-I", "-isystem", "-D", "-std=")):
            flags.append(a)
            i += 1
        else:
            i += 1
    seen[rel] = (src, e["directory"], flags)

# Also analyze hw_se.c and tr01_port.c (cross-compiled targets using portable hw/ + se/ headers)
se_extra_flags = []
for rel_candidate in ("firmware/se/se_tropic01.c", "firmware/se/se_optiga.c", "firmware/se/se_atecc.c"):
    if rel_candidate in seen:
        se_extra_flags.extend(seen[rel_candidate][2])
# Deduplicate flags preserving order
dedup = []
i = 0
while i < len(se_extra_flags):
    tok = se_extra_flags[i]
    if tok in ("-I", "-isystem", "-D", "-include") and i + 1 < len(se_extra_flags):
        pair = (tok, se_extra_flags[i + 1])
        if pair not in dedup:
            dedup.append(pair)
        i += 2
    else:
        if tok not in dedup:
            dedup.append(tok)
        i += 1
flat_se_flags = []
for item in dedup:
    if isinstance(item, tuple):
        flat_se_flags.extend(item)
    else:
        flat_se_flags.append(item)

for extra in ("firmware/se/hw_se.c", "firmware/se/tr01_port.c"):
    p = os.path.join(root, extra)
    if os.path.exists(p) and extra not in seen:
        seen[extra] = (p, root, flat_se_flags)

def analyze_one(item):
    rel, (src, cwd, flags) = item
    cmd = [
        "clang", "--analyze",
        "-Xanalyzer", "-analyzer-output=text",
        "-Xanalyzer", "-analyzer-checker=core,security,unix,deadcode",
        "-Xanalyzer", "-analyzer-disable-checker=security.insecureAPI.DeprecatedOrUnsafeBufferHandling",
        "-Wno-unused-parameter",
        *flags,
        src,
        "-o", "/dev/null",
    ]
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return rel, p.returncode, p.stderr.strip()

files = sorted(seen.items())
warnings = 0
errors = 0
with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as ex:
    for rel, rc, err in ex.map(analyze_one, files):
        if rc != 0:
            errors += 1
            print(f"[ERROR] {rel} (rc={rc}):\n{err}\n", flush=True)
        elif "warning:" in err:
            warnings += 1
            print(f"[WARN]  {rel}:\n{err}\n", flush=True)

print(f"Analyzed {len(files)} first-party C files: {warnings} with warnings, {errors} errors.")
if warnings or errors:
    sys.exit(1)
PY
}

run_stack_audit() {
    echo "=== [2/2] ARM Cortex-M33 -fstack-usage Audit (budget <= ${MAX_FRAME} B/frame) ==="
    command -v arm-none-eabi-gcc >/dev/null || { echo "arm-none-eabi-gcc not found"; exit 1; }

    local build_stack="$ROOT/build/u585-stack"
    rm -rf "$build_stack"
    CFLAGS="-fstack-usage" cmake -S "$ROOT/firmware/ports/stm32u585" -B "$build_stack" \
        -DCMAKE_TOOLCHAIN_FILE="$ROOT/firmware/ports/stm32u585/toolchain-arm.cmake" \
        -DIRONBOND_ALLOW_TEST_BOOT_KEYS=ON >/dev/null
    cmake --build "$build_stack" -j"$(nproc)" >/dev/null

    python3 - "$build_stack" "$MAX_FRAME" <<'PY'
import glob
import os
import sys

build_dir = sys.argv[1]
max_frame = int(sys.argv[2])
entries = []
dynamic = []

for su in glob.glob(os.path.join(build_dir, "**", "*.su"), recursive=True):
    with open(su) as f:
        for line in f:
            parts = line.strip().split("\t")
            if len(parts) < 3:
                continue
            loc = parts[0]
            size = int(parts[1])
            kind = parts[2]
            entries.append((size, kind, loc))
            if "dynamic" in kind and "bounded" not in kind:
                # Upstream libtropic's X.509 DER parser is recursive on the
                # chip's own factory certificate (not host-controlled input).
                if "firmware/third_party/libtropic/upstream/src/lt_asn1_der.c" not in loc:
                    dynamic.append((size, kind, loc))

entries.sort(reverse=True)
print(f"Scanned {len(entries)} ARM Cortex-M33 functions across ironbond-u585/app/boot.")
print("Top 12 largest stack frames:")
for size, kind, loc in entries[:12]:
    print(f"  {size:6d} B  [{kind:15s}]  {loc}")

over = [e for e in entries if e[0] > max_frame]
if dynamic:
    print(f"FAIL: {len(dynamic)} unbounded dynamic stack allocations (VLA/alloca):")
    for size, kind, loc in dynamic:
        print(f"  {size:6d} B  [{kind}]  {loc}")
    sys.exit(1)
if over:
    print(f"FAIL: {len(over)} function(s) exceed single-frame budget {max_frame} B:")
    for size, kind, loc in over:
        print(f"  {size:6d} B  [{kind}]  {loc}")
    sys.exit(1)
print(f"PASS: max frame {entries[0][0]} B <= {max_frame} B, 0 unbounded dynamic allocations.")
PY

    echo "=== [3/3] ARM Cortex-M33 ELF hw_zeroize() Survival Audit ==="
    python3 - "$build_stack/ironbond-app.elf" <<'PY'
import re
import subprocess
import sys

elf = sys.argv[1]
dis = subprocess.run(["arm-none-eabi-objdump", "-d", elf], capture_output=True, text=True, check=True).stdout
funcs = {}
cur = None
for line in dis.splitlines():
    m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
    if m:
        cur = m.group(1)
        funcs[cur] = []
    elif cur:
        funcs[cur].append(line)

hz = "\n".join(funcs.get("hw_zeroize", []))
if "memset" not in hz and "strb" not in hz:
    print("FAIL: hw_zeroize lost its memory wipe store under -Os!")
    sys.exit(1)

MUST_WIPE = [
    "wallet_clear", "wallet_derive_eth_key", "wallet_derive_btc_key", "wallet_derive_sol_key",
    "wallet_set_mnemonic", "wallet_set_passphrase", "wallet_set_entropy", "wallet_fingerprint",
    "keystore_unlock", "open_key", "secp_sign_recoverable", "secp_sign_low_r", "secp_ae_sign",
    "secp_taproot_sign", "secp_ctx", "pq_derive_keypair", "pq_mldsa65_sign", "pq_sign",
    "host_clear_ram", "passflow_clear_ram", "policy_clear_ram", "app_clear_ram",
    "hkdf_sha256", "slip10_ed25519_derive", "bip32_derive", "bip32_master", "bip32_child",
    "bip39_to_seed", "xmr_onetime", "xmr_key_image", "xmr_tx_build", "xmr_tx_clear", "xmr_clsag_sign",
    "opt_clear_session_ram", "hw_se_clear_ram", "p256_hash_to_point",
]
failed = []
total_wipes = 0
for fn in MUST_WIPE:
    matches = [k for k in funcs if k == fn or k.startswith(fn + ".")]
    wipes = sum(len(re.findall(r"\bb[l]?(?:\.w)?\s+[0-9a-f]+\s+<(?:hw_zeroize|memzero)", "\n".join(funcs[k]))) for k in matches)
    total_wipes += wipes
    if not matches or wipes == 0:
        failed.append(fn)

# Also confirm -fno-builtin-memset kept the secret_input wipe after pal_crypt_tls_prf_sha256 in OPTIGA PRL!
prl_body = "\n".join(funcs.get("ifx_i2c_prl_event_handler", []))
prf_pos = prl_body.find("<pal_crypt_tls_prf_sha256>")
prl_wipes = len(re.findall(r"\bb[l]?(?:\.w)?\s+[0-9a-f]+\s+<memset", prl_body[prf_pos:])) if prf_pos >= 0 else 0
if prf_pos < 0 or prl_wipes == 0:
    print("FAIL: OPTIGA ifx_i2c_prl_event_handler lost its memset(secret_input, 0, ...) wipe under -Os!")
    sys.exit(1)

if failed:
    print(f"FAIL: {len(failed)} secret-handling function(s) have 0 live wipe calls in ARM ELF: {failed}")
    sys.exit(1)
print(f"PASS: all {len(MUST_WIPE)} secret-handling functions retain live hw_zeroize/memzero calls ({total_wipes} total wipe sites) + OPTIGA PRL memset ({prl_wipes} sites) under ARM -Os.")
PY
}

case "$MODE" in
    all)   run_clang_analyzer; run_stack_audit ;;
    clang) run_clang_analyzer ;;
    stack) run_stack_audit ;;
    *)     echo "Usage: $0 [all|clang|stack]"; exit 2 ;;
esac
