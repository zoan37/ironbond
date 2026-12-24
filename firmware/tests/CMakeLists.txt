# Host tests for the portable code. From the repo root:
#   cmake -S firmware/tests -B build/tests && cmake --build build/tests && ctest --test-dir build/tests
cmake_minimum_required(VERSION 3.22)
project(ironbond-tests C)
set(CMAKE_C_STANDARD 11)
add_compile_options(-Wall -Wextra -Werror -Wno-unused-parameter)
include(../portable.cmake)
find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../..)
set(VECTORS ${CMAKE_CURRENT_BINARY_DIR}/vectors.h)
add_custom_command(
    OUTPUT ${VECTORS}
    COMMAND ${Python3_EXECUTABLE} ${ROOT}/tools/gen_vectors.py ${VECTORS}
    DEPENDS ${ROOT}/tools/gen_vectors.py ${ROOT}/firmware/third_party/python-mnemonic/vectors.json
            ${ROOT}/firmware/third_party/bips/bip-0032.mediawiki)

add_executable(wallet_tests test_wallet.c ${VECTORS})
target_include_directories(wallet_tests PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(wallet_tests wallet hw secp256k1 trezor_crypto)
target_compile_options(wallet_tests PRIVATE -Wundef)

add_executable(proto_tests test_proto.c ${CMAKE_CURRENT_SOURCE_DIR}/../ui/proto.c)
target_include_directories(proto_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../ui/include)
target_compile_options(proto_tests PRIVATE -Wundef)

add_executable(keystore_tests test_keystore.c)
target_link_libraries(keystore_tests wallet hw secp256k1 trezor_crypto)
target_compile_options(keystore_tests PRIVATE -Wundef)

add_executable(pq_tests test_pq.c)
target_link_libraries(pq_tests wallet hw mldsa_native trezor_crypto)
target_compile_options(pq_tests PRIVATE -Wundef)

# A hybrid PQ firmware image signed by tools/sign_firmware.py (test keys), checked by the C verifier.
set(FW_IMG ${CMAKE_CURRENT_BINARY_DIR}/fw_test.img)
set(FW_KEYS_BIN ${CMAKE_CURRENT_BINARY_DIR}/fw_test.keys)
add_custom_command(OUTPUT ${FW_IMG} ${FW_KEYS_BIN}
    COMMAND ${Python3_EXECUTABLE} ${ROOT}/tools/sign_firmware.py test-image ${CMAKE_CURRENT_SOURCE_DIR}/test_boot.c ${FW_IMG} ${FW_KEYS_BIN}
    DEPENDS ${ROOT}/tools/sign_firmware.py ${ROOT}/tools/mldsa65.py test_boot.c)
add_executable(boot_tests test_boot.c ${FW_IMG} ${FW_KEYS_BIN})
target_link_libraries(boot_tests boot secp256k1 mldsa_native trezor_crypto)

# Constant-time test: the wallet, libsecp256k1 and trezor-crypto rebuilt with
# their valgrind hooks on, then run under valgrind (see test_ctime.c).
find_program(VALGRIND valgrind)
if(VALGRIND)
    set(FWD ${CMAKE_CURRENT_SOURCE_DIR}/..)
    file(GLOB CT_WALLET ${FWD}/wallet/*.c)
    set(SECP ${FWD}/third_party/secp256k1/upstream)
    set(TC ${FWD}/third_party/trezor_crypto/upstream)
    set(MLDSA ${FWD}/third_party/mldsa_native)
    file(GLOB CT_TC ${TC}/sha2.c ${TC}/sha3.c ${TC}/ripemd160.c ${TC}/hmac.c ${TC}/pbkdf2.c ${TC}/memzero.c ${TC}/consteq.c
         ${TC}/chacha20poly1305/*.c ${TC}/ed25519-donna/curve25519-donna-32bit.c ${TC}/ed25519-donna/curve25519-donna-helpers.c
         ${TC}/ed25519-donna/curve25519-donna-scalarmult-base.c ${TC}/ed25519-donna/ed25519-donna-32bit-tables.c
         ${TC}/ed25519-donna/ed25519-donna-basepoint-table.c ${TC}/ed25519-donna/ed25519-donna-impl-base.c
         ${TC}/ed25519-donna/modm-donna-32bit.c ${TC}/ed25519-donna/ed25519.c)
    add_executable(ctime_tests test_ctime.c ${CT_WALLET} ${CT_TC} ${SECP}/src/secp256k1.c ${SECP}/src/precomputed_ecmult.c
        ${SECP}/src/precomputed_ecmult_gen.c ${FWD}/third_party/trezor_crypto/fault_halt.c
        ${MLDSA}/upstream/mldsa/mldsa_native.c)
    target_include_directories(ctime_tests PRIVATE ${FWD}/wallet/include ${FWD}/hw/include ${SECP}/include ${TC}
        ${TC}/chacha20poly1305 ${TC}/ed25519-donna ${MLDSA} ${MLDSA}/upstream/mldsa)
    target_compile_definitions(ctime_tests PRIVATE IRONBOND_CTIME_TEST VALGRIND ENABLE_MODULE_RECOVERY=1
        ENABLE_MODULE_EXTRAKEYS=1 ENABLE_MODULE_SCHNORRSIG=1 ECMULT_WINDOW_SIZE=2 random_buffer=ironbond_no_software_rng
        USE_MONERO=1 MLD_CONFIG_FILE="mldsa_ironbond_config.h")
    target_compile_options(ctime_tests PRIVATE -O2 -g -Wno-error -Wno-unused-function -Wno-sign-compare)
    target_link_libraries(ctime_tests hw)
    # Static: valgrind then needs no debug symbols from the system's dynamic loader
    # (Arch ships it stripped, which stops valgrind at startup).
    target_link_options(ctime_tests PRIVATE -static)
endif()

# TROPIC01 driver against Tropic Square's TROPIC01 model (needs ts-tvl's model_server;
# set TVL_VENV to its virtualenv, e.g. -DTVL_VENV=/path/to/tvlenv).
add_executable(tropic01_tests test_tropic01.c)
target_link_libraries(tropic01_tests se_tr01 tropic tropic_tcp tropic)  # port and library need each other
target_compile_options(tropic01_tests PRIVATE -Wno-unused-function)

# OPTIGA Trust M driver: PAL crypto vs references, P-256 RFC 6979/H2C/ECDH, and no-chip behavior.
add_executable(optiga_tests test_optiga.c)
target_include_directories(optiga_tests PRIVATE ../se)
target_link_libraries(optiga_tests se_optiga)

# ATECC608 driver: host arithmetic vs cryptoauthlib vectors, PIN scheme vs a fake chip.
add_executable(atecc_tests test_atecc.c)
target_link_libraries(atecc_tests se_atecc)

# Flash record store (the U585's hw_storage) on simulated flash, with power cuts.
add_executable(flashstore_tests test_flashstore.c)
target_link_libraries(flashstore_tests hw)

# Executable C oracle for Lean 4 <-> real C firmware conformance checking (formal/lean/conformance.py).
add_executable(lean_c_oracle ${ROOT}/formal/lean/c_conformance.c ${ROOT}/firmware/ui/signflow.c)
target_include_directories(lean_c_oracle PRIVATE ${ROOT}/firmware/ui/include ${ROOT}/firmware/boot/include)
target_link_libraries(lean_c_oracle wallet hw)

enable_testing()
add_test(NAME boot COMMAND boot_tests ${ROOT}/firmware/third_party/bips/bip-0340/test-vectors.csv ${FW_IMG} ${FW_KEYS_BIN})
add_test(NAME keystore COMMAND keystore_tests)
add_test(NAME pq COMMAND pq_tests)
add_test(NAME proto COMMAND proto_tests)
add_test(NAME wallet COMMAND wallet_tests)
add_test(NAME optiga COMMAND optiga_tests)
add_test(NAME atecc COMMAND atecc_tests)
add_test(NAME flashstore COMMAND flashstore_tests)
add_test(NAME verify_seed_matches_firmware COMMAND ${Python3_EXECUTABLE} ${ROOT}/tools/verify_seed.py --selftest)
add_test(NAME host_tools COMMAND ${Python3_EXECUTABLE} ${ROOT}/tools/test_host_tools.py)
add_test(NAME lean_conformance COMMAND ${Python3_EXECUTABLE} ${ROOT}/formal/lean/conformance.py
    --c-oracle $<TARGET_FILE:lean_c_oracle>)
set_tests_properties(lean_conformance PROPERTIES SKIP_RETURN_CODE 77)
add_test(NAME vendored_files_unchanged COMMAND ${Python3_EXECUTABLE} ${ROOT}/tools/vendor.py verify)
if(VALGRIND)
    add_test(NAME constant_time COMMAND ${VALGRIND} --error-exitcode=42 --track-origins=yes $<TARGET_FILE:ctime_tests>)
    set_tests_properties(constant_time PROPERTIES SKIP_RETURN_CODE 77)
    # Canary: a deliberate secret-dependent branch must make the test fail.
    add_test(NAME constant_time_canary COMMAND ${CMAKE_COMMAND} -E env CT_CANARY=1
        ${VALGRIND} --error-exitcode=42 $<TARGET_FILE:ctime_tests>)
    set_tests_properties(constant_time_canary PROPERTIES WILL_FAIL TRUE)
endif()
if(TVL_VENV)
    add_test(NAME tropic01_model COMMAND ${Python3_EXECUTABLE} ${ROOT}/tools/run_with_tropic01_model.py ${TVL_VENV}
        $<TARGET_FILE:tropic01_tests>)
endif()
find_program(NODE node)
if(NODE)
  add_test(NAME extension_rpc COMMAND ${NODE} ${ROOT}/extension/test/rpc.test.mjs)
  add_test(NAME extension_antiexfil COMMAND ${NODE} ${ROOT}/extension/test/antiexfil.test.mjs WORKING_DIRECTORY ${ROOT})
  add_test(NAME extension_walletconnect COMMAND ${NODE} ${ROOT}/extension/test/walletconnect.test.mjs)
  add_test(NAME extension_qr COMMAND ${NODE} ${ROOT}/extension/test/qr.test.mjs)
  add_test(NAME extension_monero COMMAND ${NODE} ${ROOT}/extension/test/monero.test.mjs)
endif()
