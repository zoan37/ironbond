# Host tests for the portable code. From the repo root:
#   cmake -S firmware/tests -B build/tests && cmake --build build/tests && ctest --test-dir build/tests
cmake_minimum_required(VERSION 3.22)
project(clearsign-tests C)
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

enable_testing()
add_test(NAME keystore COMMAND keystore_tests)
add_test(NAME proto COMMAND proto_tests)
add_test(NAME wallet COMMAND wallet_tests)
add_test(NAME verify_seed_matches_firmware COMMAND ${Python3_EXECUTABLE} ${ROOT}/tools/verify_seed.py --selftest)
add_test(NAME vendored_files_unchanged COMMAND ${Python3_EXECUTABLE} ${ROOT}/tools/vendor.py verify)
find_program(NODE node)
if(NODE)
  add_test(NAME extension_rpc COMMAND ${NODE} ${ROOT}/extension/test/rpc.test.mjs)
  add_test(NAME extension_antiexfil COMMAND ${NODE} ${ROOT}/extension/test/antiexfil.test.mjs WORKING_DIRECTORY ${ROOT})
endif()
