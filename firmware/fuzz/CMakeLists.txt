# libFuzzer targets for everything that parses untrusted input. Needs clang:
#   CC=clang cmake -S firmware/fuzz -B build/fuzz && cmake --build build/fuzz
#   python3 tools/gen_fuzz_corpus.py build/fuzz/corpus
#   build/fuzz/fuzz_host build/fuzz/corpus/host -max_total_time=600
# See firmware/fuzz/README.md.
cmake_minimum_required(VERSION 3.22)
project(clearsign-fuzz C)
set(CMAKE_C_STANDARD 11)
if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "fuzzing needs clang: CC=clang cmake ...")
endif()
set(SAN -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
add_compile_options(${SAN} -fsanitize=fuzzer-no-link -g -O1 -Wall -Wno-unused-parameter)
add_link_options(${SAN})
include(../portable.cmake)

set(FW ${CMAKE_CURRENT_SOURCE_DIR}/..)
add_executable(fuzz_host fuzz_host.c ${FW}/ports/host/sim_hw.c)
target_compile_definitions(fuzz_host PRIVATE SIM_FUZZ)
target_include_directories(fuzz_host PRIVATE ${FW}/ports/host)
target_link_libraries(fuzz_host ui lcd wallet hw)

add_executable(fuzz_frames fuzz_frames.c)
target_link_libraries(fuzz_frames ui)

add_executable(fuzz_evm fuzz_evm.c)
target_link_libraries(fuzz_evm wallet hw secp256k1 trezor_crypto)

foreach(t fuzz_host fuzz_frames fuzz_evm)
    target_link_options(${t} PRIVATE -fsanitize=fuzzer)
endforeach()
