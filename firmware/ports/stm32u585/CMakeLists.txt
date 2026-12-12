# STM32U585 port (WeAct core board):
#   cmake -S firmware/ports/stm32u585 -B build/u585 -DCMAKE_TOOLCHAIN_FILE=firmware/ports/stm32u585/toolchain-arm.cmake
#   cmake --build build/u585
# Produces:
#   - ironbond-u585.elf / .bin : standalone single-image build at 0x08000000
#   - ironbond-boot.elf / .bin : Hybrid PQ Bootloader (IBFW v2) at 0x08000000 (<= 128 KB, zero heap)
#   - ironbond-app.elf  / .bin : Signed application slot at 0x08024000 (VTOR=0x08024000, preceded by 16 KB IBFW v2 header at 0x08020000)
cmake_minimum_required(VERSION 3.22)
project(ironbond-u585 C ASM)
set(CMAKE_C_STANDARD 11)
add_compile_options(-Wall -Wextra -Werror -Wno-unused-parameter -Os -g)
# Reproducible: no absolute source or build paths in the image or its debug info.
get_filename_component(REPO ${CMAKE_CURRENT_SOURCE_DIR}/../../.. ABSOLUTE)
add_compile_options(-ffile-prefix-map=${REPO}=. -ffile-prefix-map=${CMAKE_BINARY_DIR}=build)
add_compile_definitions(STM32U585xx)

set(TP ${CMAKE_CURRENT_SOURCE_DIR}/../../third_party)
include_directories(${TP}/cmsis_u5/upstream/Include ${TP}/cmsis_core/upstream)
set(IRONBOND_REAL_SE ON)  # the keystore talks to TROPIC01, OPTIGA and ATECC608 (firmware/se/hw_se.c)
include(../../portable.cmake)

set(STM32_COMMON_SRCS
    main.c hw_stm32.c usb_cdc.c syscalls.c
    ${TP}/cmsis_u5/upstream/Source/Templates/system_stm32u5xx.c
    ${TP}/cmsis_u5/upstream/Source/Templates/gcc/startup_stm32u585xx.s)
set_source_files_properties(${TP}/cmsis_u5/upstream/Source/Templates/system_stm32u5xx.c PROPERTIES COMPILE_OPTIONS -Wno-error)

# 1. Standalone single-image firmware at 0x08000000
add_executable(ironbond-u585.elf ${STM32_COMMON_SRCS})
target_link_libraries(ironbond-u585.elf ui lcd wallet hw secp256k1 trezor_crypto)
target_link_options(ironbond-u585.elf PRIVATE -T${CMAKE_CURRENT_SOURCE_DIR}/stm32u585.ld
                    -Wl,-Map=ironbond-u585.map -Wl,--print-memory-usage)
set_target_properties(ironbond-u585.elf PROPERTIES LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/stm32u585.ld)
add_custom_command(TARGET ironbond-u585.elf POST_BUILD
    COMMAND arm-none-eabi-objcopy -O binary ironbond-u585.elf ironbond-u585.bin)

# 2. Hybrid PQ Bootloader keys (shared by ironbond-boot and ironbond-app's A/B updater)
set(IRONBOND_BOOT_KEYS_HEADER "" CACHE FILEPATH "C header defining boot_keys[FW_KEYS] for production signing")
option(IRONBOND_ALLOW_TEST_BOOT_KEYS "Allow public deterministic --test-keys in ironbond-boot (DEV/CI ONLY)" OFF)
# Production builds (explicit IRONBOND_BOOT_KEYS_HEADER) default IRONBOND_REQUIRE_WRP ON!
set(_DEFAULT_REQUIRE_WRP OFF)
if(IRONBOND_BOOT_KEYS_HEADER)
    set(_DEFAULT_REQUIRE_WRP ON)
endif()
option(IRONBOND_REQUIRE_WRP "Require hardware WRP1A (pages 0..14) + SRAM_RST=0 + SRAM2_RST=0 in ironbond-boot (PRODUCTION)" ${_DEFAULT_REQUIRE_WRP})
set(BOOT_KEYS_DIR "${CMAKE_BINARY_DIR}/gen_boot")
set(BOOT_KEYS_DEP "${BOOT_KEYS_DIR}/boot_keys.h")
file(MAKE_DIRECTORY "${BOOT_KEYS_DIR}")
if(IRONBOND_BOOT_KEYS_HEADER)
    if(NOT EXISTS "${IRONBOND_BOOT_KEYS_HEADER}")
        message(FATAL_ERROR "IRONBOND_BOOT_KEYS_HEADER does not exist: ${IRONBOND_BOOT_KEYS_HEADER}")
    endif()
    # Stage the EXACT selected header into a private directory as boot_keys.h so a stale sibling boot_keys.h can NEVER be picked up!
    add_custom_command(OUTPUT "${BOOT_KEYS_DEP}"
        COMMAND ${CMAKE_COMMAND} -E copy "${IRONBOND_BOOT_KEYS_HEADER}" "${BOOT_KEYS_DEP}"
        DEPENDS "${IRONBOND_BOOT_KEYS_HEADER}"
        COMMENT "Staging verified production boot keys header -> gen_boot/boot_keys.h")
elseif(IRONBOND_ALLOW_TEST_BOOT_KEYS)
    message(WARNING "Building ironbond-boot with PUBLIC --test-keys (DEV/CI ONLY, NEVER SHIP!)")
    add_custom_command(OUTPUT "${BOOT_KEYS_DEP}"
        COMMAND python3 "${REPO}/tools/sign_firmware.py" header --test-keys "${BOOT_KEYS_DEP}"
        DEPENDS "${REPO}/tools/sign_firmware.py"
        COMMENT "Generating deterministic dev boot_keys.h (--test-keys)")
else()
    message(FATAL_ERROR
        "Refusing to build ironbond-boot with public --test-keys by default. "
        "Pass -DIRONBOND_BOOT_KEYS_HEADER=/path/to/boot_keys.h for production, "
        "or -DIRONBOND_ALLOW_TEST_BOOT_KEYS=ON for dev/CI builds.")
endif()

# 2a. Signed application slot at 0x08024000 (verified & launched by ironbond-boot; supports A/B USB-C updates)
add_executable(ironbond-app.elf ${STM32_COMMON_SRCS} hw_fwupdate.c "${BOOT_KEYS_DEP}")
target_include_directories(ironbond-app.elf PRIVATE "${BOOT_KEYS_DIR}")
target_compile_definitions(ironbond-app.elf PRIVATE VECT_TAB_OFFSET=0x24000UL)
target_link_libraries(ironbond-app.elf ui lcd wallet boot hw secp256k1 mldsa_native trezor_crypto)
target_link_options(ironbond-app.elf PRIVATE -T${CMAKE_CURRENT_SOURCE_DIR}/stm32u585_app.ld
                    -Wl,-Map=ironbond-app.map -Wl,--print-memory-usage)
set_target_properties(ironbond-app.elf PROPERTIES LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/stm32u585_app.ld)
add_custom_command(TARGET ironbond-app.elf POST_BUILD
    COMMAND arm-none-eabi-objcopy -O binary ironbond-app.elf ironbond-app.bin)

# 3. Hybrid PQ Bootloader (IBFW v2: 2-of-3 BIP340 Schnorr + NIST FIPS 204 ML-DSA-65)

add_executable(ironbond-boot.elf
    boot_main.c syscalls.c "${BOOT_KEYS_DEP}"
    ${TP}/cmsis_u5/upstream/Source/Templates/system_stm32u5xx.c
    ${TP}/cmsis_u5/upstream/Source/Templates/gcc/startup_stm32u585xx.s)
target_include_directories(ironbond-boot.elf PRIVATE "${BOOT_KEYS_DIR}")
if(IRONBOND_REQUIRE_WRP)
    target_compile_definitions(ironbond-boot.elf PRIVATE BOOT_REQUIRE_WRP=1)
endif()
target_link_libraries(ironbond-boot.elf boot secp256k1 mldsa_native trezor_crypto)
target_link_options(ironbond-boot.elf PRIVATE -T${CMAKE_CURRENT_SOURCE_DIR}/stm32u585_boot.ld
                    -Wl,-Map=ironbond-boot.map -Wl,--print-memory-usage)
set_target_properties(ironbond-boot.elf PROPERTIES LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/stm32u585_boot.ld)
add_custom_command(TARGET ironbond-boot.elf POST_BUILD
    COMMAND arm-none-eabi-objcopy -O binary ironbond-boot.elf ironbond-boot.bin)
