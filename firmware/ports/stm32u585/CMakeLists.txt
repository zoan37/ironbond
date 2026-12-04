# STM32U585 port (WeAct core board). Builds clean; untested on hardware until the boards arrive:
#   cmake -S firmware/ports/stm32u585 -B build/u585 -DCMAKE_TOOLCHAIN_FILE=firmware/ports/stm32u585/toolchain-arm.cmake
#   cmake --build build/u585          -> ironbond-u585.elf / .bin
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

add_executable(ironbond-u585.elf
    main.c hw_stm32.c usb_cdc.c syscalls.c
    ${TP}/cmsis_u5/upstream/Source/Templates/system_stm32u5xx.c
    ${TP}/cmsis_u5/upstream/Source/Templates/gcc/startup_stm32u585xx.s)
target_link_libraries(ironbond-u585.elf ui lcd wallet hw secp256k1 trezor_crypto)
target_link_options(ironbond-u585.elf PRIVATE -T${CMAKE_CURRENT_SOURCE_DIR}/stm32u585.ld
                    -Wl,-Map=ironbond-u585.map -Wl,--print-memory-usage)
set_target_properties(ironbond-u585.elf PROPERTIES LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/stm32u585.ld)
set_source_files_properties(${TP}/cmsis_u5/upstream/Source/Templates/system_stm32u5xx.c PROPERTIES COMPILE_OPTIONS -Wno-error)
add_custom_command(TARGET ironbond-u585.elf POST_BUILD
    COMMAND arm-none-eabi-objcopy -O binary ironbond-u585.elf ironbond-u585.bin)
