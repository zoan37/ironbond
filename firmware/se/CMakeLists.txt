# Secure-element drivers. Each implements its chip's part of the PIN scheme in
# docs/key-storage.md. The keystore uses them through se_hw (hw_se.c) on devices
# built with IRONBOND_REAL_SE; everywhere else through the software model (soft_se.c).
add_library(se_store STATIC se_secret_store.c)
target_include_directories(se_store PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/../wallet/include)
target_link_libraries(se_store PUBLIC trezor_crypto hw)
target_compile_options(se_store PRIVATE -Wall -Wextra -Wundef)

add_library(se_tr01 STATIC se_tropic01.c)
target_include_directories(se_tr01 PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/../wallet/include)
target_link_libraries(se_tr01 PUBLIC tropic se_store trezor_crypto hw)

add_library(se_optiga STATIC se_optiga.c optiga_pal.c p256.c)
target_include_directories(se_optiga PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/../wallet/include)
target_link_libraries(se_optiga PUBLIC optiga se_store trezor_crypto hw)

# ATECC608: our own command layer (atecc.c) + the PIN scheme; no vendor library.
add_library(se_atecc STATIC atecc.c se_atecc.c)
target_include_directories(se_atecc PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/../wallet/include)
target_link_libraries(se_atecc PUBLIC se_store trezor_crypto hw)
target_compile_options(se_atecc PRIVATE -Wall -Wextra -Wundef)

# Devices with the chips (IRONBOND_REAL_SE): se.h on the three drivers, and
# libtropic's port on hw/.
if(CMAKE_CROSSCOMPILING)
    add_library(se_hw STATIC hw_se.c)
    target_link_libraries(se_hw PUBLIC se_tr01 se_optiga se_atecc tropic hw)
    add_library(tr01_port STATIC tr01_port.c)
    target_link_libraries(tr01_port PUBLIC tropic hw)
    target_link_libraries(tropic PUBLIC tr01_port)  # the library calls its port: a cycle CMake links twice
    target_compile_options(se_hw PRIVATE -Wall -Wextra)  # not -Wundef: libtropic headers #if on unset options
endif()
