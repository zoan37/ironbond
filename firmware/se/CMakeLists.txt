# Secure-element drivers. Each implements its chip's part of the PIN scheme in
# docs/key-storage.md; the keystore still uses the software model (soft_se.c)
# until the real chips are wired.
add_library(se_tr01 STATIC se_tropic01.c)
target_include_directories(se_tr01 PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/../wallet/include)
target_link_libraries(se_tr01 PUBLIC tropic trezor_crypto hw)

add_library(se_optiga STATIC se_optiga.c optiga_pal.c)
target_include_directories(se_optiga PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/../wallet/include)
target_link_libraries(se_optiga PUBLIC optiga trezor_crypto hw)

# ATECC608: our own command layer (atecc.c) + the PIN scheme; no vendor library.
add_library(se_atecc STATIC atecc.c se_atecc.c)
target_include_directories(se_atecc PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/../wallet/include)
target_link_libraries(se_atecc PUBLIC trezor_crypto hw)
target_compile_options(se_atecc PRIVATE -Wall -Wextra -Wundef)
