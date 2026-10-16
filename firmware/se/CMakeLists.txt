# Secure-element drivers. Each implements its chip's part of the PIN scheme in
# docs/key-storage.md; the keystore still uses the software model (soft_se.c)
# until the real chips are wired.
add_library(se_tr01 STATIC se_tropic01.c)
target_include_directories(se_tr01 PUBLIC include ${CMAKE_CURRENT_SOURCE_DIR}/../wallet/include)
target_link_libraries(se_tr01 PUBLIC tropic trezor_crypto hw)
