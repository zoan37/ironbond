# Wrapper for the vendored trezor-crypto hash files (upstream/ is untouched).
# Hashes, HMAC/PBKDF2 and ChaCha20-Poly1305: no RNG, no curve code. rand.c is deliberately absent.
set(srcs upstream/memzero.c upstream/sha2.c upstream/sha3.c upstream/ripemd160.c upstream/hmac.c
         upstream/pbkdf2.c upstream/consteq.c
         upstream/chacha20poly1305/chacha20poly1305.c upstream/chacha20poly1305/chacha_merged.c
         upstream/chacha20poly1305/poly1305-donna.c upstream/chacha20poly1305/rfc7539.c
         fault_halt.c)
# fault_halt.c (ours) halts on a detected glitch; trezor-crypto's fault_handler_noop.c is not used.
if(ESP_PLATFORM)
    idf_component_register(SRCS ${srcs} INCLUDE_DIRS upstream upstream/chacha20poly1305)
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)
    return()
endif()
add_library(trezor_crypto STATIC ${srcs})
target_include_directories(trezor_crypto PUBLIC upstream upstream/chacha20poly1305)
target_compile_options(trezor_crypto PRIVATE -Wno-error)
