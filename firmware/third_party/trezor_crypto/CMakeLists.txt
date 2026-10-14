# Wrapper for the vendored trezor-crypto hash files (upstream/ is untouched).
# Only hashing lives here: no RNG, no curve code. rand.c is deliberately absent.
set(srcs upstream/memzero.c upstream/sha2.c upstream/sha3.c upstream/ripemd160.c upstream/hmac.c
         upstream/pbkdf2.c)
if(ESP_PLATFORM)
    idf_component_register(SRCS ${srcs} INCLUDE_DIRS upstream)
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)
    return()
endif()
add_library(trezor_crypto STATIC ${srcs})
target_include_directories(trezor_crypto PUBLIC upstream)
target_compile_options(trezor_crypto PRIVATE -Wno-error)
