# Wrapper for the vendored libtropic (upstream/ is untouched; see MANIFEST.sha256).
# Crypto: its trezor-crypto backend on our vendored trezor-crypto (+ shim/hasher.h).
# Port: tropic (the library) needs lt_port_*: firmware/se/tr01_port.c on devices,
# tropic_tcp (upstream's POSIX TCP port, for the TROPIC01 model) in tests only.
set(U ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(srcs ${U}/src/libtropic.c ${U}/src/lt_crc16.c ${U}/src/lt_port_wrap.c ${U}/src/lt_l1.c ${U}/src/libtropic_l2.c
         ${U}/src/lt_l2_frame_check.c ${U}/src/lt_l3_process.c ${U}/src/libtropic_l3.c ${U}/src/lt_hkdf.c
         ${U}/src/lt_asn1_der.c ${U}/src/libtropic_default_sh0_keys.c ${U}/src/lt_tr01_attrs.c
         ${U}/src/libtropic_secure_memzero.c
         ${U}/cal/trezor_crypto/lt_trezor_crypto_common.c ${U}/cal/trezor_crypto/lt_trezor_crypto_aesgcm.c
         ${U}/cal/trezor_crypto/lt_trezor_crypto_sha256.c ${U}/cal/trezor_crypto/lt_trezor_crypto_hmac_sha256.c
         ${U}/cal/trezor_crypto/lt_trezor_crypto_x25519.c)
set(pub_defs LT_LOG_ENABLE_DEBUG=0 LT_LOG_ENABLE_INFO=0 LT_LOG_ENABLE_WARN=0 LT_LOG_ENABLE_ERROR=0
             LT_SILICON_REV_ACAB LT_HELPERS LT_CRC_ERR_RETRY_ATTEMPTS=3 LT_L1_READ_MAX_TRIES=50
             LT_L1_READ_RETRY_DELAY_MS=25 LT_L1_SPI_TIMEOUT_MS=70 LT_L1_INT_TIMEOUT_MS=200)
set(shim ${CMAKE_CURRENT_SOURCE_DIR}/../trezor_crypto/shim)
if(ESP_PLATFORM)
    idf_component_register(SRCS ${srcs} INCLUDE_DIRS ${U}/include ${U}/cal/trezor_crypto
                           PRIV_INCLUDE_DIRS ${U}/src ${shim} REQUIRES trezor_crypto)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC ${pub_defs})
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)
    return()
endif()
add_library(tropic STATIC ${srcs})
# Secure zeroing: use explicit_bzero when the C library has it (as upstream detects).
include(CheckSymbolExists)
check_symbol_exists(explicit_bzero "string.h;strings.h" LT_HAVE_EXPLICIT_BZERO)
if(LT_HAVE_EXPLICIT_BZERO)
    target_compile_definitions(tropic PRIVATE LT_HAVE_EXPLICIT_BZERO LT_HAVE_STRINGS_H)
endif()
target_include_directories(tropic PUBLIC ${U}/include ${U}/cal/trezor_crypto ${shim} PRIVATE ${U}/src)
target_compile_definitions(tropic PUBLIC ${pub_defs})
target_compile_options(tropic PRIVATE -Wno-error)
target_link_libraries(tropic PUBLIC trezor_crypto)

if(NOT CMAKE_CROSSCOMPILING)
    add_library(tropic_tcp STATIC ${U}/hal/posix/tcp/libtropic_port_posix_tcp.c)
    target_include_directories(tropic_tcp PUBLIC ${U}/hal/posix/tcp)
    target_link_libraries(tropic_tcp PUBLIC tropic)
    target_compile_options(tropic_tcp PRIVATE -Wno-error)
endif()
