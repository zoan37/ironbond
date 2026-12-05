# Hybrid post-quantum firmware image verification (BIP340 Schnorr + NIST FIPS 204 ML-DSA-65).
if(ESP_PLATFORM)
    idf_component_register(SRCS fwimage.c rollback.c INCLUDE_DIRS include REQUIRES secp256k1 trezor_crypto mldsa_native)
    return()
endif()
add_library(boot STATIC fwimage.c rollback.c)
target_include_directories(boot PUBLIC include)
target_link_libraries(boot PUBLIC secp256k1 trezor_crypto mldsa_native)
