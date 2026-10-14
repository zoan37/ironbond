# Wrapper for the vendored libsecp256k1 (upstream/ is untouched; see MANIFEST.sha256).
set(srcs upstream/src/secp256k1.c upstream/src/precomputed_ecmult.c upstream/src/precomputed_ecmult_gen.c)
# Modules: recovery (ETH signatures), extrakeys + schnorrsig (Taproot).
# Tables: 22 kB for signing (default comb), smallest table for verification.
set(defs ENABLE_MODULE_RECOVERY=1 ENABLE_MODULE_EXTRAKEYS=1 ENABLE_MODULE_SCHNORRSIG=1 ECMULT_WINDOW_SIZE=2)
if(ESP_PLATFORM)
    idf_component_register(SRCS ${srcs} INCLUDE_DIRS upstream/include)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE ${defs})
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error -Wno-unused-function)
    return()
endif()
add_library(secp256k1 STATIC ${srcs})
target_include_directories(secp256k1 PUBLIC upstream/include)
target_compile_definitions(secp256k1 PRIVATE ${defs})
target_compile_options(secp256k1 PRIVATE -Wno-error -Wno-unused-function)
