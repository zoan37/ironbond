set(srcs base58.c bech32.c bip32.c bip39.c bip39_wordlist.c btc.c eip712.c eip712_generic.c entropy.c eth.c evm.c feeguard.c hkdf.c hyperliquid.c intent.c keystore.c message.c monero_tx.c monero_wallet.c permit.c policy.c pq.c rlp.c seaport.c secp.c slh_dsa.c slip10.c sol.c u256.c wallet.c)
# The secure elements: the real chips (se_hw, firmware/se) on devices that have
# them, else the software model.
if(NOT IRONBOND_REAL_SE)
    list(APPEND srcs soft_se.c)
endif()
if(ESP_PLATFORM)
    idf_component_register(SRCS ${srcs} INCLUDE_DIRS include REQUIRES hw secp256k1 trezor_crypto mldsa_native)
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wundef)
    return()
endif()
add_library(wallet STATIC ${srcs})
target_include_directories(wallet PUBLIC include)
target_link_libraries(wallet PUBLIC hw secp256k1 trezor_crypto mldsa_native)
if(IRONBOND_REAL_SE)
    target_link_libraries(wallet PUBLIC se_hw)
endif()
# -Wundef: an #if on a misspelled or missing macro is an error, not silently 0.
target_compile_options(wallet PRIVATE -Wundef)
