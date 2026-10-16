# Wrapper for the vendored trezor-crypto files (upstream/ is untouched).
# Hashes, HMAC/PBKDF2, ChaCha20-Poly1305, Ed25519 (Solana, Monero) and AES-GCM
# (libtropic's encrypted session with the TROPIC01). monero/ is
# vendored for the signing stage but not compiled yet (it needs trezor's hasher.c).
# rand.c is deliberately absent. Ed25519's only RNG use is CoSi nonces, which we
# never call: random_buffer is renamed at compile time to clearsign_no_software_rng
# (fault_halt.c), which halts. So no software RNG exists in the build at all.
set(ed upstream/ed25519-donna)
set(srcs upstream/memzero.c upstream/sha2.c upstream/sha3.c upstream/ripemd160.c upstream/hmac.c
         upstream/pbkdf2.c upstream/consteq.c
         upstream/chacha20poly1305/chacha20poly1305.c upstream/chacha20poly1305/chacha_merged.c
         upstream/chacha20poly1305/poly1305-donna.c upstream/chacha20poly1305/rfc7539.c
         ${ed}/curve25519-donna-32bit.c ${ed}/curve25519-donna-helpers.c ${ed}/curve25519-donna-scalarmult-base.c
         ${ed}/ed25519-donna-32bit-tables.c ${ed}/ed25519-donna-basepoint-table.c ${ed}/ed25519-donna-impl-base.c
         ${ed}/modm-donna-32bit.c ${ed}/ed25519.c
         upstream/aes/aescrypt.c upstream/aes/aeskey.c upstream/aes/aestab.c upstream/aes/aes_modes.c
         upstream/aes/aesgcm.c upstream/aes/aesccm.c upstream/aes/gf128mul.c
         fault_halt.c)
set(defs random_buffer=clearsign_no_software_rng)
set(pub_defs AES_128 AES_192 AES_VAR  # as trezor-crypto's own Makefile
    USE_MONERO=1)  # only adds ge25519_double_scalarmult_vartime2 (Monero key-image proofs)
# fault_halt.c (ours) halts on a detected glitch; trezor-crypto's fault_handler_noop.c is not used.
if(ESP_PLATFORM)
    idf_component_register(SRCS ${srcs} INCLUDE_DIRS upstream upstream/chacha20poly1305 ${ed})
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE ${defs} PUBLIC ${pub_defs})
    return()
endif()
add_library(trezor_crypto STATIC ${srcs})
target_include_directories(trezor_crypto PUBLIC upstream upstream/chacha20poly1305 ${ed})
target_compile_options(trezor_crypto PRIVATE -Wno-error)
target_compile_definitions(trezor_crypto PRIVATE ${defs} PUBLIC ${pub_defs})
