// Our OPTIGA Trust M library configuration (replaces upstream's
// optiga_lib_config_m_v3.h via OPTIGA_LIB_EXTERNAL). Only what the PIN scheme in
// firmware/se/se_optiga.c needs is compiled in: random numbers, HMAC-verify
// authorization, and the shielded (encrypted) I2C connection. No ECC/RSA, no
// logging.
#pragma once

#define OPTIGA_CRYPT_RANDOM_ENABLED
#define OPTIGA_CRYPT_GENERATE_AUTH_CODE_ENABLED
#define OPTIGA_CRYPT_HMAC_VERIFY_ENABLED
#define OPTIGA_CRYPT_CLEAR_AUTO_STATE_ENABLED
// Upstream only builds the HMAC-verify path when the symmetric/HMAC family is
// enabled together (shared types and command code). We don't call these.
#define OPTIGA_CRYPT_SYM_ENCRYPT_ENABLED
#define OPTIGA_CRYPT_SYM_DECRYPT_ENABLED
#define OPTIGA_CRYPT_HMAC_ENABLED

// Encrypted, authenticated I2C (TLS-PRF + AES-128-CCM, keys from the platform
// binding secret). Every call that matters asks for full protection explicitly.
#define OPTIGA_COMMS_SHIELDED_CONNECTION
#define OPTIGA_COMMS_DEFAULT_PROTECTION_LEVEL OPTIGA_COMMS_NO_PROTECTION
#define OPTIGA_COMMS_DEFAULT_RESET_TYPE (0U)

#define OPTIGA_LIB_DEBUG_NULL_CHECK
#define OPTIGA_CMD_MAX_REGISTRATIONS (0x02)
#define OPTIGA_MAX_COMMS_BUFFER_SIZE (0x615)
#define OPTIGA_PAL_INIT_ENABLED
