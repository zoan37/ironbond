// Our OPTIGA Trust M library configuration (replaces upstream's
// optiga_lib_config_m_v3.h via OPTIGA_LIB_EXTERNAL). Uses only primitives
// present in BOTH OPTIGA Trust M V1 (Adafruit 4351) and V3:
//   - TRNG, NIST P-256 key generation & ECDH (OPRF PIN gate + Luc counter)
//   - Protected Update (COSE_Sign1 ECDSA P-256 for counter refill)
//   - Shielded AES-128-CCM I2C connection
#pragma once

#define OPTIGA_CRYPT_RANDOM_ENABLED
#define OPTIGA_CRYPT_ECC_GENERATE_KEYPAIR_ENABLED
#define OPTIGA_CRYPT_ECDH_ENABLED

// Encrypted, authenticated I2C (TLS-PRF + AES-128-CCM, keys from the platform
// binding secret). Every call that matters asks for full protection explicitly.
// Reset type 1 = IFX_I2C_SOFT_RESET (reg 0x88): VDD/RST GPIOs are not wired, so
// soft reset resyncs the IFX-I2C data-link state on every open_app() and after
// warm MCU resets without power-cycling the OPTIGA.
#define OPTIGA_COMMS_SHIELDED_CONNECTION
#define OPTIGA_COMMS_DEFAULT_PROTECTION_LEVEL OPTIGA_COMMS_NO_PROTECTION
#define OPTIGA_COMMS_DEFAULT_RESET_TYPE (1U)

#define OPTIGA_LIB_DEBUG_NULL_CHECK
#define OPTIGA_CMD_MAX_REGISTRATIONS (0x02)
#define OPTIGA_MAX_COMMS_BUFFER_SIZE (0x615)
#define OPTIGA_PAL_INIT_ENABLED
