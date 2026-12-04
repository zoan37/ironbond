/* Ironbond configuration for pq-code-package/mldsa-native (v2.0.0).
 *
 * - ML-DSA-65 (NIST FIPS 204, Category 3 / ~192-bit classical, ~128-bit quantum).
 * - Portable C11 only (CBMC-verified for memory safety and constant-time execution).
 * - MLD_CONFIG_REDUCE_RAM + MLD_CONFIG_SERIAL_FIPS202_ONLY: keeps peak working
 *   stack under ~18 KB on STM32U585 (768 KB SRAM).
 * - MLD_CONFIG_NO_RANDOMIZED_API: zero hidden RNG calls inside the library;
 *   Ironbond supplies hedged randomness from hw_rng_fill() explicitly via the
 *   internal signing API (and deterministic rnd=0 for NIST ACVP vectors).
 * - MLD_CONFIG_CUSTOM_ZEROIZE: delegates directly to Ironbond's hw_zeroize().
 */
#ifndef IRONBOND_MLDSA_CONFIG_H
#define IRONBOND_MLDSA_CONFIG_H

#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX ironbond_mldsa65
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_REDUCE_RAM
#define MLD_CONFIG_SERIAL_FIPS202_ONLY

#if defined(IRONBOND_CTIME_TEST)
#define MLD_CONFIG_CT_TESTING_ENABLED
#endif

#if defined(MLD_BUILD_INTERNAL)

#define MLD_CONFIG_CUSTOM_ZEROIZE
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include "hw/zeroize.h"
static inline void mld_zeroize(void *ptr, size_t len)
{
    hw_zeroize(ptr, len);
}
#endif

#endif /* MLD_BUILD_INTERNAL */

#endif /* IRONBOND_MLDSA_CONFIG_H */
