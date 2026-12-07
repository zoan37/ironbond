// CBMC formal proof [27/27]: STM32U585 hardware security gates <-> Lean 4.
//
// Directly verifies two real STM32U585 port security boundaries against the
// Lean 4 verified C bridge (`lean_spec_gen.h`):
//   1. `boot_gates.h:boot_wrp_provisioned()` (called by `boot_main.c`):
//      Symbolically proves over all 2^64 (FLASH->WRP1AR, FLASH->OPTR) values that
//      `boot_wrp_provisioned(wrp, optr) == lean_spec_boot_wrp_provisioned(...)`
//      — bootloader pages 0..14 write-protected with UNLOCK=0, and both
//      SRAM_RST=0 and SRAM2_RST=0 (auto-erase on reset).
//   2. `usb_cdc.c:ep1_send_packet()`, `usb_cdc_write_session()`, and
//      `OTG_FS_IRQHandler()` (USBRST):
//      Symbolically proves over all (configured, halted, cur_session, expected_session)
//      that `ep1_send_packet` transmits iff `lean_spec_usb_packet_allowed(...)`,
//      that `usb_cdc_write_session` refuses stale epochs with -1, and that a USB
//      bus reset atomically deconfigures the link and increments `usb_session` so
//      no in-flight signing reply can leak across a USB reconnect/reset.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "boot_gates.h"
#include "lean_spec_gen.h"

// Minimal hw_millis / hw_zeroize stubs for usb_cdc.c
static uint32_t mock_now_ms = 0u;
uint32_t hw_millis(void) { return mock_now_ms; }
void hw_zeroize(void *p, size_t n)
{
    if (n > 0)
        ((volatile uint8_t *)p)[0] = 0;
}

// Include the real STM32U585 USB CDC-ACM driver directly against mock_stm32/stm32u585xx.h.
// Bound hardware-auto-cleared register spin-waits (GRSTCTL.TXFFLSH/RXFFLSH) for SAT tractability.
#define USB_SPIN_LIMIT 2u
#include "../../firmware/ports/stm32u585/usb_cdc.c"

extern uint32_t nondet_uint32_t(void);
extern uint8_t nondet_uint8_t(void);
extern bool nondet_bool(void);

static void prove_boot_wrp_equivalence(void)
{
    uint32_t wrp = nondet_uint32_t();
    uint32_t optr = nondet_uint32_t();

    bool c_ok = boot_wrp_provisioned(wrp, optr);

    bool wrp_unlocked = (wrp & FLASH_WRP1AR_UNLOCK) != 0u;
    uint32_t wrp_start = (wrp & FLASH_WRP1AR_WRP1A_PSTRT_Msk) >> FLASH_WRP1AR_WRP1A_PSTRT_Pos;
    uint32_t wrp_end = (wrp & FLASH_WRP1AR_WRP1A_PEND_Msk) >> FLASH_WRP1AR_WRP1A_PEND_Pos;
    bool sram_rst_high = (optr & FLASH_OPTR_SRAM_RST) != 0u;
    bool sram2_rst_high = (optr & FLASH_OPTR_SRAM2_RST) != 0u;
    bool swap_bank = (optr & FLASH_OPTR_SWAP_BANK) != 0u;

    bool lean_ok =
        lean_spec_boot_wrp_provisioned(wrp_unlocked, wrp_start, wrp_end, sram_rst_high, sram2_rst_high, swap_bank);
    assert(c_ok == lean_ok);

    // Explicit sanity checks on critical fault & bank-swap/rollback-brick conditions
    if (wrp_unlocked || wrp_start != 0u || wrp_end != 14u || sram_rst_high || sram2_rst_high || swap_bank)
        assert(!c_ok);
}

static void prove_usb_session_equivalence(void)
{
    bool configured = nondet_bool();
    uint8_t halted = nondet_uint8_t();
    uint32_t cur_session = nondet_uint32_t();
    uint32_t expected_session = nondet_uint32_t();

    usb_configured = configured;
    ep1_in_halted = halted;
    ep1_in_busy = false;
    usb_session = cur_session;
    // TX FIFO has 64 words free so fifo_write() completes in 1 step when allowed.
    USB_INEP(1)->DTXFSTS = 64u;
    USB_INEP(1)->DIEPCTL = 0u;
    USB_INEP(1)->DIEPTSIZ = 0u;

    uint8_t payload[4] = {0x49u, 0x42u, 0x01u, 0x02u};
    bool ok = ep1_send_packet(payload, sizeof(payload), expected_session);
    bool lean_ok = lean_spec_usb_packet_allowed(configured, halted != 0u, cur_session, expected_session);
    assert(ok == lean_ok);

    // When disallowed, hardware endpoint must NOT have been enabled.
    if (!lean_ok) {
        assert((USB_INEP(1)->DIEPCTL & USB_OTG_DIEPCTL_EPENA) == 0u);
        assert(!ep1_in_busy);
    }

    // Re-check usb_cdc_write_session top-level return contract on identical state.
    ep1_in_busy = false;
    USB_INEP(1)->DIEPCTL = 0u;
    int wr = usb_cdc_write_session(payload, sizeof(payload), expected_session);
    if (!configured || cur_session != expected_session) {
        assert(wr == -1);
        assert((USB_INEP(1)->DIEPCTL & USB_OTG_DIEPCTL_EPENA) == 0u);
    } else if (halted != 0u) {
        assert(wr == 0);
        assert((USB_INEP(1)->DIEPCTL & USB_OTG_DIEPCTL_EPENA) == 0u);
    } else {
        assert(wr == (int)sizeof(payload));
    }
}

static void prove_usb_reset_invalidates_stale_session(void)
{
    uint32_t prev_session = nondet_uint32_t();
    usb_configured = true;
    ep1_in_halted = 0u;
    ep1_in_busy = false;
    usb_session = prev_session;

    // Simulate a USB bus reset IRQ arriving between host request and TX reply.
    USB_OTG_FS->GINTMSK = USB_OTG_GINTMSK_USBRST;
    USB_OTG_FS->GINTSTS = USB_OTG_GINTSTS_USBRST;
    USB_OTG_FS->GRSTCTL = 0u;
    USB_DEV->DCFG = 0u;
    OTG_FS_IRQHandler();

    assert(!usb_configured);
    assert(usb_session == (uint32_t)(prev_session + 1u));

    // Even if host re-enumerates (usb_configured becomes true again), the stale
    // expected_session from before the reset MUST still be refused!
    usb_configured = true;
    USB_INEP(1)->DTXFSTS = 64u;
    USB_INEP(1)->DIEPCTL = 0u;
    uint8_t reply[4] = {0xAAu, 0xBBu, 0xCCu, 0xDDu};
    int wr = usb_cdc_write_session(reply, sizeof(reply), prev_session);
    assert(wr == -1);
    assert((USB_INEP(1)->DIEPCTL & USB_OTG_DIEPCTL_EPENA) == 0u);
}

int main(void)
{
    prove_boot_wrp_equivalence();
    prove_usb_session_equivalence();
    prove_usb_reset_invalidates_stale_session();
    return 0;
}
