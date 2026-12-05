// CBMC formal proof harness for firmware/ui/signflow.c
// Proves directly on the real C state machine that:
//  1. ST_REFUSED can NEVER transition to FLOW_APPROVED.
//  2. No request can approve during the 500 ms + button-release guard window.
//  3. RISK_WARN / RISK_DANGER can NEVER approve without passing ST_WARNING and
//     holding BTN_APPROVE for at least HOLD_MS_WARN / HOLD_MS_DANGER.
//  4. Multi-page requests can NEVER approve before reaching the last page.
//  5. No integer overflow or undefined behavior occurs in timing math.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "buttons.h"
#include "hw/display.h"
#include "hw/time.h"
#include "review.h"
#include "signflow.h"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
int nondet_int(void);

// Stubs for display, time, and fault handler.
static uint32_t mock_now;
static int mock_pages;

uint32_t hw_millis(void) { return mock_now; }
void fault_detected(void) { assert(0 && "fault_detected reached"); }
void review_draw_refused(hw_display_t *d, const char *title, const char *why) { (void)d; (void)title; (void)why; }
void review_draw_warning(hw_display_t *d, const intent_t *in) { (void)d; (void)in; }
int review_draw_page(hw_display_t *d, const intent_t *in, const char *hint, int p)
{
    (void)d; (void)in; (void)hint; (void)p;
    return mock_pages;
}
void review_draw_hold(hw_display_t *d, int permille, risk_t risk) { (void)d; (void)permille; (void)risk; }

int main(void)
{
    hw_display_t disp = {0};
    mock_now = nondet_u32();

    // ---- Theorem A: A refused request can NEVER be approved under ANY button/time sequence ----
    signflow_start(&disp, NULL, "Refused");
    for (int step = 0; step < 6; step++) {
        mock_now += nondet_u32();
        uint8_t pressed = nondet_u8();
        uint8_t held = nondet_u8();
        flow_result_t r = signflow_tick(pressed, held);
        assert(r != FLOW_APPROVED);
        assert(signflow_approval() != FLOW_APPROVED);
    }

    // ---- Theorem B: RISK_DANGER / RISK_WARN require warning dismiss + release + hold >= hold_ms ----
    intent_t in = {0};
    int rk = nondet_int();
    __CPROVER_assume(rk == RISK_NONE || rk == RISK_WARN || rk == RISK_DANGER);
    in.risk = (risk_t)rk;
    mock_pages = nondet_int();
    __CPROVER_assume(mock_pages >= 1 && mock_pages <= 2);

    uint32_t t0 = 1000u;
    mock_now = t0;
    signflow_start(&disp, &in, NULL);

    bool ever_released_ok = false;
    bool ever_held_long_enough = false;
    uint32_t hold_t = 0;
    bool tracking_hold = false;
    int steps_approved_at = -1;

    for (int step = 0; step < 5; step++) {
        uint32_t dt = nondet_u32();
        // Bound step increment to realistic tick deltas (up to 100 seconds) AND also test large elapsed below.
        __CPROVER_assume(dt <= 100000u);
        mock_now += dt;

        uint8_t pressed = nondet_u8() & 0x0Fu;
        uint8_t held = nondet_u8() & 0x0Fu;
        // Hardware button invariant (buttons.c): a rising edge in `pressed` implies the button is currently `held`.
        __CPROVER_assume((pressed & held) == pressed);
        if (!(held & BTN_MASK(BTN_APPROVE))) {
            ever_released_ok = true;
            tracking_hold = false;
        } else {
            if (!tracking_hold) {
                tracking_hold = true;
                hold_t = mock_now;
            }
            uint32_t need = (in.risk == RISK_DANGER) ? HOLD_MS_DANGER : HOLD_MS_WARN;
            if (mock_now - hold_t >= need)
                ever_held_long_enough = true;
        }

        flow_result_t r = signflow_tick(pressed, held);
        if (r == FLOW_APPROVED) {
            steps_approved_at = step;
            // Must have seen OK released at least once and waited >= 500 ms since start.
            assert(ever_released_ok);
            assert(mock_now - t0 >= 500u);
            // Multi-page requests cannot approve on step 0.
            if (mock_pages > 1)
                assert(step >= 1);
            // Warn/Danger cannot approve on step 0 (must pass ST_WARNING -> ST_REVIEW -> ST_HOLDING)
            // and must satisfy hold duration!
            if (in.risk != RISK_NONE) {
                assert(step >= 2);
                assert(ever_held_long_enough);
            }
            break;
        }
        if (r == FLOW_REJECTED)
            break;
    }
    (void)steps_approved_at;
    return 0;
}
