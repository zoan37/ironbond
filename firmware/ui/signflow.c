#include "signflow.h"

#include <stdbool.h>
#include <stddef.h>

#include "buttons.h"
#include "fault.h"
#include "hw/time.h"
#include "review.h"

typedef enum { ST_REFUSED, ST_WARNING, ST_REVIEW, ST_HOLDING } stage_t;

// Ignore OK briefly after a new review screen appears (and require OK to be
// released first) so dismissing a prior result screen can never accidentally
// approve a newly arrived 1-page request. Reject (X) always works immediately.
#define REVIEW_GUARD_MS 500u

static hw_display_t *disp;
static const intent_t *cur;
static const char *refused_why;
static stage_t stage;
static uint32_t hold_start;
static uint32_t review_since;
static bool saw_ok_release;
static int last_permille = -1;
static int page, pages;
static volatile uint32_t approval;  // FLOW_APPROVED only after a genuine approval

uint32_t signflow_approval(void)
{
    return approval;
}

static flow_result_t approve(void)
{
    approval = FLOW_APPROVED;
    return FLOW_APPROVED;
}

static uint32_t hold_ms(void)
{
    return cur->risk == RISK_DANGER ? HOLD_MS_DANGER : HOLD_MS_WARN;
}

void signflow_redraw(void)
{
    switch (stage) {
    case ST_REFUSED: review_draw_refused(disp, NULL, refused_why); break;
    case ST_WARNING: review_draw_warning(disp, cur); break;
    case ST_REVIEW:
    case ST_HOLDING: pages = review_draw_page(disp, cur, NULL, page); break;
    }
    last_permille = -1;
}

void signflow_start(hw_display_t *d, const intent_t *in, const char *why)
{
    disp = d;
    cur = in;
    refused_why = why;
    approval = 0;
    page = 0;
    review_since = hw_millis();
    saw_ok_release = false;
    stage = !in ? ST_REFUSED : in->risk != RISK_NONE ? ST_WARNING : ST_REVIEW;
    signflow_redraw();
}

flow_result_t signflow_tick(uint8_t pressed, uint8_t held)
{
    bool ok_pressed = pressed & BTN_MASK(BTN_APPROVE), ok_held = held & BTN_MASK(BTN_APPROVE);
    if (!ok_held)
        saw_ok_release = true;
    if (pressed & BTN_MASK(BTN_REJECT))
        return FLOW_REJECTED;
    bool ok_ready = saw_ok_release && (hw_millis() - review_since >= REVIEW_GUARD_MS);

    switch (stage) {
    case ST_REFUSED:
        return FLOW_ACTIVE;
    case ST_WARNING:
        if (ok_pressed && ok_ready) {
            stage = ST_REVIEW;
            review_since = hw_millis();
            saw_ok_release = false;
            signflow_redraw();
        }
        return FLOW_ACTIVE;
    case ST_REVIEW:
        if ((pressed & BTN_MASK(BTN_LEFT)) && page > 0) {
            page--;
            review_since = hw_millis();
            saw_ok_release = false;
            signflow_redraw();
            return FLOW_ACTIVE;
        }
        if ((pressed & BTN_MASK(BTN_RIGHT)) && page < pages - 1) {
            page++;
            review_since = hw_millis();
            saw_ok_release = false;
            signflow_redraw();
            return FLOW_ACTIVE;
        }
        // Every check on the way to approval is made twice (glitch hardening, fault.h).
        if (!ok_pressed || !ok_ready)
            return FLOW_ACTIVE;
        if (!(fh(pressed) & BTN_MASK(BTN_APPROVE)))
            return FLOW_ACTIVE;
        if (page < pages - 1) {  // OK pages forward; approving needs the last page seen
            page++;
            review_since = hw_millis();
            saw_ok_release = false;
            signflow_redraw();
            return FLOW_ACTIVE;
        }
        if (fh((uint32_t)page) + 1 < fh((uint32_t)pages) || fh(stage) != ST_REVIEW)
            return FLOW_ACTIVE;
        if (cur->risk == RISK_NONE && fh(cur->risk) == RISK_NONE)
            return approve();
        stage = ST_HOLDING;
        hold_start = hw_millis();
        last_permille = -1;
        return FLOW_ACTIVE;
    case ST_HOLDING: {
        if (!ok_held || !(fh(held) & BTN_MASK(BTN_APPROVE))) {  // let go early: nothing signed
            stage = ST_REVIEW;
            signflow_redraw();
            return FLOW_ACTIVE;
        }
        uint32_t elapsed = hw_millis() - hold_start;
        uint64_t pm = (uint64_t)elapsed * 1000ULL / hold_ms();
        int permille = pm > 1000ULL ? 1000 : (int)pm;
        if (permille >= 1000 && fh(hw_millis() - hold_start) >= fh(hold_ms()) && fh(stage) == ST_HOLDING &&
            (fh(held) & BTN_MASK(BTN_APPROVE)))
            return approve();
        if (permille / 20 != last_permille / 20) {  // redraw in 2% steps
            review_draw_hold(disp, permille, cur->risk);
            last_permille = permille;
        }
        return FLOW_ACTIVE;
    }
    }
    return FLOW_ACTIVE;
}
