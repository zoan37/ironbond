#include "intent.h"

#include <stdio.h>
#include <string.h>

void intent_init(intent_t *in, const char *network, uint32_t rgb, const char *action)
{
    memset(in, 0, sizeof(*in));
    snprintf(in->network, sizeof(in->network), "%s", network);
    in->network_rgb = rgb;
    snprintf(in->action, sizeof(in->action), "%s", action);
}

void intent_add(intent_t *in, const char *label, const char *value, int is_address)
{
    if (in->nfields >= INTENT_MAX_FIELDS || strlen(label) >= sizeof(in->fields[0].label) ||
        strlen(value) >= sizeof(in->fields[0].value)) {
        in->overflow = 1;
        return;
    }
    intent_field_t *f = &in->fields[in->nfields++];
    snprintf(f->label, sizeof(f->label), "%s", label);
    snprintf(f->value, sizeof(f->value), "%s", value);
    f->is_address = (uint8_t)is_address;
}
