// Strict RLP decoder: rejects non-canonical encodings so one transaction can
// never have two byte representations that the device would treat differently.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *data;  // payload (string bytes, or the list's encoded items)
    size_t len;
    bool is_list;
} rlp_item_t;

// Decode the item starting at *cur (must end before `end`); advance *cur past it.
int rlp_next(const uint8_t **cur, const uint8_t *end, rlp_item_t *item);

// Canonical unsigned integer (no leading zero byte) of at most 8 bytes.
int rlp_to_u64(const rlp_item_t *item, uint64_t *out);
