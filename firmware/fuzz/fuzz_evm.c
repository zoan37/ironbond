// Fuzzes the EVM transaction decoder directly (fast: no UI), plus the policy
// invariants the device relies on: whatever decodes must produce a sane intent.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "evm.h"
#include "rlp.h"

// The decoder links the signing context, which wants an RNG for blinding only.
void hw_rng_fill(void *buf, size_t len) { memset(buf, 0x5A, len); }
bool hw_rng_is_hardware(void) { return false; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    evm_tx_t tx;
    intent_t in;
    const char *why = NULL;
    if (evm_parse_tx(data, size, &tx, &why)) {
        if (!why)
            abort();  // every refusal must say why
        return 0;
    }
    if (tx.data_len && (tx.data < data || tx.data + tx.data_len > data + size))
        abort();
    if (evm_tx_intent(&tx, &in, &why)) {
        if (!why)
            abort();
        return 0;
    }
    if (!evm_chain(tx.chain_id))
        abort();  // an unknown chain was accepted
    if (!tx.has_to || tx.access_list_len)
        abort();  // deployment / access lists must be refused
    if (size && data[0] != 0x02)
        abort();  // only type-2 transactions

    // Raw RLP walk over the same bytes must never read out of bounds.
    const uint8_t *cur = data, *end = data + size;
    rlp_item_t it;
    while (cur < end && rlp_next(&cur, end, &it) == 0)
        if (it.data < data || it.data + it.len > end)
            abort();
    return 0;
}
