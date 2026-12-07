// Monero transfers (stage 2b, docs/monero.md): the device's side of building and
// signing a RingCT transaction (type 6: CLSAG + Bulletproofs+).
//
// The host uploads a request: destinations, the fee, and for each input the
// output being spent plus its ring (16 members, global indices). The device:
//   - parses every destination address itself and shows them with the amounts;
//   - checks each input is this account's (x*G == P) and that its amount matches
//     its on-chain commitment, so the totals it shows are real;
//   - checks inputs = outputs + fee, and the fee against FEE_XMR;
// and after approval:
//   - generates the transaction secret itself and derives every output (one-time
//     key, view tag, encrypted amount, commitment), as wallet2 would;
//   - computes the transaction prefix hash and the RingCT base hash itself, so
//     what it signs commits to exactly the outputs it showed;
//   - signs each input with CLSAG.
// The host only adds the range proof (Bulletproofs+, over the masks the device
// gives it) and serializes the transaction. A wrong range proof or ring makes the
// transaction invalid on chain; it can't redirect funds.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "intent.h"
#include "monero_wallet.h"

#define XMR_TX_MAX_IN 16
#define XMR_TX_MAX_OUT 16
#define XMR_TX_MAX_SHOWN 5  // destinations other than change (review screen space)
#define XMR_RING 16         // ring size, fixed by consensus since v15

typedef struct {
    bool change;
    xmr_addr_t addr;             // destination (change: this account's own keys)
    uint32_t major, minor;       // change: which of our (sub)addresses
    uint64_t amount;
    char text[XMR_ADDRESS_LEN + 12];  // as shown (integrated addresses are 106 chars)
} xmr_dest_t;

typedef struct {
    uint8_t tx_pub[32];          // the key the output was received with
    uint32_t out_index, major, minor;
    uint64_t amount;
    bool coinbase;               // mined output: mask 1, amount in clear
    uint8_t real;                // position of our output in the ring
    const uint8_t *offsets;      // ring global indices (u64 LE each), in the upload
    const uint8_t (*P)[32], (*C)[32];  // ring keys and commitments, in the upload
    uint8_t key_image[32];
    uint8_t mask[32];            // the input's commitment mask
    uint8_t pseudo_mask[32], pseudo_out[32];
} xmr_src_t;

typedef struct {
    uint32_t path[3];
    uint64_t fee;
    size_t n_in, n_out;
    xmr_src_t in[XMR_TX_MAX_IN];
    xmr_dest_t dst[XMR_TX_MAX_OUT];
    // after xmr_tx_build:
    bool built, have_bp;
    uint8_t R[32], add_pub[XMR_TX_MAX_OUT][32];
    size_t n_add;
    xmr_out_t out[XMR_TX_MAX_OUT];
    uint8_t extra[1 + 32 + 2 + XMR_TX_MAX_OUT * 32 + 2 + 10];
    size_t extra_len;
    uint8_t prefix_hash[32], prehash[32];
    bool signed_in[XMR_TX_MAX_IN];
} xmr_tx_t;

// Parse and check an uploaded request; fill the review intent. The tx keeps
// pointers into buf, which must stay unchanged until signing is done.
// Split into public (pre-approval, zero private-key access) and private input
// verification (post-approval) to prevent unapproved ownership/subaddress probing.
int xmr_tx_parse_public(const uint8_t *buf, size_t len, const uint32_t path[3], xmr_tx_t *tx, intent_t *in,
                        const char **why);
int xmr_tx_verify_inputs(xmr_tx_t *tx, const uint32_t path[3], const char **why);
int xmr_tx_parse(const uint8_t *buf, size_t len, const uint32_t path[3], xmr_tx_t *tx, intent_t *in, const char **why);
// After approval: transaction keys, outputs, extra, pseudo-outputs, prefix hash.
int xmr_tx_build(xmr_tx_t *tx);
// The host's range-proof hash (keccak of A, A1, B, r1, s1, d1, L[], R[]): completes
// the message the CLSAGs sign.
void xmr_tx_set_bp(xmr_tx_t *tx, const uint8_t bp_hash[32]);
int xmr_tx_clsag(xmr_tx_t *tx, size_t i, xmr_clsag_t *sig);
void xmr_tx_clear(xmr_tx_t *tx);
void xmr_format_amount(uint64_t piconero, char *out, size_t cap);
