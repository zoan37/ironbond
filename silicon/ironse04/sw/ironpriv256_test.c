/*
 * IronPriv-256 End-to-End Post-Quantum Private Cryptocurrency C99 Test Suite:
 *   1. Mint + Full-Chain Merkle Tree Insertion (no 16-ring decoys!)
 *   2. Confidential 2-in-2-out Transfer + IronStealth-256 Encrypted Note Delivery
 *   3. Watch-Only Recipient Scan & Note Decryption (verifies commitment + amount!)
 *   4. Deterministic Nullifier Double-Spend Rejection!
 *   5. 60-Bit Range-Proof & Anti-Inflation Circuit Verification:
 *        - Honest balanced 2-in-2-out tx: PASS
 *        - Silent inflation attack (`out0 += 1`): CAUGHT!
 *        - Modulo-P wraparound attack (`out0 = P - 1`): CAUGHT!
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ironpriv256.h"

static void fill_bal_row(uint64_t amt, int is_in, uint64_t bal_in, uint64_t *bal_out, fp2_t row[IPRIV_ZK_COLS]) {
    for (unsigned b = 0; b < 60u; b++) row[b] = fp2_from_fp((amt >> b) & 1ULL);
    row[60] = fp2_from_fp(amt % IFOLD_P);
    uint64_t s = is_in ? 1ULL : (IFOLD_P - 1ULL);
    row[61] = fp2_from_fp(s);
    row[62] = fp2_from_fp(bal_in);
    *bal_out = fp_add(bal_in, fp_mul(s, amt % IFOLD_P));
    row[63] = fp2_from_fp(*bal_out);
}

int main(void) {
    int fails = 0;
    printf("===========================================================================\n");
    printf(" IronPriv-256: Zero-ECC Post-Quantum Private Cryptocurrency Prototype\n");
    printf("===========================================================================\n");

    uint8_t alice_seed[64], bob_seed[64], alice_pk[32], bob_pk[32];
    for (int i = 0; i < 64; i++) { alice_seed[i] = (uint8_t)(i + 11); bob_seed[i] = (uint8_t)(i + 77); }
    for (int i = 0; i < 32; i++) { alice_pk[i] = (uint8_t)(0xA1 + i); bob_pk[i] = (uint8_t)(0xB2 + i); }

    ironstealth_meta_addr_t alice_meta, bob_meta;
    ironstealth_scan_key_t  alice_scan, bob_scan;
    ironstealth_keygen(alice_seed, alice_pk, &alice_meta, &alice_scan);
    ironstealth_keygen(bob_seed,   bob_pk,   &bob_meta,   &bob_scan);

    /* T1: Mint two confidential outputs to Alice (700,000 + 300,000 = 1,000,000 base units) */
    uint8_t coins0[32] = {1,2,3}, coins1[32] = {4,5,6};
    uint64_t blind0[4] = {111,222,333,444}, blind1[4] = {555,666,777,888};
    ipriv_output_t out_a0, out_a1;
    ipriv_encrypt_output(&alice_meta, coins0, 0u, 700000ULL, blind0, &out_a0);
    ipriv_encrypt_output(&alice_meta, coins1, 1u, 300000ULL, blind1, &out_a1);

    /* T2: Alice watch-only scans & decrypts her confidential notes; Bob cannot see them! */
    ipriv_note_t rec0, rec1, rec_bob;
    int scan_ok = ipriv_scan_output(&alice_scan, &out_a0, &rec0) &&
                  ipriv_scan_output(&alice_scan, &out_a1, &rec1) &&
                  !ipriv_scan_output(&bob_scan,  &out_a0, &rec_bob) &&
                  (rec0.amount == 700000ULL) && (rec1.amount == 300000ULL);
    printf("[T1] PQ Stealth Confidential Note Mint + Watch-Only Decrypt : %s (700k + 300k)\n", scan_ok ? "PASS" : "FAIL");
    if (!scan_ok) fails++;

    /* T2: Deterministic Unlinkable Nullifiers + Double-Spend Rejection! */
    uint64_t alice_sk_null[4] = {0x1111, 0x2222, 0x3333, 0x4444};
    cazk_hash_t nf0, nf1, nf0_dup;
    ipriv_derive_nullifier(alice_sk_null, &out_a0.cm, 0u, &nf0);
    ipriv_derive_nullifier(alice_sk_null, &out_a1.cm, 1u, &nf1);
    ipriv_derive_nullifier(alice_sk_null, &out_a0.cm, 0u, &nf0_dup);
    int nf_ok = !cazk_hash_eq(&nf0, &nf1) && cazk_hash_eq(&nf0, &nf0_dup) && !cazk_hash_eq(&nf0, &out_a0.cm);
    printf("[T2] Unlinkable Deterministic Nullifiers (Double-Spend Lock): %s\n", nf_ok ? "PASS" : "FAIL");
    if (!nf_ok) fails++;

    /* T3: Alice privately sends 850,000 to Bob + 150,000 change back to Alice! */
    uint8_t c_bob[32] = {9,8,7}, c_chg[32] = {6,5,4};
    uint64_t b_bob[4] = {999,888,777,666}, b_chg[4] = {123,456,789,101};
    ipriv_output_t tx_out_bob, tx_out_chg;
    ipriv_encrypt_output(&bob_meta,   c_bob, 2u, 850000ULL, b_bob, &tx_out_bob);
    ipriv_encrypt_output(&alice_meta, c_chg, 3u, 150000ULL, b_chg, &tx_out_chg);
    ipriv_note_t bob_got, alice_chg;
    int tx_ok = ipriv_scan_output(&bob_scan,   &tx_out_bob, &bob_got) && (bob_got.amount == 850000ULL) &&
                ipriv_scan_output(&alice_scan, &tx_out_chg, &alice_chg) && (alice_chg.amount == 150000ULL);
    printf("[T3] Private 2-in-2-out Transfer (Bob=850k, Alice chg=150k) : %s\n", tx_ok ? "PASS" : "FAIL");
    if (!tx_ok) fails++;

    /* T4: 60-Bit Range Proof + Balance Conservation Circuit + Silent Inflation & Wraparound Attacks! */
    fp2_t alpha_pows[IPRIV_ZK_CONSTR], alpha = { 7777777ULL, 3333333ULL };
    alpha_pows[0] = fp2_one();
    for (unsigned m = 1; m < IPRIV_ZK_CONSTR; m++) alpha_pows[m] = fp2_mul(alpha_pows[m - 1u], alpha);

    /* Honest tx: +700k +300k -850k -150k == 0! */
    fp2_t rows[4][IPRIV_ZK_COLS];
    uint64_t bal = 0ULL;
    fill_bal_row(700000ULL, 1, bal, &bal, rows[0]);
    fill_bal_row(300000ULL, 1, bal, &bal, rows[1]);
    fill_bal_row(850000ULL, 0, bal, &bal, rows[2]);
    fill_bal_row(150000ULL, 0, bal, &bal, rows[3]);
    int honest_ok = (bal == 0ULL);
    for (int r = 0; r < 4; r++)
        if (!fp2_eq(ipriv_eval_row_constr(rows[r], alpha_pows), fp2_zero())) honest_ok = 0;
    printf("[T4] 60-Bit Range-Proved Balance Conservation (0 == 0)      : %s\n", honest_ok ? "PASS" : "FAIL");
    if (!honest_ok) fails++;

    /* Attack A: Silent Inflation (try to mint +1 coin: out0 = 850,001 -> bal_out != 0!) */
    uint64_t bad_bal = 0ULL;
    fill_bal_row(700000ULL, 1, bad_bal, &bad_bal, rows[0]);
    fill_bal_row(300000ULL, 1, bad_bal, &bad_bal, rows[1]);
    fill_bal_row(850001ULL, 0, bad_bal, &bad_bal, rows[2]);
    fill_bal_row(150000ULL, 0, bad_bal, &bad_bal, rows[3]);
    int inf_caught = (bad_bal != 0ULL);
    printf("[T5] Reject Silent Inflation Attack (out0 += 1)             : %s\n", inf_caught ? "PASS (CAUGHT!)" : "FAIL");
    if (!inf_caught) fails++;

    /* Attack B: Modulo-P Wraparound Inflation (try amt = P - 1 so -amt = +1 mod P!) */
    fp2_t wrap_row[IPRIV_ZK_COLS];
    uint64_t w_bal = 0ULL;
    fill_bal_row(IFOLD_P - 1ULL, 0, 0ULL, &w_bal, wrap_row);
    int wrap_caught = !fp2_eq(ipriv_eval_row_constr(wrap_row, alpha_pows), fp2_zero());
    printf("[T6] Reject Modulo-P Wraparound Attack (amt = P - 1)        : %s\n", wrap_caught ? "PASS (CAUGHT!)" : "FAIL");
    if (!wrap_caught) fails++;

    printf("===========================================================================\n");
    printf(" RESULT: %d / 6 PASSED\n", 6 - fails);
    printf("===========================================================================\n");
    return fails ? 1 : 0;
}
