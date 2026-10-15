// BIP39 mnemonics (English only). Written here, on vendored PBKDF2/SHA-2.
#pragma once

#include <stddef.h>
#include <stdint.h>

#define BIP39_WORDLIST_LEN 2048
#define BIP39_MAX_MNEMONIC 216  // 24 words * (8 letters + space)
#define BIP39_SEED_LEN 64

extern const char *const bip39_wordlist[BIP39_WORDLIST_LEN];

// Entropy of 16/20/24/28/32 bytes -> space-separated words. Returns 0 on success.
int bip39_from_entropy(const uint8_t *ent, size_t len, char *out, size_t cap);

// Checks every word and the checksum. On success returns 0 and, if ent is not
// NULL, writes the entropy (ent must hold 32 bytes) and its length.
int bip39_check(const char *mnemonic, uint8_t *ent, size_t *ent_len);

// seed = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" + passphrase, 2048).
// Only ASCII passphrases are accepted (BIP39 needs NFKD otherwise); returns -1 for others.
int bip39_to_seed(const char *mnemonic, const char *passphrase, uint8_t seed[BIP39_SEED_LEN]);

// Index of word in the list, or -1.
int bip39_word_index(const char *word, size_t len);

// For on-device word entry. Given the letters typed so far:
//   returns how many words start with prefix;
//   next: the letters that keep at least one match, in order (NUL-terminated, <= 26);
//   *exact: index of the word equal to prefix, or -1 (e.g. "act" is a word and a prefix);
//   *first: index of the first match (the word itself when the count is 1).
int bip39_prefix(const char *prefix, char next[27], int *exact, int *first);
