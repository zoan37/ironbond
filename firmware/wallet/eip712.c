#include "eip712.h"

#include <string.h>

#include "sha3.h"

static const char *type_str(eip712_type_t t)
{
    switch (t) {
    case EIP712_STRING: return "string";
    case EIP712_ADDRESS: return "address";
    case EIP712_UINT8: return "uint8";
    case EIP712_UINT64: return "uint64";
    case EIP712_UINT256: return "uint256";
    case EIP712_BOOL: return "bool";
    case EIP712_UINT160: return "uint160";
    case EIP712_UINT48: return "uint48";
    case EIP712_BYTES32: return "bytes32";
    case EIP712_STRUCT: return "";
    }
    return "?";
}

static void put_u64(uint8_t w[32], uint64_t v)
{
    memset(w, 0, 32);
    for (int i = 0; i < 8; i++)
        w[31 - i] = (uint8_t)(v >> (8 * i));
}

void eip712_hash_struct(const char *type_name, const eip712_field_t *f, size_t n, uint8_t out[32])
{
    eip712_hash_struct_ex(type_name, f, n, "", out);
}

void eip712_hash_struct_ex(const char *type_name, const eip712_field_t *f, size_t n, const char *referenced,
                           uint8_t out[32])
{
    SHA3_CTX c;
    uint8_t w[32];

    // typeHash = keccak("Name(type1 name1,type2 name2)")
    keccak_256_Init(&c);
    keccak_Update(&c, (const uint8_t *)type_name, strlen(type_name));
    keccak_Update(&c, (const uint8_t *)"(", 1);
    for (size_t i = 0; i < n; i++) {
        const char *ts = f[i].type == EIP712_STRUCT ? f[i].struct_type : type_str(f[i].type);
        if (i)
            keccak_Update(&c, (const uint8_t *)",", 1);
        keccak_Update(&c, (const uint8_t *)ts, strlen(ts));
        keccak_Update(&c, (const uint8_t *)" ", 1);
        keccak_Update(&c, (const uint8_t *)f[i].name, strlen(f[i].name));
    }
    keccak_Update(&c, (const uint8_t *)")", 1);
    keccak_Update(&c, (const uint8_t *)referenced, strlen(referenced));
    uint8_t type_hash[32];
    keccak_Final(&c, type_hash);

    keccak_256_Init(&c);
    keccak_Update(&c, type_hash, 32);
    for (size_t i = 0; i < n; i++) {
        switch (f[i].type) {
        case EIP712_STRING:
            keccak_256((const uint8_t *)f[i].str, strlen(f[i].str), w);
            break;
        case EIP712_ADDRESS:
            memset(w, 0, 12);
            memcpy(w + 12, f[i].addr, 20);
            break;
        case EIP712_UINT8:
        case EIP712_UINT48:
        case EIP712_UINT64:
            put_u64(w, f[i].u64);
            break;
        case EIP712_UINT256:
            if (f[i].u256)
                memcpy(w, f[i].u256, 32);
            else
                put_u64(w, f[i].u64);
            break;
        case EIP712_BOOL:
            put_u64(w, f[i].b ? 1 : 0);
            break;
        case EIP712_UINT160:
        case EIP712_BYTES32:
        case EIP712_STRUCT:
            memcpy(w, f[i].u256, 32);
            break;
        }
        keccak_Update(&c, w, 32);
    }
    keccak_Final(&c, out);
}

void eip712_digest(const uint8_t domain_separator[32], const uint8_t struct_hash[32], uint8_t out[32])
{
    uint8_t buf[66] = {0x19, 0x01};
    memcpy(buf + 2, domain_separator, 32);
    memcpy(buf + 34, struct_hash, 32);
    keccak_256(buf, sizeof(buf), out);
}
