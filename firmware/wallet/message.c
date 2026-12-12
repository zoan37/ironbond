#include "message.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "evm.h"
#include "sha3.h"

#define VALUE_MAX (int)(sizeof(((intent_field_t *)0)->value) - 1)

void msg_digest(const uint8_t *msg, size_t len, uint8_t digest[32])
{
    char prefix[40];
    int n = snprintf(prefix, sizeof(prefix), "\x19" "Ethereum Signed Message:\n%u", (unsigned)len);
    SHA3_CTX ctx;
    keccak_256_Init(&ctx);
    keccak_Update(&ctx, (const uint8_t *)prefix, (size_t)n);
    keccak_Update(&ctx, msg, len);
    keccak_Final(&ctx, digest);
}

// Adds a field, splitting long values into "(cont.)" fields. -1 if it can't all be shown.
static int add_long(intent_t *in, const char *label, const char *v, size_t len)
{
    char cont[28], chunk[VALUE_MAX + 1];
    bool first = true;
    do {
        size_t take = len > (size_t)VALUE_MAX ? (size_t)VALUE_MAX : len;
        if (in->nfields >= INTENT_MAX_FIELDS)
            return -1;
        memcpy(chunk, v, take);
        chunk[take] = 0;
        snprintf(cont, sizeof(cont), "%.19s (cont.)", label);
        intent_add(in, first ? label : cont, chunk, 2);  // exact wrapping preserves whitespace
        v += take, len -= take, first = false;
    } while (len);
    return 0;
}

static bool is_hex(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f') || (s[i] >= 'A' && s[i] <= 'F')))
            return false;
    return true;
}

// One line of the message (without its newline). Advances *pos.
typedef struct {
    const char *p;
    size_t len;
} line_t;

static bool next_line(const char *m, size_t len, size_t *pos, line_t *out)
{
    if (*pos > len)
        return false;
    size_t s = *pos, e = s;
    while (e < len && m[e] != '\n')
        e++;
    out->p = m + s;
    out->len = e - s;
    *pos = e + 1;  // past the newline (or past the end)
    return true;
}

static bool line_is(const line_t *l, const char *key, const char **value, size_t *vlen)
{
    size_t k = strlen(key);
    if (l->len < k || memcmp(l->p, key, k))
        return false;
    *value = l->p + k;
    *vlen = l->len - k;
    return true;
}

// "https://app.example.com:443/path" or "app.example.com" -> host[:port], lowercased.
// Only strips a valid leading RFC 3986 http/https scheme (never scans past '/', '?', '#'),
// and fails closed (returns false) if the host is empty, non-http(s), or would truncate.
static bool host_of(const char *s, size_t n, bool require_scheme, char *out, size_t cap)
{
    if (!s || !n || !out || cap < 2)
        return false;
    const char *p = s, *end = s + n;
    bool has_scheme = false;
    // Strip leading RFC 3986 scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) "://"
    if ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) {
        for (const char *q = s + 1; q + 2 < end; q++) {
            char c = *q;
            if (c == ':' && q[1] == '/' && q[2] == '/') {
                size_t slen = (size_t)(q - s);
                bool is_http = (slen == 4 && (s[0] | 32) == 'h' && (s[1] | 32) == 't' && (s[2] | 32) == 't' &&
                                (s[3] | 32) == 'p');
                bool is_https = (slen == 5 && (s[0] | 32) == 'h' && (s[1] | 32) == 't' && (s[2] | 32) == 't' &&
                                 (s[3] | 32) == 'p' && (s[4] | 32) == 's');
                if (!is_http && !is_https)
                    return false;  // non-http(s) scheme (e.g. javascript://) always refused
                p = q + 3;
                has_scheme = true;
                break;
            }
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
            if (!ok)
                break;
        }
    }
    if (require_scheme && !has_scheme)
        return false;
    size_t o = 0;
    for (const char *q = p; q < end && *q != '/' && *q != '?' && *q != '#'; q++) {
        if (*q == '\\' || *q == '@')
            return false;  // reject backslash URL-parser differentials & userinfo (@) spoofing
        if (o + 1 >= cap)
            return false;  // never silently truncate host (prevents prefix-collision bypass)
        out[o++] = (*q >= 'A' && *q <= 'Z') ? (char)(*q + 32) : *q;
    }
    out[o] = 0;
    return o > 0;
}

static bool valid_siwe_domain(const char *s, size_t n)
{
    if (!n)
        return false;
    // ERC-4361 permits an optional leading http(s):// scheme followed strictly by
    // RFC 3986 reg-name host ([A-Za-z0-9.-]) and optional :port (1..65535).
    size_t i = 0;
    if ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) {
        for (size_t q = 1; q + 2 < n; q++) {
            char c = s[q];
            if (c == ':' && s[q + 1] == '/' && s[q + 2] == '/') {
                bool is_http = (q == 4 && (s[0] | 32) == 'h' && (s[1] | 32) == 't' && (s[2] | 32) == 't' &&
                                (s[3] | 32) == 'p');
                bool is_https = (q == 5 && (s[0] | 32) == 'h' && (s[1] | 32) == 't' && (s[2] | 32) == 't' &&
                                 (s[3] | 32) == 'p' && (s[4] | 32) == 's');
                if (!is_http && !is_https)
                    return false;
                i = q + 3;
                break;
            }
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
            if (!ok)
                break;
        }
    }
    if (i >= n)
        return false;
    size_t hstart = i;
    size_t colon = n;
    for (; i < n; i++) {
        char c = s[i];
        if (c == ':') {
            colon = i;
            break;
        }
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
        if (!ok)
            return false;
    }
    size_t hlen = colon - hstart;
    if (hlen == 0 || s[hstart] == '.' || s[hstart] == '-' || s[colon - 1] == '.' || s[colon - 1] == '-')
        return false;
    for (size_t j = hstart + 1; j < colon; j++)
        if (s[j] == '.' && s[j - 1] == '.')
            return false;
    if (colon < n) {
        size_t plen = n - (colon + 1);
        if (plen == 0 || plen > 5)
            return false;
        uint32_t port = 0;
        for (size_t j = colon + 1; j < n; j++) {
            if (s[j] < '0' || s[j] > '9')
                return false;
            port = port * 10u + (uint32_t)(s[j] - '0');
        }
        if (port == 0 || port > 65535u)
            return false;
    }
    return true;
}

static const char SIWE_TAIL[] = " wants you to sign in with your Ethereum account:";

static int siwe_intent(const char *m, size_t len, const char *signer, intent_t *in, const char **why)
{
    size_t pos = 0;
    line_t l, addr;
    next_line(m, len, &pos, &l);
    size_t dlen = l.len - (sizeof(SIWE_TAIL) - 1);
    if (!dlen || dlen > (size_t)VALUE_MAX || !valid_siwe_domain(l.p, dlen))
        goto bad;
    intent_init(in, "SIGN IN", 0x9BE1A0, "Sign in");
    if (add_long(in, "Website", l.p, dlen))
        goto bad;
    char dhost[VALUE_MAX + 1];
    if (!host_of(l.p, dlen, false, dhost, sizeof(dhost)))
        goto bad;

    if (!next_line(m, len, &pos, &addr) || addr.len != 42 || addr.p[0] != '0' || addr.p[1] != 'x' ||
        !is_hex(addr.p + 2, 40))
        goto bad;
    for (int i = 0; i < 42; i++) {
        char a = addr.p[i], b = signer[i];
        if ((a | 0x20) != (b | 0x20)) {
            *why = "This sign-in message is for a different account";
            return -1;
        }
    }
    if (!next_line(m, len, &pos, &l) || l.len)
        goto bad;
    // Optional statement, then a blank line (also accepts canonical ERC-4361
    // statement-free double blank line before URI:).
    size_t save = pos;
    if (next_line(m, len, &pos, &l)) {
        if (l.len == 0) {
            // Canonical ERC-4361 omitted statement: consume second blank line before URI:
        } else if (!(l.len > 5 && !memcmp(l.p, "URI: ", 5))) {
            if (add_long(in, "Statement", l.p, l.len) || !next_line(m, len, &pos, &l) || l.len)
                goto bad;
        } else {
            pos = save;
        }
    } else {
        pos = save;
    }

    static const struct {
        const char *key, *label;
        bool required;
    } keys[] = {
        {"URI: ", "URI", true},           {"Version: ", NULL, true},           {"Chain ID: ", "Chain ID", true},
        {"Nonce: ", "Nonce", true},       {"Issued At: ", "Issued at", true}, {"Expiration Time: ", "Expires", false},
        {"Not Before: ", "Not before", false}, {"Request ID: ", "Request ID", false},
    };
    size_t k = 0;  // fields must appear in this order (EIP-4361 ABNF)
    char uhost[VALUE_MAX + 1] = "";
    bool have_exp = false;
    while (next_line(m, len, &pos, &l)) {
        if (pos > len && l.len == 0)
            break;  // trailing newline at the very end
        if (l.len == 10 && !memcmp(l.p, "Resources:", 10)) {
            *why = "Sign-in grants extra permissions (Resources): not supported";
            return -1;
        }
        const char *v = NULL;
        size_t vlen = 0;
        while (k < sizeof(keys) / sizeof(keys[0]) && !line_is(&l, keys[k].key, &v, &vlen)) {
            if (keys[k].required)
                goto bad;
            k++;
        }
        if (k == sizeof(keys) / sizeof(keys[0]) || !vlen)
            goto bad;
        if (!strcmp(keys[k].key, "Version: ") && (vlen != 1 || v[0] != '1'))
            goto bad;
        if (!strcmp(keys[k].key, "URI: ") && !host_of(v, vlen, true, uhost, sizeof(uhost)))
            goto bad;
        if (!strcmp(keys[k].key, "Expiration Time: "))
            have_exp = true;
        if (!strcmp(keys[k].key, "Chain ID: ")) {
            uint64_t id = 0;
            if (vlen > 19)
                goto bad;
            for (size_t i = 0; i < vlen; i++) {
                if (v[i] < '0' || v[i] > '9')
                    goto bad;
                id = id * 10 + (uint64_t)(v[i] - '0');
            }
            const evm_chain_t *ch = evm_chain(id);
            char s[VALUE_MAX + 1];
            snprintf(s, sizeof(s), "%.*s%s%s%s", (int)vlen, v, ch ? " (" : "", ch ? ch->name : "", ch ? ")" : "");
            if (add_long(in, "Chain ID", s, strlen(s)))
                goto bad;
        } else if (keys[k].label && add_long(in, keys[k].label, v, vlen)) {
            goto bad;
        }
        k++;
    }
    if (k < 5)  // URI .. Issued At are required
        goto bad;
    if (!have_exp)
        intent_add(in, "Expires", "never", 0);
    if (strcmp(dhost, uhost)) {
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning),
                 "The sign-in URI is on a different site (%.40s) than the website asking (%.40s).", uhost, dhost);
    }
    return 0;
bad:
    *why = "Malformed or too long sign-in message";
    return -1;
}

int msg_intent(const uint8_t *msg, size_t len, const char *signer, intent_t *in, const char **why)
{
    const char *m = (const char *)msg;
    if (len == 0 || len > MSG_MAX_LEN) {
        *why = len ? "Message too long to show in full" : "Empty message";
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t c = msg[i];
        if (c != '\n' && (c < 0x20 || c > 0x7E)) {
            *why = "Message has characters this screen can't show (binary, control or non-ASCII)";
            return -1;
        }
    }
    // A bare hash could be a transaction or anything else: that's blind signing.
    size_t s = 0, e = len;
    while (s < e && (m[s] == ' ' || m[s] == '\n'))
        s++;
    while (e > s && (m[e - 1] == ' ' || m[e - 1] == '\n'))
        e--;
    if (e - s >= 2 && m[s] == '0' && (m[s + 1] == 'x' || m[s + 1] == 'X'))
        s += 2;
    if (e - s >= 40 && is_hex(m + s, e - s)) {
        *why = "Message is a raw hex value (maybe a hash): signing it would be blind signing";
        return -1;
    }

    if (len > sizeof(SIWE_TAIL) - 1) {
        size_t first_nl = 0;
        while (first_nl < len && m[first_nl] != '\n')
            first_nl++;
        if (first_nl > sizeof(SIWE_TAIL) - 1 &&
            !memcmp(m + first_nl - (sizeof(SIWE_TAIL) - 1), SIWE_TAIL, sizeof(SIWE_TAIL) - 1))
            return siwe_intent(m, len, signer, in, why);
    }

    intent_init(in, "MESSAGE", 0xC8C8C8, "Sign message");
    in->risk = RISK_WARN;
    snprintf(in->warning, sizeof(in->warning),
             "A signed message can be used as proof of whatever it says. Read every line before you sign.");
    size_t pos = 0;
    int n = 0;
    line_t l;
    while (next_line(m, len, &pos, &l)) {
        char label[32];
        snprintf(label, sizeof(label), "Line %d (%u B)", ++n, (unsigned)l.len);
        if (add_long(in, label, l.p, l.len)) {
            *why = "Message too long to show in full";
            return -1;
        }
    }
    return 0;
}
