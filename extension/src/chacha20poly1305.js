// ChaCha20-Poly1305 AEAD (RFC 8439), for WalletConnect's encrypted envelopes.
// WebCrypto has no ChaCha20, and the extension takes no npm dependencies.
// Tested against RFC 8439's own vectors (extension/test/walletconnect.test.mjs).

const rotl = (x, n) => (x << n) | (x >>> (32 - n));

function assertKeyNonce(key, nonce) {
  if (!(key instanceof Uint8Array) || key.length !== 32)
    throw new RangeError('chacha20poly1305: key must be a 32-byte Uint8Array');
  if (!(nonce instanceof Uint8Array) || nonce.length !== 12)
    throw new RangeError('chacha20poly1305: nonce must be a 12-byte Uint8Array');
}

function block(key32, counter, nonce12) {
  assertKeyNonce(key32, nonce12);
  const k = new DataView(key32.buffer, key32.byteOffset, 32);
  const n = new DataView(nonce12.buffer, nonce12.byteOffset, 12);
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = k.getUint32(4 * i, true);
  s[12] = counter;
  for (let i = 0; i < 3; i++) s[13 + i] = n.getUint32(4 * i, true);
  const x = Uint32Array.from(s);
  const qr = (a, b, c, d) => {
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const o = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) o.setUint32(4 * i, (x[i] + s[i]) >>> 0, true);
  return out;
}

export function chacha20(key, counter, nonce, data) {
  assertKeyNonce(key, nonce);
  if (!(data instanceof Uint8Array)) throw new TypeError('chacha20: data must be Uint8Array');
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i += 64) {
    const ks = block(key, counter + i / 64, nonce);
    for (let j = 0; j < 64 && i + j < data.length; j++) out[i + j] = data[i + j] ^ ks[j];
  }
  return out;
}

// Poly1305 with BigInt: the messages are small (JSON-RPC payloads).
function poly1305(key, msg) {
  const le = (b) => b.reduceRight((acc, v) => (acc << 8n) | BigInt(v), 0n);
  const r = le(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = le(key.subarray(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const chunk = msg.subarray(i, i + 16);
    acc = ((acc + le(chunk) + (1n << BigInt(8 * chunk.length))) * r) % p;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++, acc >>= 8n) tag[i] = Number(acc & 0xffn);
  return tag;
}

function macData(aad, ct) {
  const pad = (n) => (16 - (n % 16)) % 16;
  const m = new Uint8Array(aad.length + pad(aad.length) + ct.length + pad(ct.length) + 16);
  m.set(aad, 0);
  m.set(ct, aad.length + pad(aad.length));
  const lens = new DataView(m.buffer, m.length - 16);
  lens.setBigUint64(0, BigInt(aad.length), true);
  lens.setBigUint64(8, BigInt(ct.length), true);
  return m;
}

// Returns ciphertext || 16-byte tag.
export function seal(key, nonce, plaintext, aad = new Uint8Array(0)) {
  assertKeyNonce(key, nonce);
  if (!(plaintext instanceof Uint8Array) || !(aad instanceof Uint8Array))
    throw new TypeError('seal: plaintext and aad must be Uint8Array');
  const polyKey = block(key, 0, nonce).subarray(0, 32);
  const ct = chacha20(key, 1, nonce, plaintext);
  const out = new Uint8Array(ct.length + 16);
  out.set(ct);
  out.set(poly1305(polyKey, macData(aad, ct)), ct.length);
  return out;
}

// Returns the plaintext, or null if the tag doesn't match.
export function open(key, nonce, sealed, aad = new Uint8Array(0)) {
  assertKeyNonce(key, nonce);
  if (!(sealed instanceof Uint8Array) || !(aad instanceof Uint8Array))
    throw new TypeError('open: sealed and aad must be Uint8Array');
  if (sealed.length < 16) return null;
  const ct = sealed.subarray(0, sealed.length - 16);
  const tag = poly1305(block(key, 0, nonce).subarray(0, 32), macData(aad, ct));
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= tag[i] ^ sealed[ct.length + i];
  return diff ? null : chacha20(key, 1, nonce, ct);
}
