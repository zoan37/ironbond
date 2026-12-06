// secp256k1 verification math for checking the device's signatures. Public data
// only (keys, signatures, nonce points), so it doesn't need to be constant-time.
// Dependency-free on purpose; tested against secp256k1-zkp and eth-account vectors.
export const P = 2n ** 256n - 2n ** 32n - 977n;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];

const mod = (a, m = P) => ((a % m) + m) % m;
function pow(b, e, m) {
  let r = 1n;
  for (b = mod(b, m); e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) r = (r * b) % m;
  return r;
}
const inv = (a, m = P) => pow(a, m - 2n, m);

// Affine points as [x, y]; null is the point at infinity.
export function add(a, b) {
  if (!a) return b;
  if (!b) return a;
  let l;
  if (a[0] === b[0]) {
    if (mod(a[1] + b[1]) === 0n) return null;
    l = mod(3n * a[0] * a[0] * inv(2n * a[1]));
  } else l = mod((b[1] - a[1]) * inv(b[0] - a[0]));
  const x = mod(l * l - a[0] - b[0]);
  return [x, mod(l * (a[0] - x) - a[1])];
}
export function mul(pt, k) {
  let r = null;
  for (k = mod(k, N); k > 0n; k >>= 1n, pt = add(pt, pt)) if (k & 1n) r = add(r, pt);
  return r;
}
export const mulG = (k) => mul(G, k);

export const toBig = (b) => b.reduce((a, x) => (a << 8n) | BigInt(x), 0n);
export function toBytes(v, n = 32) {
  const out = new Uint8Array(n);
  for (let i = n - 1; i >= 0; i--, v >>= 8n) out[i] = Number(v & 0xffn);
  return out;
}

export function pointFromX(x, odd) {
  if (typeof x !== 'bigint' || x < 0n || x >= P) return null;
  const y2 = mod(x * x * x + 7n), y = pow(y2, (P + 1n) / 4n, P);
  if (mod(y * y) !== y2) return null;
  return [x, (y & 1n) === BigInt(odd) ? y : P - y];
}
export function parsePoint(b) {
  if (b instanceof Uint8Array && b.length === 33 && (b[0] === 2 || b[0] === 3))
    return pointFromX(toBig(b.slice(1)), b[0] === 3);
  return null;
}
export const serialize33 = (pt) => Uint8Array.of(pt[1] & 1n ? 3 : 2, ...toBytes(pt[0]));
export const serialize64 = (pt) => Uint8Array.of(...toBytes(pt[0]), ...toBytes(pt[1]));

// Public key from an ECDSA signature (the recovery Ethereum uses), or null.
export function recover(z, r, s, recid) {
  if (r <= 0n || r >= N || s <= 0n || s >= N || (recid !== 0 && recid !== 1)) return null;
  const R = pointFromX(r, recid === 1);
  if (!R) return null;
  const ri = inv(r, N);
  return add(mul(R, mod(s * ri, N)), mulG(mod(-z * ri, N)));
}
