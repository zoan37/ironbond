// EIP-712 typed-data hashing (eth_signTypedData_v4), so the host can check what
// the device signed against what the dapp asked for. Public data only.
import { keccak256 } from './keccak.js';

const enc = new TextEncoder();
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const hexBytes = (h) => { const s = String(h).replace(/^0x/, ''); return Uint8Array.from((s.length % 2 ? '0' + s : s).match(/../g) || [], (b) => parseInt(b, 16)); };
const word = (v) => { const o = new Uint8Array(32); let x = BigInt.asUintN(256, BigInt(v)); for (let i = 31; i >= 0; i--, x >>= 8n) o[i] = Number(x & 0xffn); return o; };

// The standard domain fields, in their canonical order, when the dapp leaves EIP712Domain out.
const DOMAIN_FIELDS = [['name', 'string'], ['version', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address'], ['salt', 'bytes32']];

const isIntType = (t) => {
  const m = t.match(/^u?int(?:([1-9]\d*))?$/);
  if (!m) return false;
  if (!m[1]) return true;
  const bits = Number(m[1]);
  return bits >= 8 && bits <= 256 && bits % 8 === 0;
};
const isPrimitiveType = (t) =>
  t === 'string' || t === 'bytes' || t === 'bool' || t === 'address' || /^bytes([1-9]|[12]\d|3[0-2])$/.test(t) || isIntType(t);

function deps(types, name, found = new Set()) {
  const base = name.replace(/(\[\d*\])+$/, '');
  if (found.has(base) || isPrimitiveType(base) || !Object.hasOwn(types, base)) return found;
  found.add(base);
  for (const f of types[base]) deps(types, f.type, found);
  return found;
}
function encodeType(types, name) {
  const [, ...rest] = [...deps(types, name)];
  return [name, ...rest.sort()].map((t) => `${t}(${types[t].map((f) => `${f.type} ${f.name}`).join(',')})`).join('');
}
function encodeValue(types, type, v) {
  const arr = type.match(/^(.*)\[(\d*)\]$/);
  if (arr) {
    if (!Array.isArray(v) || (arr[2] && v.length !== Number(arr[2]))) throw new Error(`bad array for ${type}`);
    return keccak256(cat(...v.map((x) => encodeValue(types, arr[1], x))));
  }
  if (type === 'string') return keccak256(enc.encode(String(v)));
  if (type === 'bytes') return keccak256(hexBytes(v));
  if (type === 'bool') return word(v === true || v === 'true' ? 1 : 0);
  if (type === 'address') return word(BigInt(v));
  const fixed = type.match(/^bytes([1-9]|[12]\d|3[0-2])$/);
  if (fixed) {
    const n = Number(fixed[1]);
    const b = hexBytes(v);
    if (b.length > n) throw new Error(`value exceeds ${type}`);
    const o = new Uint8Array(32);
    o.set(b);
    return o;
  }
  if (isIntType(type)) return word(v);
  if (Object.hasOwn(types, type)) return hashStruct(types, type, v);
  throw new Error(`unsupported EIP-712 type ${type}`);
}
export function hashStruct(types, name, value) {
  const parts = [keccak256(enc.encode(encodeType(types, name)))];
  for (const f of types[name]) parts.push(encodeValue(types, f.type, value[f.name]));
  return keccak256(cat(...parts));
}

export function hashTypedData(typed) {
  const td = typeof typed === 'string' ? JSON.parse(typed) : typed;
  const types = { ...td.types };
  if (!Object.hasOwn(types, 'EIP712Domain'))
    types.EIP712Domain = DOMAIN_FIELDS.filter(([n]) => td.domain?.[n] !== undefined).map(([name, type]) => ({ name, type }));
  return keccak256(cat(Uint8Array.of(0x19, 0x01), hashStruct(types, 'EIP712Domain', td.domain || {}),
    hashStruct(types, td.primaryType, td.message)));
}

// EIP-191 personal_sign digest: keccak256("\x19Ethereum Signed Message:\n" + len + message).
export function personalDigest(bytes) {
  return keccak256(cat(enc.encode(`\x19Ethereum Signed Message:\n${bytes.length}`), bytes));
}
