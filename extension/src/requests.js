// Turn EIP-1193 requests into device requests. Only schemas the device can
// clear-sign are mapped; everything else is refused here, before it reaches
// the device. (The device re-validates everything; this is not a trust boundary.)
import { MSG, T, concat, tlv, u8, u64le } from './proto.js';

export const DEFAULT_PATH = "m/44'/60'/0'/0/0";

const ZERO_ADDR = '0x0000000000000000000000000000000000000000';

const HL_TYPES = {
  'HyperliquidTransaction:Withdraw': {
    kind: 0,
    fields: [['hyperliquidChain', 'string'], ['destination', 'string'], ['amount', 'string'], ['time', 'uint64']],
  },
  'HyperliquidTransaction:UsdSend': {
    kind: 1,
    fields: [['hyperliquidChain', 'string'], ['destination', 'string'], ['amount', 'string'], ['time', 'uint64']],
  },
  'HyperliquidTransaction:SpotSend': {
    kind: 2,
    fields: [['hyperliquidChain', 'string'], ['destination', 'string'], ['token', 'string'], ['amount', 'string'], ['time', 'uint64']],
  },
  'HyperliquidTransaction:ApproveAgent': {
    kind: 3,
    fields: [['hyperliquidChain', 'string'], ['agentAddress', 'address'], ['agentName', 'string'], ['nonce', 'uint64']],
  },
  'HyperliquidTransaction:CDeposit': {
    kind: 4,
    fields: [['hyperliquidChain', 'string'], ['wei', 'uint64'], ['nonce', 'uint64']],
  },
  'HyperliquidTransaction:CWithdraw': {
    kind: 5,
    fields: [['hyperliquidChain', 'string'], ['wei', 'uint64'], ['nonce', 'uint64']],
  },
  'HyperliquidTransaction:TokenDelegate': {
    kind: 6,
    fields: [['hyperliquidChain', 'string'], ['validator', 'address'], ['wei', 'uint64'], ['isUndelegate', 'bool'], ['nonce', 'uint64']],
  },
  'HyperliquidTransaction:UsdClassTransfer': {
    kind: 7,
    fields: [['hyperliquidChain', 'string'], ['amount', 'string'], ['toPerp', 'bool'], ['nonce', 'uint64']],
  },
  'HyperliquidTransaction:ApproveBuilderFee': {
    kind: 8,
    fields: [['hyperliquidChain', 'string'], ['maxFeeRate', 'string'], ['builder', 'address'], ['nonce', 'uint64']],
  },
  'Hyperliquid:AcceptTerms': {
    kind: 9,
    fields: [['hyperliquidChain', 'string'], ['time', 'uint64']],
  },
  'HyperliquidTransaction:SendAsset': {
    kind: 10,
    fields: [
      ['hyperliquidChain', 'string'], ['destination', 'string'], ['sourceDex', 'string'],
      ['destinationDex', 'string'], ['token', 'string'], ['amount', 'string'],
      ['fromSubAccount', 'string'], ['nonce', 'uint64'],
    ],
  },
};

export class Refused extends Error {
  constructor(msg) { super(msg); this.code = 4200; }
}

const parseNonNegBigInt = (v, label = 'number') => {
  if (typeof v === 'bigint') {
    if (v < 0n) throw new Refused(`Negative ${label} in request.`);
    return v;
  }
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0)
      throw new Refused(`Unsafe or negative ${label} in request.`);
    return BigInt(v);
  }
  if (typeof v === 'string') {
    const s = v.trim();
    if (!/^(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(s))
      throw new Refused(`Malformed ${label} in request.`);
    return BigInt(s);
  }
  throw new Refused(`Malformed ${label} in request.`);
};

const u64Checked = (v, label = 'number') => {
  const x = parseNonNegBigInt(v, label);
  if (x >= 1n << 64n)
    throw new Refused(`Unsupported ${label} outside uint64 range.`);
  return u64le(x);
};

const u8Checked = (v, label = 'uint8') => {
  const x = parseNonNegBigInt(v, label);
  if (x > 255n)
    throw new Refused(`Unsupported ${label} outside uint8 range.`);
  return u8(Number(x));
};

const DOMAIN_FIELDS = [
  ['name', 'string'], ['version', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address'], ['salt', 'bytes32'],
];
const sameSchema = (decl, fields) =>
  Array.isArray(decl) && decl.length === fields.length &&
  decl.every((f, i) => f && f.name === fields[i][0] && f.type === fields[i][1]);

const domainSchemaMatches = (td, fields) => {
  const d = td?.domain;
  if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
  const allowed = new Set(fields.map(([n]) => n));
  for (const k of Object.keys(d)) {
    if (d[k] !== undefined && !allowed.has(k)) return false;
  }
  const decl = td.types && Object.hasOwn(td.types, 'EIP712Domain')
    ? td.types.EIP712Domain
    : DOMAIN_FIELDS.filter(([n]) => d[n] !== undefined).map(([name, type]) => ({ name, type }));
  return sameSchema(decl, fields);
};

// eth_signTypedData_v4 -> SIGN_HL payload, for Hyperliquid user actions only.
export function hlTypedDataToRequest(typed, path = DEFAULT_PATH) {
  const td = typeof typed === 'string' ? JSON.parse(typed) : typed;
  if (!td || typeof td !== 'object')
    throw new Refused('Malformed typed data request.');
  const spec = Object.hasOwn(HL_TYPES, td.primaryType) ? HL_TYPES[td.primaryType] : null;
  if (td.domain?.name === 'Exchange')
    throw new Refused('Hyperliquid trading (L1) actions are not signed by the cold key. Approve an agent wallet for trading.');
  if (!spec || td.domain?.name !== 'HyperliquidSignTransaction' || td.domain?.version !== '1' ||
      String(td.domain?.verifyingContract ?? '').toLowerCase() !== ZERO_ADDR ||
      !domainSchemaMatches(td, [['name', 'string'], ['version', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address']]))
    throw new Refused('Ironbond can only sign requests it can fully decode and show you.');
  if (!sameSchema(td.types?.[td.primaryType], spec.fields))
    throw new Refused('Unexpected fields in Hyperliquid request.');
  const m = td.message;
  if (!m || typeof m !== 'object') throw new Refused('Malformed Hyperliquid message.');
  const chain = m.hyperliquidChain;
  if (chain !== 'Mainnet' && chain !== 'Testnet') throw new Refused('Unknown Hyperliquid chain.');
  const reqStr = (v, label) => {
    if (typeof v !== 'string') throw new Refused(`Malformed ${label} in Hyperliquid request.`);
    return v;
  };
  const reqBool = (v, label) => {
    if (typeof v !== 'boolean') throw new Refused(`Malformed ${label} in Hyperliquid request.`);
    return u8(v ? 1 : 0);
  };
  const usesNonce = (spec.kind >= 3 && spec.kind <= 8) || spec.kind === 10;
  let p = concat(
    tlv(T.PATH, path), tlv(T.HL_KIND, u8(spec.kind)), tlv(T.HL_MAINNET, u8(chain === 'Mainnet' ? 1 : 0)),
    tlv(T.HL_SIG_CHAIN, u64Checked(td.domain.chainId, 'chainId')),
    tlv(T.HL_TIME, u64Checked(usesNonce ? m.nonce : m.time, usesNonce ? 'nonce' : 'time')),
  );
  if (spec.kind === 3) {
    p = concat(p, tlv(T.HL_AGENT, reqStr(m.agentAddress, 'agentAddress')),
      tlv(T.HL_AGENT_NAME, reqStr(m.agentName, 'agentName')));
  } else if (spec.kind === 4 || spec.kind === 5) {
    p = concat(p, tlv(T.HL_WEI, u64Checked(m.wei, 'wei')));
  } else if (spec.kind === 6) {
    p = concat(p, tlv(T.HL_DEST, reqStr(m.validator, 'validator')), tlv(T.HL_WEI, u64Checked(m.wei, 'wei')),
      tlv(T.HL_FLAG, reqBool(m.isUndelegate, 'isUndelegate')));
  } else if (spec.kind === 7) {
    p = concat(p, tlv(T.HL_AMOUNT, reqStr(m.amount, 'amount')), tlv(T.HL_FLAG, reqBool(m.toPerp, 'toPerp')));
  } else if (spec.kind === 8) {
    p = concat(p, tlv(T.HL_DEST, reqStr(m.builder, 'builder')), tlv(T.HL_AMOUNT, reqStr(m.maxFeeRate, 'maxFeeRate')));
  } else if (spec.kind === 9) {
    // Hyperliquid:AcceptTerms carries only hyperliquidChain + time (already encoded above).
  } else if (spec.kind === 10) {
    p = concat(p,
      tlv(T.HL_DEST, reqStr(m.destination, 'destination')),
      tlv(T.HL_SRC_DEX, reqStr(m.sourceDex, 'sourceDex')),
      tlv(T.HL_DST_DEX, reqStr(m.destinationDex, 'destinationDex')),
      tlv(T.HL_TOKEN, reqStr(m.token, 'token')),
      tlv(T.HL_AMOUNT, reqStr(m.amount, 'amount')),
      tlv(T.HL_FROM_SUB, reqStr(m.fromSubAccount, 'fromSubAccount')));
  } else {
    p = concat(p, tlv(T.HL_DEST, reqStr(m.destination, 'destination')), tlv(T.HL_AMOUNT, reqStr(m.amount, 'amount')));
    if (spec.kind === 2) p = concat(p, tlv(T.HL_TOKEN, reqStr(m.token, 'token')));
  }
  return { type: MSG.SIGN_HL, payload: p };
}

// Hyperliquid wants signatures as 0x r||s||v (65 bytes).
export function joinSignature({ r, s, v }) {
  return r + s.slice(2) + v.toString(16).padStart(2, '0');
}

// ---- permits (EIP-2612, Permit2 PermitSingle) ----
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const hexBytes = (h, n) => {
  if (typeof h !== 'string' || !/^0x[0-9a-fA-F]+$/.test(h)) throw new Refused('Malformed address in permit.');
  const s = h.slice(2).toLowerCase();
  if (s.length !== n * 2) throw new Refused('Malformed address in permit.');
  return Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));
};
const u256 = (v) => {
  let x = parseNonNegBigInt(v, 'uint256');
  if (x >= 1n << 256n) throw new Refused('Malformed number in permit.');
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
};
// eth_signTypedData_v4 -> SIGN_PERMIT payload, or throws Refused.
export function permitTypedDataToRequest(typed, account, path = DEFAULT_PATH) {
  const td = typeof typed === 'string' ? JSON.parse(typed) : typed;
  if (!td || typeof td !== 'object') throw new Refused('Malformed typed data request.');
  const d = td.domain || {}, m = td.message || {};
  if (td.primaryType === 'Permit' &&
      domainSchemaMatches(td, [['name', 'string'], ['version', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address']]) &&
      sameSchema(td.types?.Permit, [['owner', 'address'], ['spender', 'address'], ['value', 'uint256'], ['nonce', 'uint256'], ['deadline', 'uint256']])) {
    if (typeof d.name !== 'string' || typeof d.version !== 'string')
      throw new Refused('Malformed EIP-2612 permit domain (missing name or version).');
    if (String(m.owner).toLowerCase() !== account.toLowerCase()) throw new Refused('This permit is for a different account.');
    let p = concat(tlv(T.PATH, path), tlv(T.P_KIND, u8(0)), tlv(T.P_CHAIN, u64Checked(d.chainId, 'chainId')),
      tlv(T.P_TOKEN, hexBytes(d.verifyingContract, 20)), tlv(T.P_NAME, d.name),
      tlv(T.P_SPENDER, hexBytes(m.spender, 20)), tlv(T.P_VALUE, u256(m.value)), tlv(T.P_NONCE, u256(m.nonce)),
      tlv(T.P_DEADLINE, u64Checked(m.deadline, 'deadline')), tlv(T.P_VERSION, d.version));
    return { type: MSG.SIGN_PERMIT, payload: p };
  }
  if (td.primaryType === 'PermitSingle' && d.name === 'Permit2' && String(d.verifyingContract).toLowerCase() === PERMIT2 &&
      domainSchemaMatches(td, [['name', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address']]) &&
      sameSchema(td.types?.PermitSingle, [['details', 'PermitDetails'], ['spender', 'address'], ['sigDeadline', 'uint256']]) &&
      sameSchema(td.types?.PermitDetails, [['token', 'address'], ['amount', 'uint160'], ['expiration', 'uint48'], ['nonce', 'uint48']])) {
    const det = m.details || {};
    return {
      type: MSG.SIGN_PERMIT,
      payload: concat(tlv(T.PATH, path), tlv(T.P_KIND, u8(1)), tlv(T.P_CHAIN, u64Checked(d.chainId, 'chainId')),
        tlv(T.P_TOKEN, hexBytes(det.token, 20)), tlv(T.P_SPENDER, hexBytes(m.spender, 20)),
        tlv(T.P_VALUE, u256(det.amount)), tlv(T.P_NONCE, u256(det.nonce)),
        tlv(T.P_DEADLINE, u64Checked(m.sigDeadline, 'sigDeadline')),
        tlv(T.P_EXPIRATION, u64Checked(det.expiration, 'expiration'))),
    };
  }
  throw new Refused('Ironbond can only sign requests it can fully decode and show you.');
}

// ---- OpenSea Seaport 1.6 (OrderComponents) ----
const SEAPORT_1_6 = '0x0000000000000068f116a894984e2db1123eb395';
const u64Safe = (v) => u64Checked(v, 'Seaport field');

export function seaportTypedDataToRequest(typed, account, path = DEFAULT_PATH) {
  const td = typeof typed === 'string' ? JSON.parse(typed) : typed;
  if (!td || typeof td !== 'object') throw new Refused('Malformed typed data request.');
  const d = td.domain || {}, m = td.message || {};
  if (td.primaryType !== 'OrderComponents' || d.name !== 'Seaport' || String(d.version) !== '1.6' ||
      String(d.verifyingContract).toLowerCase() !== SEAPORT_1_6 ||
      !domainSchemaMatches(td, [['name', 'string'], ['version', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address']]) ||
      !sameSchema(td.types?.OrderComponents, [
        ['offerer', 'address'], ['zone', 'address'], ['offer', 'OfferItem[]'], ['consideration', 'ConsiderationItem[]'],
        ['orderType', 'uint8'], ['startTime', 'uint256'], ['endTime', 'uint256'], ['zoneHash', 'bytes32'],
        ['salt', 'uint256'], ['conduitKey', 'bytes32'], ['counter', 'uint256'],
      ]) ||
      !sameSchema(td.types?.OfferItem, [
        ['itemType', 'uint8'], ['token', 'address'], ['identifierOrCriteria', 'uint256'],
        ['startAmount', 'uint256'], ['endAmount', 'uint256'],
      ]) ||
      !sameSchema(td.types?.ConsiderationItem, [
        ['itemType', 'uint8'], ['token', 'address'], ['identifierOrCriteria', 'uint256'],
        ['startAmount', 'uint256'], ['endAmount', 'uint256'], ['recipient', 'address'],
      ]))
    throw new Refused('Ironbond can only sign Seaport 1.6 OrderComponents it can fully decode.');
  if (String(m.offerer).toLowerCase() !== account.toLowerCase())
    throw new Refused('This Seaport order is for a different account.');
  const offer = Array.isArray(m.offer) ? m.offer : [];
  const consid = Array.isArray(m.consideration) ? m.consideration : [];
  if (offer.length < 1 || offer.length > 2 || consid.length > 4)
    throw new Refused('Seaport order has too many (or zero) items to clear-sign.');
  const parts = [
    u64Checked(d.chainId, 'chainId'),
    hexBytes(m.zone, 20),
    u8Checked(m.orderType, 'orderType'),
    u64Safe(m.startTime),
    u64Safe(m.endTime),
    hexBytes(m.zoneHash, 32),
    u256(m.salt),
    hexBytes(m.conduitKey, 32),
    u256(m.counter),
    u8(offer.length),
    u8(consid.length),
  ];
  for (const it of offer) {
    if (!it || typeof it !== 'object') throw new Refused('Malformed Seaport offer item.');
    parts.push(u8Checked(it.itemType, 'itemType'), hexBytes(it.token, 20), u256(it.identifierOrCriteria),
      u256(it.startAmount), u256(it.endAmount));
  }
  for (const it of consid) {
    if (!it || typeof it !== 'object') throw new Refused('Malformed Seaport consideration item.');
    parts.push(u8Checked(it.itemType, 'itemType'), hexBytes(it.token, 20), u256(it.identifierOrCriteria),
      u256(it.startAmount), u256(it.endAmount), hexBytes(it.recipient, 20));
  }
  return { type: MSG.SIGN_SEAPORT, payload: concat(tlv(T.PATH, path), tlv(T.RAW, concat(...parts))) };
}

// ---- transactions: minimal RLP for EIP-1559 ----
function rlpLength(len, offset) {
  if (len < 56) return Uint8Array.of(offset + len);
  const bytes = [];
  for (let n = len; n > 0; n = Math.floor(n / 256)) bytes.unshift(n & 0xff);
  return Uint8Array.of(offset + 55 + bytes.length, ...bytes);
}
export function rlpEncode(item) {
  if (Array.isArray(item)) {
    const body = concat(...item.map(rlpEncode));
    return concat(rlpLength(body.length, 0xc0), body);
  }
  if (item.length === 1 && item[0] < 0x80) return item;
  return concat(rlpLength(item.length, 0x80), item);
}
// Unsigned integers as minimal big-endian bytes (0 -> empty).
export function intBytes(v) {
  let x = parseNonNegBigInt(v, 'integer');
  const out = [];
  while (x > 0n) { out.unshift(Number(x & 0xffn)); x >>= 8n; }
  return Uint8Array.from(out);
}
const hexToBytes = (h, exactBytes = null) => {
  if (h === undefined || h === null || h === '' || h === '0x') {
    if (exactBytes !== null && exactBytes !== 0) throw new Refused('Malformed hex value.');
    return new Uint8Array(0);
  }
  if (typeof h !== 'string') throw new Refused('Malformed hex value.');
  const s = h;
  if (!/^0x([0-9a-fA-F]{2})*$/.test(s)) throw new Refused('Malformed hex value.');
  const raw = s.slice(2);
  if (exactBytes !== null && raw.length !== exactBytes * 2) throw new Refused('Malformed hex length.');
  return Uint8Array.from(raw.match(/../g) || [], (b) => parseInt(b, 16));
};
function fields(tx) {
  return [intBytes(tx.chainId), intBytes(tx.nonce), intBytes(tx.maxPriorityFeePerGas), intBytes(tx.maxFeePerGas),
    intBytes(tx.gas), hexToBytes(tx.to, 20), intBytes(tx.value ?? 0), hexToBytes(tx.data), []];
}
// 0x02 || rlp([...]): what the device decodes and signs.
export function unsignedTx(tx) {
  return concat(Uint8Array.of(2), rlpEncode(fields(tx)));
}
// The broadcastable transaction, with the device's signature appended.
export function signedTx(tx, { r, s, v }) {
  return concat(Uint8Array.of(2), rlpEncode([...fields(tx), intBytes(v), intBytes(BigInt(r)), intBytes(BigInt(s))]));
}

// ---- Safe generic scalar-only EIP-712 clear-signing fallback ----
const GEN_DENY_EXACT_TYPES = new Set(['eip712domain', 'exchange', 'agent']);
const GEN_DENY_TYPE_STEMS = [
  'permit', 'order', 'delegat', 'authorization', 'approve', 'approval',
  'withsig', 'operator', 'withdraw', 'transfer', 'swap', 'execute',
  'safe', 'seaport', 'hyperliquid', 'metatx', 'metatransaction',
  'forward', 'userop', 'dydx', 'derive', 'onboarding',
];
const GEN_DENY_DOMAIN_STEMS = [
  'hyperliquid', 'seaport', 'permit2', 'safe', 'exchange',
  'zeroex', 'comet', 'aave', '1inch', 'cow', 'blur', 'dydx',
];
const GEN_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]{0,26}$/;
const GEN_PRINTABLE_RE = /^[\x20-\x7e]*$/;
const GEN_HEX_HASH_RE = /[0-9a-fA-F]{32,}/;
const GEN_UINT_MAX = (1n << 64n) - 1n;
const GEN_INT_MIN = -(1n << 63n);
const GEN_INT_MAX = (1n << 63n) - 1n;
const GEN_DOM_SPEC = [
  ['name', 'string', 0x01],
  ['version', 'string', 0x02],
  ['chainId', 'uint256', 0x04],
  ['verifyingContract', 'address', 0x08],
];

const isGenPrimitiveName = (t) => {
  const l = t.toLowerCase();
  return l === 'string' || l === 'address' || l === 'bool' ||
    l.startsWith('bytes') || l.startsWith('uint') || l.startsWith('int');
};

const parseSignedBigInt = (v, label = 'integer') => {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Refused(`Unsafe ${label} in typed data.`);
    return BigInt(v);
  }
  if (typeof v === 'string') {
    const s = v.trim();
    if (/^(?:-?[0-9]+|0x[0-9a-fA-F]+)$/.test(s)) return BigInt(s);
  }
  throw new Refused(`Malformed ${label} in typed data.`);
};

const u16le = (v) => Uint8Array.of(v & 0xff, (v >> 8) & 0xff);

// eth_signTypedData_v4 -> MSG.SIGN_EIP712 payload for flat scalar-only schemas.
// Hard-refuses opaque bytes/bytesN, arrays, nested structs, domain salt, third-party
// addresses, >64-bit integer values, hex runs >= 32 chars, and any high-risk /
// dedicated-decoder primary type or domain.
export function genericTypedDataToRequest(typed, account, path = DEFAULT_PATH) {
  const td = typeof typed === 'string' ? JSON.parse(typed) : typed;
  if (!td || typeof td !== 'object' || Array.isArray(td))
    throw new Refused('Malformed typed data request.');
  if (typeof account !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(account))
    throw new Refused('Missing signer account for EIP-712 request.');
  const signerLower = account.toLowerCase();
  const d = td.domain, m = td.message, types = td.types;
  if (!d || typeof d !== 'object' || Array.isArray(d))
    throw new Refused('Missing EIP-712 domain.');
  if (!m || typeof m !== 'object' || Array.isArray(m))
    throw new Refused('Missing EIP-712 message.');
  if (!types || typeof types !== 'object' || Array.isArray(types))
    throw new Refused('Missing EIP-712 types.');

  // Validate domain fields: canonical subset of [name, version, chainId, verifyingContract] only (no salt).
  const allowedDomKeys = new Set(GEN_DOM_SPEC.map(([k]) => k));
  for (const k of Object.keys(d)) {
    if (d[k] !== undefined && !allowedDomKeys.has(k))
      throw new Refused(`Unsupported EIP-712 domain field "${k}" (salt/opaque domain fields refused).`);
  }
  const presentDom = GEN_DOM_SPEC.filter(([k]) => d[k] !== undefined);
  if (!presentDom.length || d.name === undefined)
    throw new Refused('EIP-712 domain name is required.');
  if (Object.hasOwn(types, 'EIP712Domain') && !sameSchema(types.EIP712Domain, presentDom.map(([k, t]) => [k, t])))
    throw new Refused('Unsupported EIP-712 domain schema.');

  if (typeof d.name !== 'string' || !d.name.length || d.name.length > 64 || !GEN_PRINTABLE_RE.test(d.name))
    throw new Refused('Invalid EIP-712 domain name.');
  const domLower = d.name.toLowerCase();
  if (GEN_DENY_DOMAIN_STEMS.some((s) => domLower.includes(s)))
    throw new Refused(`Domain "${d.name}" must use its dedicated Ironbond clear-signer.`);

  const pt = td.primaryType;
  if (typeof pt !== 'string' || !GEN_IDENT_RE.test(pt))
    throw new Refused('Invalid EIP-712 primaryType.');
  const ptLower = pt.toLowerCase();
  if (isGenPrimitiveName(pt) || GEN_DENY_EXACT_TYPES.has(ptLower) || GEN_DENY_TYPE_STEMS.some((s) => ptLower.includes(s)))
    throw new Refused(`Type "${pt}" requires a dedicated clear-signer and is refused by generic fallback.`);

  const decl = Object.hasOwn(types, pt) ? types[pt] : null;
  if (!Array.isArray(decl) || decl.length === 0 || decl.length > 10)
    throw new Refused('Generic EIP-712 supports 1..10 flat scalar fields only.');

  const enc = new TextEncoder();
  const parts = [];
  let dmask = 0;
  for (const [, , bit] of presentDom) dmask |= bit;
  parts.push(u8(1), u8(dmask));

  const nameBytes = enc.encode(d.name);
  parts.push(u8(nameBytes.length), nameBytes);

  if (d.version !== undefined) {
    if (typeof d.version !== 'string' || !d.version.length || d.version.length > 32 || !GEN_PRINTABLE_RE.test(d.version))
      throw new Refused('Invalid EIP-712 domain version.');
    const vb = enc.encode(d.version);
    parts.push(u8(vb.length), vb);
  }
  if (d.chainId !== undefined) {
    const cid = parseNonNegBigInt(d.chainId, 'chainId');
    if (cid === 0n || cid >= 1n << 64n) throw new Refused('Unsupported EIP-712 chainId.');
    parts.push(u64le(cid));
  }
  if (d.verifyingContract !== undefined) {
    parts.push(hexToBytes(d.verifyingContract, 20));
  }

  const ptBytes = enc.encode(pt);
  parts.push(u8(ptBytes.length), ptBytes, u8(decl.length));

  const seen = new Set();
  for (const f of decl) {
    if (!f || typeof f.name !== 'string' || typeof f.type !== 'string')
      throw new Refused('Malformed EIP-712 field declaration.');
    if (!GEN_IDENT_RE.test(f.name) || seen.has(f.name))
      throw new Refused(`Invalid or duplicate EIP-712 field "${f.name}".`);
    seen.add(f.name);
    if (!Object.hasOwn(m, f.name) || m[f.name] === undefined || m[f.name] === null)
      throw new Refused(`Missing EIP-712 field "${f.name}".`);
    const v = m[f.name];
    const fnBytes = enc.encode(f.name);

    if (f.type === 'string') {
      if (typeof v !== 'string' || v.length > 96 || !GEN_PRINTABLE_RE.test(v))
        throw new Refused(`Invalid or non-printable string in field "${f.name}".`);
      if (GEN_HEX_HASH_RE.test(v))
        throw new Refused(`Opaque hex hash in field "${f.name}" (blind signing refused).`);
      const vb = enc.encode(v);
      parts.push(u8(1), u8(0), u8(fnBytes.length), fnBytes, u16le(vb.length), vb);
    } else if (f.type === 'address') {
      const ab = hexToBytes(v, 20);
      if (String(v).toLowerCase() !== signerLower)
        throw new Refused(`Third-party address in generic EIP-712 field "${f.name}" requires a dedicated clear-signer.`);
      parts.push(u8(2), u8(0), u8(fnBytes.length), fnBytes, u16le(20), ab);
    } else if (f.type === 'bool') {
      if (typeof v !== 'boolean') throw new Refused(`Invalid bool in field "${f.name}".`);
      parts.push(u8(3), u8(0), u8(fnBytes.length), fnBytes, u16le(1), u8(v ? 1 : 0));
    } else if (/^uint([1-9]\d*)$/.test(f.type)) {
      const bits = Number(f.type.slice(4));
      if (bits < 8 || bits > 256 || bits % 8 !== 0)
        throw new Refused(`Unsupported EIP-712 type "${f.type}".`);
      const x = parseNonNegBigInt(v, f.name);
      if (x >= 1n << BigInt(bits))
        throw new Refused(`Value in "${f.name}" exceeds ${f.type}.`);
      if (x > GEN_UINT_MAX)
        throw new Refused(`Value in "${f.name}" exceeds 64-bit safe generic limit.`);
      const wb = new Uint8Array(32);
      let tmp = x;
      for (let i = 31; i >= 0; i--, tmp >>= 8n) wb[i] = Number(tmp & 0xffn);
      parts.push(u8(4), u8(bits / 8), u8(fnBytes.length), fnBytes, u16le(32), wb);
    } else if (/^int([1-9]\d*)$/.test(f.type)) {
      const bits = Number(f.type.slice(3));
      if (bits < 8 || bits > 256 || bits % 8 !== 0)
        throw new Refused(`Unsupported EIP-712 type "${f.type}".`);
      const x = parseSignedBigInt(v, f.name);
      const min = -(1n << BigInt(bits - 1));
      const max = (1n << BigInt(bits - 1)) - 1n;
      if (x < min || x > max)
        throw new Refused(`Value in "${f.name}" out of ${f.type} range.`);
      if (x < GEN_INT_MIN || x > GEN_INT_MAX)
        throw new Refused(`Value in "${f.name}" exceeds 64-bit safe generic limit.`);
      const wb = new Uint8Array(32);
      let tmp = BigInt.asUintN(256, x);
      for (let i = 31; i >= 0; i--, tmp >>= 8n) wb[i] = Number(tmp & 0xffn);
      parts.push(u8(5), u8(bits / 8), u8(fnBytes.length), fnBytes, u16le(32), wb);
    } else {
      throw new Refused(`Unsupported EIP-712 field type "${f.type}" (opaque bytes, arrays, and nested structs are refused).`);
    }
  }

  const raw = concat(...parts);
  if (raw.length > 920)
    throw new Refused('Generic EIP-712 payload too large for device.');
  return { type: MSG.SIGN_EIP712, payload: concat(tlv(T.PATH, path), tlv(T.RAW, raw)) };
}

// ---- personal_sign ----
const SIWE_TAIL = ' wants you to sign in with your Ethereum account:';
// personal_sign params: [message, address]. message is 0x-hex (as most dapps send) or text.
export function messageBytes(message) {
  const m = String(message);
  if (/^0x([0-9a-fA-F]{2})*$/.test(m)) return Uint8Array.from(m.slice(2).match(/../g) || [], (b) => parseInt(b, 16));
  return new TextEncoder().encode(m);
}
function parseOrigin(raw, allowBareHost = false) {
  if (typeof raw !== 'string' || !raw.length) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
  if (!hasScheme && !allowBareHost) return null;
  try {
    const u = new URL(hasScheme ? raw : `https://${raw}`);
    if (u.username || u.password || (!hasScheme && (u.pathname !== '/' || u.search || u.hash))) return null;
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const defPort = u.protocol === 'https:' ? '443' : '80';
    return {
      schemeExplicit: hasScheme,
      protocol: u.protocol,
      hostname: u.hostname.toLowerCase(),
      port: u.port || defPort,
      explicitPort: u.port || '',
    };
  } catch {
    return null;
  }
}
// origin: the page asking (e.g. "https://app.example.com"). A sign-in message for another
// site is refused here: that's the phishing case the device can't see on its own.
// relayedBy: set for requests from an app connected over WalletConnect (Rabby).
// Then we can't know which website asked, so the sign-in domain isn't checked
// here (the device shows it, and Rabby checks it against the site it serves).
export function personalSignToRequest(message, origin, path = DEFAULT_PATH, relayedBy = null) {
  const bytes = messageBytes(message);
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  const first = text.split('\n', 1)[0];
  if (first.endsWith(SIWE_TAIL) && !relayedBy) {
    const rawDomain = first.slice(0, -SIWE_TAIL.length);
    const dom = parseOrigin(rawDomain, true);
    const org = parseOrigin(origin, false);
    const isLocal = org && (org.hostname === 'localhost' || org.hostname === '127.0.0.1');
    const portMatches = dom && org && (
      dom.schemeExplicit ? dom.port === org.port
        : (dom.explicitPort ? dom.explicitPort === org.port : org.explicitPort === '')
    );
    const schemeMatches = dom && org && (
      dom.schemeExplicit ? dom.protocol === org.protocol : (org.protocol === 'https:' || isLocal)
    );
    if (!dom || !org || dom.hostname !== org.hostname || !portMatches || !schemeMatches)
      throw new Refused(`This sign-in message is for ${rawDomain}, but the page asking is ${origin}. Possible phishing.`);
  }
  return { type: MSG.SIGN_MESSAGE, payload: concat(tlv(T.PATH, path), tlv(T.MSG, bytes)), bytes };
}

// The device tab's warning for an account with code (see checkAccount in background.js).
export function codeWarning(code, address, chainName) {
  code = String(code ?? '0x').toLowerCase();
  if (/^0xef0100[0-9a-f]{40}$/.test(code))
    return `Your account ${address} is delegated (EIP-7702) on ${chainName} to contract 0x${code.slice(8)}. ` +
      'That contract now controls the account and decides which signatures count. ' +
      "If you didn't set this up on purpose, treat the account as compromised and move funds to a fresh one.";
  if (code !== '0x' && code !== '')
    return `Your account ${address} has contract code on ${chainName}. Signatures for it may be judged by that code, not by your key.`;
  return null;
}
