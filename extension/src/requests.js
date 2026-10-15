// Turn EIP-1193 requests into device requests. Only schemas the device can
// clear-sign are mapped; everything else is refused here, before it reaches
// the device. (The device re-validates everything; this is not a trust boundary.)
import { MSG, T, concat, tlv, u8, u64le } from './proto.js';

export const DEFAULT_PATH = "m/44'/60'/0'/0/0";

const HL_TYPES = {
  'HyperliquidTransaction:Withdraw': { kind: 0, fields: ['hyperliquidChain', 'destination', 'amount', 'time'] },
  'HyperliquidTransaction:UsdSend': { kind: 1, fields: ['hyperliquidChain', 'destination', 'amount', 'time'] },
  'HyperliquidTransaction:SpotSend': { kind: 2, fields: ['hyperliquidChain', 'destination', 'token', 'amount', 'time'] },
  'HyperliquidTransaction:ApproveAgent': { kind: 3, fields: ['hyperliquidChain', 'agentAddress', 'agentName', 'nonce'] },
};

export class Refused extends Error {
  constructor(msg) { super(msg); this.code = 4200; }
}

// eth_signTypedData_v4 -> SIGN_HL payload, for Hyperliquid user actions only.
export function hlTypedDataToRequest(typed, path = DEFAULT_PATH) {
  const td = typeof typed === 'string' ? JSON.parse(typed) : typed;
  const spec = HL_TYPES[td.primaryType];
  if (td.domain?.name === 'Exchange')
    throw new Refused('Hyperliquid trading (L1) actions are not signed by the cold key. Approve an agent wallet for trading.');
  if (!spec || td.domain?.name !== 'HyperliquidSignTransaction' || td.domain?.version !== '1')
    throw new Refused('Clearsign can only sign requests it can fully decode and show you.');
  const declared = (td.types[td.primaryType] || []).map((f) => f.name);
  if (JSON.stringify(declared) !== JSON.stringify(spec.fields))
    throw new Refused('Unexpected fields in Hyperliquid request.');
  const m = td.message;
  const chain = m.hyperliquidChain;
  if (chain !== 'Mainnet' && chain !== 'Testnet') throw new Refused('Unknown Hyperliquid chain.');
  let p = concat(
    tlv(T.PATH, path), tlv(T.HL_KIND, u8(spec.kind)), tlv(T.HL_MAINNET, u8(chain === 'Mainnet' ? 1 : 0)),
    tlv(T.HL_SIG_CHAIN, u64le(BigInt(td.domain.chainId))),
    tlv(T.HL_TIME, u64le(BigInt(spec.kind === 3 ? m.nonce : m.time))),
  );
  if (spec.kind === 3) {
    p = concat(p, tlv(T.HL_AGENT, String(m.agentAddress)), tlv(T.HL_AGENT_NAME, String(m.agentName ?? '')));
  } else {
    p = concat(p, tlv(T.HL_DEST, String(m.destination)), tlv(T.HL_AMOUNT, String(m.amount)));
    if (spec.kind === 2) p = concat(p, tlv(T.HL_TOKEN, String(m.token)));
  }
  return { type: MSG.SIGN_HL, payload: p };
}

// Hyperliquid wants signatures as 0x r||s||v (65 bytes).
export function joinSignature({ r, s, v }) {
  return r + s.slice(2) + v.toString(16).padStart(2, '0');
}
