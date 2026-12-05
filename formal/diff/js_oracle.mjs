// Differential-testing JS oracle importing the ACTUAL shipping Chrome extension
// modules (extension/src/eip712.js, requests.js, keccak.js).
import readline from 'node:readline';
import { hashTypedData, personalDigest } from '../../extension/src/eip712.js';
import { keccak256 } from '../../extension/src/keccak.js';
import {
  hlTypedDataToRequest,
  permitTypedDataToRequest,
  seaportTypedDataToRequest,
  unsignedTx,
  personalSignToRequest,
} from '../../extension/src/requests.js';

const toHex = (u8) => Buffer.from(u8).toString('hex');

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  const req = JSON.parse(line);
  try {
    if (req.kind === 'EVM') {
      const raw = unsignedTx(req.tx);
      const digest = keccak256(raw);
      console.log(JSON.stringify({ ok: true, raw_hex: toHex(raw), digest_hex: toHex(digest) }));
    } else if (req.kind === 'HL') {
      const { payload } = hlTypedDataToRequest(req.typed);
      const digest = hashTypedData(req.typed);
      console.log(JSON.stringify({ ok: true, tlv_hex: toHex(payload), digest_hex: toHex(digest) }));
    } else if (req.kind === 'PERMIT') {
      const { payload } = permitTypedDataToRequest(req.typed, req.account);
      const digest = hashTypedData(req.typed);
      console.log(JSON.stringify({ ok: true, tlv_hex: toHex(payload), digest_hex: toHex(digest) }));
    } else if (req.kind === 'SEAPORT') {
      const { payload } = seaportTypedDataToRequest(req.typed, req.account);
      const digest = hashTypedData(req.typed);
      console.log(JSON.stringify({ ok: true, tlv_hex: toHex(payload), digest_hex: toHex(digest) }));
    } else if (req.kind === 'MSG') {
      const { bytes } = personalSignToRequest(req.message, req.origin ?? 'https://app.example.com');
      const digest = personalDigest(bytes);
      console.log(JSON.stringify({ ok: true, msg_hex: toHex(bytes), digest_hex: toHex(digest) }));
    } else {
      console.log(JSON.stringify({ ok: false, error: `unknown kind ${req.kind}` }));
    }
  } catch (err) {
    console.log(JSON.stringify({ ok: false, error: err?.message || String(err) }));
  }
}
