// Unit & end-to-end tests for extension/src/monero.js and XMR TLV decoding in proto.js.
import assert from 'node:assert/strict';
import http from 'node:http';
import { keccak256 } from '../src/keccak.js';
import {
  L, bytesToHex, bytesToLeBigInt, daemonGetInfo, daemonIsKeyImageSpent,
  edAdd, edDecode, edEncode, edMul, edMul8, edMulG, formatXmr, hashToScalar,
  hexToBytes, isLocalDaemonUrl, normalizeDaemonUrl, parseTxExtra,
  scalarToBytes, scanMoneroChain, scanTransaction, summarizeOutputs,
  varint, xmrBuildSubaddressTable, xmrCommitment, xmrDecodeAddress,
  xmrVerifyViewKey, xmrViewTag,
} from '../src/monero.js';
import { MSG, T, concat, decodeResponse, tlv, u8 } from '../src/proto.js';

const enc = new TextEncoder();

// Official Trezor + monero-python vectors (mirror of firmware/tests/xmr_vectors.h).
const VECTORS = [
  {
    acct: 0,
    addr: '4Ahp23WfMrMFK3wYL2hLWQFGt87ZTeRkufS6JoQZu6MEFDokAQeGWmu9MA3GFq1yVLSJQbKJqVAn9F9DLYGpRzRAEXqAXKM',
    viewKey: '8722520a581e2a50cc1adab4a1692401effd37b0d63b9d9b60fd7f34ea2b950e',
    sub01: '88kwZaLw7qv9Zc2oPM1rGbdGvFs4iZB7xgV8F2oHu9Mx3zQ28ADWbav9jTZFGZiTaffcWV6etm2oqKPneDQDijn648aaLDW',
    sub07: '84dHA4abr1wY7XawcTEmscW8VZTgZoPWMAHkd2HLiRxM5J2jgkF924JAuJZxUZVhQ7Jffzb4wE1iRDFiyWseF4BJQRVVaEg',
  },
  {
    acct: 1,
    addr: '44iAazhoAkv5a5RqLNVyh82a1n3ceNggmN4Ho7bUBJ14WkEVR8uFTe9f7v5rNnJ2kEbVXxfXiRzsD5Jtc6NvBi4D6WNHPie',
    viewKey: '1f70b7d9e86c11b7a5bee883b75c43d6be189c8f812726ea1ecd94b06bb7db04',
    sub01: '84AxZu7xYb7fi7hnQrgTBdHFyP2xz6vdrZbLaJxbe73JJTWj6JG4cV8cbNnEhMvvi9PxSHvGnXQiaaLf2HNXJfzFKtWqk3H',
    sub07: '88rg5XkPSkH2LLkDQcuRxbJnvHrQjqQBC2C22jsuXEdPbB3dGMWDShRakH4g2H8gssbgFJybc5TU881EWc9FssvoCMidE9H',
  },
  {
    acct: 2,
    addr: '47ejhmbZ4wHUhXaqA4b7PN667oPMkokf4ZkNdWrMSPy9TNaLVr7vLqVUQHh2MnmaAEiyrvLsX8xUf99q3j1iAeMV8YvSFcH',
    viewKey: 'e0671fbed2c9231fe4f286962862813a4a4d153c793bf5d0e3742119723f3000',
    sub01: '8ABZ3aZZRJUSAFSsMPDkSTdatGtdgrZbFe8dRAH6bUbz4fUDCpRaAkaDsSfmaWGHr6Y9YoMwMXLdh65MPhpU1ivrMyubKG8',
    sub07: '86PWvjgXobtNJLBzsai6xbXkA99TYahHhGTJRSck4GkfV9ojFZCw5mXQRrKUvXU1u7ZrgmyLYWjZWSnXBkNk7aq5PTu26HB',
  },
];

function u64leBytes(v) {
  let x = BigInt(v);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}

// Build a real Monero RingCT v2 output (or tampered output for negative security tests).
function buildOutput({
  destAddr, rScalar, outIndex, amount,
  withViewTag = true, flipViewTag = false,
  commitAmount = amount, rctV1 = false, coinbase = false,
}) {
  const dec = xmrDecodeAddress(destAddr);
  assert.ok(dec, 'destAddr must decode');
  const Dpt = edDecode(dec.spendPub);
  const Cpt = edDecode(dec.viewPub);
  // Per Monero protocol: for subaddresses R = r*D, for primary addresses R = r*G.
  const R = edEncode(dec.kind === 'subaddress' ? edMul(Dpt, rScalar) : edMulG(rScalar));
  const deriv = edEncode(edMul8(edMul(Cpt, rScalar)));
  const s = hashToScalar(concat(deriv, varint(outIndex)));
  const outKey = edEncode(edAdd(edMulG(s), Dpt));
  const vt = xmrViewTag(deriv, outIndex) ^ (flipViewTag ? 0x01 : 0x00);

  const vout = {
    amount: coinbase ? Number(amount) : 0,
    target: withViewTag
      ? { tagged_key: { key: bytesToHex(outKey), view_tag: vt.toString(16).padStart(2, '0') } }
      : { key: bytesToHex(outKey) },
  };

  if (coinbase) return { R, vout, ecdh: null, outPk: null };

  const sBytes = scalarToBytes(s);
  if (!rctV1) {
    const amtKey = keccak256(concat(enc.encode('amount'), sBytes));
    const plain = u64leBytes(amount);
    const encAmt = new Uint8Array(8);
    for (let i = 0; i < 8; i++) encAmt[i] = plain[i] ^ amtKey[i];
    const mask = hashToScalar(concat(enc.encode('commitment_mask'), sBytes));
    const outPk = bytesToHex(xmrCommitment(mask, BigInt(commitAmount)));
    return { R, vout, ecdh: { amount: bytesToHex(encAmt) }, outPk };
  }

  // Legacy RingCT v1 (32-byte encrypted mask & amount).
  const h1 = hashToScalar(sBytes);
  const h2 = hashToScalar(scalarToBytes(h1));
  const mask = 1234567890123456789n;
  const encMask = scalarToBytes((mask + h1) % L);
  const encAmt = scalarToBytes((BigInt(amount) + h2) % L);
  const outPk = bytesToHex(xmrCommitment(mask, BigInt(commitAmount)));
  return { R, vout, ecdh: { mask: bytesToHex(encMask), amount: bytesToHex(encAmt) }, outPk };
}

// 1. Address decoding, view-key verification, and subaddress table vs official vectors.
{
  for (const v of VECTORS) {
    const dec = xmrDecodeAddress(v.addr);
    assert.equal(dec?.kind, 'standard');
    const vk = hexToBytes(v.viewKey);
    assert.equal(xmrVerifyViewKey(v.addr, vk), true, `account ${v.acct} view key must verify`);

    // Wrong view key must fail verification.
    const badVk = vk.slice();
    badVk[0] ^= 0x01;
    assert.equal(xmrVerifyViewKey(v.addr, badVk), false);
    assert.equal(xmrVerifyViewKey(v.addr, vk.subarray(0, 31)), false);

    // Subaddress table must match official monero-python subaddresses 0/1 and 0/7.
    const table = xmrBuildSubaddressTable(dec.spendPub, vk, 10);
    assert.deepEqual(table.get(bytesToHex(dec.spendPub)), { major: 0, minor: 0 });
    const d01 = xmrDecodeAddress(v.sub01);
    const d07 = xmrDecodeAddress(v.sub07);
    assert.equal(d01?.kind, 'subaddress');
    assert.equal(d07?.kind, 'subaddress');
    assert.deepEqual(table.get(bytesToHex(d01.spendPub)), { major: 0, minor: 1 });
    assert.deepEqual(table.get(bytesToHex(d07.spendPub)), { major: 0, minor: 7 });
  }
  // Cross-account view key mismatch must fail.
  assert.equal(xmrVerifyViewKey(VECTORS[0].addr, hexToBytes(VECTORS[1].viewKey)), false);
  // Corrupted address checksum must return null.
  const broken = VECTORS[0].addr.slice(0, -1) + (VECTORS[0].addr.endsWith('M') ? 'N' : 'M');
  assert.equal(xmrDecodeAddress(broken), null);
  assert.equal(xmrDecodeAddress('not-a-monero-address'), null);
}

// 2. parseTxExtra: padding, multiple 0x01, 2-byte varint nonce, merge-mining, minergate, 0x04 additionals.
{
  const R1 = new Uint8Array(32).fill(0x11);
  const R2 = new Uint8Array(32).fill(0x22);
  const A0 = new Uint8Array(32).fill(0xa0);
  const A1 = new Uint8Array(32).fill(0xa1);
  const longNonce = new Uint8Array(130).fill(0x55); // varint length = [0x82, 0x01] (2 bytes!)
  const extra = concat(
    Uint8Array.of(0x00, 0x00),
    Uint8Array.of(0x02), varint(longNonce.length), longNonce,
    Uint8Array.of(0x01), R1,
    Uint8Array.of(0x03, 0x04, 1, 2, 3, 4),
    Uint8Array.of(0xde, 0x02, 9, 9),
    Uint8Array.of(0x01), R2,
    Uint8Array.of(0x04, 0x02), A0, A1,
  );
  const parsed = parseTxExtra(extra);
  assert.equal(parsed.mains.length, 2);
  assert.equal(bytesToHex(parsed.mains[0]), bytesToHex(R1));
  assert.equal(bytesToHex(parsed.mains[1]), bytesToHex(R2));
  assert.equal(parsed.additionals.length, 2);
  assert.equal(bytesToHex(parsed.additionals[0]), bytesToHex(A0));
  assert.equal(bytesToHex(parsed.additionals[1]), bytesToHex(A1));

  // Truncated extra must not throw.
  assert.deepEqual(parseTxExtra(Uint8Array.of(0x01, 0xaa, 0xbb)), { mains: [], additionals: [] });
}

// 3. scanTransaction: primary, subaddress, RingCT v1 & v2, coinbase, view-tag filter, and spoofed-commitment rejection.
{
  const acct = VECTORS[0];
  const dec = xmrDecodeAddress(acct.addr);
  const vk = hexToBytes(acct.viewKey);
  const vkScalar = bytesToLeBigInt(vk);
  const subTable = xmrBuildSubaddressTable(dec.spendPub, vk, 10);

  // RingCT v2 primary output with view tag.
  const o1 = buildOutput({ destAddr: acct.addr, rScalar: 1001n, outIndex: 0, amount: 1_250_000_000_000n });
  const tx1 = {
    vin: [{ key: { amount: 0 } }],
    vout: [o1.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), o1.R)),
    rct_signatures: { type: 6, ecdhInfo: [o1.ecdh], outPk: [o1.outPk] },
  };
  const found1 = scanTransaction(tx1, { txHash: '11'.repeat(32), height: 105 }, vkScalar, subTable);
  assert.equal(found1.length, 1);
  assert.equal(found1[0].amount, 1_250_000_000_000n);
  assert.equal(found1[0].major, 0);
  assert.equal(found1[0].minor, 0);

  // Legacy RingCT v1 output without view tag.
  const oV1 = buildOutput({
    destAddr: acct.addr, rScalar: 1002n, outIndex: 0, amount: 42_000_000_000n,
    withViewTag: false, rctV1: true,
  });
  const txV1 = {
    vin: [{ key: { amount: 0 } }],
    vout: [oV1.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), oV1.R)),
    rct_signatures: { type: 2, ecdhInfo: [oV1.ecdh], outPk: [oV1.outPk] },
  };
  const foundV1 = scanTransaction(txV1, { txHash: '22'.repeat(32), height: 50 }, vkScalar, subTable);
  assert.equal(foundV1.length, 1);
  assert.equal(foundV1[0].amount, 42_000_000_000n);

  // Flipped view tag must be skipped.
  const oBadVt = buildOutput({
    destAddr: acct.addr, rScalar: 1003n, outIndex: 0, amount: 1_000_000_000_000n,
    flipViewTag: true,
  });
  const txBadVt = {
    vin: [{ key: { amount: 0 } }],
    vout: [oBadVt.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), oBadVt.R)),
    rct_signatures: { type: 6, ecdhInfo: [oBadVt.ecdh], outPk: [oBadVt.outPk] },
  };
  assert.equal(scanTransaction(txBadVt, { txHash: '33'.repeat(32), height: 106 }, vkScalar, subTable).length, 0);

  // SECURITY: Malicious node spoofing decrypted amount (999 XMR) against a commitment to 0.001 XMR MUST be rejected!
  const oSpoof = buildOutput({
    destAddr: acct.addr, rScalar: 1004n, outIndex: 0,
    amount: 999_000_000_000_000n,
    commitAmount: 1_000_000_000n,
  });
  const txSpoof = {
    vin: [{ key: { amount: 0 } }],
    vout: [oSpoof.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), oSpoof.R)),
    rct_signatures: { type: 6, ecdhInfo: [oSpoof.ecdh], outPk: [oSpoof.outPk] },
  };
  assert.equal(scanTransaction(txSpoof, { txHash: '44'.repeat(32), height: 107 }, vkScalar, subTable).length, 0);
}

// 4. End-to-end scanMoneroChain + daemonGetInfo + daemonIsKeyImageSpent + summarizeOutputs on a mock monerod.
{
  const acct = VECTORS[0];
  const other = VECTORS[1];
  const dec = xmrDecodeAddress(acct.addr);
  const vk = hexToBytes(acct.viewKey);

  // Block 100: coinbase 5.0 XMR to primary (20 confs at chainHeight=120 -> locked since coinbase needs 60).
  const cbOut = buildOutput({ destAddr: acct.addr, rScalar: 2001n, outIndex: 0, amount: 5_000_000_000_000n, coinbase: true });
  const minerTx100 = {
    vin: [{ gen: { height: 100 } }],
    vout: [cbOut.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), cbOut.R)),
  };

  // Block 105: 1.25 XMR to primary (15 confs -> unlocked).
  const tx105Hash = 'aa'.repeat(32);
  const out105 = buildOutput({ destAddr: acct.addr, rScalar: 2002n, outIndex: 0, amount: 1_250_000_000_000n });
  const tx105 = {
    vin: [{ key: { amount: 0 } }],
    vout: [out105.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), out105.R)),
    rct_signatures: { type: 6, ecdhInfo: [out105.ecdh], outPk: [out105.outPk] },
  };

  // Block 112: 2 outputs — index 0 goes to someone else, index 1 goes to our subaddress 0/7 via additional pubkeys (0x04) (0.5 XMR, 8 confs -> pending).
  // Plus a second tx in block 112 with a spoofed Pedersen commitment (MUST be ignored!).
  const tx112Hash = 'bb'.repeat(32);
  const dummy0 = buildOutput({ destAddr: other.addr, rScalar: 2003n, outIndex: 0, amount: 3_000_000_000_000n });
  const sub7 = buildOutput({ destAddr: acct.sub07, rScalar: 2004n, outIndex: 1, amount: 500_000_000_000n });
  const tx112 = {
    vin: [{ key: { amount: 0 } }],
    vout: [dummy0.vout, sub7.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), edEncode(edMulG(9999n)), Uint8Array.of(0x04, 0x02), dummy0.R, sub7.R)),
    rct_signatures: { type: 6, ecdhInfo: [dummy0.ecdh, sub7.ecdh], outPk: [dummy0.outPk, sub7.outPk] },
  };

  const txSpoofHash = 'cc'.repeat(32);
  const spoof = buildOutput({ destAddr: acct.addr, rScalar: 2005n, outIndex: 0, amount: 777_000_000_000_000n, commitAmount: 1n });
  const txSpoof = {
    vin: [{ key: { amount: 0 } }],
    vout: [spoof.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), spoof.R)),
    rct_signatures: { type: 6, ecdhInfo: [spoof.ecdh], outPk: [spoof.outPk] },
  };

  // Mempool: 0.25 XMR to subaddress 0/1 (0 confs -> pending).
  const poolHash = 'dd'.repeat(32);
  const poolOut = buildOutput({ destAddr: acct.sub01, rScalar: 2006n, outIndex: 0, amount: 250_000_000_000n });
  const poolTx = {
    vin: [{ key: { amount: 0 } }],
    vout: [poolOut.vout],
    extra: Array.from(concat(Uint8Array.of(0x01), poolOut.R)),
    rct_signatures: { type: 6, ecdhInfo: [poolOut.ecdh], outPk: [poolOut.outPk] },
  };

  const txMap = new Map([
    [tx105Hash, { block_height: 105, tx_hash: tx105Hash, in_pool: false, as_json: JSON.stringify(tx105) }],
    [tx112Hash, { block_height: 112, tx_hash: tx112Hash, in_pool: false, as_json: JSON.stringify(tx112) }],
    [txSpoofHash, { block_height: 112, tx_hash: txSpoofHash, in_pool: false, as_json: JSON.stringify(txSpoof) }],
  ]);
  const blockTxs = new Map([
    [105, [tx105Hash]],
    [112, [tx112Hash, txSpoofHash]],
  ]);
  const spentSet = new Set(['10'.repeat(32)]);

  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const json = body ? JSON.parse(body) : {};
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/json_rpc') {
        if (json.method === 'get_info') {
          res.end(JSON.stringify({ id: '0', jsonrpc: '2.0', result: { height: 120, status: 'OK' } }));
          return;
        }
        if (json.method === 'get_block') {
          const bh = json.params.height;
          const blkJson = bh === 100 ? { miner_tx: minerTx100 } : { miner_tx: { vin: [{ gen: { height: bh } }], vout: [], extra: [] } };
          res.end(JSON.stringify({
            id: '0', jsonrpc: '2.0',
            result: {
              miner_tx_hash: `cb${String(bh).padStart(62, '0')}`,
              tx_hashes: blockTxs.get(bh) || [],
              json: JSON.stringify(blkJson),
            },
          }));
          return;
        }
      }
      if (req.url === '/get_transactions') {
        const txs = (json.txs_hashes || []).map((h) => txMap.get(h)).filter(Boolean);
        res.end(JSON.stringify({ status: 'OK', txs }));
        return;
      }
      if (req.url === '/get_transaction_pool') {
        res.end(JSON.stringify({
          status: 'OK',
          transactions: [{ id_hash: poolHash, tx_json: JSON.stringify(poolTx) }],
        }));
        return;
      }
      if (req.url === '/is_key_image_spent') {
        const spent_status = (json.key_images || []).map((k) => (spentSet.has(k) ? 1 : 0));
        res.end(JSON.stringify({ status: 'OK', spent_status }));
        return;
      }
      res.statusCode = 404;
      res.end('{}');
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    const info = await daemonGetInfo(baseUrl);
    assert.equal(info.height, 120);

    let progressCalls = 0;
    const scan = await scanMoneroChain(baseUrl, {
      spendPub: dec.spendPub,
      viewSecBytes: vk,
      restoreHeight: 100,
      maxSubaddresses: 10,
      onProgress: () => { progressCalls++; },
    });
    assert.ok(progressCalls > 0);
    assert.equal(scan.chainHeight, 120);
    assert.equal(scan.outputs.length, 4);

    // Check each detected output.
    const byTx = new Map(scan.outputs.map((o) => [o.txHash, o]));
    assert.equal(byTx.get(tx105Hash).amount, 1_250_000_000_000n);
    assert.equal(byTx.get(tx105Hash).minor, 0);
    assert.equal(byTx.get(tx112Hash).amount, 500_000_000_000n);
    assert.equal(byTx.get(tx112Hash).outIndex, 1);
    assert.equal(byTx.get(tx112Hash).minor, 7);
    assert.equal(byTx.get(poolHash).amount, 250_000_000_000n);
    assert.equal(byTx.get(poolHash).inPool, true);
    assert.equal(byTx.get(poolHash).minor, 1);
    assert.equal(byTx.has(txSpoofHash), false, 'spoofed commitment tx must never be included');

    // Summary before key-image spent sync:
    // total = 5 + 1.25 + 0.5 + 0.25 = 7.0 XMR
    // unlocked = 1.25 XMR (coinbase has 20/60 confs, tx112 has 8/10, pool has 0/10)
    // pending = 5.75 XMR
    const sum1 = summarizeOutputs(scan.outputs, scan.chainHeight);
    assert.equal(sum1.total, 7_000_000_000_000n);
    assert.equal(sum1.unlocked, 1_250_000_000_000n);
    assert.equal(sum1.pending, 5_750_000_000_000n);
    assert.equal(sum1.spentTotal, 0n);

    // Mark tx105 as spent via /is_key_image_spent.
    const statuses = await daemonIsKeyImageSpent(baseUrl, ['10'.repeat(32), '20'.repeat(32)]);
    assert.deepEqual(statuses, [1, 0]);
    byTx.get(tx105Hash).spent = statuses[0] !== 0;
    const sum2 = summarizeOutputs(scan.outputs, scan.chainHeight);
    assert.equal(sum2.total, 5_750_000_000_000n);
    assert.equal(sum2.unlocked, 0n);
    assert.equal(sum2.pending, 5_750_000_000_000n);
    assert.equal(sum2.spentTotal, 1_250_000_000_000n);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

// 5. Formatting, URL normalization, and local/remote detection.
{
  assert.equal(formatXmr(0n), '0.0 XMR');
  assert.equal(formatXmr(1_250_000_000_000n), '1.25 XMR');
  assert.equal(formatXmr(1n), '0.000000000001 XMR');
  assert.equal(normalizeDaemonUrl('http://127.0.0.1:18081///'), 'http://127.0.0.1:18081');
  assert.equal(isLocalDaemonUrl('http://127.0.0.1:18081'), true);
  assert.equal(isLocalDaemonUrl('http://localhost:18081'), true);
  assert.equal(isLocalDaemonUrl('https://node.example.com:18081'), false);
  assert.throws(() => normalizeDaemonUrl('javascript:alert(1)'));
  assert.throws(() => normalizeDaemonUrl('http://user:pass@127.0.0.1:18081'));
}

// 6. proto.js XMR TLV decoding & strict length validation.
{
  assert.equal(MSG.XMR_WATCH_KEY, 0x41);
  assert.equal(MSG.XMR_KI_SYNC, 0x42);
  assert.equal(MSG.XMR_KEY_IMAGE, 0x43);

  const okWatch = decodeResponse(concat(
    tlv(T.STATUS, u8(0)),
    tlv(T.XMR_VIEW, new Uint8Array(32).fill(0xab)),
    tlv(T.ADDRESS, VECTORS[0].addr),
  ));
  assert.equal(okWatch.status, 'ok');
  assert.equal(okWatch.xmrViewKey.length, 32);
  assert.equal(okWatch.address, VECTORS[0].addr);

  const okKi = decodeResponse(concat(
    tlv(T.STATUS, u8(0)),
    tlv(T.XMR_KI, new Uint8Array(32).fill(0xcd)),
    tlv(T.SIG, new Uint8Array(64).fill(0xef)),
  ));
  assert.equal(okKi.status, 'ok');
  assert.equal(okKi.xmrKeyImage.length, 32);
  assert.equal(okKi.sig.length, 64);

  assert.throws(() => decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.XMR_VIEW, new Uint8Array(31)))));
  assert.throws(() => decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.XMR_KI, new Uint8Array(33)))));
  assert.throws(() => decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.SIG, new Uint8Array(63)))));
}

console.log('monero extension tests ok');
