import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  buildPasskeyQrGeometry,
  encodeQr,
  renderPasskeyQrElement,
  renderPasskeyQrSvgString,
} from '../src/qr.js';

const REAL_CHAIN_VECTORS = [
  ['V1 short (12B)', 'IRONBOND-V2!'],
  ['V2 (24B)', '0x1234567890abcdef123456'],
  ['DOGE (34B)', 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L'],
  ['ETH EIP-55 (42B)', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'],
  ['BTC SegWit (42B)', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'],
  ['SOL Base58 (43B)', '7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV'],
  ['BTC Taproot (62B)', 'bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297'],
  ['PQ ML-DSA (63B)', 'ibpq1mldsa65qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8u9x2'],
  ['XMR Primary (95B)', '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A'],
  ['V7 (115B)', 'A'.repeat(115)],
  ['V8 (140B)', 'ironbond-v2-post-quantum-'.repeat(5) + '0123456789abcde'],
  ['V9 (170B)', 'bc1p' + 'q'.repeat(166)],
  ['V10 max (213B)', '0123456789abcdef'.repeat(13) + '12345'],
];

function hasTools() {
  try {
    execFileSync('which', ['rsvg-convert', 'zbarimg'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

test('encodeQr rejects empty and oversized payloads and validates SVG options', () => {
  assert.throws(() => encodeQr(''), /non-empty/);
  assert.throws(() => encodeQr('x'.repeat(214)), /too large/);
  assert.throws(() => encodeQr('é'.repeat(107)), /too large/);
  assert.equal(encodeQr('xxxxxxx').mask, 4, 'ISO 18004 Rule 3 run-length penalty selects mask 4');
  assert.throws(() => renderPasskeyQrSvgString('abc', { fg: '" onload="alert(1)' }), /hex literals/);
  assert.throws(() => renderPasskeyQrSvgString('abc', { fg: '#12345' }), /hex literals/);
  assert.throws(() => renderPasskeyQrSvgString('abc', { quiet: 2 }), /quiet zone/);
  assert.throws(() => renderPasskeyQrSvgString('abc', { pxSize: 99999 }), /pixel size/);
  assert.throws(() => renderPasskeyQrElement({}, 'abc', { fg: 'red' }), /hex literals/);
  assert.throws(() => renderPasskeyQrElement({}, 'abc', { quiet: 0 }), /quiet zone/);
});

test('Passkey QR geometry places 3 finders and non-overlapping circular dots', () => {
  const g = buildPasskeyQrGeometry('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
  assert.equal(g.version, 3);
  assert.equal(g.size, 29);
  assert.equal(g.finders.length, 3);
  assert.ok(g.dots.length > 100);
  for (const d of g.dots) {
    const r = Math.floor(d.cy - g.quiet);
    const c = Math.floor(d.cx - g.quiet);
    assert.ok(!(r < 7 && c < 7), 'no dots inside top-left finder');
    assert.ok(!(r < 7 && c >= g.size - 7), 'no dots inside top-right finder');
    assert.ok(!(r >= g.size - 7 && c < 7), 'no dots inside bottom-left finder');
  }
});

test('renderPasskeyQrElement builds SVG strictly via createElementNS (no innerHTML)', () => {
  const created = [];
  const fakeDoc = {
    createElementNS(ns, tag) {
      assert.equal(ns, 'http://www.w3.org/2000/svg');
      const node = { tag, attrs: {}, children: [], setAttribute(k, v) { this.attrs[k] = v; }, appendChild(ch) { this.children.push(ch); } };
      created.push(node);
      return node;
    },
  };
  const svg = renderPasskeyQrElement(fakeDoc, '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed');
  assert.equal(svg.tag, 'svg');
  assert.ok(svg.children.some((c) => c.tag === 'circle'));
  assert.equal(svg.children.filter((c) => c.tag === 'rect').length, 1 + 3 * 2);
});

test('All Passkey circular-dot SVGs (V1..V10 & every chain) optically decode via rsvg-convert + zbarimg', { skip: !hasTools() }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'ironbond-qr-test-'));
  try {
    for (const [label, payload] of REAL_CHAIN_VECTORS) {
      const svg = renderPasskeyQrSvgString(payload, { pxSize: 360 });
      const svgPath = join(dir, 'qr.svg');
      const pngPath = join(dir, 'qr.png');
      writeFileSync(svgPath, svg, 'utf8');
      execFileSync('rsvg-convert', ['-w', '360', '-h', '360', '-o', pngPath, svgPath]);
      const decoded = execFileSync('zbarimg', ['--raw', '-q', pngPath], { encoding: 'utf8' }).replace(/\r?\n$/, '');
      assert.equal(decoded, payload, `optical decode mismatch for ${label}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
