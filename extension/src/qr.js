// Zero-dependency ISO/IEC 18004 QR Code encoder (Versions 1..10, ECC Level M,
// Byte mode) with a soft Google Chrome Passkey-style circular-dot SVG renderer.
// Pure ES module: no external dependencies, no network calls, no innerHTML.

const SVG_NS = 'http://www.w3.org/2000/svg';

// ISO/IEC 18004 Table 9 — ECC Level M (15% recovery), Versions 1..10.
// [version, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, alignCenters]
const VERSION_TABLE = [
  null,
  { ec: 10, g1b: 1, g1d: 16, g2b: 0, g2d: 0, align: [] },
  { ec: 16, g1b: 1, g1d: 28, g2b: 0, g2d: 0, align: [6, 18] },
  { ec: 26, g1b: 1, g1d: 44, g2b: 0, g2d: 0, align: [6, 22] },
  { ec: 18, g1b: 2, g1d: 32, g2b: 0, g2d: 0, align: [6, 26] },
  { ec: 24, g1b: 2, g1d: 43, g2b: 0, g2d: 0, align: [6, 30] },
  { ec: 16, g1b: 4, g1d: 27, g2b: 0, g2d: 0, align: [6, 34] },
  { ec: 18, g1b: 4, g1d: 31, g2b: 0, g2d: 0, align: [6, 22, 38] },
  { ec: 22, g1b: 2, g1d: 38, g2b: 2, g2d: 39, align: [6, 24, 42] },
  { ec: 22, g1b: 3, g1d: 36, g2b: 2, g2d: 37, align: [6, 26, 46] },
  { ec: 26, g1b: 4, g1d: 43, g2b: 1, g2d: 44, align: [6, 28, 50] },
];

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecCount) {
  const gen = rsGenerator(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function selectVersion(byteLen, needsEci) {
  const eciBits = needsEci ? 12 : 0;
  for (let v = 1; v < VERSION_TABLE.length; v++) {
    const spec = VERSION_TABLE[v];
    const dataBytes = spec.g1b * spec.g1d + spec.g2b * spec.g2d;
    const countBits = v <= 9 ? 8 : 16;
    const maxBytes = Math.floor((dataBytes * 8 - eciBits - 4 - countBits) / 8);
    if (byteLen <= maxBytes) return v;
  }
  throw new Error(`QR payload too large (${byteLen} bytes; max ${needsEci ? 212 : 213} bytes)`);
}

function buildCodewords(bytes, version, needsEci) {
  const spec = VERSION_TABLE[version];
  const totalData = spec.g1b * spec.g1d + spec.g2b * spec.g2d;
  const countBits = version <= 9 ? 8 : 16;

  // Bit buffer: optional ECI 26 (UTF-8), Mode 0100 (Byte), length, payload bytes, terminator, pad bytes.
  const bits = [];
  const pushBits = (val, n) => {
    for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  if (needsEci) {
    pushBits(0b0111, 4);  // ECI mode
    pushBits(26, 8);      // ECI assignment 26 = UTF-8
  }
  pushBits(0b0100, 4);
  pushBits(bytes.length, countBits);
  for (const b of bytes) pushBits(b, 8);
  const capBits = totalData * 8;
  pushBits(0, Math.min(4, capBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);

  const data = new Uint8Array(totalData);
  let di = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let k = 0; k < 8; k++) b = (b << 1) | bits[i + k];
    data[di++] = b;
  }
  const pad = [0xec, 0x11];
  for (let p = 0; di < totalData; p++) data[di++] = pad[p & 1];

  // Split into RS blocks and interleave data + EC codewords.
  const dataBlocks = [];
  const ecBlocks = [];
  let off = 0;
  for (let b = 0; b < spec.g1b; b++) {
    const blk = data.subarray(off, off + spec.g1d);
    off += spec.g1d;
    dataBlocks.push(blk);
    ecBlocks.push(rsRemainder(blk, spec.ec));
  }
  for (let b = 0; b < spec.g2b; b++) {
    const blk = data.subarray(off, off + spec.g2d);
    off += spec.g2d;
    dataBlocks.push(blk);
    ecBlocks.push(rsRemainder(blk, spec.ec));
  }

  const maxDataLen = Math.max(spec.g1d, spec.g2d);
  const out = [];
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  for (let i = 0; i < spec.ec; i++) {
    for (const ec of ecBlocks) out.push(ec[i]);
  }
  return new Uint8Array(out);
}

function formatBits(mask) {
  // ECC Level M = 0b00; 5-bit payload = (0b00 << 3) | mask.
  const data = mask & 0x7;
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if (rem & (1 << i)) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(version) {
  let rem = version << 12;
  for (let i = 17; i >= 12; i--) {
    if (rem & (1 << i)) rem ^= 0x1f25 << (i - 12);
  }
  return (version << 12) | rem;
}

function makeBaseMatrix(version) {
  const size = 17 + 4 * version;
  const mod = new Uint8Array(size * size);
  const func = new Uint8Array(size * size);
  const setFunc = (r, c, dark) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    mod[r * size + c] = dark ? 1 : 0;
    func[r * size + c] = 1;
  };

  // 3 Finder patterns + 1-module white separators.
  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onOuter = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r0 + dr, c0 + dc, inOuter && (onOuter || inCore));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns (row 6 and col 6).
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, (i & 1) === 0);
    setFunc(i, 6, (i & 1) === 0);
  }

  // Alignment patterns (V >= 2), skipping corners overlapping finder patterns.
  const centers = VERSION_TABLE[version].align;
  for (const r of centers) {
    for (const c of centers) {
      if ((r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r + dr, c + dc, dist === 0 || dist === 2);
        }
      }
    }
  }

  // Reserve format info strips + fixed dark module.
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, false);
    if (i < 7) setFunc(size - 1 - i, 8, false);
  }
  setFunc(size - 8, 8, true);

  // Version info blocks (V >= 7).
  if (version >= 7) {
    const vb = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vb >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  return { size, mod, func };
}

function placeDataBits(size, mod, func, codewords) {
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        const idx = r * size + c;
        if (func[idx]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        mod[idx] = bit;
      }
    }
    upward = !upward;
  }
}

function applyFormat(size, mod, mask) {
  const fb = formatBits(mask);
  const bit = (i) => (fb >>> i) & 1;
  // Copy 1: around top-left finder
  const tl = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  for (let i = 0; i < 15; i++) {
    const [r, c] = tl[i];
    mod[r * size + c] = bit(14 - i);
  }
  // Copy 2: bottom-left (bits 14..8) + top-right (bits 7..0)
  for (let i = 0; i < 7; i++) {
    mod[(size - 1 - i) * size + 8] = bit(14 - i);
  }
  for (let i = 0; i < 8; i++) {
    mod[8 * size + (size - 8 + i)] = bit(7 - i);
  }
}

function maskCond(mask, r, c) {
  switch (mask) {
    case 0: return ((r + c) & 1) === 0;
    case 1: return (r & 1) === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (((r >> 1) + Math.floor(c / 3)) & 1) === 0;
    case 5: return ((r * c) & 1) + ((r * c) % 3) === 0;
    case 6: return ((((r * c) & 1) + ((r * c) % 3)) & 1) === 0;
    case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0;
    default: return false;
  }
}

function penaltyScore(size, mod) {
  let score = 0;
  const at = (r, c) => mod[r * size + c];

  // Rule 1: runs of >= 5 identical modules in rows & cols.
  for (let r = 0; r < size; r++) {
    let run = 1;
    for (let c = 1; c < size; c++) {
      if (at(r, c) === at(r, c - 1)) run++;
      else { if (run >= 5) score += 3 + (run - 5); run = 1; }
    }
    if (run >= 5) score += 3 + (run - 5);
  }
  for (let c = 0; c < size; c++) {
    let run = 1;
    for (let r = 1; r < size; r++) {
      if (at(r, c) === at(r - 1, c)) run++;
      else { if (run >= 5) score += 3 + (run - 5); run = 1; }
    }
    if (run >= 5) score += 3 + (run - 5);
  }

  // Rule 2: 2x2 uniform blocks.
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = at(r, c);
      if (v === at(r, c + 1) && v === at(r + 1, c) && v === at(r + 1, c + 1)) score += 3;
    }
  }

  // Rule 3: finder-like 1:1:3:1:1 patterns (at any scale) adjacent to >= 4 light modules
  // including the light border outside the matrix (ISO/IEC 18004 Section 7.8.3.1).
  const finderLinePenalty = (getBit) => {
    let p = 0;
    const hist = [0, 0, 0, 0, 0, 0, 0];
    const addRun = (len) => {
      hist.pop();
      hist.unshift(len);
    };
    const countMatch = () => {
      const n = hist[1];
      if (n <= 0) return 0;
      const core = hist[2] === n && hist[3] === 3 * n && hist[4] === n && hist[5] === n;
      if (!core) return 0;
      return (hist[0] >= 4 * n && hist[6] >= n ? 1 : 0) + (hist[6] >= 4 * n && hist[0] >= n ? 1 : 0);
    };
    // Start with light quiet zone before index 0 so border-adjacent finders count accurately.
    let runColor = 0, runLen = size;
    for (let i = 0; i < size; i++) {
      const bit = getBit(i);
      if (bit === runColor) {
        runLen++;
      } else {
        addRun(runLen);
        if (runColor === 0) p += countMatch() * 40;
        runColor = bit;
        runLen = 1;
      }
    }
    if (runColor === 1) { addRun(runLen); addRun(size); }
    else addRun(runLen + size);
    p += countMatch() * 40;
    return p;
  };
  for (let r = 0; r < size; r++) score += finderLinePenalty((c) => at(r, c));
  for (let c = 0; c < size; c++) score += finderLinePenalty((r) => at(r, c));

  // Rule 4: dark/light balance.
  let dark = 0;
  for (let i = 0; i < mod.length; i++) dark += mod[i];
  const pct = (dark * 100) / mod.length;
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

/**
 * Encode a UTF-8 string into an ISO/IEC 18004 QR matrix (ECC Level M).
 * @param {string} text
 * @returns {{ version: number, size: number, mask: number, modules: Uint8Array }}
 */
export function encodeQr(text) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new Error('QR payload must be a non-empty string');
  }
  const bytes = new TextEncoder().encode(text);
  const needsEci = bytes.some((b) => b >= 0x80);
  const version = selectVersion(bytes.length, needsEci);
  const codewords = buildCodewords(bytes, version, needsEci);
  const { size, mod: base, func } = makeBaseMatrix(version);
  placeDataBits(size, base, func, codewords);

  let bestMask = 0;
  let bestScore = Infinity;
  let bestMod = null;
  for (let mask = 0; mask < 8; mask++) {
    const trial = new Uint8Array(base);
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        const idx = r * size + c;
        if (!func[idx] && maskCond(mask, r, c)) trial[idx] ^= 1;
      }
    }
    applyFormat(size, trial, mask);
    const sc = penaltyScore(size, trial);
    if (sc < bestScore) {
      bestScore = sc;
      bestMask = mask;
      bestMod = trial;
    }
  }

  return { version, size, mask: bestMask, modules: bestMod };
}

function isFinderCell(size, r, c) {
  return (r < 7 && c < 7) || (r < 7 && c >= size - 7) || (r >= size - 7 && c < 7);
}

/**
 * Compute soft Google Chrome Passkey-style circular-dot QR geometry:
 * - Soft rounded-squircle 7x7 finder rings with rounded 3x3 cores
 * - Smooth circular dots (r = 0.42) for all remaining dark modules
 * - Clean 4-module quiet zone for instant mobile camera lock
 */
export function buildPasskeyQrGeometry(text, { quiet = 4, dotRadius = 0.42 } = {}) {
  const qr = encodeQr(text);
  const { size, modules } = qr;
  const total = size + quiet * 2;
  const finders = [
    { x: quiet, y: quiet },
    { x: quiet + size - 7, y: quiet },
    { x: quiet, y: quiet + size - 7 },
  ];
  const dots = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (isFinderCell(size, r, c)) continue;
      if (modules[r * size + c]) {
        dots.push({ cx: quiet + c + 0.5, cy: quiet + r + 0.5 });
      }
    }
  }
  return { ...qr, quiet, total, dotRadius, finders, dots };
}

const SAFE_HEX_COLOR = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
function checkSvgOpts({ quiet, dotRadius, fg, bg, pxSize }) {
  if (!SAFE_HEX_COLOR.test(String(fg)) || !SAFE_HEX_COLOR.test(String(bg)))
    throw new Error('QR colors must be hex literals');
  if (!Number.isInteger(quiet) || quiet < 4 || quiet > 16)
    throw new Error('Invalid QR quiet zone (must be 4..16 modules)');
  if (typeof dotRadius !== 'number' || !Number.isFinite(dotRadius) || dotRadius <= 0 || dotRadius > 0.5)
    throw new Error('Invalid QR dot radius');
  if (typeof pxSize !== 'number' || !Number.isFinite(pxSize) || pxSize < 64 || pxSize > 4096)
    throw new Error('Invalid QR pixel size');
}

/**
 * Render a soft Passkey-style QR as a standalone SVG string (for tests/export).
 */
export function renderPasskeyQrSvgString(text, opts = {}) {
  const {
    quiet = 4,
    dotRadius = 0.42,
    fg = '#18181b',
    bg = '#ffffff',
    pxSize = 280,
  } = opts;
  checkSvgOpts({ quiet, dotRadius, fg, bg, pxSize });
  const g = buildPasskeyQrGeometry(text, { quiet, dotRadius });
  const parts = [
    `<svg xmlns="${SVG_NS}" viewBox="0 0 ${g.total} ${g.total}" width="${pxSize}" height="${pxSize}" shape-rendering="geometricPrecision" role="img">`,
    `<rect x="0" y="0" width="${g.total}" height="${g.total}" rx="2.4" fill="${bg}"/>`,
  ];
  for (const f of g.finders) {
    // Soft rounded outer ring (exact 7x7 outer footprint) + rounded 3x3 inner pill
    parts.push(
      `<rect x="${f.x + 0.5}" y="${f.y + 0.5}" width="6" height="6" rx="1.65" fill="none" stroke="${fg}" stroke-width="1"/>`,
      `<rect x="${f.x + 2}" y="${f.y + 2}" width="3" height="3" rx="1.15" fill="${fg}"/>`,
    );
  }
  for (const d of g.dots) {
    parts.push(`<circle cx="${d.cx}" cy="${d.cy}" r="${g.dotRadius}" fill="${fg}"/>`);
  }
  parts.push('</svg>');
  return parts.join('');
}

/**
 * Build a live DOM <svg> element using createElementNS (zero innerHTML).
 */
export function renderPasskeyQrElement(doc, text, opts = {}) {
  const {
    quiet = 4,
    dotRadius = 0.42,
    fg = '#18181b',
    bg = '#ffffff',
    pxSize = 264,
    ariaLabel = 'Receive address QR code',
  } = opts;
  checkSvgOpts({ quiet, dotRadius, fg, bg, pxSize });
  const g = buildPasskeyQrGeometry(text, { quiet, dotRadius });
  const el = (tag, attrs) => {
    const node = doc.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    return node;
  };
  const svg = el('svg', {
    viewBox: `0 0 ${g.total} ${g.total}`,
    width: pxSize,
    height: pxSize,
    'shape-rendering': 'geometricPrecision',
    role: 'img',
    'aria-label': ariaLabel,
  });
  svg.appendChild(el('rect', {
    x: 0, y: 0, width: g.total, height: g.total, rx: 2.4, fill: bg,
  }));
  for (const f of g.finders) {
    svg.appendChild(el('rect', {
      x: f.x + 0.5, y: f.y + 0.5, width: 6, height: 6, rx: 1.65,
      fill: 'none', stroke: fg, 'stroke-width': 1,
    }));
    svg.appendChild(el('rect', {
      x: f.x + 2, y: f.y + 2, width: 3, height: 3, rx: 1.15, fill: fg,
    }));
  }
  for (const d of g.dots) {
    svg.appendChild(el('circle', { cx: d.cx, cy: d.cy, r: g.dotRadius, fill: fg }));
  }
  return svg;
}
