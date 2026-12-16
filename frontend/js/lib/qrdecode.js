/**
 * QR Code decoder (ISO/IEC 18004) for camera frames, used when the browser has no BarcodeDetector.
 * Self-contained (no network, no third-party code). Versions 1-10, error correction L/M/Q/H,
 * numeric / alphanumeric / byte (UTF-8) segments, Reed-Solomon error correction.
 *
 *   decodeQR(gray: Uint8Array, width, height) -> string | null
 *   decodeImageData(imageData) -> string | null      (RGBA from a canvas)
 *
 * Pipeline: adaptive threshold -> finder patterns (1:1:3:1:1) -> orientation and size ->
 * alignment pattern -> perspective transform -> module grid -> format -> unmask -> codewords ->
 * de-interleave -> Reed-Solomon -> segments. Tested in backend/tests/test_qr_decoder.py with
 * codes rendered by the platform's encoder and by OpenCV, rotated, skewed, blurred and noisy.
 */

// ------------------------------------------------------------------ GF(256), poly 0x11D
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
const gmul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
const gdiv = (a, b) => (a === 0 ? 0 : EXP[(LOG[a] + 255 - LOG[b]) % 255]);
const gpow = (e) => EXP[((e % 255) + 255) % 255];
function pevalLow(p, x) { let y = 0; for (let i = p.length - 1; i >= 0; i--) y = gmul(y, x) ^ p[i]; return y; }

/** Correct `cw` (data + ec bytes, highest degree first) in place. Returns false if uncorrectable. */
export function rsCorrect(cw, nec) {
  const N = cw.length;
  const S = new Array(nec);
  let ok = true;
  for (let j = 0; j < nec; j++) {
    let s = 0; const a = gpow(j);
    for (let i = 0; i < N; i++) s = gmul(s, a) ^ cw[i];
    S[j] = s; if (s) ok = false;
  }
  if (ok) return true;
  let C = [1], B = [1], L = 0, m = 1, b = 1;
  for (let n = 0; n < nec; n++) {
    let d = S[n];
    for (let i = 1; i <= L; i++) d ^= gmul(C[i] || 0, S[n - i]);
    if (d === 0) { m++; continue; }
    const coef = gdiv(d, b);
    const T = C.slice();
    const len = Math.max(C.length, B.length + m);
    const Cn = new Array(len).fill(0);
    for (let i = 0; i < C.length; i++) Cn[i] = C[i];
    for (let i = 0; i < B.length; i++) Cn[i + m] ^= gmul(coef, B[i]);
    C = Cn;
    if (2 * L <= n) { L = n + 1 - L; B = T; b = d; m = 1; } else m++;
  }
  if (2 * L > nec) return false;
  const pos = [];
  for (let i = 0; i < N; i++) if (pevalLow(C, gpow(-(N - 1 - i))) === 0) pos.push(i);
  if (pos.length !== L) return false;
  const omega = new Array(nec).fill(0);
  for (let i = 0; i < nec; i++) for (let j = 0; j <= i && j < C.length; j++) omega[i] ^= gmul(C[j], S[i - j]);
  const deriv = [];
  for (let k = 1; k < C.length; k += 2) { deriv[k - 1] = C[k]; deriv[k] = 0; }
  for (const i of pos) {
    const X = gpow(N - 1 - i), Xi = gpow(-(N - 1 - i));
    const den = pevalLow(deriv, Xi);
    if (den === 0) return false;
    cw[i] ^= gmul(X, gdiv(pevalLow(omega, Xi), den));
  }
  for (let j = 0; j < nec; j++) {  // verify
    let s = 0; const a = gpow(j);
    for (let i = 0; i < N; i++) s = gmul(s, a) ^ cw[i];
    if (s) return false;
  }
  return true;
}

// ------------------------------------------------------------------ tables (versions 1-10)
// [ec codewords per block, [[blocks, data codewords], ...]] for L, M, Q, H
const EC = {
  L: [null, [7, [[1, 19]]], [10, [[1, 34]]], [15, [[1, 55]]], [20, [[1, 80]]], [26, [[1, 108]]], [18, [[2, 68]]], [20, [[2, 78]]], [24, [[2, 97]]], [30, [[2, 116]]], [18, [[2, 68], [2, 69]]]],
  M: [null, [10, [[1, 16]]], [16, [[1, 28]]], [26, [[1, 44]]], [18, [[2, 32]]], [24, [[2, 43]]], [16, [[4, 27]]], [18, [[4, 31]]], [22, [[2, 38], [2, 39]]], [22, [[3, 36], [2, 37]]], [26, [[4, 43], [1, 44]]]],
  Q: [null, [13, [[1, 13]]], [22, [[1, 22]]], [18, [[2, 17]]], [26, [[2, 24]]], [18, [[2, 15], [2, 16]]], [24, [[4, 19]]], [18, [[2, 14], [4, 15]]], [22, [[4, 18], [2, 19]]], [20, [[4, 16], [4, 17]]], [24, [[6, 19], [2, 20]]]],
  H: [null, [17, [[1, 9]]], [28, [[1, 16]]], [22, [[2, 13]]], [16, [[4, 9]]], [22, [[2, 11], [2, 12]]], [28, [[4, 15]]], [26, [[4, 13], [1, 14]]], [26, [[4, 14], [2, 15]]], [24, [[4, 12], [4, 13]]], [28, [[6, 15], [2, 16]]]],
};
const ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
const EC_FROM_BITS = ['M', 'L', 'H', 'Q'];
const FORMATS = (() => {
  const out = [];
  for (let d = 0; d < 32; d++) {
    let v = d << 10;
    for (let i = 14; i >= 10; i--) if (v & (1 << i)) v ^= 0x537 << (i - 10);
    out.push([((d << 10) | v) ^ 0x5412, d]);
  }
  return out;
})();
const MASKS = [(r, c) => (r + c) % 2 === 0, (r) => r % 2 === 0, (r, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0, (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0];

function functionMask(version) {
  const n = 17 + 4 * version;
  const f = Array.from({ length: n }, () => new Uint8Array(n));
  const box = (r0, c0, r1, c1) => { for (let r = Math.max(0, r0); r <= Math.min(n - 1, r1); r++) for (let c = Math.max(0, c0); c <= Math.min(n - 1, c1); c++) f[r][c] = 1; };
  box(0, 0, 8, 8); box(0, n - 8, 8, n - 1); box(n - 8, 0, n - 1, 8);
  for (let i = 0; i < n; i++) { f[6][i] = 1; f[i][6] = 1; }
  const a = ALIGN[version];
  for (let i = 0; i < a.length; i++) for (let j = 0; j < a.length; j++) {
    if ((i === 0 && j === 0) || (i === 0 && j === a.length - 1) || (i === a.length - 1 && j === 0)) continue;
    box(a[i] - 2, a[j] - 2, a[i] + 2, a[j] + 2);
  }
  if (version >= 7) { box(0, n - 11, 5, n - 9); box(n - 11, 0, n - 9, 5); }
  return f;
}

// ------------------------------------------------------------------ grid -> text
function readFormat(g) {
  const n = g.length;
  let a = 0, b = 0;
  for (let i = 0; i < 15; i++) {
    let r, c;
    if (i < 6) { r = i; c = 8; } else if (i < 8) { r = i + 1; c = 8; } else if (i === 8) { r = 8; c = 7; } else { r = 8; c = 14 - i; }
    if (g[r][c]) a |= 1 << i;
    if (i < 8) { r = 8; c = n - 1 - i; } else { r = n - 15 + i; c = 8; }
    if (g[r][c]) b |= 1 << i;
  }
  let best = null, bestD = 99;
  for (const [code, d] of FORMATS) for (const v of [a, b]) {
    let x = code ^ v, cnt = 0; while (x) { cnt += x & 1; x >>= 1; }
    if (cnt < bestD) { bestD = cnt; best = d; }
  }
  return bestD <= 3 ? { ec: EC_FROM_BITS[best >> 3], mask: best & 7 } : null;
}

function gridToText(g) {
  const n = g.length;
  const version = (n - 17) / 4;
  if (!Number.isInteger(version) || version < 1 || version > 10) return null;
  const fmt = readFormat(g);
  if (!fmt) return null;
  const fm = functionMask(version);
  const mask = MASKS[fmt.mask];
  const bits = [];
  let up = true;
  for (let col = n - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let k = 0; k < n; k++) {
      const r = up ? n - 1 - k : k;
      for (const c of [col, col - 1]) if (!fm[r][c]) bits.push(g[r][c] ^ (mask(r, c) ? 1 : 0));
    }
    up = !up;
  }
  const [ecLen, groups] = EC[fmt.ec][version];
  const sizes = [];
  for (const [cnt, size] of groups) for (let i = 0; i < cnt; i++) sizes.push(size);
  const total = sizes.reduce((s, x) => s + x, 0) + ecLen * sizes.length;
  const cws = [];
  for (let i = 0; i < total; i++) { let v = 0; for (let k = 0; k < 8; k++) v = (v << 1) | (bits[i * 8 + k] || 0); cws.push(v); }
  const blocks = sizes.map((s) => new Array(s + ecLen));
  let p = 0;
  const maxData = Math.max(...sizes);
  for (let i = 0; i < maxData; i++) for (let bI = 0; bI < blocks.length; bI++) if (i < sizes[bI]) blocks[bI][i] = cws[p++];
  for (let i = 0; i < ecLen; i++) for (let bI = 0; bI < blocks.length; bI++) blocks[bI][sizes[bI] + i] = cws[p++];
  const data = [];
  for (let bI = 0; bI < blocks.length; bI++) {
    if (!rsCorrect(blocks[bI], ecLen)) return null;
    for (let i = 0; i < sizes[bI]; i++) data.push(blocks[bI][i]);
  }
  return parseSegments(data, version);
}

const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
function parseSegments(data, version) {
  let pos = 0;
  const total = data.length * 8;
  const read = (n) => { let v = 0; for (let i = 0; i < n; i++, pos++) v = (v << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1); return v; };
  const bytes = [];
  let text = '';
  const flush = () => { if (bytes.length) { text += decodeBytes(bytes); bytes.length = 0; } };
  while (pos + 4 <= total) {
    const mode = read(4);
    if (mode === 0) break;
    if (mode === 7) { const f = read(8); if (f & 0x80) read((f & 0x40) ? 16 : 8); continue; } // ECI: designator ignored (UTF-8 assumed)
    if (mode === 1) {
      flush();
      let count = read(version < 10 ? 10 : 12);
      while (count >= 3) { text += String(read(10)).padStart(3, '0'); count -= 3; }
      if (count === 2) text += String(read(7)).padStart(2, '0'); else if (count === 1) text += String(read(4));
    } else if (mode === 2) {
      flush();
      let count = read(version < 10 ? 9 : 11);
      while (count >= 2) { const v = read(11); text += ALNUM[Math.floor(v / 45)] + ALNUM[v % 45]; count -= 2; }
      if (count) text += ALNUM[read(6)];
    } else if (mode === 4) {
      const count = read(version < 10 ? 8 : 16);
      if (pos + count * 8 > total) return null;
      for (let i = 0; i < count; i++) bytes.push(read(8));
    } else {
      return null;  // kanji / structured append: not used by payment codes
    }
  }
  flush();
  return text;
}
function decodeBytes(arr) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(arr)); } catch { return String.fromCharCode(...arr); }
}

// ------------------------------------------------------------------ image -> bits
function binarize(gray, w, h, invert) {
  const W = w + 1;
  const integ = new Float64Array(W * (h + 1));
  for (let y = 0; y < h; y++) {
    let row = 0;
    for (let x = 0; x < w; x++) { row += gray[y * w + x]; integ[(y + 1) * W + x + 1] = integ[y * W + x + 1] + row; }
  }
  const s = Math.max(16, Math.floor(Math.min(w, h) / 8)) >> 1;
  const out = new Uint8Array(w * h);
  for (let y = 0; y < h; y++) {
    const y0 = Math.max(0, y - s), y1 = Math.min(h, y + s + 1);
    for (let x = 0; x < w; x++) {
      const x0 = Math.max(0, x - s), x1 = Math.min(w, x + s + 1);
      const sum = integ[y1 * W + x1] - integ[y0 * W + x1] - integ[y1 * W + x0] + integ[y0 * W + x0];
      const mean = sum / ((x1 - x0) * (y1 - y0));
      const dark = gray[y * w + x] < mean * 0.88 ? 1 : 0;
      out[y * w + x] = invert ? 1 - dark : dark;
    }
  }
  return out;
}

function patternOk(c) {
  const total = c[0] + c[1] + c[2] + c[3] + c[4];
  if (total < 7) return false;
  const m = total / 7, v = m / 1.6;
  return Math.abs(m - c[0]) < v && Math.abs(m - c[1]) < v && Math.abs(3 * m - c[2]) < 3 * v && Math.abs(m - c[3]) < v && Math.abs(m - c[4]) < v;
}

function findFinders(bits, w, h) {
  const at = (x, y) => bits[y * w + x];
  const cands = [];
  const cross = (cx, cy, dx, dy, maxC, orig) => {
    const c = [0, 0, 0, 0, 0];
    let x = cx, y = cy;
    const inside = () => x >= 0 && y >= 0 && x < w && y < h;
    while (inside() && at(x, y)) { c[2]++; x -= dx; y -= dy; }
    while (inside() && !at(x, y) && c[1] <= maxC) { c[1]++; x -= dx; y -= dy; }
    while (inside() && at(x, y) && c[0] <= maxC) { c[0]++; x -= dx; y -= dy; }
    x = cx + dx; y = cy + dy;
    while (inside() && at(x, y)) { c[2]++; x += dx; y += dy; }
    while (inside() && !at(x, y) && c[3] <= maxC) { c[3]++; x += dx; y += dy; }
    while (inside() && at(x, y) && c[4] <= maxC) { c[4]++; x += dx; y += dy; }
    const total = c[0] + c[1] + c[2] + c[3] + c[4];
    if (5 * Math.abs(total - orig) >= 2 * orig || !patternOk(c)) return null;
    const end = dx ? x : y;
    return { center: end - c[4] - c[3] - c[2] / 2, total };
  };
  const consider = (c, x, y) => {
    const total = c[0] + c[1] + c[2] + c[3] + c[4];
    const cx = x - c[4] - c[3] - c[2] / 2;
    const v = cross(Math.floor(cx), y, 0, 1, c[2] * 2, total);
    if (!v) return;
    const hz = cross(Math.floor(cx), Math.floor(v.center), 1, 0, c[2] * 2, total);
    if (!hz) return;
    const fx = hz.center, fy = v.center, ms = (total + v.total + hz.total) / 21;
    for (const k of cands) {
      if (Math.abs(k.x - fx) <= ms * 1.5 && Math.abs(k.y - fy) <= ms * 1.5 && Math.abs(k.ms - ms) <= Math.max(1, k.ms * 0.5)) {
        k.x = (k.x * k.n + fx) / (k.n + 1); k.y = (k.y * k.n + fy) / (k.n + 1); k.ms = (k.ms * k.n + ms) / (k.n + 1); k.n++;
        return;
      }
    }
    cands.push({ x: fx, y: fy, ms, n: 1 });
  };
  const step = h > 600 ? 2 : 1;
  for (let y = 0; y < h; y += step) {
    const c = [0, 0, 0, 0, 0];
    let st = 0;
    for (let x = 0; x < w; x++) {
      if (at(x, y)) { if (st & 1) st++; c[st]++; } else if (!(st & 1)) {
        if (st === 4) {
          if (patternOk(c)) consider(c, x, y);
          c[0] = c[2]; c[1] = c[3]; c[2] = c[4]; c[3] = 1; c[4] = 0; st = 3;
        } else { st++; c[st]++; }
      } else c[st]++;
    }
    if (st === 4 && patternOk(c)) consider(c, w, y);
  }
  return cands;
}

function chooseTriples(cands) {
  const pool = cands.filter((c) => c.n >= 2).sort((a, b) => b.n - a.n).slice(0, 10);
  const use = pool.length >= 3 ? pool : cands.slice().sort((a, b) => b.n - a.n).slice(0, 10);
  const out = [];
  for (let i = 0; i < use.length; i++) for (let j = i + 1; j < use.length; j++) for (let k = j + 1; k < use.length; k++) {
    const p = [use[i], use[j], use[k]];
    const ms = (p[0].ms + p[1].ms + p[2].ms) / 3;
    if (Math.max(...p.map((q) => q.ms)) > 1.6 * Math.min(...p.map((q) => q.ms))) continue;
    const d = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
    const sides = [[d(p[1], p[2]), 0], [d(p[0], p[2]), 1], [d(p[0], p[1]), 2]].sort((a, b) => b[0] - a[0]);
    const tl = p[sides[0][1]];
    const [a, b] = p.filter((_, idx) => idx !== sides[0][1]);
    const da = d(tl, a), db = d(tl, b);
    if (da < 7 * ms || db < 7 * ms) continue;
    const cos = ((a.x - tl.x) * (b.x - tl.x) + (a.y - tl.y) * (b.y - tl.y)) / (da * db);
    const score = Math.abs(cos) + Math.abs(da - db) / Math.max(da, db) + Math.abs(sides[0][0] - Math.hypot(da, db)) / sides[0][0];
    if (score > 0.6) continue;
    let tr = a, bl = b;
    if ((tr.x - tl.x) * (bl.y - tl.y) - (tr.y - tl.y) * (bl.x - tl.x) < 0) { tr = b; bl = a; }
    out.push({ tl, tr, bl, ms, score });
  }
  return out.sort((x, y) => x.score - y.score).slice(0, 4);
}

function solveHomography(src, dst) {
  // maps src (module coords) -> dst (pixels); 8 unknowns
  const A = [], B = [];
  for (let i = 0; i < 4; i++) {
    const [x, y] = src[i], [u, v] = dst[i];
    A.push([x, y, 1, 0, 0, 0, -u * x, -u * y]); B.push(u);
    A.push([0, 0, 0, x, y, 1, -v * x, -v * y]); B.push(v);
  }
  for (let c = 0; c < 8; c++) {
    let piv = c;
    for (let r = c + 1; r < 8; r++) if (Math.abs(A[r][c]) > Math.abs(A[piv][c])) piv = r;
    if (Math.abs(A[piv][c]) < 1e-12) return null;
    [A[c], A[piv]] = [A[piv], A[c]]; [B[c], B[piv]] = [B[piv], B[c]];
    for (let r = 0; r < 8; r++) {
      if (r === c) continue;
      const f = A[r][c] / A[c][c];
      if (!f) continue;
      for (let k = c; k < 8; k++) A[r][k] -= f * A[c][k];
      B[r] -= f * B[c];
    }
  }
  const hm = B.map((b, i) => b / A[i][i]);
  return (x, y) => { const z = hm[6] * x + hm[7] * y + 1; return [(hm[0] * x + hm[1] * y + hm[2]) / z, (hm[3] * x + hm[4] * y + hm[5]) / z]; };
}

function findAlignment(bits, w, h, t, dim) {
  const between = dim - 7;
  const ux = (t.tr.x - t.tl.x) / between, uy = (t.tr.y - t.tl.y) / between;
  const vx = (t.bl.x - t.tl.x) / between, vy = (t.bl.y - t.tl.y) / between;
  // the bottom-right alignment centre (dim-6.5) is 3 modules short of the virtual 4th finder centre (dim-3.5)
  const ex = t.tl.x + (between - 3) * (ux + vx);
  const ey = t.tl.y + (between - 3) * (uy + vy);
  const R = Math.max(4, Math.round(t.ms * 4));
  let best = null, bestS = -1;
  for (let dy = -R; dy <= R; dy++) for (let dx = -R; dx <= R; dx++) {
    const cx = ex + dx, cy = ey + dy;
    let s = 0;
    for (let j = -2; j <= 2; j++) for (let i = -2; i <= 2; i++) {
      const px = Math.round(cx + i * ux + j * vx), py = Math.round(cy + i * uy + j * vy);
      if (px < 0 || py < 0 || px >= w || py >= h) continue;
      const want = Math.max(Math.abs(i), Math.abs(j)) !== 1 ? 1 : 0;
      if (bits[py * w + px] === want) s++;
    }
    if (s > bestS || (s === bestS && Math.hypot(dx, dy) < Math.hypot(best.x - ex, best.y - ey))) { bestS = s; best = { x: cx, y: cy }; }
  }
  return bestS >= 22 ? best : null;
}

function sampleGrid(bits, w, h, map, dim) {
  const g = [];
  for (let r = 0; r < dim; r++) {
    const row = new Uint8Array(dim);
    for (let c = 0; c < dim; c++) {
      const [x, y] = map(c + 0.5, r + 0.5);
      const px = Math.round(x - 0.5), py = Math.round(y - 0.5);
      if (px < 0 || py < 0 || px >= w || py >= h) return null;
      row[c] = bits[py * w + px];
    }
    g.push(row);
  }
  return g;
}

function tryTriple(bits, w, h, t) {
  const d1 = Math.hypot(t.tr.x - t.tl.x, t.tr.y - t.tl.y) / t.ms;
  const d2 = Math.hypot(t.bl.x - t.tl.x, t.bl.y - t.tl.y) / t.ms;
  let est = Math.round((d1 + d2) / 2) + 7;
  switch (est & 3) { case 0: est++; break; case 2: est--; break; case 3: est -= 2; break; default: }
  const dims = [est, est + 4, est - 4].filter((d) => d >= 21 && d <= 57);
  for (const dim of dims) {
    const src = [[3.5, 3.5], [dim - 3.5, 3.5], [3.5, dim - 3.5]];
    const dst = [[t.tl.x + 0.5, t.tl.y + 0.5], [t.tr.x + 0.5, t.tr.y + 0.5], [t.bl.x + 0.5, t.bl.y + 0.5]];
    const maps = [];
    if (dim > 21) {
      const ap = findAlignment(bits, w, h, t, dim);
      if (ap) maps.push(solveHomography([...src, [dim - 6.5, dim - 6.5]], [...dst, [ap.x + 0.5, ap.y + 0.5]]));
    }
    maps.push(solveHomography([...src, [dim - 3.5, dim - 3.5]],
      [...dst, [t.tr.x + t.bl.x - t.tl.x + 0.5, t.tr.y + t.bl.y - t.tl.y + 0.5]]));
    for (const map of maps) {
      if (!map) continue;
      const g = sampleGrid(bits, w, h, map, dim);
      if (!g) continue;
      let text = gridToText(g);
      if (text == null) text = gridToText(g.map((_, r) => Uint8Array.from(g, (row) => row[r])));  // mirrored
      if (text != null) return text;
    }
  }
  return null;
}

export function decodeQR(gray, w, h) {
  for (const invert of [false, true]) {
    const bits = binarize(gray, w, h, invert);
    const cands = findFinders(bits, w, h);
    if (cands.length < 3) continue;
    for (const t of chooseTriples(cands)) {
      const text = tryTriple(bits, w, h, t);
      if (text != null) return text;
    }
  }
  return null;
}

export function decodeImageData(img) {
  const { data, width, height } = img;
  const gray = new Uint8Array(width * height);
  for (let i = 0, j = 0; i < gray.length; i++, j += 4) gray[i] = (data[j] * 77 + data[j + 1] * 150 + data[j + 2] * 29) >> 8;
  return decodeQR(gray, width, height);
}
