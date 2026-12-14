'use strict';
// TrueType (glyf-outline) font reader and subsetter for PDF embedding. No dependencies.
// Reads cmap (formats 4 and 12), metrics and outlines; builds a compact subset font
// containing only the glyphs a document used, renumbered in order of first use
// (so the PDF can use CIDToGIDMap /Identity).
const fs = require('fs');

class TrueTypeFont {
  constructor(buf, file = '', index = 0) {
    this.buf = buf; this.file = file;
    // TrueType collection (.ttc): use the table directory of font `index` (table offsets are file-relative)
    let dir = 0;
    if (buf.toString('latin1', 0, 4) === 'ttcf') {
      if (index >= buf.readUInt32BE(8)) throw new Error(`${file}: no font ${index} in collection`);
      dir = buf.readUInt32BE(12 + index * 4);
    }
    const numTables = buf.readUInt16BE(dir + 4);
    this.tables = {};
    for (let i = 0; i < numTables; i++) {
      const o = dir + 12 + i * 16;
      this.tables[buf.toString('latin1', o, o + 4)] = { offset: buf.readUInt32BE(o + 8), length: buf.readUInt32BE(o + 12) };
    }
    for (const t of ['head', 'hhea', 'maxp', 'hmtx', 'cmap', 'loca', 'glyf']) if (!this.tables[t]) throw new Error(`${file}: not a TrueType outline font (no ${t} table)`);
    const head = this.tables.head.offset;
    this.unitsPerEm = buf.readUInt16BE(head + 18);
    this.bbox = [0, 2, 4, 6].map((k) => buf.readInt16BE(head + 36 + k));
    this.longLoca = buf.readInt16BE(head + 50) === 1;
    const hhea = this.tables.hhea.offset;
    this.ascent = buf.readInt16BE(hhea + 4); this.descent = buf.readInt16BE(hhea + 6);
    this.numHMetrics = buf.readUInt16BE(hhea + 34);
    this.numGlyphs = buf.readUInt16BE(this.tables.maxp.offset + 4);
    const os2 = this.tables['OS/2'];
    this.capHeight = os2 && buf.readUInt16BE(os2.offset) >= 2 ? buf.readInt16BE(os2.offset + 88) : this.ascent;
    const post = this.tables.post;
    this.italicAngle = post ? buf.readInt32BE(post.offset + 4) / 65536 : 0;
    this.fixedPitch = post ? buf.readUInt32BE(post.offset + 12) !== 0 : false;
    this.name = this._psName() || file.replace(/.*\//, '').replace(/\.\w+$/, '');
    this._readCmap();
  }

  _psName() {
    const t = this.tables.name; if (!t) return null;
    const b = this.buf; const base = t.offset;
    const count = b.readUInt16BE(base + 2); const strOff = base + b.readUInt16BE(base + 4);
    for (let i = 0; i < count; i++) {
      const r = base + 6 + i * 12;
      if (b.readUInt16BE(r + 6) !== 6) continue; // PostScript name
      const plat = b.readUInt16BE(r); const len = b.readUInt16BE(r + 8); const off = strOff + b.readUInt16BE(r + 10);
      const raw = b.subarray(off, off + len);
      const s = plat === 3 || plat === 0 ? Buffer.from(raw).swap16().toString('utf16le') : raw.toString('latin1');
      return s.replace(/[^\x21-\x7e]/g, '').replace(/[[\](){}<>/%]/g, '');
    }
    return null;
  }

  _readCmap() {
    const b = this.buf; const base = this.tables.cmap.offset;
    const n = b.readUInt16BE(base + 2);
    let best = null; let bestScore = -1;
    for (let i = 0; i < n; i++) {
      const plat = b.readUInt16BE(base + 4 + i * 8); const enc = b.readUInt16BE(base + 6 + i * 8);
      const off = base + b.readUInt32BE(base + 8 + i * 8);
      const fmt = b.readUInt16BE(off);
      const score = fmt === 12 ? 3 : fmt === 4 && (plat === 3 && enc === 1 || plat === 0) ? 2 : -1;
      if (score > bestScore) { best = off; bestScore = score; }
    }
    if (best == null) throw new Error(`${this.file}: no usable Unicode cmap`);
    this.cmap = new Map();
    const fmt = b.readUInt16BE(best);
    if (fmt === 12) {
      const groups = b.readUInt32BE(best + 12);
      for (let g = 0; g < groups; g++) {
        const o = best + 16 + g * 12;
        const start = b.readUInt32BE(o); const end = b.readUInt32BE(o + 4); let gid = b.readUInt32BE(o + 8);
        for (let c = start; c <= end; c++) this.cmap.set(c, gid++);
      }
    } else {
      const segX2 = b.readUInt16BE(best + 6);
      const ends = best + 14; const starts = ends + segX2 + 2; const deltas = starts + segX2; const ranges = deltas + segX2;
      for (let s = 0; s < segX2 / 2; s++) {
        const end = b.readUInt16BE(ends + s * 2); const start = b.readUInt16BE(starts + s * 2);
        const delta = b.readInt16BE(deltas + s * 2); const ro = b.readUInt16BE(ranges + s * 2);
        for (let c = start; c <= end && c !== 0xffff; c++) {
          let gid;
          if (!ro) gid = (c + delta) & 0xffff;
          else {
            const at = ranges + s * 2 + ro + (c - start) * 2;
            gid = b.readUInt16BE(at); if (gid) gid = (gid + delta) & 0xffff;
          }
          if (gid) this.cmap.set(c, gid);
        }
      }
    }
  }

  glyphFor(cp) { return this.cmap.get(cp) || 0; }
  hasGlyph(cp) { return this.cmap.has(cp); }
  /** Advance width in font units. */
  advance(gid) {
    const h = this.tables.hmtx.offset;
    return this.buf.readUInt16BE(h + 4 * Math.min(gid, this.numHMetrics - 1));
  }
  _glyphRange(gid) {
    const l = this.tables.loca.offset;
    const [a, b] = this.longLoca ? [this.buf.readUInt32BE(l + gid * 4), this.buf.readUInt32BE(l + gid * 4 + 4)]
      : [this.buf.readUInt16BE(l + gid * 2) * 2, this.buf.readUInt16BE(l + gid * 2 + 2) * 2];
    return [this.tables.glyf.offset + a, this.tables.glyf.offset + b];
  }
  /** Component glyph ids of a composite glyph, with byte offsets of their gid fields. */
  _components(gid) {
    const [s, e] = this._glyphRange(gid);
    if (e - s < 10 || this.buf.readInt16BE(s) >= 0) return [];
    const out = []; let p = s + 10;
    for (;;) {
      const flags = this.buf.readUInt16BE(p);
      out.push({ gid: this.buf.readUInt16BE(p + 2), at: p + 2 - s });
      p += 4 + (flags & 0x1 ? 4 : 2);
      if (flags & 0x8) p += 2; else if (flags & 0x40) p += 4; else if (flags & 0x80) p += 8;
      if (!(flags & 0x20)) break;
    }
    return out;
  }

  /**
   * Build a subset. `order` = original gids in CID order (index = CID; order[0] must be 0).
   * Composite components are appended (they get CIDs too, unused by text). Returns the font
   * file and the final order (for widths).
   */
  subset(order) {
    order = [...order];
    const index = new Map(order.map((g, i) => [g, i]));
    for (let i = 0; i < order.length; i++) for (const c of this._components(order[i])) if (!index.has(c.gid)) { index.set(c.gid, order.length); order.push(c.gid); }
    const glyphs = order.map((g) => {
      const [s, e] = this._glyphRange(g);
      const data = Buffer.from(this.buf.subarray(s, e));
      for (const c of this._components(g)) data.writeUInt16BE(index.get(c.gid), c.at);
      const padded = Buffer.alloc((data.length + 3) & ~3); data.copy(padded); return padded;
    });
    const glyf = Buffer.concat(glyphs);
    const loca = Buffer.alloc((order.length + 1) * 4);
    let off = 0;
    glyphs.forEach((g, i) => { loca.writeUInt32BE(off, i * 4); off += g.length; });
    loca.writeUInt32BE(off, order.length * 4);
    const hmtx = Buffer.alloc(order.length * 4);
    const hm = this.tables.hmtx.offset;
    order.forEach((g, i) => {
      hmtx.writeUInt16BE(this.advance(g), i * 4);
      const lsbAt = g < this.numHMetrics ? hm + g * 4 + 2 : hm + this.numHMetrics * 4 + (g - this.numHMetrics) * 2;
      hmtx.writeInt16BE(this.buf.readInt16BE(lsbAt), i * 4 + 2);
    });
    const copy = (t) => Buffer.from(this.buf.subarray(this.tables[t].offset, this.tables[t].offset + this.tables[t].length));
    const head = copy('head'); head.writeUInt32BE(0, 8); head.writeInt16BE(1, 50); // checksum adj., long loca
    const hhea = copy('hhea'); hhea.writeUInt16BE(order.length, 34);
    const maxp = copy('maxp'); maxp.writeUInt16BE(order.length, 4);
    const tables = { head, hhea, maxp, hmtx, loca, glyf };
    for (const t of ['cvt ', 'fpgm', 'prep']) if (this.tables[t]) tables[t] = copy(t);
    return { font: buildFont(tables), order };
  }
}

function checksum(b) {
  const p = Buffer.alloc((b.length + 3) & ~3); b.copy(p);
  let s = 0; for (let i = 0; i < p.length; i += 4) s = (s + p.readUInt32BE(i)) >>> 0;
  return s;
}
function buildFont(tables) {
  const tags = Object.keys(tables).sort();
  const n = tags.length;
  const pow = 2 ** Math.floor(Math.log2(n));
  const dir = Buffer.alloc(12 + 16 * n);
  dir.writeUInt32BE(0x00010000, 0); dir.writeUInt16BE(n, 4); dir.writeUInt16BE(pow * 16, 6);
  dir.writeUInt16BE(Math.log2(pow), 8); dir.writeUInt16BE(n * 16 - pow * 16, 10);
  let off = dir.length; const bodies = [];
  tags.forEach((t, i) => {
    const b = tables[t]; const padded = Buffer.alloc((b.length + 3) & ~3); b.copy(padded);
    const o = 12 + i * 16;
    dir.write(t, o, 4, 'latin1'); dir.writeUInt32BE(checksum(b), o + 4); dir.writeUInt32BE(off, o + 8); dir.writeUInt32BE(b.length, o + 12);
    bodies.push(padded); off += padded.length;
  });
  const font = Buffer.concat([dir, ...bodies]);
  const headAt = font.indexOf(Buffer.from('head', 'latin1'), 12);
  const headOff = font.readUInt32BE(headAt + 8);
  font.writeUInt32BE((0xb1b0afba - checksum(font)) >>> 0, headOff + 8);
  return font;
}

/** Codepoint coverage of a font file as sorted [start, end] ranges (the file is not kept in memory). */
function coverage(file) {
  let f;
  try { f = new TrueTypeFont(fs.readFileSync(file), file); } catch { return null; }
  const cps = [...f.cmap.keys()].sort((a, b) => a - b);
  const ranges = [];
  for (const c of cps) {
    const last = ranges[ranges.length - 1];
    if (last && c === last[1] + 1) last[1] = c; else ranges.push([c, c]);
  }
  return ranges;
}
function inRanges(ranges, cp) {
  let lo = 0; let hi = ranges.length - 1;
  while (lo <= hi) {
    const m = (lo + hi) >> 1;
    if (cp < ranges[m][0]) hi = m - 1; else if (cp > ranges[m][1]) lo = m + 1; else return true;
  }
  return false;
}

const cache = new Map();
/** Load a font file once; null if missing or unusable. */
function loadFont(file) {
  if (cache.has(file)) return cache.get(file);
  let f = null;
  try { f = new TrueTypeFont(fs.readFileSync(file), file); } catch { f = null; }
  cache.set(file, f);
  return f;
}

module.exports = { TrueTypeFont, loadFont, coverage, inRanges };
