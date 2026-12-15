'use strict';
// Minimal PDF 1.4 writer, no dependencies: text, lines and filled rectangles, multiple pages,
// Flate-compressed streams (node's zlib). Layout helpers (wrapping, tables, page breaks) in Doc.
//
// Fonts: embedded, subsetted TrueType fonts (bundled DejaVu Sans for Latin, Greek, Cyrillic and
// symbols, plus system fallback fonts such as Droid Sans Fallback for CJK), chosen per character,
// with a ToUnicode map so text can be copied and searched. Text is laid out by src/shape.js
// (bidi, Arabic joining, Indic reordering and conjuncts, mark positioning). If the bundled fonts are missing,
// the standard 14 PDF fonts (Helvetica / Courier, WinAnsi) are used instead.
const zlib = require('zlib');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const { loadFont, coverage, inRanges } = require('./ttf');
const { shapeRun, bidiRuns, IGNORABLE, COMPLEX, MIRROR } = require('./shape');

const FONT_DIR = process.env.PDF_FONT_DIR || path.join(__dirname, '..', 'fonts');
const ROLE_FILES = { F1: 'DejaVuSans.ttf', F2: 'DejaVuSans-Bold.ttf', F3: 'DejaVuSans-Oblique.ttf', F4: 'DejaVuSansMono.ttf' };
// System fonts tried, in order, for characters the bundled font lacks (first match wins per character).
const FALLBACK_FILES = [
  ...(process.env.PDF_FALLBACK_FONTS ? process.env.PDF_FALLBACK_FONTS.split(path.delimiter) : []),
  ...['google-droid-sans-fonts', 'truetype/droid', 'droid', 'TTF'].flatMap((d) => [
    'DroidSansFallbackFull.ttf', 'DroidSansFallback.ttf', 'DroidSansJapanese.ttf', 'DroidSansHebrew-Regular.ttf', 'DroidKufi-Regular.ttf',
    'DroidSansThai.ttf', 'DroidSansDevanagari-Regular.ttf', 'DroidSansTamil-Regular.ttf', 'DroidSansEthiopic-Regular.ttf',
  ].map((f) => `/usr/share/fonts/${d}/${f}`)),
  '/usr/share/fonts/google-noto/NotoSansArabic-Regular.ttf', '/usr/share/fonts/google-noto/NotoSansHebrew-Regular.ttf',
  '/usr/share/fonts/google-noto/NotoSansThai-Regular.ttf', '/usr/share/fonts/google-noto/NotoSansDevanagari-Regular.ttf',
  '/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf', '/usr/share/fonts/truetype/wqy/wqy-microhei.ttc',
  '/usr/share/fonts/naver-nanum/NanumGothic.ttf', '/usr/share/fonts/nanum-gothic-fonts/NanumGothic.ttf', '/usr/share/fonts/truetype/nanum/NanumGothic.ttf',
  '/usr/share/fonts/baekmuk-ttf-gulim-fonts/gulim.ttf', '/usr/share/fonts/truetype/baekmuk/gulim.ttf', '/usr/share/fonts/un-core/UnDotum.ttf',
  'C:\\Windows\\Fonts\\arialuni.ttf', 'C:\\Windows\\Fonts\\malgun.ttf', '/Library/Fonts/Arial Unicode.ttf',
];

// Last resort: search the system font folders for any TrueType font with the character.
const FONT_DIRS = [path.join(require('os').homedir(), '.local/share/fonts'), path.join(require('os').homedir(), '.fonts'),
  '/usr/local/share/fonts', '/usr/share/fonts', '/Library/Fonts', '/System/Library/Fonts', 'C:\\Windows\\Fonts'];
let systemFiles = null; const coverageIndex = []; let indexed = 0; const missCache = new Map();
function systemFontFiles() {
  if (systemFiles) return systemFiles;
  const out = [];
  const walk = (d, depth) => {
    let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const p2 = path.join(d, e.name);
      if (e.isDirectory() && depth < 4) walk(p2, depth + 1);
      else if (/\.(ttf|ttc)$/i.test(e.name)) out.push(p2);
    }
  };
  for (const d of FONT_DIRS) walk(d, 0);
  // regular, upright faces first
  const rank = (f) => (/(bold|black|heavy|italic|oblique|light|thin|condensed|semi|medium|extra)/i.test(path.basename(f)) ? 1 : 0);
  systemFiles = out.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  return systemFiles;
}
function systemFontFor(cp) {
  if (missCache.has(cp)) return missCache.get(cp);
  // Index lazily: only as many files as needed, keeping just their coverage ranges in memory.
  let hit = coverageIndex.find((e) => inRanges(e.ranges, cp));
  const files = systemFontFiles();
  while (!hit && indexed < files.length) {
    const file = files[indexed++];
    const ranges = coverage(file);
    if (!ranges) continue;
    const e = { file, ranges };
    coverageIndex.push(e);
    if (inRanges(ranges, cp)) hit = e;
  }
  const found = hit ? loadFont(hit.file) : null;
  if (missCache.size > 5000) missCache.clear();
  missCache.set(cp, found);
  return found;
}

// ---- font metrics (Adobe AFM widths, 1/1000 em) for ASCII 32..126 ----
const HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
  278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722,
  667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556,
  333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584];
const HELV_BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556,
  556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611,
  722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611,
  611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584];
// WinAnsi extras we use (code -> [helv, bold])
const EXTRA = { 0x95: [350, 350], 0x96: [556, 556], 0x97: [1000, 1000], 0x85: [1000, 1000], 0xb7: [278, 278], 0xd7: [584, 584], 0xb0: [400, 400] };
const FONTS = { F1: 'Helvetica', F2: 'Helvetica-Bold', F3: 'Helvetica-Oblique', F4: 'Courier' };

// Map Unicode text to WinAnsi bytes (characters with no WinAnsi glyph are transliterated).
const TRANSLIT = { '→': '->', '←': '<-', '≤': '<=', '≥': '>=', '✔': '', '✖': '', '▲': '', '●': '', '○': '',
  'Δ': 'Delta ', '…': '\u0085', '•': '\u0095', '–': '\u0096', '—': '\u0097', '·': '·', '×': '×',
  '‘': "'", '’': "'", '“': '"', '”': '"', ' ': ' ', '\u{1F512}': '' };
function winAnsi(str) {
  let out = '';
  for (const ch of String(str ?? '')) {
    if (ch in TRANSLIT) { out += TRANSLIT[ch]; continue; }
    const c = ch.codePointAt(0);
    if ((c >= 32 && c <= 126) || (c >= 0xa0 && c <= 0xff)) out += ch;
    else if (c === 9) out += ' ';
    else if (c === 10 || c === 13) out += ' ';
    else out += '?';
  }
  return out;
}

function charWidth(code, font) {
  if (font === 'F4') return 600;
  const bold = font === 'F2';
  if (code >= 32 && code <= 126) return (bold ? HELV_BOLD : HELV)[code - 32];
  if (EXTRA[code]) return EXTRA[code][bold ? 1 : 0];
  return 556; // Latin-1 letters: close enough for layout
}
/** Width in points of a (WinAnsi) string. */
function textWidth(s, font, size) {
  let w = 0;
  for (let i = 0; i < s.length; i++) w += charWidth(s.charCodeAt(i), font);
  return (w * size) / 1000;
}
const pdfStr = (s) => `(${s.replace(/[\\()]/g, (c) => `\\${c}`)})`;
const num = (n) => (Math.round(n * 100) / 100).toString();
const rgb = (hex) => { const h = hex.replace('#', ''); return [0, 2, 4].map((i) => num(parseInt(h.slice(i, i + 2), 16) / 255)).join(' '); };

const segmenter = typeof Intl !== 'undefined' && Intl.Segmenter ? new Intl.Segmenter(undefined, { granularity: 'grapheme' }) : null;
const graphemes = (w) => (segmenter ? [...segmenter.segment(w)].map((x) => x.segment) : [...w]);

/** Split text into lines no wider than maxW (breaks long tokens such as fingerprints or CJK runs too). */
function wrap(text, font, size, maxW, measure = (t, f, sz) => textWidth(winAnsi(t), f, sz)) {
  const textWidth = measure; // eslint-disable-line no-shadow
  const lines = [];
  for (const para of String(text ?? '').replace(/[\r\t]/g, ' ').split('\n')) {
    let line = '';
    for (const word of para.split(/ +/)) {
      let w = word;
      const cand = line ? `${line} ${w}` : w;
      if (textWidth(cand, font, size) <= maxW) { line = cand; continue; }
      if (line) { lines.push(line); line = ''; }
      while (textWidth(w, font, size) > maxW) { // hard-break an overlong token
        const chars = graphemes(w); let i = 1;
        while (i < chars.length && textWidth(chars.slice(0, i + 1).join(''), font, size) <= maxW) i++;
        lines.push(chars.slice(0, i).join('')); w = chars.slice(i).join('');
      }
      line = w;
    }
    lines.push(line);
  }
  return lines;
}

const TAG_SIZE = 6; // font size of a tag (small label) in a table cell

class Doc {
  constructor({ width = 595.28, height = 841.89, margin = 40, footer = null, embedFonts = true } = {}) {
    this.W = width; this.H = height; this.M = margin; this.footer = footer;
    this.pages = [];
    this.embedded = new Map(); // file -> { ttf, key, cids: Map(gid -> cid), order: [gid], uni: Map(cid -> text) }
    this.layoutCache = new Map();
    this.roles = null;
    if (embedFonts) {
      const roles = Object.fromEntries(Object.entries(ROLE_FILES).map(([r, f]) => [r, loadFont(path.join(FONT_DIR, f))]));
      if (Object.values(roles).every(Boolean)) {
        this.roles = roles;
        this.fallbacks = FALLBACK_FILES.map(loadFont).filter(Boolean);
      }
    }
    this.newPage();
  }
  get usesEmbeddedFonts() { return !!this.roles; }

  _emb(ttf) {
    let e = this.embedded.get(ttf.file);
    if (!e) { e = { ttf, key: `E${this.embedded.size + 1}`, cids: new Map([[0, 0]]), order: [0], uni: new Map() }; this.embedded.set(ttf.file, e); }
    return e;
  }
  _fontFor(cp, role) {
    const main = this.roles[role];
    if (main.hasGlyph(cp)) return main;
    return this.fallbacks.find((x) => x.hasGlyph(cp)) || (cp > 0x7f ? systemFontFor(cp) : null);
  }
  /**
   * Lay out one line: bidi runs in visual order, split by font (marks and joiners stay with their
   * base character's font), each shaped. Returns [{ font, glyphs: [{ g, x, y, text }], width }]
   * with positions in font units. Cached per role and string.
   */
  _layout(s, role) {
    const key = `${role}\u0000${s}`;
    const hit = this.layoutCache.get(key); if (hit) return hit;
    const main = this.roles[role];
    const clean = String(s ?? '').replace(/[\x00-\x1f\x7f]/g, ' ').replace(IGNORABLE, '');
    const segs = [];
    for (const run of bidiRuns(clean)) {
      const parts = [];
      for (const ch of run.text) {
        const cp = ch.codePointAt(0);
        const last = parts[parts.length - 1];
        let f;
        if (last && (/\p{M}/u.test(ch) || cp === 0x200c || cp === 0x200d) && (last.font.hasGlyph(cp) || cp === 0x200c || cp === 0x200d)) f = last.font;
        else f = this._fontFor(cp, role);
        let c = run.rtl ? MIRROR[ch] || ch : ch;
        if (!f) { f = main; c = '?'; }
        if (last && last.font === f) { last.text += c; last.logical += ch; } else parts.push({ font: f, text: c, logical: ch });
      }
      if (run.rtl) parts.reverse();
      for (const p of parts) {
        // text whose glyphs are reordered or merged gets its logical text attached for copy/search
        // (not for right-to-left runs: PDF readers reorder those themselves from the glyph text)
        const actual = !run.rtl && COMPLEX.test(p.text) ? p.logical : null;
        segs.push({ font: p.font, actual, ...shapeRun(p.font, p.text, run.rtl) });
      }
    }
    if (this.layoutCache.size > 20000) this.layoutCache.clear();
    this.layoutCache.set(key, segs);
    return segs;
  }
  /** Width of a string in points for a font role (F1 regular, F2 bold, F3 oblique, F4 mono). */
  measure(s, role = 'F1', size = 9) {
    if (!this.roles) return textWidth(winAnsi(s), role, size);
    let w = 0;
    for (const sg of this._layout(s, role)) w += (sg.width * size) / sg.font.unitsPerEm;
    return w;
  }
  wrapText(s, role, size, maxW) { return wrap(s, role, size, maxW, (t, f, sz) => this.measure(t, f, sz)); }
  /**
   * PDF text-showing operators for s, embedded-font mode: per segment a font switch and TJ arrays
   * whose numeric adjustments place every glyph at its shaped position; vertical offsets of marks
   * use text rise (Ts).
   */
  _showOps(s, role, size) {
    const ops = [];
    let rise = false;
    for (const sg of this._layout(s, role)) {
      const f = sg.font; const e = this._emb(f); const k = 1000 / f.unitsPerEm;
      if (sg.actual) ops.push(`/Span << /ActualText <FEFF${Buffer.from(sg.actual, 'utf16le').swap16().toString('hex').toUpperCase()}> >> BDC`);
      ops.push(`/${e.key} ${num(size)} Tf`);
      let pen = 0; let curY = null; let arr = [];
      const flush = () => { if (arr.length) ops.push(`[${arr.join(' ')}] TJ`); arr = []; };
      for (const gl of sg.glyphs) {
        let cid = e.cids.get(gl.g);
        if (cid == null) { cid = e.order.length; e.order.push(gl.g); e.cids.set(gl.g, cid); }
        if (gl.g && gl.text && !e.uni.has(cid)) e.uni.set(cid, gl.text);
        if (gl.y !== curY) {
          flush();
          if (gl.y || curY) { ops.push(`${num((gl.y * size) / f.unitsPerEm)} Ts`); rise = !!gl.y; }
          curY = gl.y;
        }
        const target = gl.x * k;
        if (Math.abs(target - pen) > 0.05) { arr.push(num(pen - target)); pen = target; }
        arr.push(`<${cid.toString(16).padStart(4, '0')}>`);
        pen += Math.round(f.advance(gl.g) * k);
      }
      const end = sg.width * k;
      if (Math.abs(end - pen) > 0.05) arr.push(num(pen - end));
      flush();
      if (sg.actual) ops.push('EMC');
    }
    if (rise) ops.push('0 Ts');
    return ops.join(' ');
  }
  get contentWidth() { return this.W - 2 * this.M; }
  get bottom() { return this.H - this.M - 14; } // leave room for footer

  newPage() { this.ops = []; this.pages.push(this.ops); this.y = this.M; }
  /** Ensure `h` points of vertical space remain, else start a new page. Returns true if a page was added. */
  need(h) { if (this.y + h > this.bottom) { this.newPage(); return true; } return false; }

  // --- primitives (top-left coordinates) ---
  text(s, x, y, { font = 'F1', size = 9, color = '#1a1a1a' } = {}) {
    const pos = `${rgb(color)} rg ${num(x)} ${num(this.H - y - size * 0.8)} Td`;
    if (this.roles) this.ops.push(`BT ${pos} ${this._showOps(s, font, size)} ET`);
    else this.ops.push(`BT /${font} ${num(size)} Tf ${pos} ${pdfStr(winAnsi(s))} Tj ET`);
  }
  rect(x, y, w, h, fill) { this.ops.push(`${rgb(fill)} rg ${num(x)} ${num(this.H - y - h)} ${num(w)} ${num(h)} re f`); }
  strokeRect(x, y, w, h, color = '#cccccc', lw = 0.6) { this.ops.push(`${rgb(color)} RG ${num(lw)} w ${num(x)} ${num(this.H - y - h)} ${num(w)} ${num(h)} re S`); }
  line(x1, y1, x2, y2, color = '#dddddd', lw = 0.5) { this.ops.push(`${rgb(color)} RG ${num(lw)} w ${num(x1)} ${num(this.H - y1)} m ${num(x2)} ${num(this.H - y2)} l S`); }

  // --- flow helpers ---
  heading(s, size = 13) {
    this.need(size + 30);
    this.y += 8;
    this.text(s, this.M, this.y, { font: 'F2', size });
    this.y += size + 3;
    this.line(this.M, this.y, this.W - this.M, this.y, '#bbbbbb', 0.7);
    this.y += 6;
  }
  paragraph(s, { font = 'F1', size = 9, color = '#1a1a1a', indent = 0, gap = 3 } = {}) {
    const lh = size * 1.3;
    for (const l of this.wrapText(s, font, size, this.contentWidth - indent)) {
      this.need(lh);
      this.text(l, this.M + indent, this.y, { font, size, color });
      this.y += lh;
    }
    this.y += gap;
  }
  /** Small coloured label; returns its width. */
  badge(s, x, y, { bg = '#777777', color = '#ffffff', size = 7.5, font = 'F2' } = {}) {
    const w = this.measure(s, font, size) + 8;
    this.rect(x, y - 1, w, size + 4, bg);
    this.text(s, x + 4, y + 1, { font, size, color });
    return w;
  }

  /**
   * Table with wrapping cells, header repeated on each page.
   * columns: [{ title, width (fraction or points), font? }]
   * rows: arrays of cells; a cell is a string or { text, font, color, badge: bgColor, bar: 0..1, lines: [cells] }.
   * tag: { text, bg, width } puts a small label in front of a text line; the text, wrapped lines
   * included, starts `width` further right, so tagged lines of one cell line up.
   * heading: a section heading for the table. It is kept with the column titles and the first
   * row, so none of them is left alone at the foot of a page.
   * A row can also be { cells, group }: consecutive rows with the same group belong together.
   * They share their shading, a stronger line closes the group, and a column marked
   * { merge: true } shows a value they repeat once, and again at the top of a new page.
   */
  table(columns, rows, { size = 8, headerBg = '#eeeeee', zebra = false, heading = null } = {}) {
    const total = this.contentWidth;
    const fixed = columns.reduce((s, c) => s + (c.width > 1 ? c.width : 0), 0);
    const frac = columns.reduce((s, c) => s + (c.width <= 1 ? c.width : 0), 0) || 1;
    const widths = columns.map((c) => (c.width > 1 ? c.width : ((total - fixed) * c.width) / frac));
    const pad = 3; const lh = size * 1.3;
    const header = () => {
      const h = lh + 2 * pad;
      this.rect(this.M, this.y, total, h, headerBg);
      let x = this.M;
      columns.forEach((c, i) => { this.text(c.title, x + pad, this.y + pad, { font: 'F2', size }); x += widths[i]; });
      this.y += h;
    };
    const cellLines = (cell, i) => {
      const parts = Array.isArray(cell?.lines) ? cell.lines : [cell];
      const out = [];
      for (const p of parts) {
        const o = typeof p === 'object' && p !== null ? p : { text: p };
        if (o.badge) { out.push({ ...o, badgeLine: true }); continue; }
        const font = o.font || columns[i].font || 'F1';
        const sz = o.size || size;
        const indent = o.tag ? o.tag.width : 0;
        this.wrapText(o.text ?? '', font, sz, widths[i] - 2 * pad - indent - (o.bar != null ? 56 : 0))
          .forEach((l, n) => out.push({ text: l, font, color: o.color, size: sz, bar: o.bar, indent, tag: n ? null : o.tag }));
      }
      return out.length ? out : [{ text: '' }];
    };
    const items = rows.map((row) => (Array.isArray(row) ? { cells: row } : row));
    const laidOut = items.map((it) => it.cells.map(cellLines));
    const grouped = items.some((it) => it.group !== undefined);
    const continues = (ri) => grouped && ri > 0 && items[ri].group === items[ri - 1].group; // same group as the row above
    const repeats = items.map((it, ri) => columns.map((c, i) => !!c.merge && continues(ri) && JSON.stringify(it.cells[i]) === JSON.stringify(items[ri - 1].cells[i])));
    const rowHeight = (cells, skip) => Math.max(1, ...cells.map((ls, i) => (skip && skip[i] ? 0 : ls.length))) * lh + 2 * pad;
    // room for the heading (as heading() takes it), the column titles and the first row, or at least three lines
    this.need((heading ? 30 : 0) + lh + 2 * pad + Math.max(laidOut.length ? rowHeight(laidOut[0]) : 0, lh * 2));
    if (heading) this.heading(heading);
    header();
    let band = 0; // rows, or groups of rows, so far: every other one is shaded
    laidOut.forEach((cells, ri) => {
      if (ri > 0 && !continues(ri)) band++;
      let skip = repeats[ri];
      let h = rowHeight(cells, skip);
      if (this.need(h)) { header(); skip = null; h = rowHeight(cells); } // new page: show repeated values again
      if (zebra && band % 2) this.rect(this.M, this.y, total, h, '#fafafa');
      let x = this.M;
      cells.forEach((ls, i) => {
        if (!(skip && skip[i])) ls.forEach((l, k) => {
          const yy = this.y + pad + k * lh;
          if (l.badgeLine) { this.badge(l.text, x + pad, yy, { bg: l.badge, size: size - 0.5 }); return; }
          let tx = x + pad;
          if (l.bar != null) {
            this.rect(tx, yy + 1.5, 50, size - 2, '#e6e6e6');
            this.rect(tx, yy + 1.5, Math.max(0.5, 50 * Math.min(1, l.bar)), size - 2, '#3a6ea5');
            tx += 56;
          }
          if (l.tag) {
            this.rect(tx, yy - 0.3, this.measure(l.tag.text, 'F2', TAG_SIZE) + 6, TAG_SIZE + 2.2, l.tag.bg || '#777777');
            this.text(l.tag.text, tx + 3, yy + 1.3, { font: 'F2', size: TAG_SIZE, color: '#ffffff' });
          }
          this.text(l.text, tx + (l.indent || 0), yy, { font: l.font, size: l.size, color: l.color || '#1a1a1a' });
        });
        x += widths[i];
      });
      this.y += h;
      const closes = grouped && (ri === laidOut.length - 1 || items[ri + 1].group !== items[ri].group);
      this.line(this.M, this.y, this.M + total, this.y, closes ? '#b0b0b0' : '#e2e2e2', closes ? 0.8 : 0.4);
    });
    this.y += 6;
  }

  /** Write one subsetted TrueType font as a Type0/CIDFontType2 font; returns the Type0 object id. */
  _embedFont(e, add) {
    const f = e.ttf;
    const { font, order } = f.subset(e.order);
    const tag = crypto.createHash('sha1').update(e.order.join(',') + f.name).digest()
      .subarray(0, 6).reduce((s, b) => s + String.fromCharCode(65 + (b % 26)), '');
    const name = `${tag}+${f.name}`;
    const k = 1000 / f.unitsPerEm;
    const data = zlib.deflateSync(font);
    const file = add(Buffer.concat([Buffer.from(`<< /Length ${data.length} /Length1 ${font.length} /Filter /FlateDecode >>\nstream\n`), data, Buffer.from('\nendstream')]));
    const flags = 4 | (f.fixedPitch ? 1 : 0) | (f.italicAngle ? 64 : 0);
    const desc = add(`<< /Type /FontDescriptor /FontName /${name} /Flags ${flags} /FontBBox [${f.bbox.map((v) => Math.round(v * k)).join(' ')}] `
      + `/ItalicAngle ${num(f.italicAngle)} /Ascent ${Math.round(f.ascent * k)} /Descent ${Math.round(f.descent * k)} /CapHeight ${Math.round(f.capHeight * k)} /StemV 80 /FontFile2 ${file} 0 R >>`);
    const widths = order.map((g) => Math.round(f.advance(g) * k));
    const cid = add(`<< /Type /Font /Subtype /CIDFontType2 /BaseFont /${name} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> `
      + `/FontDescriptor ${desc} 0 R /DW 1000 /W [0 [${widths.join(' ')}]] /CIDToGIDMap /Identity >>`);
    // ToUnicode: CID -> UTF-16BE, so copy/paste and search work
    const hex16 = (str) => Buffer.from(str, 'utf16le').swap16().toString('hex').toUpperCase();
    const entries = [...e.uni].map(([c, u]) => `<${c.toString(16).padStart(4, '0').toUpperCase()}> <${hex16(u)}>`);
    let cmap = '/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n'
      + '/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n';
    for (let i = 0; i < entries.length; i += 100) {
      const chunk = entries.slice(i, i + 100);
      cmap += `${chunk.length} beginbfchar\n${chunk.join('\n')}\nendbfchar\n`;
    }
    cmap += 'endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend';
    const cm = zlib.deflateSync(Buffer.from(cmap, 'latin1'));
    const tu = add(Buffer.concat([Buffer.from(`<< /Length ${cm.length} /Filter /FlateDecode >>\nstream\n`), cm, Buffer.from('\nendstream')]));
    return add(`<< /Type /Font /Subtype /Type0 /BaseFont /${name} /Encoding /Identity-H /DescendantFonts [${cid} 0 R] /ToUnicode ${tu} 0 R >>`);
  }

  /** Serialise to a PDF Buffer. */
  toBuffer({ title = '', author = '' } = {}) {
    const n = this.pages.length;
    if (this.footer) {
      this.pages.forEach((ops, i) => {
        this.ops = ops;
        this.text(this.footer(i + 1, n), this.M, this.H - this.M + 14, { size: 7.5, color: '#777777' });
      });
    }
    const objs = []; // index -> Buffer/string body (object numbers start at 1)
    const add = (body) => { objs.push(body); return objs.length; };
    const catalog = add(null); const pagesObj = add(null);
    const fontIds = {};
    if (!this.roles) for (const [k, base] of Object.entries(FONTS)) fontIds[k] = add(`<< /Type /Font /Subtype /Type1 /BaseFont /${base} /Encoding /WinAnsiEncoding >>`);
    for (const e of this.embedded.values()) fontIds[e.key] = this._embedFont(e, add);
    const fontRes = Object.entries(fontIds).map(([k, id]) => `/${k} ${id} 0 R`).join(' ');
    const kids = [];
    for (const ops of this.pages) {
      const data = zlib.deflateSync(Buffer.from(ops.join('\n'), 'latin1'));
      const content = add(Buffer.concat([Buffer.from(`<< /Length ${data.length} /Filter /FlateDecode >>\nstream\n`), data, Buffer.from('\nendstream')]));
      kids.push(add(`<< /Type /Page /Parent ${pagesObj} 0 R /MediaBox [0 0 ${num(this.W)} ${num(this.H)}] /Resources << /Font << ${fontRes} >> >> /Contents ${content} 0 R >>`));
    }
    objs[catalog - 1] = `<< /Type /Catalog /Pages ${pagesObj} 0 R >>`;
    objs[pagesObj - 1] = `<< /Type /Pages /Kids [${kids.map((k) => `${k} 0 R`).join(' ')}] /Count ${kids.length} >>`;
    const d = new Date(); const pad2 = (x) => String(x).padStart(2, '0');
    const u16 = (str) => `<FEFF${Buffer.from(String(str), 'utf16le').swap16().toString('hex').toUpperCase()}>`;
    const info = add(`<< /Title ${u16(title)} /Author ${u16(author)} /Producer (Encryption Scanner) /CreationDate (D:${d.getUTCFullYear()}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}Z) >>`);

    const chunks = [Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
    let off = chunks[0].length;
    const offsets = [];
    objs.forEach((body, i) => {
      const b = Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1');
      const head = Buffer.from(`${i + 1} 0 obj\n`, 'latin1'); const tail = Buffer.from('\nendobj\n', 'latin1');
      offsets.push(off);
      chunks.push(head, b, tail); off += head.length + b.length + tail.length;
    });
    const xref = [`xref\n0 ${objs.length + 1}\n`, '0000000000 65535 f \n', ...offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`)].join('');
    chunks.push(Buffer.from(`${xref}trailer\n<< /Size ${objs.length + 1} /Root ${catalog} 0 R /Info ${info} 0 R >>\nstartxref\n${off}\n%%EOF\n`, 'latin1'));
    return Buffer.concat(chunks);
  }
}

module.exports = { Doc, wrap, textWidth, winAnsi, TAG_SIZE };
