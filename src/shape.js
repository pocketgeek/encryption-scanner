'use strict';
// Text layout for the PDF writer: bidi ordering, font runs and OpenType shaping (GSUB/GPOS),
// no dependencies.
//
// Covers what report text needs: right-to-left runs (Hebrew, Arabic) with numbers kept
// left-to-right and brackets mirrored; Arabic joining via the font's init/medi/fina forms
// and lam-alef ligatures; Indic syllables (Devanagari, Bengali, Gurmukhi, Gujarati, Oriya,
// Tamil, Telugu, Kannada, Malayalam): pre-base vowel signs, reph, half forms, conjuncts and
// below-base forms; combining marks positioned with GPOS mark/mkmk anchors (Thai, Hebrew
// points, Latin accents). Simplified relative to HarfBuzz (no cursive attachment, no
// vertical text, no Khmer/Myanmar/Tibetan reordering), which is fine for names and findings.

// ---------------------------------------------------------------- OpenType layout tables
const GLOBAL = 1; const RPHF = 2; const HALF = 4; const POST = 8; const ISOL = 16; const FINA = 32; const MEDI = 64; const INIT = 128;
const FEATURE_MASK = { rphf: RPHF, half: HALF, blwf: POST, pstf: POST, abvf: POST, pref: POST, isol: ISOL, fina: FINA, medi: MEDI, init: INIT };

class Layout {
  constructor(font) {
    this.f = font; this.b = font.buf;
    this.covs = new Map(); this.clss = new Map(); this.lkCache = new Map();
    this.gsub = this._table('GSUB'); this.gpos = this._table('GPOS');
    this.glyphClass = null; this.markClass = null; this.markSets = [];
    const t = font.tables.GDEF;
    if (t) {
      const o = t.offset; const b = this.b;
      if (b.readUInt16BE(o + 4)) this.glyphClass = this.classDef(o + b.readUInt16BE(o + 4));
      if (b.readUInt16BE(o + 10)) this.markClass = this.classDef(o + b.readUInt16BE(o + 10));
      if (b.readUInt16BE(o + 2) >= 2 && b.readUInt16BE(o + 12)) {
        const mo = o + b.readUInt16BE(o + 12);
        for (let i = 0; i < b.readUInt16BE(mo + 2); i++) this.markSets.push(this.coverage(mo + b.readUInt32BE(mo + 4 + i * 4)));
      }
    }
  }
  u16(o) { return this.b.readUInt16BE(o); }
  i16(o) { return this.b.readInt16BE(o); }
  _table(tag) {
    const t = this.f.tables[tag]; if (!t) return null;
    const o = t.offset;
    return { tag, o, sl: o + this.u16(o + 4), fl: o + this.u16(o + 6), ll: o + this.u16(o + 8), feats: new Map() };
  }
  coverage(o) {
    let m = this.covs.get(o); if (m) return m;
    m = new Map();
    const fmt = this.u16(o); const n = this.u16(o + 2);
    if (fmt === 1) for (let i = 0; i < n; i++) m.set(this.u16(o + 4 + i * 2), i);
    else if (fmt === 2) {
      for (let i = 0; i < n; i++) {
        const r = o + 4 + i * 6; const s = this.u16(r); const e = this.u16(r + 2); const si = this.u16(r + 4);
        for (let g = s; g <= e; g++) m.set(g, si + g - s);
      }
    }
    this.covs.set(o, m); return m;
  }
  classDef(o) {
    let m = this.clss.get(o); if (m) return m;
    m = new Map();
    const fmt = this.u16(o);
    if (fmt === 1) { const s = this.u16(o + 2); const n = this.u16(o + 4); for (let i = 0; i < n; i++) m.set(s + i, this.u16(o + 6 + i * 2)); }
    else if (fmt === 2) {
      const n = this.u16(o + 2);
      for (let i = 0; i < n; i++) { const r = o + 4 + i * 6; const c = this.u16(r + 4); for (let g = this.u16(r); g <= this.u16(r + 2); g++) m.set(g, c); }
    }
    this.clss.set(o, m); return m;
  }
  gclass(g) { return this.glyphClass ? this.glyphClass.get(g) || 0 : 0; }

  /** Features of a table for the first script tag the font has: Map(tag -> [lookup index]). */
  features(t, scriptTags) {
    if (!t) return new Map();
    const key = scriptTags.join(',');
    if (t.feats.has(key)) return t.feats.get(key);
    const n = this.u16(t.sl); const scripts = new Map();
    for (let i = 0; i < n; i++) scripts.set(this.b.toString('latin1', t.sl + 2 + i * 6, t.sl + 6 + i * 6), t.sl + this.u16(t.sl + 6 + i * 6));
    const tag = [...scriptTags, 'DFLT', 'dflt', 'latn'].find((s) => scripts.has(s));
    const out = new Map(); out.script = tag || null;
    if (tag) {
      const so = scripts.get(tag);
      let ls = this.u16(so) ? so + this.u16(so) : 0;
      if (!ls && this.u16(so + 2)) ls = so + this.u16(so + 8); // first LangSys record
      if (ls) {
        const idx = []; const req = this.u16(ls + 2); if (req !== 0xffff) idx.push(req);
        for (let i = 0; i < this.u16(ls + 4); i++) idx.push(this.u16(ls + 6 + i * 2));
        for (const fi of idx) {
          const ftag = this.b.toString('latin1', t.fl + 2 + fi * 6, t.fl + 6 + fi * 6);
          const fo = t.fl + this.u16(t.fl + 6 + fi * 6);
          const lks = []; for (let k = 0; k < this.u16(fo + 2); k++) lks.push(this.u16(fo + 4 + k * 2));
          out.set(ftag, [...(out.get(ftag) || []), ...lks]);
        }
      }
    }
    t.feats.set(key, out); return out;
  }
  lookup(t, idx) {
    const key = `${t.tag}${idx}`;
    let lk = this.lkCache.get(key); if (lk) return lk;
    const o = t.ll + this.u16(t.ll + 2 + idx * 2);
    let type = this.u16(o); const flag = this.u16(o + 2); const n = this.u16(o + 4);
    let subs = []; for (let i = 0; i < n; i++) subs.push(o + this.u16(o + 6 + i * 2));
    const ext = t.tag === 'GSUB' ? 7 : 9;
    if (type === ext) { type = n ? this.u16(subs[0] + 2) : 0; subs = subs.map((s) => s + this.b.readUInt32BE(s + 4)); }
    lk = { t, type, flag, subs, markSet: flag & 0x10 ? this.u16(o + 6 + n * 2) : null };
    this.lkCache.set(key, lk); return lk;
  }
  skip(gl, lk) {
    const f = lk.flag; const c = gl.cls;
    if (c === 1 && (f & 2)) return true;
    if (c === 2 && (f & 4)) return true;
    if (c === 3) {
      if (f & 8) return true;
      if ((f & 0x10) && lk.markSet != null) { const s = this.markSets[lk.markSet]; return !s || !s.has(gl.g); }
      if ((f & 0xff00) && ((this.markClass && this.markClass.get(gl.g)) || 0) !== (f >> 8)) return true;
    }
    return false;
  }
  next(buf, i, lk) { for (let j = i + 1; j < buf.length; j++) if (!this.skip(buf[j], lk)) return j; return -1; }
  prev(buf, i, lk) { for (let j = i - 1; j >= 0; j--) if (!this.skip(buf[j], lk)) return j; return -1; }

  // ---- shared context matching (GSUB 5/6, GPOS 7/8)
  /** Positions of an input sequence starting at i whose glyphs k>=1 satisfy preds[k-1]; or null. */
  matchInput(buf, i, lk, preds, mask) {
    const pos = [i]; let j = i;
    for (const p of preds) {
      j = this.next(buf, j, lk);
      if (j < 0 || !(buf[j].mask & mask) || !p(buf[j].g)) return null;
      pos.push(j);
    }
    return pos;
  }
  tryRule(buf, i, lk, mask, back, input, ahead, records, apply) {
    const pos = this.matchInput(buf, i, lk, input, mask); if (!pos) return -1;
    let j = i;
    for (const p of back) { j = this.prev(buf, j, lk); if (j < 0 || !p(buf[j].g)) return -1; }
    j = pos[pos.length - 1];
    for (const p of ahead) { j = this.next(buf, j, lk); if (j < 0 || !p(buf[j].g)) return -1; }
    for (const [seq, li] of records) {
      if (seq >= pos.length) continue;
      const before = buf.length;
      apply(this.lookup(lk.t, li), buf, pos[seq], mask);
      const d = buf.length - before;
      if (d) for (let k = seq + 1; k < pos.length; k++) pos[k] += d;
    }
    return Math.max(pos[pos.length - 1] + 1, i + 1);
  }
  records(o, n) { const r = []; for (let k = 0; k < n; k++) r.push([this.u16(o + k * 4), this.u16(o + k * 4 + 2)]); return r; }
  context(lk, st, buf, i, mask, apply, chain) {
    const g = buf[i].g; const fmt = this.u16(st);
    const glyphIs = (x) => (gg) => gg === x;
    const covHas = (o) => { const c = this.coverage(o); return (gg) => c.has(gg); };
    if (fmt === 3) {
      if (!chain) {
        const gc = this.u16(st + 2); const lc = this.u16(st + 4);
        const covs = []; for (let k = 0; k < gc; k++) covs.push(st + this.u16(st + 6 + k * 2));
        if (!this.coverage(covs[0]).has(g)) return -1;
        return this.tryRule(buf, i, lk, mask, [], covs.slice(1).map(covHas), [], this.records(st + 6 + gc * 2, lc), apply);
      }
      let p = st + 2; const list = () => { const n = this.u16(p); const a = []; for (let k = 0; k < n; k++) a.push(st + this.u16(p + 2 + k * 2)); p += 2 + n * 2; return a; };
      const back = list(); const input = list(); const ahead = list(); const lc = this.u16(p);
      if (!input.length || !this.coverage(input[0]).has(g)) return -1;
      return this.tryRule(buf, i, lk, mask, back.map(covHas), input.slice(1).map(covHas), ahead.map(covHas), this.records(p + 2, lc), apply);
    }
    const cov = this.coverage(st + this.u16(st + 2));
    const ci = cov.get(g); if (ci == null) return -1;
    let setIdx; let inputPred; let backPred = glyphIs; let aheadPred = glyphIs; let setsAt;
    if (fmt === 1) { setIdx = ci; inputPred = glyphIs; setsAt = st + (chain ? 4 : 4); }
    else if (fmt === 2) {
      if (!chain) {
        const cd = this.classDef(st + this.u16(st + 4));
        setIdx = cd.get(g) || 0; inputPred = (c) => (gg) => (cd.get(gg) || 0) === c; setsAt = st + 6;
      } else {
        const bcd = this.classDef(st + this.u16(st + 4)); const icd = this.classDef(st + this.u16(st + 6)); const lcd = this.classDef(st + this.u16(st + 8));
        setIdx = icd.get(g) || 0;
        inputPred = (c) => (gg) => (icd.get(gg) || 0) === c; backPred = (c) => (gg) => (bcd.get(gg) || 0) === c; aheadPred = (c) => (gg) => (lcd.get(gg) || 0) === c;
        setsAt = st + 10;
      }
    } else return -1;
    const nSets = this.u16(setsAt);
    if (setIdx >= nSets) return -1;
    const so = this.u16(setsAt + 2 + setIdx * 2); if (!so) return -1;
    const set = st + so;
    for (let r = 0; r < this.u16(set); r++) {
      let p = set + this.u16(set + 2 + r * 2);
      let back = []; let ahead = []; let input; let lc;
      if (!chain) {
        const gc = this.u16(p); lc = this.u16(p + 2);
        input = []; for (let k = 1; k < gc; k++) input.push(inputPred(this.u16(p + 4 + (k - 1) * 2)));
        p += 4 + (gc - 1) * 2;
      } else {
        const bc = this.u16(p); for (let k = 0; k < bc; k++) back.push(backPred(this.u16(p + 2 + k * 2))); p += 2 + bc * 2;
        const gc = this.u16(p); input = []; for (let k = 1; k < gc; k++) input.push(inputPred(this.u16(p + 2 + (k - 1) * 2))); p += 2 + (gc - 1) * 2;
        const ac = this.u16(p); for (let k = 0; k < ac; k++) ahead.push(aheadPred(this.u16(p + 2 + k * 2))); p += 2 + ac * 2;
        lc = this.u16(p); p += 2;
      }
      const end = this.tryRule(buf, i, lk, mask, back, input, ahead, this.records(p, lc), apply);
      if (end >= 0) return end;
    }
    return -1;
  }

  // ---- GSUB
  setGlyph(gl, g) { gl.g = g; if (this.glyphClass) gl.cls = this.gclass(g); }
  gsubAt(lk, buf, i, mask) {
    const gl = buf[i];
    if (!(gl.mask & mask) || this.skip(gl, lk)) return -1;
    for (const st of lk.subs) {
      const fmt = this.u16(st);
      if (lk.type === 1) {
        const ci = this.coverage(st + this.u16(st + 2)).get(gl.g); if (ci == null) continue;
        this.setGlyph(gl, fmt === 1 ? (gl.g + this.i16(st + 4)) & 0xffff : this.u16(st + 6 + ci * 2));
        return i + 1;
      }
      if (lk.type === 2 || lk.type === 3) {
        const ci = this.coverage(st + this.u16(st + 2)).get(gl.g); if (ci == null || ci >= this.u16(st + 4)) continue;
        const so = st + this.u16(st + 6 + ci * 2); const n = this.u16(so);
        if (lk.type === 3) { if (n) this.setGlyph(gl, this.u16(so + 2)); return i + 1; }
        const out = []; for (let k = 0; k < n; k++) { const ng = { ...gl, text: k ? '' : gl.text }; this.setGlyph(ng, this.u16(so + 2 + k * 2)); out.push(ng); }
        buf.splice(i, 1, ...out);
        return i + Math.max(n, 1);
      }
      if (lk.type === 4) {
        const ci = this.coverage(st + this.u16(st + 2)).get(gl.g); if (ci == null || ci >= this.u16(st + 4)) continue;
        const set = st + this.u16(st + 6 + ci * 2);
        for (let k = 0; k < this.u16(set); k++) {
          const lo = set + this.u16(set + 2 + k * 2);
          const lig = this.u16(lo); const cc = this.u16(lo + 2);
          const comps = []; for (let c = 1; c < cc; c++) comps.push(this.u16(lo + 4 + (c - 1) * 2));
          const pos = this.matchInput(buf, i, lk, comps.map((x) => (gg) => gg === x), mask);
          if (!pos) continue;
          gl.text = pos.map((p) => buf[p].text).join('');
          gl.lig = cc;
          for (let p = pos.length - 1; p >= 1; p--) buf.splice(pos[p], 1);
          this.setGlyph(gl, lig); if (!this.glyphClass) gl.cls = 2;
          return i + 1;
        }
        continue;
      }
      if (lk.type === 5 || lk.type === 6) {
        const end = this.context(lk, st, buf, i, mask, (l, b, p, m) => this.gsubAt(l, b, p, m), lk.type === 6);
        if (end >= 0) return end;
        continue;
      }
      if (lk.type === 8) {
        const ci = this.coverage(st + this.u16(st + 2)).get(gl.g); if (ci == null) continue;
        let p = st + 4; const bc = this.u16(p); const back = []; for (let k = 0; k < bc; k++) back.push(this.coverage(st + this.u16(p + 2 + k * 2))); p += 2 + bc * 2;
        const ac = this.u16(p); const ahead = []; for (let k = 0; k < ac; k++) ahead.push(this.coverage(st + this.u16(p + 2 + k * 2))); p += 2 + ac * 2;
        let j = i; let ok = true;
        for (const c of back) { j = this.prev(buf, j, lk); if (j < 0 || !c.has(buf[j].g)) { ok = false; break; } }
        j = i;
        if (ok) for (const c of ahead) { j = this.next(buf, j, lk); if (j < 0 || !c.has(buf[j].g)) { ok = false; break; } }
        if (!ok) continue;
        this.setGlyph(gl, this.u16(p + 2 + ci * 2));
        return i + 1;
      }
    }
    return -1;
  }

  // ---- GPOS
  value(o, fmt) {
    const v = { x: 0, y: 0, adv: 0 }; let p = o;
    if (fmt & 1) { v.x = this.i16(p); p += 2; }
    if (fmt & 2) { v.y = this.i16(p); p += 2; }
    if (fmt & 4) { v.adv = this.i16(p); p += 2; }
    return v;
  }
  vsize(fmt) { let n = 0; for (let b = fmt & 0xff; b; b >>= 1) n += b & 1; return n * 2; }
  addValue(gl, v) { gl.dx += v.x; gl.dy += v.y; gl.adv += v.adv; }
  anchor(o) { return [this.i16(o + 2), this.i16(o + 4)]; }
  gposAt(lk, buf, i, mask, rtl) {
    const gl = buf[i];
    if (!(gl.mask & mask) || this.skip(gl, lk)) return -1;
    for (const st of lk.subs) {
      const fmt = this.u16(st);
      if (lk.type === 1) {
        const ci = this.coverage(st + this.u16(st + 2)).get(gl.g); if (ci == null) continue;
        const vf = this.u16(st + 4);
        this.addValue(gl, this.value(fmt === 1 ? st + 6 : st + 8 + ci * this.vsize(vf), vf));
        return i + 1;
      }
      if (lk.type === 2) {
        if (rtl) return -1; // pair kerning is applied to left-to-right runs only
        const ci = this.coverage(st + this.u16(st + 2)).get(gl.g); if (ci == null) continue;
        const j = this.next(buf, i, lk); if (j < 0) return -1;
        const vf1 = this.u16(st + 4); const vf2 = this.u16(st + 6); const s1 = this.vsize(vf1); const s2 = this.vsize(vf2);
        let rec = -1;
        if (fmt === 1) {
          const ps = st + this.u16(st + 10 + ci * 2); const n = this.u16(ps); const rs = 2 + s1 + s2;
          for (let k = 0; k < n; k++) if (this.u16(ps + 2 + k * rs) === buf[j].g) { rec = ps + 4 + k * rs; break; }
        } else if (fmt === 2) {
          const c1 = this.classDef(st + this.u16(st + 8)).get(gl.g) || 0; const c2 = this.classDef(st + this.u16(st + 10)).get(buf[j].g) || 0;
          const n1 = this.u16(st + 12); const n2 = this.u16(st + 14);
          if (c1 < n1 && c2 < n2) rec = st + 16 + (c1 * n2 + c2) * (s1 + s2);
        }
        if (rec < 0) continue;
        this.addValue(gl, this.value(rec, vf1)); this.addValue(buf[j], this.value(rec + s1, vf2));
        return vf2 ? j + 1 : j;
      }
      if (lk.type === 4 || lk.type === 5 || lk.type === 6) {
        const mi = this.coverage(st + this.u16(st + 2)).get(gl.g); if (mi == null) continue;
        let j;
        if (lk.type === 6) { j = this.prev(buf, i, lk); if (j < 0 || buf[j].cls !== 3) continue; }
        else { j = i - 1; while (j >= 0 && buf[j].cls === 3) j--; if (j < 0) continue; }
        const bi = this.coverage(st + this.u16(st + 4)).get(buf[j].g); if (bi == null) continue;
        const nc = this.u16(st + 6);
        const ma = st + this.u16(st + 8); const mrec = ma + 2 + mi * 4;
        const cls = this.u16(mrec); const mAnchor = ma + this.u16(mrec + 2);
        const ba = st + this.u16(st + 10);
        let bo = 0;
        if (lk.type === 5) {
          const la = ba + this.u16(ba + 2 + bi * 2); const comps = this.u16(la);
          for (let c = comps - 1; c >= 0 && !bo; c--) { const a = this.u16(la + 2 + (c * nc + cls) * 2); if (a) bo = la + a; }
        } else { const a = this.u16(ba + 2 + (bi * nc + cls) * 2); if (a) bo = ba + a; }
        if (!bo) continue;
        const [bx, by] = this.anchor(bo); const [mx, my] = this.anchor(mAnchor);
        gl.attach = { base: j, x: bx - mx, y: by - my }; gl.adv = 0;
        return i + 1;
      }
      if (lk.type === 7 || lk.type === 8) {
        const end = this.context(lk, st, buf, i, mask, (l, b, p, m) => this.gposAt(l, b, p, m, rtl), lk.type === 8);
        if (end >= 0) return end;
      }
    }
    return -1;
  }

  /** Apply features. together=true merges their lookups in lookup-list order (one pass each). */
  apply(table, feats, tags, buf, { together = true, rtl = false } = {}) {
    const t = table === 'GSUB' ? this.gsub : this.gpos; if (!t) return;
    const groups = [];
    if (together) {
      const m = new Map();
      for (const tag of tags) for (const li of feats.get(tag) || []) m.set(li, (m.get(li) || 0) | (FEATURE_MASK[tag] || GLOBAL));
      groups.push([...m].sort((a, b) => a[0] - b[0]));
    } else for (const tag of tags) groups.push((feats.get(tag) || []).map((li) => [li, FEATURE_MASK[tag] || GLOBAL]));
    for (const g of groups) {
      for (const [li, mask] of g) {
        const lk = this.lookup(t, li);
        if (table === 'GSUB' && lk.type === 8) { for (let i = buf.length - 1; i >= 0; i--) this.gsubAt(lk, buf, i, mask); continue; }
        let i = 0;
        while (i < buf.length) {
          const end = table === 'GSUB' ? this.gsubAt(lk, buf, i, mask) : this.gposAt(lk, buf, i, mask, rtl);
          i = end >= 0 ? Math.max(end, i + 1) : i + 1;
        }
      }
    }
  }
  /** Whether any lookup of the features would change this glyph sequence (used to find the Indic base). */
  wouldSubstitute(feats, tags, gids) {
    for (const tag of tags) {
      for (const li of feats.get(tag) || []) {
        const buf = gids.map((g) => ({ g, cls: this.gclass(g) || 1, mask: -1, text: '' }));
        const lk = this.lookup(this.gsub, li);
        if (this.gsubAt(lk, buf, 0, -1) >= 0 && (buf.length !== gids.length || buf.some((x, k) => x.g !== gids[k]))) return true;
      }
    }
    return false;
  }
}

const layouts = new WeakMap();
function layoutOf(font) {
  let l = layouts.get(font);
  if (!l) { try { l = new Layout(font); } catch { l = null; } layouts.set(font, l); }
  return l;
}

// ---------------------------------------------------------------- scripts
const SCRIPT_TAGS = {
  Latin: ['latn'], Greek: ['grek'], Cyrillic: ['cyrl'], Armenian: ['armn'], Georgian: ['geor'], Hebrew: ['hebr'], Arabic: ['arab'], Syriac: ['syrc'],
  Thai: ['thai'], Lao: ['lao '], Hangul: ['hang'], Han: ['hani'], Hiragana: ['kana'], Katakana: ['kana'], Ethiopic: ['ethi'], Sinhala: ['sinh'],
  Khmer: ['khmr'], Myanmar: ['mym2', 'mymr'], Tibetan: ['tibt'],
};
const INDIC = {
  Devanagari: { tags: ['dev2', 'deva'], base: 0x900, ra: 0x930, reph: true, pre: [0x93f, 0x94e] },
  Bengali: { tags: ['bng2', 'beng'], base: 0x980, ra: 0x9b0, reph: true, pre: [0x9bf, 0x9c7, 0x9c8] },
  Gurmukhi: { tags: ['gur2', 'guru'], base: 0xa00, ra: 0xa30, reph: false, pre: [0xa3f] },
  Gujarati: { tags: ['gjr2', 'gujr'], base: 0xa80, ra: 0xab0, reph: true, pre: [0xabf] },
  Oriya: { tags: ['ory2', 'orya'], base: 0xb00, ra: 0xb30, reph: true, pre: [0xb47] },
  Tamil: { tags: ['tml2', 'taml'], base: 0xb80, ra: 0xbb0, reph: false, pre: [0xbc6, 0xbc7, 0xbc8] },
  Telugu: { tags: ['tel2', 'telu'], base: 0xc00, ra: 0xc30, reph: false, pre: [] },
  Kannada: { tags: ['knd2', 'knda'], base: 0xc80, ra: 0xcb0, reph: true, pre: [] },
  Malayalam: { tags: ['mlm2', 'mlym'], base: 0xd00, ra: 0xd30, reph: false, pre: [0xd46, 0xd47, 0xd48] },
};
const SCRIPT_RE = Object.keys({ ...SCRIPT_TAGS, ...INDIC }).map((n) => [n, new RegExp(`\\p{Script=${n}}`, 'u')]);
const scriptCache = new Map();
function scriptOf(ch) {
  let s = scriptCache.get(ch);
  if (s === undefined) { s = (SCRIPT_RE.find(([, re]) => re.test(ch)) || [null])[0]; scriptCache.set(ch, s); }
  return s;
}

/** Runs needing more than a glyph-per-character mapping. */
const COMPLEX = /[\p{M}֐-ࣿऀ-෿฀-໿ༀ-࿿က-႟ក-៿‌‍יִ-﷿ﹰ-﻿]/u;
const IGNORABLE = /[­͏؜ᅟᅠ឴឵᠋-᠎​‎‏‪-‮⁠-⁯﻿︀-️]/gu;

// ---------------------------------------------------------------- bidi (single line, LTR paragraph)
const isRTL = (c) => (c >= 0x590 && c <= 0x8ff) || (c >= 0xfb1d && c <= 0xfdff) || (c >= 0xfe70 && c <= 0xfefc) || (c >= 0x10800 && c <= 0x10fff) || (c >= 0x1e800 && c <= 0x1efff);
const isDigit = (ch) => /[0-9٠-٩۰-۹]/.test(ch);
const isStrongLTR = (ch) => /[\p{L}\p{N}]/u.test(ch) && !isRTL(ch.codePointAt(0)) && !isDigit(ch);
const MIRROR = { '(': ')', ')': '(', '[': ']', ']': '[', '{': '}', '}': '{', '<': '>', '>': '<', '«': '»', '»': '«', '‹': '›', '›': '‹' };

/**
 * Split a line into directional runs in visual order: [{ text, rtl }] (text in logical order).
 * Inside right-to-left runs, numbers (with their separators) stay left-to-right; the caller
 * mirrors brackets (MIRROR) when drawing right-to-left runs.
 */
function bidiRuns(s) {
  const chars = [...s];
  if (!chars.some((c) => isRTL(c.codePointAt(0)))) return [{ text: s, rtl: false }];
  const out = []; let i = 0;
  while (i < chars.length) {
    if (!isRTL(chars[i].codePointAt(0))) {
      let j = i; while (j < chars.length && !isRTL(chars[j].codePointAt(0))) j++;
      out.push({ text: chars.slice(i, j).join(''), rtl: false }); i = j; continue;
    }
    // RTL run: continues over neutrals and numbers up to the next strong LTR character
    let j = i; while (j < chars.length && !isStrongLTR(chars[j])) j++;
    // trailing neutrals go back to LTR, except a closing bracket whose opening bracket is inside the run
    const closes = (c, upto) => {
      const open = { ')': '(', ']': '[', '}': '{', '»': '«', '›': '‹' }[c]; if (!open) return false;
      let depth = 0;
      for (let k = upto - 1; k >= i; k--) { if (chars[k] === c) depth++; else if (chars[k] === open) { if (!depth) return true; depth--; } }
      return false;
    };
    while (j > i && !isRTL(chars[j - 1].codePointAt(0)) && !isDigit(chars[j - 1]) && !closes(chars[j - 1], j - 1)) j--;
    const seg = chars.slice(i, j);
    // sub-runs: numbers LTR, the rest RTL; displayed right to left
    const parts = []; let k = 0;
    while (k < seg.length) {
      if (isDigit(seg[k])) {
        let m = k + 1;
        while (m < seg.length && (isDigit(seg[m]) || (/[.,:/\-%٫٬]/.test(seg[m]) && m + 1 < seg.length && isDigit(seg[m + 1])))) m++;
        parts.push({ text: seg.slice(k, m).join(''), rtl: false }); k = m;
      } else {
        let m = k; while (m < seg.length && !isDigit(seg[m])) m++;
        parts.push({ text: seg.slice(k, m).join(''), rtl: true }); k = m;
      }
    }
    out.push(...parts.reverse()); i = j;
  }
  return out;
}

// ---------------------------------------------------------------- Arabic joining
const AR_RIGHT = new Set([0x622, 0x623, 0x624, 0x625, 0x627, 0x629, 0x62f, 0x630, 0x631, 0x632, 0x648, 0x671, 0x672, 0x673, 0x675, 0x676, 0x677,
  ...range(0x688, 0x699), 0x6c0, ...range(0x6c3, 0x6cb), 0x6cd, 0x6cf, 0x6d2, 0x6d3, 0x6d5, 0x6ee, 0x6ef, 0x759, 0x75a, 0x75b, 0x76b, 0x76c, 0x771, 0x773, 0x774, 0x778, 0x779]);
const AR_NONE = new Set([0x621, 0x674, 0x6dd]);
function range(a, b) { const r = []; for (let c = a; c <= b; c++) r.push(c); return r; }
function joiningType(cp, ch) {
  if (cp === 0x640 || cp === 0x200d) return 'C';
  if (/[\p{Mn}\p{Me}\p{Cf}]/u.test(ch)) return 'T';
  if (AR_RIGHT.has(cp)) return 'R';
  if (AR_NONE.has(cp)) return 'U';
  if ((cp >= 0x620 && cp <= 0x64a) || (cp >= 0x66e && cp <= 0x6d3) || (cp >= 0x6fa && cp <= 0x6ff) || (cp >= 0x750 && cp <= 0x77f) || (cp >= 0x8a0 && cp <= 0x8c7)) return 'D';
  return 'U';
}
/** Joining form per character: 'isol' | 'init' | 'medi' | 'fina' | null (transparent / non-joining). */
function joiningForms(chars) {
  const types = chars.map((c) => joiningType(c.codePointAt(0), c));
  const forms = new Array(chars.length).fill(null);
  let prev = -1;
  for (let i = 0; i < chars.length; i++) {
    if (types[i] === 'T') continue;
    let next = i + 1; while (next < chars.length && types[next] === 'T') next++;
    const t = types[i];
    if (t === 'U' || t === 'C') { prev = t === 'C' ? i : -1; if (t === 'U') forms[i] = null; continue; }
    const jp = prev >= 0 && (types[prev] === 'D' || types[prev] === 'C');
    const jn = t === 'D' && next < chars.length && ['D', 'R', 'C'].includes(types[next]);
    forms[i] = jp && jn ? 'medi' : jp ? 'fina' : jn ? 'init' : 'isol';
    prev = i;
  }
  return forms;
}
// Presentation forms for fonts without Arabic GSUB: [isol, fina, init, medi]
const AR_PF = {};
for (const [c, b] of [[0x622, 0xfe81], [0x623, 0xfe83], [0x624, 0xfe85], [0x625, 0xfe87], [0x627, 0xfe8d], [0x629, 0xfe93], [0x62f, 0xfea9],
  [0x630, 0xfeab], [0x631, 0xfead], [0x632, 0xfeaf], [0x648, 0xfeed], [0x649, 0xfeef]]) AR_PF[c] = [b, b + 1, null, null];
for (const [c, b] of [[0x626, 0xfe89], [0x628, 0xfe8f], [0x62a, 0xfe95], [0x62b, 0xfe99], [0x62c, 0xfe9d], [0x62d, 0xfea1], [0x62e, 0xfea5],
  [0x633, 0xfeb1], [0x634, 0xfeb5], [0x635, 0xfeb9], [0x636, 0xfebd], [0x637, 0xfec1], [0x638, 0xfec5], [0x639, 0xfec9], [0x63a, 0xfecd],
  [0x641, 0xfed1], [0x642, 0xfed5], [0x643, 0xfed9], [0x644, 0xfedd], [0x645, 0xfee1], [0x646, 0xfee5], [0x647, 0xfee9], [0x64a, 0xfef1]]) AR_PF[c] = [b, b + 1, b + 2, b + 3];
AR_PF[0x621] = [0xfe80, null, null, null];
const FORM_IDX = { isol: 0, fina: 1, init: 2, medi: 3 };

// ---------------------------------------------------------------- Indic syllables
function indicCat(cp, sc) {
  if (cp === 0x200d) return 'ZWJ';
  if (cp === 0x200c) return 'ZWNJ';
  const o = cp - sc.base;
  if (o < 0 || o > 0x7f) return 'O';
  if ((o >= 0x15 && o <= 0x39) || (o >= 0x58 && o <= 0x5f) || o === 0x70 || o === 0x71 || (o >= 0x7a && o <= 0x7f && sc.base === 0xd00)) return 'C';
  if (o === 0x3c) return 'N';
  if (o === 0x4d) return 'H';
  if ((o >= 0x3e && o <= 0x4c) || o === 0x4e || o === 0x4f || (o >= 0x55 && o <= 0x57) || o === 0x62 || o === 0x63) return 'M';
  if ((o >= 0x00 && o <= 0x03) || (o >= 0x51 && o <= 0x54)) return 'SM';
  if ((o >= 0x04 && o <= 0x14) || o === 0x60 || o === 0x61) return 'V';
  return 'O';
}
/** Split categories into syllables: [start, end) pairs. */
function syllables(cats) {
  const out = []; let i = 0; const n = cats.length;
  while (i < n) {
    const s = i;
    if (cats[i] === 'C' || cats[i] === 'V') {
      const vowel = cats[i] === 'V'; i++;
      if (cats[i] === 'N') i++;
      while (!vowel && cats[i] === 'H') {
        let j = i + 1;
        if (cats[j] === 'ZWNJ') { i = j + 1; break; }
        if (cats[j] === 'ZWJ') j++;
        if (cats[j] === 'C') { i = j + 1; if (cats[i] === 'N') i++; continue; }
        i = j; break; // final halant (+ ZWJ)
      }
      while (cats[i] === 'M' || cats[i] === 'N') i++;
      while (cats[i] === 'SM') i++;
    } else i++;
    out.push([s, i]);
  }
  return out;
}

// ---------------------------------------------------------------- shaping
function mkGlyph(font, L, ch) {
  const cp = ch.codePointAt(0); const g = font.glyphFor(cp);
  let cls = L && L.glyphClass ? L.gclass(g) : 0;
  if (!cls) cls = /\p{M}/u.test(ch) ? 3 : 1;
  return { g, cp, text: ch, cls, mask: GLOBAL, dx: 0, dy: 0, adv: 0, attach: null };
}

/**
 * Shape one run (single font, single direction) into positioned glyphs in visual order.
 * Returns { glyphs: [{ g, x, y, text }], width } in font units.
 */
function shapeRun(font, text, rtl) {
  const chars0 = [...text];
  const script = chars0.map(scriptOf).find((s) => s) || 'Latin';
  const L = COMPLEX.test(text) ? layoutOf(font) : null;
  let buf;
  if (!L) {
    buf = chars0.map((ch) => ({ g: font.glyphFor(ch.codePointAt(0)), text: ch, dx: 0, dy: 0, adv: 0, attach: null }));
  } else if (INDIC[script]) buf = shapeIndic(font, L, chars0, INDIC[script]);
  else if (script === 'Arabic' || script === 'Syriac') buf = shapeArabic(font, L, chars0, SCRIPT_TAGS[script]);
  else buf = shapeGeneric(font, L, chars0, SCRIPT_TAGS[script] || ['latn'], rtl);
  // positions
  for (const gl of buf) gl.adv += font.advance(gl.g);
  if (L) {
    const feats = L.features(L.gpos, INDIC[script]?.tags || SCRIPT_TAGS[script] || ['latn']);
    // zero the advance of marks (GDEF class 3) before positioning, as layout engines do
    if (L.glyphClass) for (const gl of buf) if (gl.cls === 3) gl.adv -= font.advance(gl.g);
    L.apply('GPOS', feats, ['kern', 'dist', 'abvm', 'blwm', 'mark', 'mkmk'], buf, { rtl });
  }
  const order = buf.map((_, i) => i); if (rtl) order.reverse();
  const xs = new Array(buf.length); const ys = new Array(buf.length);
  let pen = 0;
  for (const i of order) { xs[i] = pen + buf[i].dx; ys[i] = buf[i].dy; pen += buf[i].adv; }
  for (let i = 0; i < buf.length; i++) {
    const a = buf[i].attach;
    if (a && a.base < i) { xs[i] = xs[a.base] + a.x + buf[i].dx; ys[i] = ys[a.base] + a.y + buf[i].dy; }
  }
  // right-to-left: a multi-character glyph (e.g. lam-alef) carries its text reversed, since readers
  // reverse right-to-left text extracted in visual order
  const txt = (t) => (rtl && t.length > 1 ? [...t].reverse().join('') : t);
  return { glyphs: order.map((i) => ({ g: buf[i].g, x: xs[i], y: ys[i], text: txt(buf[i].text) })), width: pen };
}

function dropJoiners(buf) { return buf.filter((g) => g.cp !== 0x200c && g.cp !== 0x200d); }

function shapeGeneric(font, L, chars, tags, rtl) { // eslint-disable-line no-unused-vars
  let buf = chars.map((ch) => mkGlyph(font, L, ch));
  const feats = L.features(L.gsub, tags);
  buf = dropJoiners(buf);
  L.apply('GSUB', feats, ['ccmp', 'locl'], buf);
  L.apply('GSUB', feats, ['rlig', 'clig', 'calt', 'liga'], buf);
  return buf;
}

function shapeArabic(font, L, chars, tags) {
  const forms = joiningForms(chars);
  const feats = L.features(L.gsub, tags);
  const hasForms = feats.script === tags[0] && (feats.has('init') || feats.has('fina') || feats.has('medi'));
  let buf;
  if (hasForms) {
    buf = chars.map((ch, i) => { const g = mkGlyph(font, L, ch); g.mask |= forms[i] ? FEATURE_MASK[forms[i]] : 0; return g; });
    buf = dropJoiners(buf);
    L.apply('GSUB', feats, ['ccmp', 'locl'], buf);
    L.apply('GSUB', feats, ['isol', 'fina', 'medi', 'init'], buf, { together: false });
    L.apply('GSUB', feats, ['rlig', 'calt', 'liga', 'mset'], buf);
  } else {
    // no usable GSUB: Unicode presentation forms where the font has them
    buf = dropJoiners(chars.map((ch, i) => {
      const cp = ch.codePointAt(0); const pf = AR_PF[cp] && forms[i] ? AR_PF[cp][FORM_IDX[forms[i]]] || AR_PF[cp][0] : null;
      const g = mkGlyph(font, L, ch);
      if (pf && font.hasGlyph(pf)) g.g = font.glyphFor(pf);
      return g;
    }));
    L.apply('GSUB', feats, ['ccmp', 'locl', 'rlig', 'liga'], buf);
  }
  return buf;
}

function shapeIndic(font, L, chars0, sc) {
  // split two-part vowel signs (e.g. Bengali o = e + aa) so the pre-base part can be reordered
  const chars = chars0.flatMap((ch) => {
    const cp = ch.codePointAt(0);
    if (indicCat(cp, sc) !== 'M') return [ch];
    const d = [...ch.normalize('NFD')];
    return d.length > 1 ? d : [ch];
  });
  const cats = chars.map((c) => indicCat(c.codePointAt(0), sc));
  const feats = L.features(L.gsub, sc.tags);
  let buf = chars.map((ch, i) => { const g = mkGlyph(font, L, ch); g.cat = cats[i]; return g; });
  const halantGlyph = font.glyphFor(sc.base + 0x4d);
  const out = [];
  for (const [s, e] of syllables(cats)) {
    let syl = buf.slice(s, e);
    syl.forEach((g) => { g.syl = s; });
    if (syl[0].cat === 'C' || syl[0].cat === 'V') {
      // reph: initial Ra + Halant followed by another consonant
      let rephEnd = 0;
      if (sc.reph && syl[0].cp === sc.ra && syl[1]?.cat === 'H' && syl[2]?.cat !== 'ZWJ' && syl.slice(2).some((g) => g.cat === 'C')
        && (feats.get('rphf') || []).length && L.wouldSubstitute(feats, ['rphf'], [syl[0].g, syl[1].g])) rephEnd = 2;
      // base consonant: the last one, unless it takes a below-base / post-base form
      let base = -1;
      const endsWithZwj = syl[syl.length - 1].cat === 'ZWJ' && syl[syl.length - 2]?.cat === 'H';
      if (syl[0].cat === 'V') base = 0;
      else if (!endsWithZwj) {
        for (let k = syl.length - 1; k >= rephEnd; k--) {
          if (syl[k].cat !== 'C') continue;
          if (base < 0) base = k;
          const joined = k > rephEnd && syl[k - 1].cat === 'H';
          if (!joined) { base = k; break; }
          const prevC = syl.slice(rephEnd, k - 1).some((g) => g.cat === 'C');
          if (prevC && L.wouldSubstitute(feats, ['blwf', 'pstf', 'vatu'], [halantGlyph, syl[k].g])
            || prevC && L.wouldSubstitute(feats, ['blwf', 'pstf'], [syl[k].g, halantGlyph])) { base = -1; continue; }
          base = k; break;
        }
        if (base < 0) base = syl.findIndex((g, k) => k >= rephEnd && g.cat === 'C');
      } else base = syl.length;
      syl.forEach((g, k) => {
        if (k < rephEnd) g.mask |= RPHF;
        else if (k < base) g.mask |= HALF;
        else if (k > base) g.mask |= POST;
        if (k < rephEnd) g.reph = true;
      });
      // pre-base vowel signs move in front of the consonant cluster (after a reph)
      const pre = syl.filter((g, k) => k > base && sc.pre.includes(g.cp));
      if (pre.length) { syl = syl.filter((g) => !pre.includes(g)); syl.splice(rephEnd, 0, ...pre); }
    }
    out.push(...syl);
  }
  buf = dropJoiners(out);
  L.apply('GSUB', feats, ['locl', 'ccmp', 'nukt', 'akhn', 'rphf', 'rkrf', 'pref', 'blwf', 'abvf', 'half', 'pstf', 'vatu', 'cjct'], buf, { together: false });
  // final reordering: the reph glyph goes after the vowel signs, before syllable modifiers
  for (let i = 0; i < buf.length; i++) {
    const g = buf[i];
    if (!g.reph || g.lig !== 2 || g.moved) continue;
    let j = i + 1; while (j < buf.length && buf[j].syl === g.syl && buf[j].cat !== 'SM') j++;
    if (j > i + 1) { buf.splice(i, 1); buf.splice(j - 1, 0, g); g.moved = true; i--; }
  }
  L.apply('GSUB', feats, ['pres', 'abvs', 'blws', 'psts', 'haln', 'calt', 'clig'], buf);
  return buf;
}

module.exports = { MIRROR, shapeRun, bidiRuns, joiningForms, layoutOf, IGNORABLE, COMPLEX, scriptOf };
