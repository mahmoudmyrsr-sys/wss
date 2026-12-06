'use strict';
/* تشفير البيانات الحساسة وقت التخزين (AES-256-GCM) + أرشيف باك أب مشفر.
   المفتاح من متغير البيئة WSS_DATA_KEY (64 حرف hex أو base64 لا يقل عن 32 بايت). مش بيتخزن مع الملفات. */
const crypto = require('crypto');

const PREFIX = 'enc:v1:';
const FIELDS = new Set(['nationalId', 'phone', 'address', 'residence', 'companyAddress']);
let KEY = null;

function parseKey(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (/^[0-9a-fA-F]{64}$/.test(s)) return Buffer.from(s, 'hex');
  if (/^[A-Za-z0-9+/_-]+=*$/.test(s)) {
    const b = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    if (b.length >= 32) return b;
  }
  throw new Error('WSS_DATA_KEY format invalid (need 64 hex chars or base64 of >=32 bytes)');
}
function init() { KEY = parseKey(process.env.WSS_DATA_KEY); return !!KEY; }
function enabled() { return !!KEY; }
function derive(label, salt) { return Buffer.from(crypto.hkdfSync('sha256', KEY, salt || Buffer.alloc(0), 'wss:' + label, 32)); }

function encStr(v) {
  if (typeof v !== 'string' || !v || v.startsWith(PREFIX)) return v;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', derive('field'), iv);
  const ct = Buffer.concat([c.update(v, 'utf8'), c.final()]);
  return PREFIX + Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}
function decStr(v) {
  if (typeof v !== 'string' || !v.startsWith(PREFIX)) return v;
  const b = Buffer.from(v.slice(PREFIX.length), 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', derive('field'), b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}
// يمشي على كل الكائنات المتداخلة (بما فيها سلة المحذوفات) ويطبق f على الحقول الحساسة
function walk(x, f) {
  if (Array.isArray(x)) return x.map((i) => walk(i, f));
  if (x && typeof x === 'object') {
    const o = {};
    for (const k of Object.keys(x)) o[k] = FIELDS.has(k) && typeof x[k] === 'string' ? f(x[k]) : walk(x[k], f);
    return o;
  }
  return x;
}
function encryptTree(x) { return KEY ? walk(x, encStr) : x; }
function decryptTree(x) { return walk(x, decStr); }
function countPlain(x, st) {
  st = st || { enc: 0, plain: 0 };
  if (Array.isArray(x)) x.forEach((i) => countPlain(i, st));
  else if (x && typeof x === 'object') for (const k of Object.keys(x)) {
    if (FIELDS.has(k) && typeof x[k] === 'string' && x[k]) { if (x[k].startsWith(PREFIX)) st.enc++; else st.plain++; } else countPlain(x[k], st);
  }
  return st;
}
const hasLongDigits = (s) => /\d{8,}/.test(String(s || ''));

/* ---- أرشيف الباك أب: WSSBK1 + ver + salt16 + iv12 + tag16 + ciphertext ---- */
function backupKeyMaterial() { return parseKey(process.env.BACKUP_KEY) || KEY; }
function sealArchive(buf) {
  const k = backupKeyMaterial(); if (!k) throw new Error('no key');
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const key = Buffer.from(crypto.hkdfSync('sha256', k, salt, 'wss:backup', 32));
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([Buffer.from('WSSBK1'), Buffer.from([1]), salt, iv, c.getAuthTag(), ct]);
}
function openArchive(buf, keyRaw) {
  if (buf.subarray(0, 6).toString() !== 'WSSBK1') throw new Error('not a WSS backup');
  const k = parseKey(keyRaw);
  const salt = buf.subarray(7, 23), iv = buf.subarray(23, 35), tag = buf.subarray(35, 51);
  const key = Buffer.from(crypto.hkdfSync('sha256', k, salt, 'wss:backup', 32));
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAuthTag(tag);
  return Buffer.concat([d.update(buf.subarray(51)), d.final()]);
}

/* ---- tar بسيط (ustar) ---- */
function tarPack(entries) {
  const parts = [];
  for (const [name, data] of entries) {
    const h = Buffer.alloc(512);
    h.write(name, 0, 100, 'utf8'); h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(data.length.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136);
    h.write('        ', 148); h.write('0', 156); h.write('ustar\0' + '00', 257);
    let sum = 0; for (const b of h) sum += b;
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    parts.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}
function tarUnpack(buf) {
  const out = []; let o = 0;
  while (o + 512 <= buf.length) {
    const h = buf.subarray(o, o + 512); if (h.every((b) => b === 0)) break;
    const name = h.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const size = parseInt(h.subarray(124, 135).toString().trim(), 8);
    out.push([name, buf.subarray(o + 512, o + 512 + size)]);
    o += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}
module.exports = { init, enabled, encryptTree, decryptTree, countPlain, encStr, decStr, hasLongDigits, sealArchive, openArchive, tarPack, tarUnpack, parseKey };
