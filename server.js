/**
 * سجل العاملين — سيرفر Node.js بدون أي مكتبات خارجية.
 * التخزين: ملف JSON واحد + مجلد صور. مناسب لنسخة تجريبية/إنتاج صغير،
 * ويمكن استبداله بقاعدة بيانات (Postgres/MySQL) عند التوسع.
 *
 * التشغيل:  node server.js        (المنفذ الافتراضي 3000، غيّره بـ PORT)
 */
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { markPhoto } = require('./photo-mark');
const push = require('./push');
const fcm = require('./fcm');
const secure = require('./secure');

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 ساعة
// كوكيز آمنة لما الموقع شغال على HTTPS (Render / أي استضافة)
const SECURE_COOKIES = process.env.SECURE_COOKIES === '1' || process.env.RENDER === 'true' || process.env.NODE_ENV === 'production';
const MAX_BODY = 14 * 1024 * 1024; // 14 ميجا (صورتين + بيانات)

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

/* ------------------------------- التخزين ------------------------------- */

let db = { users: [], workers: [], meta: {} };

function serializeDb() { return JSON.stringify(secure.encryptTree(db), null, 2); }
function loadDb() {
  if (fs.existsSync(DB_FILE)) {
    const raw = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    const st = secure.countPlain(raw);
    if (st.enc && !secure.enabled()) throw new Error('db.json مشفر لكن WSS_DATA_KEY مش موجود. السيرفر وقف علشان مايكتبش فوق البيانات.');
    db = secure.decryptTree(raw); // بيرمي خطأ لو المفتاح غلط، وبنوقف من غير ما نلمس الملف
    if (secure.enabled() && st.plain) {
      // ترحيل: نتأكد إن التشفير ثم فك التشفير بيرجع نفس البيانات بالظبط قبل الكتابة
      if (JSON.stringify(secure.decryptTree(secure.encryptTree(db))) !== JSON.stringify(db)) throw new Error('migration self-check failed');
      saveDbNow(); console.log('[secure] تم تشفير ' + st.plain + ' حقل حساس في db.json');
    }
  } else {
    db = { users: [], workers: [], meta: { createdAt: new Date().toISOString() } };
    saveDb();
  }
}

let saveTimer = null;
function saveDb() {
  // كتابة مؤجلة قليلاً لتجميع التعديلات، ثم كتابة ذرّية
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, serializeDb());
    fs.renameSync(tmp, DB_FILE);
  }, 50);
}

function saveDbNow() {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, serializeDb());
  fs.renameSync(tmp, DB_FILE);
}

const uid = () => crypto.randomUUID();

/* ---------- سجل البحث: كل بحث/فتح بيانات من حسابات البحث، بيتكتب في السيرفر (إضافة فقط) ---------- */
const SEARCHLOG_FILE = path.join(DATA_DIR, 'searchlog.jsonl');
const pendingSearch = new Map();
function logWrite(entry) {
  if (secure.enabled() && entry && secure.hasLongDigits(entry.q)) entry = Object.assign({}, entry, { q: secure.encStr(String(entry.q)) });
  try { fs.appendFileSync(SEARCHLOG_FILE, JSON.stringify(entry) + '\n'); } catch (e) { console.error('[searchlog] write failed'); }
}
function logFlush(userId) {
  const p = pendingSearch.get(userId);
  if (!p) return;
  clearTimeout(p.timer); pendingSearch.delete(userId); logWrite(p.entry);
}
function logSearch(session, q, by, n) {
  const entry = { t: new Date().toISOString(), uid: session.id, user: session.name || '', kind: 'search', q, by, n };
  const old = pendingSearch.get(session.id);
  if (old) clearTimeout(old.timer);
  // بنكتب آخر كلمة بحث بعد ما المستخدم يوقف كتابة 4 ثواني (علشان مانسجلش كل حرف)
  const timer = setTimeout(() => logFlush(session.id), 4000);
  pendingSearch.set(session.id, { entry, timer });
}
function logOpen(session, kind, extra) {
  logFlush(session.id);
  logWrite(Object.assign({ t: new Date().toISOString(), uid: session.id, user: session.name || '', kind }, extra));
}
function readSearchLog() {
  let txt = '';
  try { txt = fs.readFileSync(SEARCHLOG_FILE, 'utf8'); } catch { return []; }
  const out = [];
  for (const line of txt.split('\n')) { if (!line) continue; try { const e = JSON.parse(line); if (e && typeof e.q === 'string') e.q = secure.decStr(e.q); out.push(e); } catch {} }
  return out;
}

/* ------------------------------- الأمان ------------------------------- */

function hashPassword(password, salt) {
  const s = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, s, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return { salt: s, hash };
}

function verifyPassword(password, user) {
  const { hash } = hashPassword(password, user.salt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(user.passwordHash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function sign(value) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('base64url');
}

function makeSession(userId) {
  const payload = Buffer.from(JSON.stringify({ uid: userId, iat: Date.now(), exp: Date.now() + SESSION_TTL_MS })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}

function readSession(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expected = sign(payload);
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.exp || data.exp < Date.now()) return null;
    const usr = db.users.find((u) => u.id === data.uid && u.active !== false) || null;
    if (usr && usr.sessionsValidFrom && (data.iat || 0) < usr.sessionsValidFrom) return null;
    if (usr && usr.role === 'helper') { const m = db.users.find((u) => u.id === usr.companyId && u.role === 'manager' && u.active !== false); if (!m) return null; }
    return usr;
  } catch {
    return null;
  }
}


/* لينك الصورة المؤقت: صالح دقيقة واحدة ومربوط بالجلسة نفسها */
const PHOTO_LINK_TTL_MS = 30 * 1000;
function sessHash(sessRaw) {
  return crypto.createHash('sha256').update(String(sessRaw || '')).digest('hex').slice(0, 16);
}
function photoLinkToken(userId, wid, side, sessRaw) {
  const payload = Buffer.from(JSON.stringify({ u: userId, w: wid, s: side, h: sessHash(sessRaw), e: Date.now() + PHOTO_LINK_TTL_MS })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}
function readPhotoLinkToken(token, sessRaw) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expected = sign(payload);
  if (!sig || sig.length !== expected.length) return null;
  try { if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null; } catch { return null; }
  try {
    const d = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!d.e || d.e < Date.now()) return null;
    if (d.h !== sessHash(sessRaw)) return null;
    return d;
  } catch {
    return null;
  }
}
function photoLinkExpiredPage(res) {
  const html = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>اللينك انتهت صلاحيته</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0d0d0f;color:#f5f0e6;font-family:system-ui,'Segoe UI',Tahoma,sans-serif;padding:24px}
.b{max-width:420px;text-align:center;background:#17171b;border:1px solid #c8102e55;border-radius:16px;padding:28px 22px}
h1{font-size:20px;margin:0 0 12px}p{font-size:15px;line-height:1.7;color:#cfc7b8;margin:0 0 10px}
.s{display:inline-block;margin-top:8px;padding:8px 14px;border-radius:10px;background:#c8102e22;color:#f0a9a9;font-size:13px}</style></head>
<body><div class="b"><h1>اللينك ده انتهت صلاحيته</h1>
<p>لينكات صور البطاقة صالحة لدقيقة واحدة بس، ومربوطة بالجلسة اللي طلبتها. بعد كده اللينك ما بيفتحش.</p>
<p>افتح صورة البطاقة تاني من داخل التطبيق وهيتولد لك لينك جديد.</p>
<span class="s">كود الخطأ: 410</span></div></body></html>`;
  res.writeHead(410, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
  return res.end(html);
}

const toLatinDigits = (v) => String(v || '').replace(/[٠-٩]/g, (d) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d))).replace(/[۰-۹]/g, (d) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)));
function findByIdentifier(raw) {
  const v = toLatinDigits(raw).trim().toLowerCase();
  if (!v) return null;
  if (v.includes('@')) return db.users.find((u) => u.email === v) || null;
  const d = v.replace(/[\s-]/g, '');
  if (/^\d{11}$/.test(d)) { const m = db.users.filter((u) => u.role === 'manager' && u.phone === d); return m.length === 1 ? m[0] : null; }
  if (/^\d{14}$/.test(d)) { const m = db.users.filter((u) => u.role === 'manager' && u.nationalId === d); return m.length === 1 ? m[0] : null; }
  return null;
}
const TEMP_CHARS = 'abcdefghjkmnpqrstuvwxyz23456789';
const makeTemp = () => Array.from({ length: 8 }, () => TEMP_CHARS[crypto.randomInt(TEMP_CHARS.length)]).join('');
const forgotHits = new Map();

// حد بسيط لمحاولات تسجيل الدخول (لكل IP + إيميل)
const attempts = new Map();
function tooManyAttempts(key) {
  const rec = attempts.get(key);
  if (!rec) return false;
  if (Date.now() - rec.first > 15 * 60 * 1000) { attempts.delete(key); return false; }
  return rec.count >= (key.startsWith('acct|') ? 30 : 10);
}
function noteAttempt(key, ok) {
  if (ok) { attempts.delete(key); return; }
  const rec = attempts.get(key) || { count: 0, first: Date.now() };
  rec.count += 1;
  attempts.set(key, rec);
}

// عنوان العميل الحقيقي: السيرفر ورا بروكسي الاستضافة، فآخر عنوان في X-Forwarded-For هو اللي ضافه البروكسي (مينفعش العميل يزوّره)
function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((x) => x.trim()).filter(Boolean);
  return xff.length ? xff[xff.length - 1] : String(req.socket.remoteAddress || '');
}
// حد عام: max محاولات لكل نافذة زمنية
const limiters = new Map();
function hit(key, max, windowMs) {
  const now = Date.now();
  let rec = limiters.get(key);
  if (!rec || now - rec.first > windowMs) { rec = { first: now, count: 0 }; limiters.set(key, rec); }
  rec.count += 1;
  return rec.count > max;
}
setInterval(() => { const t = Date.now(); for (const [k, r] of limiters) if (t - r.first > 24 * 3600 * 1000) limiters.delete(k); for (const [k, r] of attempts) if (t - r.first > 3600 * 1000) attempts.delete(k); }, 3600 * 1000).unref();
const DUMMY = hashPassword('dummy-password-for-timing');
const DUMMY_USER = { salt: DUMMY.salt, passwordHash: DUMMY.hash };

/* ---------------------------- التحقق من المدخلات ---------------------------- */

const clean = (v, max = 200) => String(v == null ? '' : v).trim().replace(/\s+/g, ' ').slice(0, max);

// الرقم القومي: 14 رقم إنجليزي بس، والترتيب زي الكارنيه
// أول رقم 2 أو 3 (القرن) · السنة 01-99 · الشهر 01-12 · اليوم 01-31 · كود المحافظة
const MSG_NID_FORM = 'الرقم القومي لازم يكون 14 رقم بالظبط (أرقام إنجليزي فقط)';
const MSG_NID_ORDER = 'الرقم القومي مش مطابق لترتيب الكارنيه (أول رقم 2 أو 3، وبعده السنة ثم الشهر ثم اليوم ثم كود المحافظة)';
// الموبايل: 11 رقم بالظبط ويبدأ بـ 010 أو 011 أو 012 أو 015
const MSG_PHONE = 'رقم الموبايل لازم يكون 11 رقم بالظبط (أرقام إنجليزي فقط) ويبدأ بـ 010 أو 011 أو 012 أو 015';
function nidProblem(v) {
  if (typeof v !== 'string' || !/^[0-9]{14}$/.test(v)) return MSG_NID_FORM;
  if (v[0] !== '2' && v[0] !== '3') return MSG_NID_ORDER;
  const yy = Number(v.slice(1, 3)), mm = Number(v.slice(3, 5)), dd = Number(v.slice(5, 7)), gov = Number(v.slice(7, 9));
  if (yy < 1 || mm < 1 || mm > 12 || dd < 1 || dd > 31) return MSG_NID_ORDER;
  const govOk = (gov >= 1 && gov <= 4) || (gov >= 11 && gov <= 19) || (gov >= 21 && gov <= 29) || (gov >= 31 && gov <= 35) || gov === 88;
  return govOk ? '' : MSG_NID_ORDER;
}
function validNationalId(v) {
  return nidProblem(v) === '';
}
function validPhone(v) {
  return /^01[0125][0-9]{8}$/.test(v);
}
const KNOWN_MAIL = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'icloud.com', 'live.com', 'msn.com', 'yahoo.co.uk', 'googlemail.com', 'protonmail.com', 'proton.me', 'mail.com', 'email.com', 'gmx.com', 'aol.com', 'zoho.com', 'yandex.com', 'ymail.com', 'me.com', 'hotmail.co.uk', 'live.co.uk', 'outlook.sa', 'yahoo.fr'];
function mailLev(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}
// يرجع '' لو الإيميل سليم، أو رسالة الخطأ بالعربي
function emailProblem(v) {
  v = String(v || '').trim().toLowerCase();
  if (!v) return 'اكتب الإيميل';
  if (v.length > 120 || /\s/.test(v) || (v.match(/@/g) || []).length !== 1) return 'الإيميل غير صحيح، لازم يكون بالشكل name@gmail.com';
  const [local, domain] = v.split('@');
  if (!/^[a-z0-9]([a-z0-9._%+-]*[a-z0-9])?$/.test(local) || /\.\./.test(local)) return 'الإيميل غير صحيح، اتأكد من الحروف قبل علامة @';
  if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}$/.test(domain)) return 'الإيميل غير صحيح، اتأكد من الجزء بعد @ (مثال: gmail.com)';
  if (!KNOWN_MAIL.includes(domain)) {
    const L = domain.split('.')[0];
    const near = KNOWN_MAIL.find((k) => { const kl = k.split('.')[0]; return (L === kl) || (L.length >= 5 && kl.length >= 5 && mailLev(L, kl) <= 2); });
    if (near) return 'الإيميل فيه غلطة في الكتابة. قصدك @' + near + ' ؟';
  }
  return '';
}
function validEmail(v) { return !emailProblem(v); }
function validPassword(v) {
  return typeof v === 'string' && v.length >= 8 && v.length <= 128;
}

function fail(res, status, message, field) {
  return sendJson(res, status, { error: message, field: field || null });
}

/* ------------------------------ أدوات HTTP ------------------------------ */

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff'
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch { reject(Object.assign(new Error('bad json'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

function cookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function setCookie(res, name, value, maxAgeSec) {
  const prev = res.getHeader('set-cookie');
  const list = prev ? (Array.isArray(prev) ? prev.slice() : [prev]) : [];
  list.push(`${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax${SECURE_COOKIES ? '; Secure' : ''}; Max-Age=${maxAgeSec}`);
  res.setHeader('set-cookie', list);
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff'
};

async function serveStatic(req, res, pathname) {
  let rel = pathname === '/' ? '/index.html' : pathname;
  const filePath = path.join(PUBLIC_DIR, path.normalize(rel).replace(/^([.][.][/\\])+/, ''));
  if (!filePath.startsWith(PUBLIC_DIR)) return sendJson(res, 403, { error: 'forbidden' });
  try {
    const data = await fsp.readFile(filePath);
    res.writeHead(200, {
      'content-type': MIME[path.extname(filePath)] || 'application/octet-stream',
      'cache-control': /\.(html|js|css|webmanifest)$/.test(pathname) || pathname === '/' ? 'no-cache' : 'public, max-age=3600'
    });
    res.end(data);
  } catch {
    // كل المسارات غير المعروفة ترجع الواجهة (تطبيق صفحة واحدة)
    try {
      const html = await fsp.readFile(path.join(PUBLIC_DIR, 'index.html'));
      res.writeHead(200, { 'content-type': MIME['.html'], 'cache-control': 'no-cache' });
      res.end(html);
    } catch {
      sendJson(res, 404, { error: 'not found' });
    }
  }
}

/* ------------------------------ الصور ------------------------------ */

function saveDataUrlImage(dataUrl, prefix) {
  const m = /^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=\s]+)$/.exec(String(dataUrl || ''));
  if (!m) return null;
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length < 200) return null;
  if (buf.length > 5 * 1024 * 1024) throw Object.assign(new Error('image too large'), { status: 413, field: prefix });
  // لازم محتوى الملف يكون فعلاً صورة (JPEG / PNG / WebP) مش مجرد امتداد
  const isJpg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isPng = buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  const isWebp = buf.slice(0, 4).toString('latin1') === 'RIFF' && buf.slice(8, 12).toString('latin1') === 'WEBP';
  if (!(isJpg || isPng || isWebp)) return null;
  const ext = isPng ? 'png' : isWebp ? 'webp' : 'jpg';
  const name = `${prefix}-${uid()}.${ext}`;
  fs.writeFileSync(path.join(UPLOAD_DIR, name), buf);
  return name;
}

/* ------------------------------ التمثيل ------------------------------ */

const TERMS_VERSION = '1';
const TERMS_TEXTS = {};
(function () {
  try {
    const T = JSON.parse(fs.readFileSync(path.join(__dirname, 'terms-v1.json'), 'utf8'));
    TERMS_TEXTS['1'] = 'الشروط والأحكام والضوابط (نسخة 1)\n\n' + T.map(([h, items]) => h + '\n' + items.map((t, i) => (items.length > 1 ? (i + 1) + '. ' : '') + t).join('\n')).join('\n\n');
  } catch (e) { console.error('terms text load failed', e.message); }
})();
const termsHash = (t) => require('crypto').createHash('sha256').update(t, 'utf8').digest('hex');
function stampTerms(u, when) {
  u.termsVersion = TERMS_VERSION; u.termsAcceptedAt = when || new Date().toISOString();
  u.termsText = TERMS_TEXTS[TERMS_VERSION] || ''; u.termsHash = u.termsText ? termsHash(u.termsText) : '';
}
const HELPER_TERMS_VERSION = 'h1';
const HELPER_TERMS = [
  'بيانات العمال وصور البطاقات تُستخدم لغرض التسجيل في السجل فقط.',
  'ممنوع مشاركة أي بيانات أو صور مع أي شخص أو جهة خارج الشركة، أو تصويرها أو إرسالها بأي وسيلة.',
  'ممنوع مشاركة كلمة سر حسابي مع أي شخص.',
  'أنا مسؤول عن كل ما يتم من حسابي، ومسؤول الشركة مسؤول عن مساعديه.',
  'الإدارة أو مسؤول الشركة يقدر يوقف حسابي في أي وقت، ودخولي وإضافاتي بتتسجل.',
  'مخالفة الشروط تعرضني للمساءلة القانونية حسب قانون حماية البيانات الشخصية.'
];
const HELPER_TERMS_TEXT = 'شروط استخدام حساب المساعد\n' + HELPER_TERMS.map((t, i) => (i + 1) + '. ' + t).join('\n');
const devHash = (id) => crypto.createHash('sha256').update('wssdev|' + id).digest('hex');
const DEVICE_MAX = 30;
function devLabel(ua) {
  ua = String(ua || '');
  if (/WSSApp/i.test(ua)) return 'تطبيق أندرويد (APK)';
  if (/Electron/i.test(ua)) return 'تطبيق ويندوز';
  const os = /Android/i.test(ua) ? 'أندرويد' : /iPhone|iPad|iPod/i.test(ua) ? 'آيفون/آيباد' : /Windows/i.test(ua) ? 'ويندوز' : /Mac OS/i.test(ua) ? 'ماك' : /Linux/i.test(ua) ? 'لينكس' : 'جهاز غير معروف';
  const br = /Edg\//i.test(ua) ? 'Edge' : /Firefox/i.test(ua) ? 'Firefox' : /Chrome|CriOS/i.test(ua) ? 'Chrome' : /Safari/i.test(ua) ? 'Safari' : 'متصفح';
  return br + ' على ' + os;
}
function publicUser(u) {
  const hm = u.role === 'helper' ? db.users.find((x) => x.id === u.companyId) : null;   // المساعد بيظهر للتطبيق كمسؤول شركة بصلاحيات أقل
  const helperUser = u.role === 'helper';
  if (hm) u = Object.assign({}, u, { companyName: hm.companyName, companyAddress: hm.companyAddress });
  return {
    id: u.id,
    role: hm ? 'manager' : u.role,
    isHelper: helperUser,
    // شركة جديدة بتفضل «معلقة» لحد موافقة الإدارة (الحسابات القديمة من غير الحقل = معتمدة)
    approval: helperUser ? undefined : (u.role === 'manager' ? (u.approval || 'approved') : undefined),
    helperTerms: helperUser ? HELPER_TERMS : undefined,
    helperTermsAt: helperUser ? (u.helperTermsAcceptedAt || '') : undefined,
    name: u.name,
    email: u.email,
    companyName: u.companyName || '',
    companyAddress: u.companyAddress || '',
    city: u.city || '',
    phone: u.phone || '',
    active: u.active !== false,
    canEditCard: u.role === 'admin' || u.canEditCard === true,
    mustChange: u.mustChange === true,
    needsTerms: helperUser ? u.helperTermsVersion !== HELPER_TERMS_VERSION : (u.role === 'manager' && u.termsVersion !== TERMS_VERSION),
    createdAt: u.createdAt
  };
}

// أحدث نسخ الغلاف (أندرويد / ويندوز). تتغير مع كل إصدار جديد.
const APP_RELEASES = {
  android: { code: 11, name: '2.0', tag: 'android-v2.0' },
  desktop: { name: '1.0.0', tag: 'desktop-v1.0.0' }
};

function ensureHistory(w) {
  if (!Array.isArray(w.history)) {
    w.history = [];
    if (w.terminatedAt) w.history.push({ type: 'terminated', at: w.terminatedAt, by: w.terminatedBy || '' });
  }
  return w.history;
}
function historyOf(w) {
  return Array.isArray(w.history) ? w.history : (w.terminatedAt ? [{ type: 'terminated', at: w.terminatedAt, by: w.terminatedBy || '' }] : []);
}

function workerForManager(w) {
  return { ...w, history: historyOf(w) };
}

// حساب البحث يشوف كل بيانات العامل وصور البطاقة، ما عدا رقم الهاتف (مبيتبعتش أبداً لحسابات البحث)
function workerForViewer(w) {
  const o = { ...w };
  delete o.phone; delete o.idFront; delete o.idBack; delete o.companyId; delete o.searchCardUpdatedBy;
  o.status = w.status || 'active';
  o.history = historyOf(w);
  o.hasPhotos = !!(w.idFront && w.idBack);
  return o;
}

// تسجيل سابق بنفس الرقم القومي في شركة تانية
function withPrevious(w) {
  const others = db.workers.filter((x) => x.id !== w.id && x.nationalId === w.nationalId);
  return {
    ...w,
    status: w.status || 'active',
    history: historyOf(w),
    previous: others.length
      ? { count: others.length, companies: [...new Set(others.map((o) => o.companyName))], terminated: others.filter((o) => (o.status || 'active') === 'terminated').length }
      : null
  };
}

/* ------------------------------ المسارات ------------------------------ */

async function handleApi(req, res, url) {
  const { pathname } = url;
  const method = req.method;
  const session = readSession(cookies(req).sid);
  const rawDev = cookies(req).wssdev || '';
  const devId = /^[a-f0-9]{32}$/.test(rawDev) ? rawDev : '';
  // جهاز حساب البحث: بيتسجل "في الانتظار" أول مرة، ولازم الإدارة توافق عليه
  function devOf(u) {
    if (!u || u.role !== 'viewer') return null;
    if (!devId) return { status: 'missing' };
    db.devices = db.devices || [];
    const h = devHash(devId);
    let d = db.devices.find((x) => x.userId === u.id && x.hash === h);
    const now = new Date().toISOString();
    if (!d) {
      if (db.devices.filter((x) => x.userId === u.id).length >= DEVICE_MAX) return { status: 'rejected' };
      d = { id: uid(), userId: u.id, hash: h, label: devLabel(req.headers['user-agent']), status: 'pending', createdAt: now, lastSeen: now };
      db.devices.push(d); saveDbNow();
      const admins = db.users.filter((x) => x.role === 'admin').map((x) => x.id);
      pushToUsers(admins, { id: d.id, title: 'جهاز جديد يطلب الموافقة', body: 'حساب البحث «' + (u.name || u.email) + '» دخل من ' + d.label + '. افتح تبويب الأجهزة للموافقة أو الرفض.', url: '/#/admin' }).catch(() => {});
    } else if (Date.now() - Date.parse(d.lastSeen || 0) > 300000) { d.lastSeen = now; saveDb(); }
    return d;
  }
  const pu = (u) => { const o = publicUser(u); if (u.role === 'viewer') { const d = devOf(u); o.device = d ? d.status : 'missing'; } return o; };
  const isHelper = !!session && session.role === 'helper';
  const isCo = !!session && (session.role === 'manager' || isHelper);   // مسؤول شركة أو مساعد
  const cid = !session ? null : isHelper ? session.companyId : session.id;
  const coUser = !session ? null : isHelper ? (db.users.find((u) => u.id === session.companyId) || session) : session;

  /* ---------- المصادقة ---------- */
  if (pathname === '/api/app-version' && method === 'GET') {
    return sendJson(res, 200, {
      android: { versionCode: APP_RELEASES.android.code, versionName: APP_RELEASES.android.name, url: `https://github.com/mahmoudmyrsr-sys/wss/releases/download/${APP_RELEASES.android.tag}/WSS.apk` },
      desktop: { version: APP_RELEASES.desktop.name }
    });
  }
  const deskM = /^\/desktop\/([A-Za-z0-9._-]+)$/.exec(pathname);
  if (deskM && (method === 'GET' || method === 'HEAD')) {
    res.writeHead(302, { location: `https://github.com/mahmoudmyrsr-sys/wss/releases/download/${APP_RELEASES.desktop.tag}/${deskM[1]}`, 'cache-control': 'no-cache' });
    return res.end();
  }

  if (pathname === '/api/auth/register' && method === 'POST') {
    if (hit('reg|' + clientIp(req), 8, 3600 * 1000)) return fail(res, 429, 'طلبات كتير. جرب بعد ساعة');
    const body = await readBody(req);
    const name = clean(body.name, 80);
    const companyName = clean(body.companyName, 100);
    const companyAddress = clean(body.companyAddress, 160);
    const nationalId = clean(body.nationalId, 20);
    const residence = clean(body.residence, 120);
    const city = clean(body.city, 60);
    const phone = clean(body.phone, 20);
    const email = clean(body.email, 120).toLowerCase();
    const password = body.password;

    if (body.acceptTerms !== true) return fail(res, 400, 'لازم توافق على الشروط والأحكام والضوابط الأول', 'terms');
    if (name.length < 3) return fail(res, 400, 'اكتب الاسم بالكامل', 'name');
    if (companyName.length < 2) return fail(res, 400, 'اكتب اسم الشركة', 'companyName');
    if (companyAddress.length < 3) return fail(res, 400, 'اكتب عنوان الشركة', 'companyAddress');
    { const nidMsg = nidProblem(nationalId); if (nidMsg) return fail(res, 400, nidMsg, 'nationalId'); }
    if (residence.length < 3) return fail(res, 400, 'اكتب محل الإقامة', 'residence');
    if (!SINAI_CITIES.includes(city)) return fail(res, 400, 'اختر المدينة بجنوب سيناء', 'city');
    if (!validPhone(phone)) return fail(res, 400, MSG_PHONE, 'phone');
    if (emailProblem(email)) return fail(res, 400, emailProblem(email), 'email');
    if (!validPassword(password)) return fail(res, 400, 'كلمة السر لازم 8 حروف أو أرقام على الأقل', 'password');
    if (db.users.some((u) => u.email === email)) return fail(res, 409, 'الإيميل مسجل بالفعل', 'email');
    if (db.users.some((u) => u.role !== 'viewer' && u.nationalId === nationalId)) {
      return fail(res, 409, 'الرقم القومي مسجل بالفعل', 'nationalId');
    }

    let mgrFront = null, mgrBack = null;
    try { mgrFront = saveDataUrlImage(body.idFront, 'front'); mgrBack = saveDataUrlImage(body.idBack, 'back'); } catch (e) { /* صيغة غير مدعومة */ }
    if (!mgrFront || !mgrBack) return fail(res, 400, 'صور بطاقة المسؤول (وش وضهر) مطلوبة', !mgrFront ? 'idFront' : 'idBack');
    const { salt, hash } = hashPassword(password);
    const user = {
      id: uid(),
      role: 'manager',
      name, companyName, companyAddress, nationalId, residence, city, phone, email,
      mgrIdFront: mgrFront, mgrIdBack: mgrBack,
      salt, passwordHash: hash,
      active: true,
      approval: 'pending',   // لازم موافقة الإدارة قبل ما الشركة تشتغل
      createdAt: new Date().toISOString()
    };
    stampTerms(user);
    db.users.push(user);
    saveDbNow();
    setCookie(res, 'sid', makeSession(user.id), SESSION_TTL_MS / 1000);
    const regAdmins = db.users.filter((x) => x.role === 'admin').map((x) => x.id);
    pushToUsers(regAdmins, { id: user.id, title: 'شركة جديدة سجلت', body: 'شركة «' + companyName + '» عملت حساب جديد باسم ' + name + '. افتح تبويب الشركات.', url: '/#/admin/companies' }).catch(() => {});
    return sendJson(res, 201, { user: publicUser(user) });
  }

  if (pathname === '/api/auth/login' && method === 'POST') {
    const body = await readBody(req);
    const email = clean(body.email || body.identifier, 120).toLowerCase();
    const password = String(body.password || '');
    const ip = clientIp(req);
    const key = `${ip}|${email}`;
    // حد لكل (عنوان + حساب)، وحد لكل عنوان، وحد لكل حساب من أي عناوين (ضد التخمين الموزّع)
    if (tooManyAttempts(key) || hit('login-ip|' + ip, 60, 15 * 60 * 1000) || tooManyAttempts('acct|' + email)) return fail(res, 429, 'محاولات كتير. جرب تاني بعد 15 دقيقة');
    const user = findByIdentifier(email);
    if (!user || user.active === false) { verifyPassword(password, DUMMY_USER); noteAttempt(key, false); noteAttempt('acct|' + email, false); return fail(res, 401, 'البيانات أو كلمة السر غير صحيحة'); }
    if (!verifyPassword(password, user)) {
      noteAttempt(key, false);
      noteAttempt('acct|' + email, false);
      return fail(res, 401, 'البيانات أو كلمة السر غير صحيحة');
    }
    if (user.approval === 'rejected') return fail(res, 403, 'حساب الشركة ده مش معتمد. كلم الإدارة');
    noteAttempt(key, true);
    setCookie(res, 'sid', makeSession(user.id), SESSION_TTL_MS / 1000);
    return sendJson(res, 200, { user: pu(user) });
  }

  if (pathname === '/api/auth/forgot' && method === 'POST') {
    if (hit('forgot|' + clientIp(req), 6, 3600 * 1000) || hit('forgot-all', 200, 3600 * 1000)) return fail(res, 429, 'طلبات كتير. جرب بعد ساعة');
    const body = await readBody(req);
    // الرقم القومي هنا بيتبع نفس القواعد بالظبط (مفيش تحويل لأرقام عربي)
    const nationalId = clean(body.nationalId, 20).trim();
    const phone = clean(body.phone, 20);
    if (!validPhone(phone)) return fail(res, 400, MSG_PHONE, 'phone');
    if (nationalId) { const nidMsg = nidProblem(nationalId); if (nidMsg) return fail(res, 400, nidMsg, 'nationalId'); }
    const note = clean(body.name, 80);
    const user = db.users.find((u) => u.role === 'manager' && u.phone === phone && (!nationalId || u.nationalId === nationalId));
    const open = db.resets.find((r) => r.status === 'open' && ((user && r.userId === user.id) || (!user && !r.userId && r.phone === phone)));
    if (open) open.createdAt = new Date().toISOString();
    else {
      db.resets.push({ id: uid(), userId: user ? user.id : null, phone, nationalId, note, status: 'open', createdAt: new Date().toISOString() });
      const resetAdmins = db.users.filter((x) => x.role === 'admin').map((x) => x.id);
      pushToUsers(resetAdmins, { id: 'reset-' + phone, title: 'طلب استرجاع كلمة سر', body: 'في طلب استرجاع كلمة سر من رقم ' + phone + (user ? ' (' + (user.companyName || user.name) + ')' : ' (مفيش حساب مطابق)') + '. افتح تبويب استرجاع.', url: '/#/admin/resets' }).catch(() => {});
    }
    saveDbNow();
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === '/api/auth/change-password' && method === 'POST') {
    if (!session) return fail(res, 401, 'لازم تسجل الدخول الأول');
    if (hit('chpw|' + session.id, 10, 15 * 60 * 1000)) return fail(res, 429, 'محاولات كتير. جرب بعد شوية');
    const body = await readBody(req);
    if (!verifyPassword(String(body.current || ''), session)) return fail(res, 400, 'كلمة السر الحالية غلط', 'current');
    if (!validPassword(body.password)) return fail(res, 400, 'كلمة السر الجديدة لازم 8 حروف أو أرقام على الأقل', 'password');
    if (body.password === body.current) return fail(res, 400, 'اختار كلمة سر مختلفة عن الحالية', 'password');
    const { salt, hash } = hashPassword(body.password);
    session.salt = salt; session.passwordHash = hash; session.mustChange = false; session.sessionsValidFrom = Date.now();
    saveDbNow();
    setCookie(res, 'sid', makeSession(session.id), SESSION_TTL_MS / 1000);
    return sendJson(res, 200, { user: pu(session) });
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    setCookie(res, 'sid', '', 0);
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === '/api/me' && method === 'GET') {
    if (!session) return sendJson(res, 200, { user: null });
    return sendJson(res, 200, { user: pu(session) });
  }

  /* ---------- توقيت القاهرة (متاح للزائر قبل تسجيل الدخول) ---------- */
  if (pathname === '/api/time' && method === 'GET') {
    const now = new Date();
    const hour = Number(new Intl.DateTimeFormat('en-GB', { timeZone: 'Africa/Cairo', hour: '2-digit', hour12: false }).format(now));
    return sendJson(res, 200, { hour: Number.isFinite(hour) ? hour : 0 });
  }

  /* ---------- نسخ احتياطي: قراءة فقط، بتوكن سري (SYNC_TOKEN) ---------- */
  if (pathname.startsWith('/api/sync/')) {
    const tok = process.env.SYNC_TOKEN || '';
    const given = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const okTok = tok.length >= 32 && given.length === tok.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(tok));
    if (!okTok) { if (hit('syncfail|' + clientIp(req), 20, 15 * 60 * 1000)) return fail(res, 429, 'محاولات كتير'); return fail(res, 401, 'غير مصرح'); }
    if (method !== 'GET') return fail(res, 405, 'قراءة فقط');
    if (pathname === '/api/sync/backup') {
      if (!secure.enabled()) return fail(res, 503, 'الباك أب متوقف: مفتاح التشفير مش متظبط');
      for (const k of [...pendingSearch.keys()]) logFlush(k);
      const entries = []; let nfiles = 0;
      entries.push(['db.json', Buffer.from(serializeDb(), 'utf8')]);
      try { entries.push(['searchlog.jsonl', fs.readFileSync(SEARCHLOG_FILE)]); } catch {}
      for (const f of fs.readdirSync(UPLOAD_DIR)) { try { entries.push(['uploads/' + f, fs.readFileSync(path.join(UPLOAD_DIR, f))]); nfiles++; } catch {} }
      entries.unshift(['manifest.json', Buffer.from(JSON.stringify({ v: 1, at: new Date().toISOString(), workers: db.workers.length, companies: db.users.filter((u) => u.role === 'manager').length, files: nfiles }))]);
      const h = crypto.createHash('sha256'); h.update(JSON.stringify(db));
      for (const e of entries.slice(2)) { h.update(e[0]); h.update(e[1]); }
      const dig = h.digest('hex');
      const tar = secure.tarPack(entries);
      const body = secure.sealArchive(tar);
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'cache-control': 'no-store', 'x-backup-files': String(nfiles), 'x-backup-tar-bytes': String(tar.length), 'x-backup-digest': dig});
      return res.end(body);
    }
    return fail(res, 404, 'غير موجود');
  }

  if (!session) return fail(res, 401, 'لازم تسجل الدخول الأول');
  if (isHelper && pathname === '/api/auth/accept-helper-terms' && method === 'POST') {
    const body = await readBody(req);
    if (body.accept !== true) return fail(res, 400, 'لازم توافق على الشروط الأول');
    session.helperTermsVersion = HELPER_TERMS_VERSION; session.helperTermsAcceptedAt = new Date().toISOString();
    session.helperTermsText = HELPER_TERMS_TEXT; session.helperTermsHash = termsHash(HELPER_TERMS_TEXT);
    saveDbNow();
    return sendJson(res, 200, { user: publicUser(session) });
  }
  if (isHelper && session.helperTermsVersion !== HELPER_TERMS_VERSION && pathname !== '/api/auth/change-password') return sendJson(res, 403, { error: 'لازم توافق على شروط المساعد الأول', code: 'terms' });
  if (session.mustChange === true && pathname !== '/api/auth/change-password') return sendJson(res, 403, { error: 'لازم تغيّر كلمة السر المؤقتة الأول', code: 'mustChange' });
  if (session.role === 'viewer') {
    const dv = devOf(session);
    if (!dv || dv.status !== 'approved') return sendJson(res, 403, { error: 'الجهاز ده لسه ما اتوافقش عليه من الإدارة', code: 'device', device: dv ? dv.status : 'missing' });
  }

  if (pathname === '/api/auth/accept-terms' && method === 'POST') {
    if (session.role !== 'manager') return fail(res, 403, 'غير مسموح');
    const body = await readBody(req);
    if (body.accept !== true) return fail(res, 400, 'لازم توافق على الشروط الأول');
    stampTerms(session);
    saveDbNow();
    return sendJson(res, 200, { user: publicUser(session) });
  }
  if (session.role === 'manager' && session.termsVersion !== TERMS_VERSION) return sendJson(res, 403, { error: 'لازم توافق على الشروط والأحكام والضوابط الأول', code: 'terms' });
  /* شركة جديدة لسه مستنية موافقة الإدارة: ممنوع أي شغل على البيانات قبل الموافقة */
  if (session.role === 'manager' && (session.approval || 'approved') !== 'approved') {
    const PENDING_OK = ['/api/me', '/api/auth/logout', '/api/auth/change-password', '/api/auth/accept-terms', '/api/announcements', '/api/push/key', '/api/push/subscribe', '/api/push/unsubscribe', '/api/push/fcm'];
    if (!PENDING_OK.includes(pathname)) {
      const rejected = session.approval === 'rejected';
      return sendJson(res, 403, { error: rejected ? 'حساب شركتك مش معتمد. كلم الإدارة.' : 'حساب شركتك لسه في انتظار موافقة الإدارة', code: rejected ? 'rejected' : 'pending' });
    }
  }

  /* ---------- مساعدو الشركة ---------- */
  const MAX_HELPERS = 3;
  const helperOut = (h) => ({ id: h.id, name: h.name, email: h.email, phone: h.phone || '', active: h.active !== false, createdAt: h.createdAt, termsAt: h.helperTermsAcceptedAt || '' });
  const helperLog = (who, q, company) => logWrite({ t: new Date().toISOString(), uid: who.id, user: who.name || '', kind: 'helper', q, company: company || '' });
  const activeHelpers = (companyId) => db.users.filter((u) => u.role === 'helper' && u.companyId === companyId && u.active !== false).length;
  if (pathname === '/api/helpers' && method === 'GET') {
    if (session.role !== 'manager') return fail(res, 403, 'الصفحة دي لمسؤول الشركة فقط');
    return sendJson(res, 200, { helpers: db.users.filter((u) => u.role === 'helper' && u.companyId === session.id).map(helperOut), max: MAX_HELPERS });
  }
  if (pathname === '/api/helpers' && method === 'POST') {
    if (session.role !== 'manager') return fail(res, 403, 'إضافة مساعد متاحة لمسؤول الشركة فقط');
    const body = await readBody(req);
    const name = clean(body.name, 80);
    const email = clean(body.email, 120).toLowerCase();
    const phone = clean(body.phone, 20);
    if (name.length < 3) return fail(res, 400, 'اكتب اسم المساعد', 'name');
    if (emailProblem(email)) return fail(res, 400, emailProblem(email), 'email');
    if (!validPhone(phone)) return fail(res, 400, MSG_PHONE, 'phone');
    if (activeHelpers(session.id) >= MAX_HELPERS) return fail(res, 400, 'الحد الأقصى ' + MAX_HELPERS + ' مساعدين نشطين. أوقف مساعد الأول');
    if (db.users.some((u) => u.email === email)) return fail(res, 409, 'الإيميل مسجل بالفعل', 'email');
    const temp = makeTemp();
    const { salt, hash } = hashPassword(temp);
    const h = { id: uid(), role: 'helper', companyId: session.id, name, email, phone, salt, passwordHash: hash, mustChange: true, active: true, createdBy: session.name, createdAt: new Date().toISOString() };
    db.users.push(h);
    saveDbNow();
    helperLog(session, 'إضافة مساعد: ' + name, session.companyName);
    return sendJson(res, 201, { helper: helperOut(h), tempPassword: temp });
  }
  const helperMatch = /^\/api\/helpers\/([0-9a-f-]{36})$/.exec(pathname);
  if (helperMatch && method === 'PATCH') {
    if (session.role !== 'manager') return fail(res, 403, 'متاح لمسؤول الشركة فقط');
    const h = db.users.find((u) => u.id === helperMatch[1] && u.role === 'helper' && u.companyId === session.id);
    if (!h) return fail(res, 404, 'المساعد غير موجود');
    const body = await readBody(req);
    let temp = null;
    if (typeof body.active === 'boolean' && body.active !== (h.active !== false)) {
      if (body.active && activeHelpers(session.id) >= MAX_HELPERS) return fail(res, 400, 'الحد الأقصى ' + MAX_HELPERS + ' مساعدين نشطين');
      h.active = body.active;
      if (!body.active) h.sessionsValidFrom = Date.now();
      helperLog(session, (body.active ? 'تفعيل المساعد: ' : 'إيقاف المساعد: ') + h.name, session.companyName);
    }
    if (body.resetPassword === true) {
      temp = makeTemp(); const p = hashPassword(temp);
      h.salt = p.salt; h.passwordHash = p.hash; h.mustChange = true; h.sessionsValidFrom = Date.now();
      helperLog(session, 'كلمة سر مؤقتة جديدة للمساعد: ' + h.name, session.companyName);
    }
    saveDbNow();
    return sendJson(res, 200, { helper: helperOut(h), tempPassword: temp });
  }
  if (pathname === '/api/admin/helpers' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    const rows = db.users.filter((u) => u.role === 'helper').map((h) => { const c = db.users.find((u) => u.id === h.companyId); return Object.assign(helperOut(h), { company: c ? c.companyName : '', managerName: c ? c.name : '' }); });
    rows.sort((a, b) => a.company.localeCompare(b.company, 'ar') || a.name.localeCompare(b.name, 'ar'));
    return sendJson(res, 200, { helpers: rows });
  }
  const adminHelper = /^\/api\/admin\/helpers\/([0-9a-f-]{36})$/.exec(pathname);
  if (adminHelper && method === 'PATCH') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const h = db.users.find((u) => u.id === adminHelper[1] && u.role === 'helper');
    if (!h) return fail(res, 404, 'المساعد غير موجود');
    const body = await readBody(req);
    if (typeof body.active !== 'boolean') return fail(res, 400, 'طلب غير صحيح');
    h.active = body.active;
    if (!body.active) h.sessionsValidFrom = Date.now();
    const c = db.users.find((u) => u.id === h.companyId);
    saveDbNow();
    helperLog(session, (body.active ? 'تفعيل المساعد بواسطة الإدارة: ' : 'إيقاف المساعد بواسطة الإدارة: ') + h.name, c ? c.companyName : '');
    return sendJson(res, 200, { helper: helperOut(h) });
  }

  /* ---------- أجهزة حسابات البحث (موافقة الإدارة) ---------- */
  if (pathname === '/api/admin/devices' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    const rows = (db.devices || []).map((d) => { const u = db.users.find((x) => x.id === d.userId); return { id: d.id, account: u ? u.name : '', email: u ? u.email : '', label: d.label, status: d.status, createdAt: d.createdAt, approvedAt: d.approvedAt || '', lastSeen: d.lastSeen || '' }; });
    const order = { pending: 0, approved: 1, rejected: 2, revoked: 2 };
    rows.sort((a, b) => (order[a.status] - order[b.status]) || String(b.createdAt).localeCompare(String(a.createdAt)));
    return sendJson(res, 200, { devices: rows });
  }
  const devAct = /^\/api\/admin\/devices\/([0-9a-f-]{36})$/.exec(pathname);
  if (devAct && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const d = (db.devices || []).find((x) => x.id === devAct[1]);
    if (!d) return fail(res, 404, 'الجهاز غير موجود');
    const body = await readBody(req);
    const u = db.users.find((x) => x.id === d.userId);
    const act = body.action;
    if (act === 'approve') { d.status = 'approved'; d.approvedAt = new Date().toISOString(); }
    else if (act === 'reject') d.status = 'rejected';
    else if (act === 'revoke') d.status = 'revoked';
    else return fail(res, 400, 'طلب غير صحيح');
    d.decidedAt = new Date().toISOString();
    saveDbNow();
    const verb = { approve: 'موافقة على جهاز', reject: 'رفض جهاز', revoke: 'إلغاء جهاز' }[act];
    logWrite({ t: new Date().toISOString(), uid: session.id, user: session.name || '', kind: 'device', q: verb + ' (' + d.label + ') لحساب البحث: ' + (u ? u.name : '') });
    return sendJson(res, 200, { ok: true });
  }

  /* ---------- سلة المحذوفات (الإدارة فقط، 30 يوم) ---------- */
  const TRASH_MS = 30 * 86400000;

  const trashOut = (e) => ({ id: e.id, kind: e.kind, label: e.label, companyName: e.companyName || '', deletedAt: e.deletedAt, deletedBy: e.deletedBy, daysLeft: Math.max(0, Math.ceil((Date.parse(e.purgeAt) - Date.now()) / 86400000)), workers: e.kind === 'company' ? e.data.workers.length : undefined, helpers: e.kind === 'company' ? e.data.helpers.length : undefined });
  const trashLog = (q, company) => logWrite({ t: new Date().toISOString(), uid: session.id, user: session.name || '', kind: 'trash', q, company: company || '' });
  if (pathname === '/api/admin/trash' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    return sendJson(res, 200, { items: db.trash.slice().sort((a, b) => String(b.deletedAt).localeCompare(String(a.deletedAt))).map(trashOut), days: 30 });
  }
  if (pathname === '/api/admin/trash/delete' && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const body = await readBody(req);
    const now = new Date().toISOString(), purgeAt = new Date(Date.now() + TRASH_MS).toISOString();
    const typed = String(body.confirm || '').trim();
    if (body.kind === 'worker') {
      const w = db.workers.find((x) => x.id === String(body.id || ''));
      if (!w) return fail(res, 404, 'العامل غير موجود');
      if (normConfirm(typed) !== normConfirm('حذف') && normConfirm(typed) !== normConfirm(w.name)) return fail(res, 400, 'اكتب كلمة «حذف» أو اسم العامل للتأكيد', 'confirm');
      db.workers = db.workers.filter((x) => x.id !== w.id);
      db.trash.push({ id: uid(), kind: 'worker', label: w.name, companyName: w.companyName || '', deletedAt: now, deletedBy: session.name || '', purgeAt, data: { worker: w } });
      saveDbNow();
      trashLog('حذف عامل (للسلة): ' + w.name, w.companyName);
      return sendJson(res, 200, { ok: true });
    }
    if (body.kind === 'company') {
      const c = db.users.find((x) => x.id === String(body.id || '') && x.role === 'manager');
      if (!c) return fail(res, 404, 'الشركة غير موجودة');
      if (normConfirm(typed) !== normConfirm('حذف') && normConfirm(typed) !== normConfirm(c.companyName)) return fail(res, 400, 'اكتب كلمة «حذف» أو اسم الشركة للتأكيد', 'confirm');
      if (body.confirm2 !== true) return fail(res, 400, 'مطلوب التأكيد الأخير', 'confirm2');
      const workers = db.workers.filter((x) => x.companyId === c.id);
      const helpers = db.users.filter((x) => x.role === 'helper' && x.companyId === c.id);
      const rems = db.reminders.filter((r) => r.userId === c.id);
      const ids = new Set([c.id].concat(helpers.map((h) => h.id)));
      db.workers = db.workers.filter((x) => x.companyId !== c.id);
      db.users = db.users.filter((x) => !ids.has(x.id));
      db.reminders = db.reminders.filter((r) => r.userId !== c.id);
      if (db.push && db.push.subs) db.push.subs = db.push.subs.filter((x) => !ids.has(x.userId));
      db.trash.push({ id: uid(), kind: 'company', label: c.companyName || c.name, companyName: c.companyName || '', deletedAt: now, deletedBy: session.name || '', purgeAt, data: { user: c, workers, helpers, reminders: rems } });
      saveDbNow();
      trashLog('حذف شركة (للسلة): ' + (c.companyName || c.name) + ' ومعاها ' + workers.length + ' عامل و' + helpers.length + ' مساعد', c.companyName);
      return sendJson(res, 200, { ok: true, workers: workers.length });
    }
    return fail(res, 400, 'طلب غير صحيح');
  }
  const trashRestore = /^\/api\/admin\/trash\/([0-9a-f-]{36})\/restore$/.exec(pathname);
  if (trashRestore && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const e = db.trash.find((x) => x.id === trashRestore[1]);
    if (!e) return fail(res, 404, 'العنصر غير موجود في السلة');
    if (e.kind === 'worker') {
      const w = e.data.worker;
      if (!db.users.some((u) => u.id === w.companyId && u.role === 'manager')) return fail(res, 409, 'شركة العامل ده محذوفة. استرجع الشركة الأول');
      if (db.workers.some((x) => x.companyId === w.companyId && x.nationalId === w.nationalId)) return fail(res, 409, 'الرقم القومي ده مضاف حاليا في نفس الشركة');
      db.workers.push(w);
    } else {
      const d = e.data;
      const mails = [d.user.email].concat(d.helpers.map((h) => h.email));
      if (db.users.some((u) => mails.includes(u.email))) return fail(res, 409, 'إيميل من حسابات الشركة ده مستخدم حاليا في حساب تاني');
      if (db.users.some((u) => u.id === d.user.id)) return fail(res, 409, 'الشركة موجودة بالفعل');
      db.users.push(d.user); d.helpers.forEach((h) => db.users.push(h)); d.workers.forEach((w) => db.workers.push(w)); d.reminders.forEach((r) => db.reminders.push(r));
    }
    db.trash = db.trash.filter((x) => x.id !== e.id);
    saveDbNow();
    trashLog('استرجاع من السلة: ' + e.label + (e.kind === 'company' ? ' (شركة)' : ' (عامل)'), e.companyName);
    return sendJson(res, 200, { ok: true });
  }

  /* ---------- العاملين (مسؤول الشركة) ---------- */
  if (pathname === '/api/workers/export.csv' && method === 'GET') {
    if (!isCo) return fail(res, 403, 'الملف ده لمسؤولي الشركات');
    const day = (iso) => { try { return new Date(iso).toLocaleDateString('en-CA', { timeZone: 'Africa/Cairo' }); } catch { return ''; } };
    const cell = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const txt = (v) => v ? '="' + String(v).replace(/"/g, '') + '"' : '""'; // يخلي إكسل يعرض الرقم القومي والهاتف كنص كامل
    const cardLabel = (w) => { if (!w.searchCardExpiry) return 'غير مسجل'; const d = Math.round((new Date(w.searchCardExpiry + 'T00:00:00Z') - new Date(cairoToday() + 'T00:00:00Z')) / 86400000); return d < 0 ? 'منتهي' : d <= 60 ? 'ينتهي قريبا' : 'ساري'; };
    const rows = db.workers.filter((w) => w.companyId === cid).sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
    const head = ['م', 'الاسم بالكامل', 'الوظيفة', 'الرقم القومي', 'محل الإقامة', 'المدينة بجنوب سيناء', 'العنوان', 'الحالة الاجتماعية', 'رقم الهاتف', 'اسم الشركة', 'تاريخ الإضافة', 'كارنيه البحث (تاريخ الانتهاء)', 'حالة كارنيه البحث', 'الحالة الوظيفية', 'تاريخ الفصل'];
    const lines = rows.map((w, i) => [cell(i + 1), cell(w.name), cell(w.job), txt(w.nationalId), cell(w.residence), cell(w.city || ''), cell(w.address), cell(w.maritalStatus), txt(w.phone), cell(w.companyName),
      cell(day(w.createdAt)), cell(w.searchCardExpiry || ''), cell(cardLabel(w)), cell((w.status || 'active') === 'terminated' ? 'مفصول' : 'على رأس العمل'), cell(w.terminatedAt ? day(w.terminatedAt) : '')].join(','));
    res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="workers-${cairoToday()}.csv"`, 'cache-control': 'no-store' });
    return res.end('\uFEFF' + [head.map(cell).join(',')].concat(lines).join('\r\n'));
  }

  if (pathname === '/api/workers' && method === 'GET') {
    if (!isCo) return fail(res, 403, 'الصفحة دي لمسؤولي الشركات');
    // مسؤول الشركة يشوف قائمة شركته بس — بدون أي بحث
    const rows = db.workers
      .filter((w) => w.companyId === cid && (w.status || 'active') === 'active')
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    const dismissed = db.workers
      .filter((w) => w.companyId === cid && (w.status || 'active') === 'terminated')
      .sort((a, b) => String(b.terminatedAt || '').localeCompare(String(a.terminatedAt || '')));
    return sendJson(res, 200, { workers: rows.map(workerForManager), count: rows.length, dismissed: dismissed.map(workerForManager) });
  }

  if (pathname === '/api/workers' && method === 'POST') {
    if (!isCo) return fail(res, 403, 'الإضافة متاحة لمسؤول الشركة فقط');
    const body = await readBody(req);
    const data = validateWorker(body);
    if (data.error) return fail(res, 400, data.error, data.field);
    if (db.workers.some((w) => w.companyId === cid && w.nationalId === data.worker.nationalId)) {
      return fail(res, 409, 'الرقم القومي ده مضاف بالفعل في شركتك', 'nationalId');
    }
    let front = null, back = null;
    try {
      front = saveDataUrlImage(body.idFront, 'front');
      back = saveDataUrlImage(body.idBack, 'back');
    } catch (e) {
      return fail(res, e.status || 400, 'الصورة كبيرة أو غير صالحة', e.field);
    }
    if (!front || !back) return fail(res, 400, 'صور بطاقة الرقم القومي (وجه وضهر) مطلوبة', !front ? 'idFront' : 'idBack');

    const worker = {
      id: uid(),
      companyId: cid,
      ...data.worker,
      companyName: coUser.companyName || '',
      companyAddress: coUser.companyAddress || '',
      idFront: front,
      idBack: back,
      createdBy: session.name,
      status: 'active',
      terminatedAt: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    db.workers.push(worker);
    saveDbNow();
    return sendJson(res, 201, { worker });
  }

  const workerMatch = /^\/api\/workers\/([0-9a-f-]{36})$/.exec(pathname);
  if (workerMatch) {
    const worker = db.workers.find((w) => w.id === workerMatch[1]);
    if (!worker) return fail(res, 404, 'العامل غير موجود');
    const allowed = session.role === 'admin' || (isCo && worker.companyId === cid) || (session.role === 'viewer' && method === 'GET');
    if (!allowed) return fail(res, 403, 'مش من حقك تشوف السجل ده');

    if (method === 'GET' && session.role === 'viewer') logOpen(session, 'open', { wid: worker.id, worker: worker.name, company: worker.companyName });
    if (method === 'GET') return sendJson(res, 200, { worker: session.role === 'viewer' ? workerForViewer(withPrevious(worker)) : workerForManager(worker) });
    if (method === 'DELETE') return fail(res, 405, 'الحذف بيتم من حساب الإدارة (سلة المحذوفات)');
    if (method === 'PUT') {
      if (!isCo) return fail(res, 403, 'التعديل متاح لمسؤول الشركة فقط');
      const body = await readBody(req);
      const data = validateWorker(body, worker);
      if (data.error) return fail(res, 400, data.error, data.field);
      if (db.workers.some((w) => w.id !== worker.id && w.companyId === cid && w.nationalId === data.worker.nationalId)) {
        return fail(res, 409, 'الرقم القومي ده مضاف بالفعل في شركتك', 'nationalId');
      }
      try {
        if (body.idFront) { const f = saveDataUrlImage(body.idFront, 'front'); if (f) worker.idFront = f; }
        if (body.idBack) { const b = saveDataUrlImage(body.idBack, 'back'); if (b) worker.idBack = b; }
      } catch (e) {
        return fail(res, e.status || 400, 'الصورة كبيرة أو غير صالحة', e.field);
      }
      Object.assign(worker, data.worker, { updatedAt: new Date().toISOString() });
      if (isCo) worker.companyName = coUser.companyName || worker.companyName;   // الاسم دايما من الحساب
      saveDbNow();
      return sendJson(res, 200, { worker });
    }
  }

  const termMatch = /^\/api\/workers\/([0-9a-f-]{36})\/terminate$/.exec(pathname);
  if (termMatch && method === 'POST') {
    if (session.role !== 'manager') return fail(res, 403, 'الفصل متاح لمسؤول الشركة فقط');
    const worker = db.workers.find((w) => w.id === termMatch[1]);
    if (!worker) return fail(res, 404, 'العامل غير موجود');
    if (worker.companyId !== session.id) return fail(res, 403, 'مش من حقك تعدل سجل الشركة دي');
    if ((worker.status || 'active') === 'terminated') return fail(res, 409, 'العامل مفصول بالفعل');
    const tb = await readBody(req).catch(() => ({}));
    let tAt = new Date().toISOString();
    if (tb && typeof tb.terminatedAt === 'string' && tb.terminatedAt) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(tb.terminatedAt) || isNaN(new Date(tb.terminatedAt + 'T00:00:00Z'))) return fail(res, 400, 'تاريخ الفصل غير صحيح', 'terminatedAt');
      if (tb.terminatedAt > new Date(Date.now() + 14 * 3600000).toISOString().slice(0, 10)) return fail(res, 400, 'تاريخ الفصل مينفعش يكون في المستقبل', 'terminatedAt');
      tAt = tb.terminatedAt + 'T10:00:00.000Z';
    }
    ensureHistory(worker);
    worker.status = 'terminated';
    worker.terminatedAt = tAt;
    worker.terminatedBy = session.name;
    worker.history.push({ type: 'terminated', at: tAt, by: session.name });
    saveDbNow();
    return sendJson(res, 200, { worker });
  }

  const rehireMatch = /^\/api\/workers\/([0-9a-f-]{36})\/rehire$/.exec(pathname);
  if (rehireMatch && method === 'POST') {
    if (session.role !== 'manager') return fail(res, 403, 'إعادة التعيين متاحة لمسؤول الشركة فقط');
    const worker = db.workers.find((w) => w.id === rehireMatch[1]);
    if (!worker) return fail(res, 404, 'العامل غير موجود');
    if (worker.companyId !== session.id) return fail(res, 403, 'مش من حقك تعدل سجل الشركة دي');
    if ((worker.status || 'active') !== 'terminated') return fail(res, 409, 'العامل على رأس العمل بالفعل');
    const rb = await readBody(req).catch(() => ({}));
    let rAt = new Date().toISOString();
    if (rb && typeof rb.rehiredAt === 'string' && rb.rehiredAt) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(rb.rehiredAt) || isNaN(new Date(rb.rehiredAt + 'T00:00:00Z'))) return fail(res, 400, 'تاريخ إعادة التعيين غير صحيح', 'rehiredAt');
      if (rb.rehiredAt > new Date(Date.now() + 14 * 3600000).toISOString().slice(0, 10)) return fail(res, 400, 'تاريخ إعادة التعيين مينفعش يكون في المستقبل', 'rehiredAt');
      rAt = rb.rehiredAt + 'T10:00:00.000Z';
    }
    ensureHistory(worker);
    const lastT = worker.history.filter((h) => h.type === 'terminated').slice(-1)[0];
    if (lastT && rAt < lastT.at) return fail(res, 400, 'تاريخ إعادة التعيين لازم يكون بعد تاريخ الفصل', 'rehiredAt');
    worker.status = 'active';
    worker.history.push({ type: 'rehired', at: rAt, by: session.name });
    saveDbNow();
    return sendJson(res, 200, { worker });
  }

  const linkMatch = /^\/api\/workers\/([0-9a-f-]{36})\/photo-links$/.exec(pathname);
  if (linkMatch && method === 'GET') {
    const worker = db.workers.find((w) => w.id === linkMatch[1]);
    if (!worker) return fail(res, 404, 'غير موجود');
    const allowed = session.role === 'admin' || session.role === 'viewer' || (isCo && worker.companyId === cid);
    if (!allowed) return fail(res, 403, 'مش من حقك تشوف الصورة دي');
    const sid = cookies(req).sid || '';
    const wantSide = url.searchParams.get('side') || '';
    const mk = (side, file) => (file ? { url: `/api/workers/${worker.id}/photo/${side}?t=${encodeURIComponent(photoLinkToken(session.id, worker.id, side, sid))}`, expiresIn: 30 } : null);
    const out = { expiresIn: 30 };
    if (wantSide !== 'back') out.front = mk('front', worker.idFront);
    if (wantSide !== 'front') out.back = mk('back', worker.idBack);
    // كل عرض لصورة بطاقة بيتسجل: مين، امتى، بطاقة مين
    if (session.role !== 'admin') logOpen(session, 'reveal', { wid: worker.id, worker: worker.name, company: worker.companyName, side: wantSide || 'both', role: session.role });
    return sendJson(res, 200, out);
  }

  const photoMatch = /^\/api\/workers\/([0-9a-f-]{36})\/photo\/(front|back)$/.exec(pathname);
  if (photoMatch && method === 'GET') {
    const worker = db.workers.find((w) => w.id === photoMatch[1]);
    if (!worker) return fail(res, 404, 'غير موجود');
    const allowed = session.role === 'admin' || session.role === 'viewer' || (isCo && worker.companyId === cid);
    if (!allowed) return fail(res, 403, 'مش من حقك تشوف الصورة دي');
    const file = photoMatch[2] === 'front' ? worker.idFront : worker.idBack;
    if (!file) return fail(res, 404, 'الصورة غير موجودة');
    // لازم لينك مؤقت صالح ومربوط بالجلسة دي؛ أي لينك منتهي أو من جلسة تانية بياخد رسالة واضحة
    const tok = readPhotoLinkToken(url.searchParams.get('t'), cookies(req).sid || '');
    if (!tok || tok.w !== worker.id || tok.s !== photoMatch[2] || tok.u !== session.id) return photoLinkExpiredPage(res);
    const abs = path.join(UPLOAD_DIR, path.basename(file));
    let data;
    try { data = await fsp.readFile(abs); } catch { return fail(res, 404, 'الصورة غير موجودة'); }
    // العلامة بتتحرق في النسخة اللي بتتبعت بس؛ الملف الأصلي على السيرفر ما بيتغيرش
    const code = crypto.randomBytes(3).toString('hex').toUpperCase();
    const rnd = (a, b) => a + Math.random() * (b - a);
    let out = data;
    if (session.role !== 'admin') { // الأدمن بيشوف الأصل النضيف
      try {
        out = markPhoto(data, {
          email: session.email || session.name || '', code, at: new Date(),
          // مكان وزاوية العلامة يتغيروا كل مرة الصورة تتفتح
          angle: rnd(-34, -14), offsetX: rnd(-120, 120), offsetY: rnd(-120, 120),
          bandAngle: rnd(-14, -3), bandOffsetY: rnd(0.26, 0.46), bandOffsetX: rnd(-60, 60),
        });
      } catch (e) {
        out = data; // صيغة مش مدعومة: بنسلم الأصل بدل ما الصورة تبوظ
      }
    }
    res.writeHead(200, { 'content-type': 'image/jpeg', 'cache-control': 'no-store, no-cache, must-revalidate', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; sandbox" });
    return res.end(out);
  }

  /* ---------- كارنيه البحث: تعديل للإدارة والحسابات المصرّح لها فقط ---------- */
  const cardMatch = /^\/api\/workers\/([0-9a-f-]{36})\/search-card$/.exec(pathname);
  if (cardMatch && method === 'PUT') {
    if (!(session.role === 'admin' || session.canEditCard === true)) return fail(res, 403, 'مش من صلاحياتك تعدل كارنيه البحث');
    const worker = db.workers.find((w) => w.id === cardMatch[1]);
    if (!worker) return fail(res, 404, 'العامل غير موجود');
    const body = await readBody(req);
    const v = body.searchCardExpiry;
    if (v === null || v === '') worker.searchCardExpiry = null;
    else {
      if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v) || isNaN(new Date(v + 'T00:00:00Z'))) return fail(res, 400, 'التاريخ غير صحيح', 'searchCardExpiry');
      worker.searchCardExpiry = v;
    }
    worker.searchCardUpdatedBy = session.name;
    worker.updatedAt = new Date().toISOString();
    saveDbNow();
    checkCardReminders().catch(() => {});
    return sendJson(res, 200, { worker: session.role === 'admin' ? withPrevious(worker) : workerForViewer(worker) });
  }

  /* ---------- البحث (حسابات البحث فقط) ---------- */
  if (pathname === '/api/search' && method === 'GET') {
    if (!['viewer', 'admin'].includes(session.role)) return fail(res, 403, 'البحث مش متاح للحساب ده');
    const q = clean(url.searchParams.get('q') || '', 60);
    if (q.length < 3) return sendJson(res, 200, { results: [], count: 0, note: 'اكتب 3 حروف على الأقل' });
    const by = url.searchParams.get('by') || 'auto';
    const city = SINAI_CITIES.includes(clean(url.searchParams.get('city') || '', 60)) ? clean(url.searchParams.get('city') || '', 60) : '';
    const rows = searchWorkers(q, by, city).map(withPrevious);
    if (session.role === 'viewer') logSearch(session, city ? q + ' · ' + city : q, by, rows.length);
    const mapped = session.role === 'viewer' ? rows.map(workerForViewer) : rows;
    return sendJson(res, 200, { results: mapped, count: mapped.length, city, companies: companyTotals(q, by, city), scope: session.role === 'viewer' ? 'limited' : 'full' });
  }

  /* ---------- توقيت القاهرة للسيرفر (تحية خدمة العملاء) ---------- */

  /* ---------- بيانات المسؤول عن الشركة (الإدارة + حسابات البحث) ---------- */
  const cm = /^\/api\/companies\/([A-Za-z0-9_-]+)$/.exec(pathname);
  if (cm && method === 'GET') {
    if (!['viewer', 'admin'].includes(session.role)) return fail(res, 403, 'مش من حقك تشوف البيانات دي');
    const u = db.users.find((x) => x.id === cm[1] && x.role === 'manager');
    if (!u) return fail(res, 404, 'الشركة مش موجودة');
    const ws = db.workers.filter((w) => w.companyId === u.id);
    const company = {
      id: u.id, companyName: u.companyName || '', companyAddress: u.companyAddress || '',
      managerName: u.name || '', nationalId: u.nationalId || '', residence: u.residence || '', city: u.city || '', email: u.email || '',
      createdAt: u.createdAt || null, active: u.active !== false,
      workers: ws.length, workersActive: ws.filter((w) => (w.status || 'active') === 'active').length,
      hasMgrPhotos: !!(u.mgrIdFront && u.mgrIdBack)
    };
    if (session.role === 'viewer') logOpen(session, 'company', { company: u.companyName || '' });
    if (session.role === 'admin') company.phone = u.phone || '';   // رقم الهاتف للإدارة فقط
    return sendJson(res, 200, { company });
  }

  /* ---------- بطاقة المسؤول: لينك مؤقت + صورة معلّمة ---------- */
  const cmLinks = /^\/api\/companies\/([A-Za-z0-9_-]+)\/manager-photo-links$/.exec(pathname);
  if (cmLinks && method === 'GET') {
    if (!['viewer', 'admin'].includes(session.role)) return fail(res, 403, 'مش من حقك تشوف الصورة دي');
    const u = db.users.find((x) => x.id === cmLinks[1] && x.role === 'manager');
    if (!u) return fail(res, 404, 'الشركة مش موجودة');
    if (!u.mgrIdFront || !u.mgrIdBack) return fail(res, 404, 'مفيش بطاقة مسجلة للمسؤول');
    const sid = cookies(req).sid || '';
    const wantSide = url.searchParams.get('side') || '';
    const sub = 'M' + u.id;
    const mk = (side, file) => (file ? { url: `/api/companies/${u.id}/manager-photo/${side}?t=${encodeURIComponent(photoLinkToken(session.id, sub, side, sid))}`, expiresIn: 30 } : null);
    const out = { expiresIn: 30 };
    if (wantSide !== 'back') out.front = mk('front', u.mgrIdFront);
    if (wantSide !== 'front') out.back = mk('back', u.mgrIdBack);
    if (session.role !== 'admin') logOpen(session, 'reveal', { wid: 'M' + u.id, worker: (u.name || '') + ' — مسؤول شركة', company: u.companyName || '', side: wantSide || 'both' });
    return sendJson(res, 200, out);
  }
  const cmPhoto = /^\/api\/companies\/([A-Za-z0-9_-]+)\/manager-photo\/(front|back)$/.exec(pathname);
  if (cmPhoto && method === 'GET') {
    if (!['viewer', 'admin'].includes(session.role)) return fail(res, 403, 'مش من حقك تشوف الصورة دي');
    const u = db.users.find((x) => x.id === cmPhoto[1] && x.role === 'manager');
    if (!u) return fail(res, 404, 'الشركة مش موجودة');
    const file = cmPhoto[2] === 'front' ? u.mgrIdFront : u.mgrIdBack;
    if (!file) return fail(res, 404, 'الصورة غير موجودة');
    const tok = readPhotoLinkToken(url.searchParams.get('t'), cookies(req).sid || '');
    if (!tok || tok.w !== 'M' + u.id || tok.s !== cmPhoto[2] || tok.u !== session.id) return photoLinkExpiredPage(res);
    const abs = path.join(UPLOAD_DIR, path.basename(file));
    let data;
    try { data = await fsp.readFile(abs); } catch { return fail(res, 404, 'الصورة غير موجودة'); }
    let out = data;
    if (session.role !== 'admin') {
      const code = crypto.randomBytes(3).toString('hex').toUpperCase();
      const rnd = (a, b) => a + Math.random() * (b - a);
      try {
        out = markPhoto(data, {
          email: session.email || session.name || '', code, at: new Date(),
          angle: rnd(-34, -14), offsetX: rnd(-120, 120), offsetY: rnd(-120, 120),
          bandAngle: rnd(-14, -3), bandOffsetY: rnd(0.26, 0.46), bandOffsetX: rnd(-60, 60),
        });
      } catch (e) { out = data; }
    }
    res.writeHead(200, { 'content-type': 'image/jpeg', 'cache-control': 'no-store, no-cache, must-revalidate', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; sandbox" });
    return res.end(out);
  }

  const cwm = /^\/api\/companies\/([A-Za-z0-9_-]+)\/workers$/.exec(pathname);
  if (cwm && method === 'GET') {
    if (!['viewer', 'admin'].includes(session.role)) return fail(res, 403, 'مش من حقك تشوف البيانات دي');
    const u = db.users.find((x) => x.id === cwm[1] && x.role === 'manager');
    if (!u) return fail(res, 404, 'الشركة مش موجودة');
    const rows = db.workers.filter((w) => w.companyId === u.id)
      .sort((a, b) => (a.status || 'active') === (b.status || 'active') ? String(a.name).localeCompare(String(b.name)) : ((a.status || 'active') === 'active' ? -1 : 1));
    if (session.role === 'viewer') logOpen(session, 'company', { company: u.companyName || '', q: 'قائمة عمال الشركة' });
    return sendJson(res, 200, {
      company: { id: u.id, companyName: u.companyName || '', workers: rows.length, workersActive: rows.filter((w) => (w.status || 'active') === 'active').length },
      workers: rows.map((w) => (session.role === 'viewer' ? workerForViewer(w) : workerForManager(w))),
      count: rows.length
    });
  }

  /* ---------- لوحة التحكم (أنت) ---------- */

  /* ---------- الإشعارات ---------- */
  if (pathname === '/api/push/key' && method === 'GET') return sendJson(res, 200, { key: VAPID.publicKey });
  if (pathname === '/api/push/subscribe' && method === 'POST') {
    const body = await readBody(req);
    const sub = body && body.subscription;
    if (!sub || typeof sub.endpoint !== 'string' || !sub.keys || !sub.keys.p256dh || !sub.keys.auth || sub.endpoint.length > 600) return fail(res, 400, 'اشتراك غير صالح');
    db.push.subs = db.push.subs.filter((x) => x.endpoint !== sub.endpoint);
    db.push.subs.push({ id: uid(), userId: session.id, endpoint: sub.endpoint, keys: { p256dh: String(sub.keys.p256dh), auth: String(sub.keys.auth) }, createdAt: new Date().toISOString() });
    saveDbNow();
    return sendJson(res, 200, { ok: true });
  }
  if (pathname === '/api/push/unsubscribe' && method === 'POST') {
    const body = await readBody(req);
    db.push.subs = db.push.subs.filter((x) => !(x.endpoint === body.endpoint && x.userId === session.id));
    saveDbNow();
    return sendJson(res, 200, { ok: true });
  }
  /* تسجيل جهاز أندرويد عشان توصله إشعارات فورية */
  if (pathname === '/api/push/fcm' && method === 'POST') {
    if (!session) return fail(res, 401, 'لازم تسجل الدخول الأول');
    const body = await readBody(req);
    const token = String((body && body.token) || '').trim();
    if (token.length < 40 || token.length > 4096) return fail(res, 400, 'توكن غير صالح');
    db.fcm.tokens = (db.fcm.tokens || []).filter((x) => x.token !== token);
    db.fcm.tokens.push({ id: uid(), userId: session.id, token, platform: 'android', createdAt: new Date().toISOString() });
    const mine = db.fcm.tokens.filter((x) => x.userId === session.id);
    if (mine.length > 5) { const drop = new Set(mine.slice(0, mine.length - 5).map((x) => x.token)); db.fcm.tokens = db.fcm.tokens.filter((x) => !drop.has(x.token)); }
    saveDbNow();
    return sendJson(res, 200, { ok: true });
  }
  /* حالة الإشعارات الفورية في لوحة الإدارة — من غير ما نرجّع المفتاح نفسه أبدًا */
  if (pathname === '/api/admin/fcm' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    return sendJson(res, 200, {
      configured: !!FCM_KEY,
      projectId: FCM_KEY ? FCM_KEY.projectId : null,
      clientEmail: FCM_KEY ? FCM_KEY.clientEmail : null,
      devices: (db.fcm.tokens || []).length
    });
  }
  if (pathname === '/api/admin/fcm-key' && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    if (hit('fcmkey|' + session.id, 10, 3600 * 1000)) return fail(res, 429, 'محاولات كتير. جرب بعد شوية');
    const body = await readBody(req);
    try { FCM_KEY = fcm.saveKey(DATA_DIR, String((body && body.json) || '')); }
    catch (e) { return fail(res, 400, (e && e.message) || 'الملف مش صالح'); }
    logWrite({ t: new Date().toISOString(), uid: session.id, user: session.name || '', kind: 'device', q: 'ربط إشعارات فايربيز بمشروع ' + FCM_KEY.projectId });
    return sendJson(res, 200, { ok: true, projectId: FCM_KEY.projectId, clientEmail: FCM_KEY.clientEmail });
  }
  if (pathname === '/api/admin/fcm-test' && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    if (!FCM_KEY) return fail(res, 400, 'مفتاح فايربيز مش متسجل');
    const out = await fcmToUsers([session.id], { id: uid(), title: 'إشعار تجريبي', body: 'لو وصلك الإشعار ده يبقى الإشعارات الفورية شغالة ✓', url: '/#/admin' });
    return sendJson(res, 200, out);
  }
  if (pathname === '/api/reminders' && method === 'GET') {
    if (session.role !== 'manager') return sendJson(res, 200, { items: [] });
    const items = db.reminders.filter((r) => {
      if (r.userId !== session.id) return false;
      const w = db.workers.find((x) => x.id === r.workerId);
      return w && w.searchCardExpiry === r.expiry && (w.status || 'active') !== 'terminated';
    }).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)).slice(0, 30)
      .map((r) => ({ id: r.id, workerId: r.workerId, kind: r.kind, expiry: r.expiry, title: r.title, body: r.body, createdAt: r.createdAt }));
    return sendJson(res, 200, { items });
  }
  if (pathname === '/api/announcements' && method === 'GET') {
    return sendJson(res, 200, { items: session.role === 'admin' ? db.announcements.slice(-30).reverse() : announcementsFor(session) });
  }
  const annDel = /^\/api\/admin\/announcements\/([0-9a-f-]{36})$/.exec(pathname);
  if (annDel && method === 'DELETE') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const a = db.announcements.find((x) => x.id === annDel[1]);
    if (!a) return fail(res, 404, 'الإشعار غير موجود');
    db.announcements = db.announcements.filter((x) => x.id !== a.id);
    logWrite({ t: new Date().toISOString(), uid: session.id, user: session.name || '', kind: 'deleted', q: 'حذف إشعار: ' + String(a.title || '').slice(0, 60) });
    saveDbNow();
    return sendJson(res, 200, { ok: true });
  }
  if (pathname === '/api/admin/announcements' && method === 'DELETE') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const n = db.announcements.length;
    db.announcements = [];
    logWrite({ t: new Date().toISOString(), uid: session.id, user: session.name || '', kind: 'deleted', q: 'حذف كل الإشعارات اليدوية (' + n + ')' });
    saveDbNow();
    return sendJson(res, 200, { ok: true, deleted: n });
  }
  if (pathname === '/api/admin/announce' && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const body = await readBody(req);
    const title = clean(body.title, 60);
    const text = clean(body.body, 300);
    let audience = AUDIENCES[body.audience] ? body.audience : null;
    let target = null;
    if (body.audience === 'company') {
      target = db.users.find((u) => u.id === String(body.companyId || '') && u.role === 'manager' && u.active !== false);
      if (!target) return fail(res, 400, 'اختار الشركة', 'companyId');
      audience = 'company';
    }
    if (title.length < 2) return fail(res, 400, 'اكتب عنوان الإشعار', 'title');
    if (text.length < 2) return fail(res, 400, 'اكتب نص الإشعار', 'body');
    if (!audience) return fail(res, 400, 'اختار مين يوصله الإشعار', 'audience');
    const users = target ? [target] : db.users.filter((u) => AUDIENCES[audience].includes(u.role) && u.active !== false);
    const a = { id: uid(), title, body: text, audience, createdAt: new Date().toISOString(), by: session.id, users: users.length, devices: 0, sent: 0, failed: 0 };
    if (target) { a.companyId = target.id; a.companyName = target.companyName || target.name; }
    db.announcements.push(a);
    // نفس المسار المشترك: إشعارات المتصفح + إشعارات الموبايل الفورية
    const out = await pushToUsers(users.map((u) => u.id), { id: a.id, title, body: text, url: '/' }).catch(() => ({ devices: 0, sent: 0, failed: 0 }));
    a.devices = out.devices; a.sent = out.sent; a.failed = out.failed;
    if (out.android) { a.androidDevices = out.android.devices; a.androidSent = out.android.sent; }
    saveDbNow();
    return sendJson(res, 201, { announcement: a });
  }

  if (pathname === '/api/admin/resets' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    const items = db.resets.filter((r) => r.status === 'open').sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)).map((r) => {
      const u = r.userId ? db.users.find((x) => x.id === r.userId) : null;
      return { id: r.id, createdAt: r.createdAt, phone: r.phone, nationalId: r.nationalId, note: r.note || '', matched: !!u, user: u ? { id: u.id, name: u.name, companyName: u.companyName, email: u.email, phone: u.phone } : null };
    });
    return sendJson(res, 200, { items });
  }
  const dismissM = /^\/api\/admin\/resets\/([0-9a-f-]{36})\/dismiss$/.exec(pathname);
  if (dismissM && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    const r = db.resets.find((x) => x.id === dismissM[1]);
    if (r) { r.status = 'dismissed'; saveDbNow(); }
    return sendJson(res, 200, { ok: true });
  }
  const resetM = /^\/api\/admin\/users\/([0-9a-f-]{36})\/reset-password$/.exec(pathname);
  if (resetM && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    const u = db.users.find((x) => x.id === resetM[1] && x.role !== 'admin');
    if (!u) return fail(res, 404, 'الحساب غير موجود');
    const temp = makeTemp();
    const { salt, hash } = hashPassword(temp);
    u.salt = salt; u.passwordHash = hash; u.mustChange = true; u.sessionsValidFrom = Date.now(); u.passwordResetAt = new Date().toISOString();
    db.resets.forEach((r) => { if (r.status === 'open' && r.userId === u.id) { r.status = 'done'; r.doneAt = u.passwordResetAt; } });
    saveDbNow();
    return sendJson(res, 200, { tempPassword: temp, name: u.name, companyName: u.companyName || '', email: u.email, phone: u.phone || '' });
  }

  if (pathname === '/api/admin/searchlog' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    for (const k of [...pendingSearch.keys()]) logFlush(k);
    const sp = url.searchParams;
    const uidF = sp.get('user') || '';
    const qF = norm(clean(sp.get('q') || '', 60));
    const from = sp.get('from') ? Date.parse(sp.get('from')) : 0;
    const to = sp.get('to') ? Date.parse(sp.get('to')) : Infinity;
    const all = readSearchLog();
    const items = all.filter((e) => {
      const t = Date.parse(e.t);
      if (uidF && e.uid !== uidF) return false;
      if (t < from || t > to) return false;
      if (qF && !norm([e.worker, e.company, e.q].filter(Boolean).join(' ')).includes(qF)) return false;
      return true;
    }).reverse();
    const users = db.users.filter((u) => u.role === 'viewer').map((u) => ({ id: u.id, name: u.name }));
    return sendJson(res, 200, { items: items.slice(0, 300), total: items.length, all: all.length, users });
  }

  if (pathname === '/api/admin/reveals' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    for (const k of [...pendingSearch.keys()]) logFlush(k);
    const sp = url.searchParams;
    const qF = norm(clean(sp.get('q') || '', 60));
    const from = sp.get('from') ? Date.parse(sp.get('from')) : 0;
    const to = sp.get('to') ? Date.parse(sp.get('to')) : Infinity;
    const all = readSearchLog().filter((e) => e.kind === 'reveal');
    const items = all.filter((e) => {
      const t = Date.parse(e.t);
      if (t < from || t > to) return false;
      if (qF && !norm([e.worker, e.company, e.user].filter(Boolean).join(' ')).includes(qF)) return false;
      return true;
    }).reverse();
    return sendJson(res, 200, { items: items.slice(0, 300), total: items.length, all: all.length });
  }

  const cairo = (iso) => { try { return new Date(iso).toLocaleString('en-GB', { timeZone: 'Africa/Cairo', hour12: false }); } catch { return iso; } };
  const csvCell = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
  const csvSend = (name, head, rows) => {
    res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="${name}-${new Date().toISOString().slice(0, 10)}.csv"`, 'cache-control': 'no-store' });
    return res.end('\uFEFF' + [head.map(csvCell).join(',')].concat(rows.map((r) => r.map(csvCell).join(','))).join('\r\n'));
  };
  const termsRows = () => db.users.filter((u) => u.role === 'manager').map((u) => ({
    id: u.id, companyName: u.companyName || '', manager: u.name || '', nationalId: u.nationalId || '', email: u.email || '',
    acceptedAt: u.termsAcceptedAt || null, version: u.termsVersion || null, hash: u.termsHash || '', registeredAt: u.createdAt || null
  })).sort((a, b) => String(b.acceptedAt || '').localeCompare(String(a.acceptedAt || '')));
  if (pathname === '/api/admin/terms' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    return sendJson(res, 200, { items: termsRows(), currentVersion: TERMS_VERSION });
  }
  if (pathname === '/api/admin/terms/text' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    const u = db.users.find((x) => x.id === (url.searchParams.get('id') || '') && x.role === 'manager');
    if (!u || !u.termsText) return fail(res, 404, 'مفيش نص محفوظ');
    return sendJson(res, 200, { company: u.companyName, version: u.termsVersion, hash: u.termsHash, acceptedAt: u.termsAcceptedAt, text: u.termsText });
  }
  if (pathname === '/api/admin/terms.csv' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    return csvSend('terms-acceptance', ['الشركة', 'المسؤول', 'الرقم القومي', 'الإيميل', 'تاريخ ووقت الموافقة (توقيت القاهرة)', 'وقت الموافقة (UTC)', 'رقم نسخة الشروط', 'تاريخ التسجيل', 'بصمة النص (SHA-256)', 'نص الشروط الموافق عليها'],
      termsRows().map((t) => [t.companyName, t.manager, t.nationalId, t.email, t.acceptedAt ? cairo(t.acceptedAt) : 'لم يوافق بعد', t.acceptedAt || '', t.version || '', t.registeredAt ? cairo(t.registeredAt) : '', t.hash, (db.users.find((x) => x.id === t.id) || {}).termsText || '']));
  }
  if (pathname === '/api/admin/searchlog.csv' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    for (const k of [...pendingSearch.keys()]) logFlush(k);
    const KIND = { search: 'بحث', open: 'فتح بيانات عامل', photo: 'فتح صورة بطاقة', company: 'فتح بيانات شركة', deleted: 'حذف حساب' };
    return csvSend('search-log', ['الوقت (توقيت القاهرة)', 'حساب البحث', 'العملية', 'كلمة البحث', 'عدد النتائج', 'العامل', 'الشركة'],
      readSearchLog().reverse().map((e) => [cairo(e.t), e.user, KIND[e.kind] || e.kind, e.q || '', e.n == null ? '' : e.n, e.worker || '', e.company || '']));
  }

  if (pathname === '/api/admin/overview' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الصفحة دي للإدارة فقط');
    const companies = db.users.filter((u) => u.role === 'manager');
    return sendJson(res, 200, {
      stats: {
        companies: companies.length,
        workers: db.workers.length,
        viewers: db.users.filter((u) => u.role === 'viewer').length,
        resets: db.resets.filter((r) => r.status === 'open').length,
        devices: (db.devices || []).filter((d) => d.status === 'pending').length,
        pending: companies.filter((c) => (c.approval || 'approved') === 'pending').length,
        trash: db.trash.length
      },
      companies: companies.map((c) => ({
        ...publicUser(c),
        workerCount: db.workers.filter((w) => w.companyId === c.id).length
      })),
      viewers: db.users.filter((u) => u.role === 'viewer').map(publicUser)
    });
  }

  if (pathname === '/api/admin/users' && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const body = await readBody(req);
    const name = clean(body.name, 80);
    const email = clean(body.email, 120).toLowerCase();
    const password = body.password;
    if (name.length < 3) return fail(res, 400, 'اكتب الاسم', 'name');
    if (emailProblem(email)) return fail(res, 400, emailProblem(email), 'email');
    if (!validPassword(password)) return fail(res, 400, 'كلمة السر لازم 8 حروف على الأقل', 'password');
    if (db.users.some((u) => u.email === email)) return fail(res, 409, 'الإيميل مسجل بالفعل', 'email');
    const { salt, hash } = hashPassword(password);
    const user = {
      id: uid(), role: 'viewer', name, email, salt, passwordHash: hash,
      active: true, createdAt: new Date().toISOString(), createdBy: session.id
    };
    db.users.push(user);
    saveDbNow();
    return sendJson(res, 201, { user: publicUser(user) });
  }

  const userMatch = /^\/api\/admin\/users\/([0-9a-f-]{36})$/.exec(pathname);
  if (userMatch && method === 'PATCH') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const user = db.users.find((u) => u.id === userMatch[1]);
    if (!user) return fail(res, 404, 'الحساب غير موجود');
    const body = await readBody(req);
    if (user.role === 'admin' && body.active === false) return fail(res, 400, 'مينفعش توقف حساب الإدارة');
    if (typeof body.active === 'boolean') user.active = body.active;
    if (typeof body.canEditCard === 'boolean' && user.role !== 'admin') user.canEditCard = body.canEditCard;
    if (body.password) {
      if (!validPassword(body.password)) return fail(res, 400, 'كلمة السر قصيرة', 'password');
      const { salt, hash } = hashPassword(body.password);
      user.salt = salt; user.passwordHash = hash; user.sessionsValidFrom = Date.now();
    }
    if (body.active === false) user.sessionsValidFrom = Date.now();
    saveDbNow();
    return sendJson(res, 200, { user: publicUser(user) });
  }

  if (userMatch && method === 'DELETE') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const user = db.users.find((u) => u.id === userMatch[1]);
    if (!user) return fail(res, 404, 'الحساب غير موجود');
    if (user.role !== 'viewer') return fail(res, 400, 'الحذف متاح لحسابات البحث فقط');
    logFlush(user.id);
    db.users = db.users.filter((u) => u.id !== user.id);
    db.devices = (db.devices || []).filter((d) => d.userId !== user.id);
    logWrite({ t: new Date().toISOString(), uid: user.id, user: user.name || '', kind: 'deleted', q: 'اتحذف الحساب بواسطة الإدارة' });
    saveDbNow();
    return sendJson(res, 200, { ok: true });
  }

  /* ---------- اعتماد الشركات الجديدة (موافقة/رفض الإدارة) ---------- */
  const approvalM = /^\/api\/admin\/users\/([0-9a-f-]{36})\/approval$/.exec(pathname);
  if (approvalM && method === 'POST') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const u = db.users.find((x) => x.id === approvalM[1] && x.role === 'manager');
    if (!u) return fail(res, 404, 'الشركة غير موجودة');
    const body = await readBody(req);
    const act = body.action;
    if (act !== 'approve' && act !== 'reject') return fail(res, 400, 'طلب غير صحيح');
    u.approval = act === 'approve' ? 'approved' : 'rejected';
    u.approvalAt = new Date().toISOString();
    u.approvalBy = session.name || '';
    if (act === 'reject') u.sessionsValidFrom = Date.now();
    saveDbNow();
    logWrite({ t: new Date().toISOString(), uid: session.id, user: session.name || '', kind: 'company', q: (act === 'approve' ? 'اعتماد شركة: ' : 'رفض شركة: ') + (u.companyName || u.name), company: u.companyName || '' });
    pushToUsers([u.id], {
      id: 'approval-' + u.id,
      title: act === 'approve' ? 'تم اعتماد حساب شركتك' : 'حساب شركتك لم يُعتمد',
      body: act === 'approve' ? 'حساب «' + (u.companyName || u.name) + '» اتفعّل، وتقدر تضيف عمالك دلوقتي.' : 'حساب «' + (u.companyName || u.name) + '» ما اتوافقش عليه. كلم إدارة السجل لو محتاج توضيح.',
      url: '/'
    }).catch(() => {});
    return sendJson(res, 200, { ok: true, approval: u.approval });
  }

  if (pathname === '/api/admin/export.csv' && method === 'GET') {
    if (session.role !== 'admin') return fail(res, 403, 'الإدارة فقط');
    const q = clean(url.searchParams.get('q') || '', 60);
    const exCity = SINAI_CITIES.includes(clean(url.searchParams.get('city') || '', 60)) ? clean(url.searchParams.get('city') || '', 60) : '';
    const rows = q ? searchWorkers(q, url.searchParams.get('by') || 'auto', exCity) : (exCity ? db.workers.filter((w) => w.city === exCity) : db.workers);
    const head = ['الاسم', 'الوظيفة', 'الرقم القومي', 'الإقامة', 'المدينة بجنوب سيناء', 'السكن', 'الحالة الاجتماعية', 'الهاتف', 'الشركة', 'تاريخ الإضافة', 'كارنيه البحث (تاريخ الانتهاء)', 'حالة كارنيه البحث', 'الحالة الوظيفية', 'تاريخ الفصل'];
    const cardLabel = (w) => { if (!w.searchCardExpiry) return 'غير مسجل'; const d = Math.round((new Date(w.searchCardExpiry + 'T00:00:00Z') - Date.now()) / 86400000); return d < 0 ? 'منتهي' : d <= 60 ? 'ينتهي قريبا' : 'ساري'; };
    const cell = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const csv = '\uFEFF' + [head.map(cell).join(',')].concat(rows.map((w) => [
      w.name, w.job, w.nationalId, w.residence, w.city || '', w.address, w.maritalStatus, w.phone, w.companyName,
      new Date(w.createdAt).toLocaleDateString('ar-EG'), w.searchCardExpiry || '', cardLabel(w),
      (w.status || 'active') === 'terminated' ? 'مفصول' : 'على رأس العمل', w.terminatedAt ? String(w.terminatedAt).slice(0, 10) : ''
    ].map(cell).join(','))).join('\r\n');
    res.writeHead(200, {
      'content-type': 'text/csv; charset=utf-8',
      'content-disposition': `attachment; filename="workers-${new Date().toISOString().slice(0, 10)}.csv"`,
      'cache-control': 'no-store'
    });
    return res.end(csv);
  }

  return fail(res, 404, 'المسار غير موجود');
}

function validateWorker(body, existing) {
  const name = clean(body.name, 80);
  const job = clean(body.job, 80);
  const residence = clean(body.residence, 120);
  // المدينة مطلوبة للعامل الجديد فقط؛ العامل القديم من غير مدينة يفضل زي ما هو لحد ما يتعدل
  const city = clean(body.city, 60) || (existing && existing.city) || '';
  const nationalId = clean(body.nationalId, 20);
  const address = clean(body.address, 200);
  const maritalStatus = clean(body.maritalStatus, 30);
  const phone = clean(body.phone, 20);

  if (name.length < 3) return { error: 'اكتب اسم العامل', field: 'name' };
  if (job.length < 2) return { error: 'اكتب الوظيفة', field: 'job' };
  if (residence.length < 3) return { error: 'اكتب محل الإقامة', field: 'residence' };
  if (!existing && !SINAI_CITIES.includes(city)) return { error: 'اختر المدينة بجنوب سيناء', field: 'city' };
  if (city && !SINAI_CITIES.includes(city)) return { error: 'اختر المدينة بجنوب سيناء من القائمة', field: 'city' };
  // العامل الموجود لو رقمه القديم متغيرش من الفورم، منعيدش فحصه بقواعد جديدة
  if (!(existing && existing.nationalId === nationalId)) {
    const nidMsg = nidProblem(nationalId);
    if (nidMsg) return { error: nidMsg, field: 'nationalId' };
  }
  if (address.length < 3) return { error: 'اكتب عنوان السكن بالتفصيل', field: 'address' };
  if (!maritalStatus) return { error: 'اختر الحالة الاجتماعية', field: 'maritalStatus' };
  if (!validPhone(phone)) return { error: MSG_PHONE, field: 'phone' };
  // اسم الشركة مبقاش بياخده من الفورم: بيتحدد من حساب المسؤول نفسه (أو بيفضل زي ما هو عند التعديل)

  return {
    worker: { name, job, residence, city, nationalId, address, maritalStatus, phone }
  };
}

// توحيد الحروف العربية المتشابهة (أ إ آ ← ا، ى ← ي، ة ← ه) وشيل التشكيل عشان البحث ما يفرقش
function norm(t) {
  return String(t || '').toLowerCase().replace(/[\u064B-\u0652\u0640]/g, '').replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه').replace(/\s+/g, ' ').trim()
    // الأسماء المركبة: "عبد العزيز" = "عبدالعزيز"، "ابو بكر" = "ابوبكر"، "حسام الدين" = "حساماليدين"
    .replace(/(^| )(عبد|ابو|ابي|ام|ابن|بن|بنت) /g, '$1$2').replace(/(^| )(عبد|ابو|ابي|ام|ابن|بن|بنت) /g, '$1$2')
    .replace(/ (الدين)(?= |$)/g, '$1');
}
// لما الكلمة تطابق اسم شركة: إجمالي عمال كل شركة مطابقة (كل العمال في السجل، مش بس اللي ظهروا في النتيجة)
function companyTotals(q, by, city) {
  if (by === 'name' || by === 'nid') return [];
  const term = norm(q); if (!term) return [];
  const wantCity = SINAI_CITIES.includes(city) ? city : '';
  const m = new Map();
  for (const w of db.workers) {
    if (wantCity && w.city !== wantCity) continue;
    const k = norm(w.companyName); if (!k || !k.includes(term)) continue;
    const e = m.get(k) || { name: w.companyName, total: 0, active: 0, terminated: 0, ids: {} };
    e.ids[w.companyId] = (e.ids[w.companyId] || 0) + 1; e.total++; if ((w.status || 'active') === 'active') e.active++; else e.terminated++;
    m.set(k, e);
  }
  return [...m.values()].map((e) => { const ids = Object.keys(e.ids).sort((a, b) => e.ids[b] - e.ids[a]); delete e.ids; e.companyId = ids[0] || null; return e; }).sort((a, b) => b.total - a.total).slice(0, 10);
}
function searchWorkers(q, by, city) {
  const term = norm(q);
  const digits = q.replace(/\D/g, '');
  const wantCity = SINAI_CITIES.includes(city) ? city : '';
  return db.workers.filter((w) => {
    if (wantCity && w.city !== wantCity) return false;
    const nameHit = norm(w.name).includes(term);
    const nidHit = digits.length >= 3 && w.nationalId.includes(digits);
    const companyHit = norm(w.companyName).includes(term);
    const cityHit = norm(w.city).includes(term) && term.length >= 3;
    if (by === 'name') return nameHit;
    if (by === 'nid') return nidHit;
    if (by === 'company') return companyHit;
    return nameHit || nidHit || companyHit || cityHit;
  }).sort((a, b) => a.name.localeCompare(b.name, 'ar'));
}

/* ------------------------------ الإقلاع ------------------------------ */

secure.init();
if (!secure.enabled()) console.warn('[secure] WSS_DATA_KEY مش متظبط: البيانات بتتخزن من غير تشفير');
loadDb();
// تثبيت نص الشروط مع كل موافقة سابقة (النسخة 1 هي النص الوحيد اللي اتعرض)
(function backfillTerms() {
  let n = 0;
  for (const u of db.users) {
    if (u.role === 'manager' && u.termsAcceptedAt && !u.termsText && TERMS_TEXTS[u.termsVersion]) {
      u.termsText = TERMS_TEXTS[u.termsVersion]; u.termsHash = termsHash(u.termsText); u.termsBackfilled = true; n++;
    }
  }
  if (n) { try { saveDbNow(); } catch (e) {} console.log('terms text backfilled:', n); }
})();

// إنشاء حساب الإدارة أول مرة (إيميل وكلمة سر من متغيرات البيئة أو الافتراضي)
function ensureAdmin() {
  const email = (process.env.ADMIN_EMAIL || 'admin@registry.local').toLowerCase();
  if (db.users.some((u) => u.email === email)) return;
  // مفيش كلمة سر افتراضية معروفة: لو ADMIN_PASSWORD مش متحددة، بنعمل كلمة سر عشوائية طويلة (الحساب بيتقفل عملياً لحد ما تتحدد)
  const password = process.env.ADMIN_PASSWORD || crypto.randomBytes(24).toString('base64url');
  if (!process.env.ADMIN_PASSWORD) console.log('[setup] ADMIN_PASSWORD غير محدد: اتعملت كلمة سر عشوائية');
  const { salt, hash } = hashPassword(password);
  db.users.push({
    id: uid(), role: 'admin', name: 'إدارة السجل', email,
    salt, passwordHash: hash, active: true, createdAt: new Date().toISOString()
  });
  saveDbNow();
  console.log(`[setup] admin account created: ${email}`);
}
ensureAdmin();

/* --------------------- وضع الديمو (بيانات وهمية على استضافة بلا قرص ثابت) --------------------- */

function seedDemo() {
  if (process.env.DEMO_SEED !== '1') return;
  if (db.workers.length || db.users.some((u) => u.role === 'manager')) {
    console.log('[demo] البيانات موجودة بالفعل — مش هيتعمل seed تاني');
    return;
  }
  const imgs = require('./demo-images');
  const mk = (email, password) => {
    const { salt, hash } = hashPassword(password);
    return { salt, passwordHash: hash, active: true, createdAt: new Date().toISOString(), email };
  };
  const nour = Object.assign({
    id: uid(), role: 'manager', name: 'محمد أحمد علي', companyName: 'شركة النور للمقاولات',
    companyAddress: 'الزقازيق - شارع الجيش - برج النور', nationalId: '28801011234560',
    residence: 'الزقازيق - الشرقية', city: 'أول شرم', phone: '01012345678'
  }, mk('manager@nour.com', 'Manager@12345'));
  const delta = Object.assign({
    id: uid(), role: 'manager', name: 'سامي حسن عبد الحميد', companyName: 'شركة الدلتا للإنشاءات',
    companyAddress: 'بلبيس - طريق الإسماعيلية - عمارة 7', nationalId: '28806151234511',
    residence: 'الزقازيق - الشرقية', city: 'دهب', phone: '01066554433'
  }, mk('manager@delta.com', 'Delta@12345'));
  const viewer = Object.assign({ id: uid(), role: 'viewer', name: 'إدارة البحث' }, mk('search@registry.local', 'Search@12345'));
  db.users.push(nour, delta, viewer);

  const add = (company, w) => {
    const front = saveDataUrlImage(imgs.front, 'front');
    const back = saveDataUrlImage(imgs.back, 'back');
    const worker = Object.assign({
      id: uid(), companyId: company.id, companyName: company.companyName,
      companyAddress: company.companyAddress, city: company.city || '', idFront: front, idBack: back,
      createdBy: company.name, status: 'active', terminatedAt: null,
      createdAt: new Date().toISOString(), updatedAt: new Date().toISOString()
    }, w);
    db.workers.push(worker);
    return worker;
  };

  const dayISO = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
  const mkMgr = (name, company, addr, nid, res, phone, email, pw) => {
    const m = Object.assign({ id: uid(), role: 'manager', name, companyName: company, companyAddress: addr, nationalId: nid, residence: res, phone }, mk(email, pw));
    db.users.push(m);
    return m;
  };
  const amal = mkMgr('هاني فوزي منصور', 'شركة الأمل للتشييد', 'العاشر من رمضان - المنطقة الصناعية - قطعة 21', '28702021234588', 'العاشر من رمضان', '01022334455', 'manager@amal.com', 'Amal@12345');
  amal.city = 'طور سيناء';
  const safwa = mkMgr('وائل جمال الدين', 'مؤسسة الصفوة للمقاولات', 'بلبيس - شارع القاهرة - عمارة 15', '28509091234599', 'بلبيس - الشرقية', '01155667788', 'manager@safwa.com', 'Safwa@12345');
  safwa.city = 'نويبع';
  const nile = mkMgr('طارق نبيل عثمان', 'شركة النيل للتوريدات والمقاولات', 'الزقازيق - شارع الغشام - برج النيل', '28004041234500', 'الزقازيق - الشرقية', '01233445566', 'manager@nile.com', 'Nile@12345');
  nile.city = 'رأس سدر';
  const sharqia = mkMgr('أسامة رضا الشناوي', 'الشرقية للإنشاءات والصيانة', 'فاقوس - طريق القصاصين - بجوار الحماية المدنية', '28206061234511', 'فاقوس - الشرقية', '01544556677', 'manager@sharqia.com', 'Sharqia@12345');
  sharqia.city = 'طابا';
  const editor = Object.assign({ id: uid(), role: 'viewer', name: 'مسؤول كارنيه البحث', canEditCard: true }, mk('cards@registry.local', 'Cards@12345'));
  db.users.push(editor);

  // كارنيه البحث: عدد الأيام من النهارده (سالب = منتهي)
  const nourWorkers = [
    { name: 'أحمد محمد السيد', job: 'فني كهرباء', residence: 'الزقازيق - الشرقية', city: '', nationalId: '29001011234567', address: 'شارع الجيش - عمارة 12 - الدور 3', maritalStatus: 'متزوج', phone: '01012345678', card: 210 },
    { name: 'محمود عبد الرحمن فتحي', job: 'مشرف مواقع', residence: 'بلبيس - الشرقية', nationalId: '29505152345678', address: 'شارع المحطة - بجوار مسجد النور', maritalStatus: 'متزوج', phone: '01123456789', card: 12 },
    { name: 'مصطفى إبراهيم حسن', job: 'عامل بناء', residence: 'منيا القمح - الشرقية', nationalId: '29803153456789', address: 'كفر الشيخ - منيا القمح', maritalStatus: 'أعزب', phone: '01234567890', card: -40 },
    { name: 'كريم سامي عبد الله', job: 'سائق', residence: 'الزقازيق - الشرقية', nationalId: '29208254567890', address: 'حي الزهور - بلوك 7', maritalStatus: 'متزوج', phone: '01555667788', card: -95 },
    { name: 'عمرو ياسر عبد العاطي', job: 'فني سباكة', residence: 'أبو حماد - الشرقية', nationalId: '29412125678901', address: 'شارع بورسعيد - أبو حماد', maritalStatus: 'أعزب', phone: '01099887766', card: 45 },
    { name: 'حسام الدين رمضان', job: 'لحام', residence: 'الزقازيق - الشرقية', nationalId: '29107071234501', address: 'شارع سعد زغلول - عمارة 8', maritalStatus: 'متزوج', phone: '01011223344', card: 400 },
    { name: 'ياسر عادل مبروك', job: 'نجار', residence: 'ههيا - الشرقية', nationalId: '29606161234502', address: 'شارع المدرسة - ههيا', maritalStatus: 'أعزب', phone: '01122110099', card: -7 }
  ];
  const deltaWorkers = [
    { name: 'سامي حسن عبد الحميد', job: 'مهندس تنفيذ', residence: 'الزقازيق - الشرقية', nationalId: '28806151234511', address: 'شارع المديرية - عمارة 4', maritalStatus: 'متزوج', phone: '01066554433', card: 300 },
    { name: 'إبراهيم فتحي السيد', job: 'نجار مسلح', residence: 'ههيا - الشرقية', nationalId: '29311222333444', address: 'شارع الجمهورية - عمارة 9', maritalStatus: 'أعزب', phone: '01177665544', card: 20 },
    { name: 'أحمد محمد السيد', job: 'فني كهرباء', residence: 'الزقازيق - الشرقية', nationalId: '29001011234567', address: 'شارع الجيش - عمارة 12', maritalStatus: 'متزوج', phone: '01012345678', card: -120 },
    { name: 'جمال عبد الناصر علي', job: 'حداد', residence: 'القرين - الشرقية', nationalId: '29009091234503', address: 'شارع النيل - القرين', maritalStatus: 'متزوج', phone: '01044332211', card: 75 }
  ];
  const amalWorkers = [
    { name: 'رضا السيد عطية', job: 'فني تكييف', residence: 'العاشر من رمضان', nationalId: '29203031234504', address: 'الحي الثالث - عمارة 31', maritalStatus: 'متزوج', phone: '01088990011', card: 150 },
    { name: 'إسلام خالد منصور', job: 'عامل تشطيبات', residence: 'العاشر من رمضان', nationalId: '29904041234505', address: 'الحي السابع - عمارة 6', maritalStatus: 'أعزب', phone: '01188990022', card: -15 },
    { name: 'ماجد صبحي عوض', job: 'مشرف سلامة', residence: 'بلبيس - الشرقية', nationalId: '29408081234506', address: 'شارع الشهداء - بلبيس', maritalStatus: 'متزوج', phone: '01288990033', card: 29 },
    { name: 'هشام عبد العزيز', job: 'فني كهرباء', residence: 'العاشر من رمضان', nationalId: '29512121234507', address: 'الحي الخامس - عمارة 2', maritalStatus: 'متزوج', phone: '01588990044', card: -200 },
    { name: 'عصام فتحي الغريب', job: 'سائق لودر', residence: 'أبو كبير - الشرقية', nationalId: '29112111234508', address: 'شارع الترعة - أبو كبير', maritalStatus: 'متزوج', phone: '01011990055', card: 365 }
  ];
  const safwaWorkers = [
    { name: 'محمد علاء الدين', job: 'عامل دهانات', residence: 'بلبيس - الشرقية', nationalId: '29707071234509', address: 'شارع الجلاء - بلبيس', maritalStatus: 'أعزب', phone: '01022113344', card: 58 },
    { name: 'أيمن سعيد الجمال', job: 'نقاش', residence: 'بلبيس - الشرقية', nationalId: '29301011234510', address: 'حي الشرق - بلبيس', maritalStatus: 'متزوج', phone: '01122113355', card: -60 },
    { name: 'بلال أحمد الصاوي', job: 'عامل نظافة مواقع', residence: 'منشاة أبو عمر', nationalId: '29805051234512', address: 'شارع الوحدة - منشاة أبو عمر', maritalStatus: 'أعزب', phone: '01222113366', card: 180 },
    { name: 'سعد زغلول مصطفى', job: 'مساح', residence: 'الزقازيق - الشرقية', nationalId: '29210101234513', address: 'شارع القومية - عمارة 22', maritalStatus: 'متزوج', phone: '01522113377', card: 8 }
  ];
  const nileWorkers = [
    { name: 'عبد الرحمن نصار', job: 'أمين مخزن', residence: 'الزقازيق - الشرقية', nationalId: '29403031234514', address: 'شارع فاروق - عمارة 3', maritalStatus: 'متزوج', phone: '01033445566', card: 500 },
    { name: 'شريف وليد قطب', job: 'سائق نقل', residence: 'ههيا - الشرقية', nationalId: '29606061234515', address: 'مدخل ههيا - بجوار المحطة', maritalStatus: 'أعزب', phone: '01133445577', card: -30 },
    { name: 'إيهاب محسن رشاد', job: 'فني ميكانيكا', residence: 'الزقازيق - الشرقية', nationalId: '29002021234516', address: 'حي الإسماعيلية - عمارة 14', maritalStatus: 'متزوج', phone: '01233445588', card: 33 },
    { name: 'نادر فرج عبد الباقي', job: 'عامل مخزن', residence: 'القنايات - الشرقية', nationalId: '29807071234517', address: 'شارع المركز - القنايات', maritalStatus: 'أعزب', phone: '01533445599', card: 120 },
    { name: 'ثروت حمدي موسى', job: 'مشرف نقل', residence: 'الزقازيق - الشرقية', nationalId: '28912121234518', address: 'شارع المحافظة - عمارة 1', maritalStatus: 'متزوج', phone: '01044556600', card: -250 }
  ];
  const sharqiaWorkers = [
    { name: 'وليد شحاتة بدوي', job: 'فني مكافحة حريق', residence: 'فاقوس - الشرقية', nationalId: '29304041234519', address: 'شارع الجيش - فاقوس', maritalStatus: 'متزوج', phone: '01055667711', card: 90 },
    { name: 'تامر أنور الحداد', job: 'عامل صيانة', residence: 'فاقوس - الشرقية', nationalId: '29709091234520', address: 'شارع المستشفى - فاقوس', maritalStatus: 'أعزب', phone: '01155667722', card: -5 },
    { name: 'صلاح الدين يوسف', job: 'فني كهرباء', residence: 'الحسينية - الشرقية', nationalId: '29111111234521', address: 'شارع البحر - الحسينية', maritalStatus: 'متزوج', phone: '01255667733', card: 21 },
    { name: 'فادي رمزي عياد', job: 'مساعد فني', residence: 'فاقوس - الشرقية', nationalId: '29908081234522', address: 'شارع السلام - فاقوس', maritalStatus: 'أعزب', phone: '01555667744', card: 270 }
  ];
  const addAll = (company, list) => list.map((w) => {
    const { card, ...rest } = w;
    const wk = add(company, rest);
    if (card != null) wk.searchCardExpiry = dayISO(card);
    return wk;
  });
  const created = addAll(nour, nourWorkers);
  const terminated = created.find((w) => w.name.includes('مصطفى'));
  if (terminated) {
    terminated.status = 'terminated';
    terminated.terminatedAt = new Date().toISOString();
    terminated.terminatedBy = nour.name;
  }
  addAll(delta, deltaWorkers);
  addAll(amal, amalWorkers);
  addAll(safwa, safwaWorkers);
  addAll(nile, nileWorkers);
  addAll(sharqia, sharqiaWorkers);

  saveDbNow();
  console.log(`[demo] seeded: ${db.users.filter((u) => u.role === 'manager').length} شركة، ${db.workers.length} عامل، ${db.users.filter((u) => u.role === 'viewer').length} حساب بحث`);
}

seedDemo();
db.push = db.push || { subs: [] };
db.fcm = db.fcm || { tokens: [] };
db.announcements = db.announcements || [];
db.reminders = db.reminders || [];
db.trash = db.trash || [];
db.resets = db.resets || [];
const VAPID = push.loadVapid(DATA_DIR);
let FCM_KEY = fcm.loadKey(DATA_DIR);

const AUDIENCES = { all: ['manager', 'viewer'], managers: ['manager'], viewers: ['viewer'] };
function announcementsFor(user) {
  const ann = (db.announcements || []).filter((a) => a.companyId ? a.companyId === user.id : (AUDIENCES[a.audience] || []).includes(user.role));
  const rem = user.role === 'manager' ? (db.reminders || []).filter((r) => r.userId === user.id) : [];
  return ann.concat(rem).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)).slice(0, 10)
    .map((a) => ({ id: a.id, title: a.title, body: a.body, createdAt: a.createdAt }));
}

/* ---------- تنبيه تلقائي قبل انتهاء كارنيه البحث بـ 30 يوم ---------- */
const cairoToday = () => process.env.TEST_TODAY || new Date().toLocaleDateString('en-CA', { timeZone: 'Africa/Cairo' });
const dayDiff = (a, b) => Math.round((new Date(b + 'T00:00:00Z') - new Date(a + 'T00:00:00Z')) / 86400000);
const arDate = (iso) => new Date(iso + 'T00:00:00Z').toLocaleDateString('ar-EG', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

/* إشعارات أندرويد الفورية (Firebase) — بتتبعت مع الويب بوش في نفس الوقت */
async function fcmToUsers(userIds, payload) {
  if (!FCM_KEY) return { devices: 0, sent: 0, failed: 0 };
  const ids = new Set(userIds);
  const toks = (db.fcm.tokens || []).filter((x) => ids.has(x.userId));
  if (!toks.length) return { devices: 0, sent: 0, failed: 0 };
  const results = await Promise.all(toks.map((t) => fcm.send(FCM_KEY, t.token, payload).then((r) => ({ t, r }))));
  let sent = 0, failed = 0; const dead = new Set();
  for (const { t, r } of results) {
    if (r.ok) { sent++; t.lastOk = new Date().toISOString(); }
    else { failed++; if (r.dead) dead.add(t.token); }
  }
  if (dead.size) { db.fcm.tokens = db.fcm.tokens.filter((x) => !dead.has(x.token)); saveDb(); }
  return { devices: toks.length, sent, failed };
}

async function pushToUsers(userIds, payload) {
  const ids = new Set(userIds);
  const subs = db.push.subs.filter((x) => ids.has(x.userId));
  const results = await Promise.all(subs.map((sub) => push.sendPush(VAPID, sub, payload, 'mailto:admin@registry.local').then((r) => ({ sub, r }))));
  let sent = 0, failed = 0; const dead = new Set();
  for (const { sub, r } of results) { if (r.ok) sent++; else { failed++; if (r.status === 404 || r.status === 410) dead.add(sub.endpoint); } }
  if (dead.size) db.push.subs = db.push.subs.filter((x) => !dead.has(x.endpoint));
  const android = await fcmToUsers(userIds, payload).catch(() => ({ devices: 0, sent: 0, failed: 0 }));
  return { devices: subs.length, sent, failed, android };
}

/* مطابقة مرنة للكلمة المكتوبة: تتجاهل التشكيل والتطويل وتوحّد الألف والياء والتاء المربوطة والمسافات */
/* مدن جنوب سيناء المسموح بها في التسجيل — القائمة ثابتة ومرتبة */
const SINAI_CITIES = ['أول شرم', 'ثان شرم', 'طور سيناء', 'أبو رديس', 'أبو زنيمة', 'رأس سدر', 'دهب', 'نويبع', 'طابا', 'سانت كاترين'];

function normConfirm(x) {
  return String(x || '')
    .replace(/[\u0640\u064B-\u0652\u0670\u06D6-\u06ED]/g, '')
    .replace(/[أإآٱ]/g, 'ا')
    .replace(/ة/g, 'ه')
    .replace(/[ىی]/g, 'ي')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function purgeTrash() {
  const now = Date.now();
  const gone = db.trash.filter((e) => Date.parse(e.purgeAt) < now);
  if (!gone.length) return 0;
  for (const e of gone) {
    const ws = e.kind === 'worker' ? [e.data.worker] : e.data.workers;
    for (const w of ws) [w.idFront, w.idBack].forEach((f) => { if (f) fs.promises.unlink(path.join(UPLOAD_DIR, path.basename(f))).catch(() => {}); });
    logWrite({ t: new Date().toISOString(), uid: 'system', user: 'النظام', kind: 'trash', q: 'حذف نهائي بعد 30 يوم: ' + e.label + (e.kind === 'company' ? ' (شركة)' : ' (عامل)'), company: e.companyName || '' });
  }
  db.trash = db.trash.filter((e) => Date.parse(e.purgeAt) >= now);
  saveDbNow();
  return gone.length;
}
setTimeout(() => { try { purgeTrash(); } catch (e) { console.error(e); } }, 60000).unref();
setInterval(() => { try { purgeTrash(); } catch (e) { console.error(e); } }, 6 * 3600 * 1000).unref();

let reminderRunning = false;
async function checkCardReminders() {
  if (reminderRunning) return 0;
  reminderRunning = true;
  try {
    const today = cairoToday();
    let made = 0;
    for (const w of db.workers) {
      if (!w.searchCardExpiry || (w.status || 'active') === 'terminated') continue;
      const owner = db.users.find((u) => u.id === w.companyId && u.role === 'manager' && u.active !== false);
      if (!owner) continue;
      const days = dayDiff(today, w.searchCardExpiry);
      const kind = days < 0 ? (days >= -7 ? 'expired' : null) : days <= 30 ? '30d' : null;
      if (!kind) continue;
      if (db.reminders.some((r) => r.workerId === w.id && r.expiry === w.searchCardExpiry && r.kind === kind)) continue;
      const who = `${w.name} (${w.job || 'عامل'}، رقم قومي ينتهي بـ ${String(w.nationalId).slice(-4)})`;
      const r = kind === '30d'
        ? { title: 'كارنيه البحث هينتهي قريب', body: `كارنيه البحث بتاع العامل ${who} هينتهي يوم ${arDate(w.searchCardExpiry)}${days === 0 ? ' (النهارده)' : ` (فاضل ${days} يوم)`}. برجاء التوجه لتجديد كارنيه البحث.` }
        : { title: 'كارنيه البحث انتهى', body: `كارنيه البحث بتاع العامل ${who} انتهى يوم ${arDate(w.searchCardExpiry)}. برجاء التوجه لتجديده في أقرب وقت.` };
      const rec = { id: uid(), userId: owner.id, workerId: w.id, expiry: w.searchCardExpiry, kind, createdAt: new Date().toISOString(), ...r };
      db.reminders.push(rec); made++;
      saveDbNow();
      const out = await pushToUsers([owner.id], { id: rec.id, title: rec.title, body: rec.body, url: '/#/worker/' + w.id });
      rec.devices = out.devices; rec.sent = out.sent;
      saveDbNow();
    }
    return made;
  } finally { reminderRunning = false; }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    // HTTPS فقط: أي طلب HTTP عادي بيتحوّل لـ HTTPS
    if (SECURE_COOKIES && req.headers['x-forwarded-proto'] === 'http') {
      res.writeHead(301, { location: 'https://' + (req.headers.host || '') + req.url });
      return res.end();
    }
    res.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('referrer-policy', 'no-referrer');
    res.setHeader('permissions-policy', 'camera=(self), microphone=(), geolocation=(), payment=()');
    res.setHeader('cross-origin-opener-policy', 'same-origin');
    res.setHeader('content-security-policy', "default-src 'self'; script-src 'self' 'sha256-MmGssLj80qXFEj6PsuxS9Z9zX4vKi2xGgFKJIooGwlw='; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
    // حماية CSRF إضافية: أي طلب كتابة لازم يجي من نفس الموقع
    if (url.pathname.startsWith('/api/') && !['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !url.pathname.startsWith('/api/sync/')) {
      const origin = req.headers.origin;
      if (origin && origin !== 'null' && new URL(origin).host !== req.headers.host) return sendJson(res, 403, { error: 'طلب مرفوض' });
      if (origin === 'null') return sendJson(res, 403, { error: 'طلب مرفوض' });
    }
    if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/desktop/')) {
      await handleApi(req, res, url);
    } else if (req.method === 'GET' || req.method === 'HEAD') {
      await serveStatic(req, res, url.pathname);
    } else {
      sendJson(res, 405, { error: 'method not allowed' });
    }
  } catch (err) {
    const status = err.status || 500;
    if (status === 500) console.error(err);
    if (!res.headersSent) sendJson(res, status, { error: status === 500 ? 'حصل خطأ في السيرفر' : err.message });
    else res.end();
  }
});

setTimeout(() => checkCardReminders().catch((e) => console.error(e)), 20000);
setInterval(() => checkCardReminders().catch((e) => console.error(e)), 6 * 3600 * 1000);

server.listen(PORT, () => {
  console.log(`سجل العاملين شغال على http://localhost:${PORT}`);
});
