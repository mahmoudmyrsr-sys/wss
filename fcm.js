'use strict';
/* إشعارات فورية لأندرويد عن طريق Firebase Cloud Messaging (HTTP v1) — من غير أي مكتبات خارجية */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const https = require('node:https');

const b64u = (b) => Buffer.from(b).toString('base64url');
/* عنوان خدمة فايربيز — بيتغيّر في الاختبار المحلي بس، والقيمة الافتراضية هي العنوان الحقيقي */
const FCM_BASE = process.env.FCM_BASE || 'https://fcm.googleapis.com';
const KEY_FILE = 'fcm-service-account.json';

function keyPath(dataDir) { return path.join(dataDir, KEY_FILE); }

/* مفتاح حساب الخدمة بيتحفظ على السيرفر بس، وعمره ما بيرجع للعميل ولا بيتكتب في اللوج */
function loadKey(dataDir) {
  const f = keyPath(dataDir);
  if (!fs.existsSync(f)) return null;
  try {
    const sa = JSON.parse(fs.readFileSync(f, 'utf8'));
    if (!sa.project_id || !sa.client_email || !sa.private_key) return null;
    return { projectId: sa.project_id, clientEmail: sa.client_email, privateKey: sa.private_key, tokenUri: sa.token_uri || 'https://oauth2.googleapis.com/token' };
  } catch (e) { return null; }
}

function saveKey(dataDir, text) {
  let sa;
  try { sa = JSON.parse(text); } catch (e) { throw new Error('الملف مش JSON صحيح'); }
  if (!sa.project_id || !sa.client_email || !sa.private_key) throw new Error('الملف مش مفتاح حساب خدمة فايربيز (ناقص project_id أو client_email أو private_key)');
  if (String(sa.type || 'service_account') !== 'service_account') throw new Error('نوع الملف لازم يكون service_account');
  if (!/BEGIN PRIVATE KEY/.test(String(sa.private_key))) throw new Error('المفتاح الخاص مش شكله صحيح');
  fs.mkdirSync(dataDir, { recursive: true });
  const tmp = keyPath(dataDir) + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(sa), { mode: 0o600 });
  fs.renameSync(tmp, keyPath(dataDir));
  return loadKey(dataDir);
}

function postJson(urlStr, headers, bodyStr) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(urlStr); } catch { return resolve({ ok: false, status: 0, error: 'bad url' }); }
    const lib = u.protocol === 'http:' ? require('node:http') : https;
    const req = lib.request(u, { method: 'POST', timeout: 15000, headers: { ...headers, 'Content-Length': Buffer.byteLength(bodyStr) } }, (res) => {
      let out = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { if (out.length < 20000) out += c; });
      res.on('end', () => {
        let j = null;
        try { j = JSON.parse(out); } catch (e) { j = null; }
        resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, json: j, text: out.slice(0, 600) });
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ ok: false, status: 0, error: 'timeout' }); });
    req.on('error', (e) => resolve({ ok: false, status: 0, error: String(e && e.message || e) }));
    req.end(bodyStr);
  });
}

/* توكن OAuth من حساب الخدمة، بنعمله كاش ساعة */
function makeTokenGetter() {
  let cache = { token: null, exp: 0, forEmail: null };
  return async function getToken(sa) {
    const now = Math.floor(Date.now() / 1000);
    if (cache.token && cache.forEmail === sa.clientEmail && cache.exp - 120 > now) return cache.token;
    const head = b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const claims = b64u(JSON.stringify({
      iss: sa.clientEmail,
      scope: 'https://www.googleapis.com/auth/firebase.messaging',
      aud: sa.tokenUri,
      iat: now,
      exp: now + 3600
    }));
    let sig;
    try {
      sig = crypto.createSign('RSA-SHA256').update(head + '.' + claims).sign(sa.privateKey);
    } catch (e) { return { error: 'مفتاح فايربيز مش صالح' }; }
    const assertion = head + '.' + claims + '.' + b64u(sig);
    const body = 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + encodeURIComponent(assertion);
    const r = await postJson(sa.tokenUri, { 'content-type': 'application/x-www-form-urlencoded' }, body);
    if (!r.ok || !r.json || !r.json.access_token) return { error: 'فشل تسجيل الدخول بحساب الخدمة (' + (r.status || r.error) + ')' };
    cache = { token: r.json.access_token, exp: now + Number(r.json.expires_in || 3600), forEmail: sa.clientEmail };
    return cache.token;
  };
}

const getToken = makeTokenGetter();

/* إرسال إشعار لجهاز واحد. payload: {title, body, url, id} */
async function send(sa, token, payload) {
  const at = await getToken(sa);
  if (typeof at !== 'string') return { ok: false, dead: false, error: at.error };
  const msg = {
    message: {
      token,
      data: {
        title: String(payload.title || '').slice(0, 120),
        body: String(payload.body || '').slice(0, 500),
        url: String(payload.url || '/'),
        id: String(payload.id || '')
      },
      android: { priority: 'high' }
    }
  };
  const r = await postJson(FCM_BASE + '/v1/projects/' + encodeURIComponent(sa.projectId) + '/messages:send',
    { 'content-type': 'application/json', authorization: 'Bearer ' + at }, JSON.stringify(msg));
  if (r.ok) return { ok: true };
  const err = (r.json && r.json.error) || {};
  const st = String(err.status || '');
  const details = JSON.stringify((err.details || [])).slice(0, 300);
  const dead = r.status === 404 || st === 'NOT_FOUND' || /UNREGISTERED|registration token is not a valid|Requested entity was not found/i.test(details + ' ' + String(err.message || ''));
  return { ok: false, dead, error: st || String(r.status || r.error) };
}

module.exports = { loadKey, saveKey, send, keyPath };
