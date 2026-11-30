'use strict';
/* Web Push (RFC 8030 + 8291 aes128gcm + VAPID RFC 8292) بدون مكتبات خارجية */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const https = require('node:https');

const b64u = (b) => Buffer.from(b).toString('base64url');
const fromB64u = (s) => Buffer.from(s, 'base64url');

function loadVapid(dataDir) {
  const file = path.join(dataDir, 'vapid.json');
  let jwk;
  if (fs.existsSync(file)) jwk = JSON.parse(fs.readFileSync(file, 'utf8'));
  else {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    jwk = privateKey.export({ format: 'jwk' });
    fs.writeFileSync(file, JSON.stringify(jwk), { mode: 0o600 });
  }
  const privateKey = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
  const pub = Buffer.concat([Buffer.from([4]), fromB64u(jwk.x), fromB64u(jwk.y)]);
  return { privateKey, publicKey: b64u(pub) };
}

function vapidHeader(vapid, endpoint, subject) {
  const aud = new URL(endpoint).origin;
  const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const claims = b64u(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: subject }));
  const sig = crypto.sign('sha256', Buffer.from(head + '.' + claims), { key: vapid.privateKey, dsaEncoding: 'ieee-p1363' });
  return `vapid t=${head}.${claims}.${b64u(sig)}, k=${vapid.publicKey}`;
}

function hkdf(salt, ikm, info, len) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, len));
}

function encrypt(sub, payload, fixed) {
  const uaPub = fromB64u(sub.keys.p256dh);
  const auth = fromB64u(sub.keys.auth);
  const ecdh = crypto.createECDH('prime256v1');
  if (fixed) ecdh.setPrivateKey(fixed.asPriv); else ecdh.generateKeys();
  const asPub = ecdh.getPublicKey();
  const secret = ecdh.computeSecret(uaPub);
  const salt = fixed ? fixed.salt : crypto.randomBytes(16);
  const prk = hkdf(auth, secret, Buffer.concat([Buffer.from('WebPush: info\0'), uaPub, asPub]), 32);
  const cek = hkdf(salt, prk, Buffer.from('Content-Encoding: aes128gcm\0'), 16);
  const nonce = hkdf(salt, prk, Buffer.from('Content-Encoding: nonce\0'), 12);
  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const data = Buffer.concat([cipher.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])), cipher.final(), cipher.getAuthTag()]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([asPub.length]), asPub, data]);
}

function sendPush(vapid, sub, payloadObj, subject) {
  return new Promise((resolve) => {
    let body;
    try { body = encrypt(sub, JSON.stringify(payloadObj)); } catch (e) { return resolve({ ok: false, status: 0, error: 'encrypt' }); }
    let u;
    try { u = new URL(sub.endpoint); } catch { return resolve({ ok: false, status: 0, error: 'bad endpoint' }); }
    if (u.protocol !== 'https:' && !(process.env.PUSH_ALLOW_HTTP === '1' && u.protocol === 'http:')) return resolve({ ok: false, status: 0, error: 'not https' });
    const lib = u.protocol === 'https:' ? https : require('node:http');
    const req = lib.request(u, {
      method: 'POST', timeout: 15000,
      headers: {
        'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', 'Content-Length': body.length,
        TTL: '86400', Urgency: 'high', Authorization: vapidHeader(vapid, sub.endpoint, subject)
      }
    }, (res) => { res.resume(); res.on('end', () => resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode })); });
    req.on('timeout', () => { req.destroy(); resolve({ ok: false, status: 0, error: 'timeout' }); });
    req.on('error', () => resolve({ ok: false, status: 0, error: 'network' }));
    req.end(body);
  });
}

module.exports = { loadVapid, sendPush, encrypt };
