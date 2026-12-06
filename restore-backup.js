#!/usr/bin/env node
'use strict';
/* استرجاع باك أب WSS مشفر.
   الاستخدام:  WSS_DATA_KEY=<المفتاح> node restore-backup.js <ملف.wssenc> <مجلد-الهدف> [--verify]
   --verify : بيفك التشفير ويطبع أعداد بس (من غير ما يطبع أي بيانات). من غير --verify بيكتب db.json (مشفر بنفس المفتاح) و uploads/ و searchlog.jsonl في المجلد. */
const fs = require('fs'), path = require('path');
const secure = require('./secure');
const [file, dest] = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const verify = process.argv.includes('--verify');
if (!file || (!dest && !verify)) { console.error('usage: WSS_DATA_KEY=... node restore-backup.js backup.wssenc target-dir [--verify]'); process.exit(2); }
let entries;
try { entries = secure.tarUnpack(secure.openArchive(fs.readFileSync(file), process.env.BACKUP_KEY || process.env.WSS_DATA_KEY)); }
catch (e) { console.error('فشل فك التشفير: المفتاح غلط أو الملف تالف'); process.exit(3); }
const get = (n) => (entries.find((e) => e[0] === n) || [])[1];
const man = JSON.parse(get('manifest.json').toString());
secure.init();
const raw = JSON.parse(get('db.json').toString('utf8'));
const st = secure.countPlain(raw);
const db = secure.decryptTree(raw);
const nids = db.workers.filter((w) => w.nationalId).length;
const files = entries.filter((e) => e[0].startsWith('uploads/')).length;
if (db.workers.length !== man.workers || files !== man.files) { console.error('عدم تطابق مع الـ manifest'); process.exit(4); }
console.log(JSON.stringify({ ok: true, at: man.at, companies: man.companies, workers: db.workers.length, nationalIdsDecrypted: nids, uploads: files, encryptedFields: st.enc, plaintextFieldsInArchive: st.plain }));
if (!verify) {
  fs.mkdirSync(path.join(dest, 'uploads'), { recursive: true });
  for (const [n, d] of entries) if (n === 'db.json' || n === 'searchlog.jsonl' || n.startsWith('uploads/')) fs.writeFileSync(path.join(dest, path.basename(n) === n ? n : 'uploads/' + path.basename(n)), d);
  console.log('اتكتب في ' + dest + ' (ضعه كـ DATA_DIR واشتغل بنفس WSS_DATA_KEY)');
}
