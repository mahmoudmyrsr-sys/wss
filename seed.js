/**
 * بيانات تجريبية للتطبيق (اختياري).
 * شغّل السيرفر أولاً، وبعدها:  node seed.js
 * ينشئ: شركة "النور للمقاولات" بمسؤول، و5 عاملين بصور بطاقات تجريبية، وحساب بحث.
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const BASE = process.env.BASE || 'http://localhost:3000';
const dir = process.env.IMAGES_DIR || '/tmp/demo';

async function call(pathname, body, cookie) {
  const res = await fetch(BASE + pathname, {
    method: body ? 'POST' : 'GET',
    headers: Object.assign({ 'content-type': 'application/json' }, cookie ? { cookie } : {}),
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${pathname}: ${data.error || res.status}`);
  const setCookie = res.headers.get('set-cookie');
  return { data, cookie: setCookie ? setCookie.split(';')[0] : cookie };
}

const b64 = (file) => 'data:image/jpeg;base64,' + fs.readFileSync(path.join(dir, file)).toString('base64');

const workers = [
  { name: 'أحمد محمد السيد', job: 'فني كهرباء', residence: 'الزقازيق - الشرقية', nationalId: '29001011234567', address: 'شارع الجيش - عمارة 12 - الدور 3', maritalStatus: 'متزوج', phone: '01012345678', companyName: 'شركة النور للمقاولات', imgs: ['w1-front.jpg', 'w1-back.jpg'] },
  { name: 'محمود عبد الرحمن فتحي', job: 'مشرف مواقع', residence: 'بلبيس - الشرقية', nationalId: '29505152345678', address: 'شارع المحطة - بجوار مسجد النور', maritalStatus: 'متزوج', phone: '01123456789', companyName: 'شركة النور للمقاولات', imgs: ['w2-front.jpg', 'w2-back.jpg'] },
  { name: 'مصطفى إبراهيم حسن', job: 'عامل بناء', residence: 'منيا القمح - الشرقية', nationalId: '29803153456789', address: 'كفر الشيخ - منيا القمح', maritalStatus: 'أعزب', phone: '01234567890', companyName: 'شركة النور للمقاولات', imgs: ['w3-front.jpg', 'w3-back.jpg'] },
  { name: 'كريم سامي عبد الله', job: 'سائق', residence: 'الزقازيق - الشرقية', nationalId: '29208254567890', address: 'حي الزهور - بلوك 7', maritalStatus: 'متزوج', phone: '01555667788', companyName: 'شركة النور للمقاولات', imgs: ['w4-front.jpg', 'w4-back.jpg'] },
  { name: 'عمرو ياسر عبد العاطي', job: 'فني سباكة', residence: 'أبو حماد - الشرقية', nationalId: '29412125678901', address: 'شارع بورسعيد - أبو حماد', maritalStatus: 'أعزب', phone: '01099887766', companyName: 'شركة النور للمقاولات', imgs: ['w5-front.jpg', 'w5-back.jpg'] }
];

(async () => {
  // حساب الإدارة
  let cookie;
  try {
    const r = await call('/api/auth/login', { email: process.env.ADMIN_EMAIL || 'admin@registry.local', password: process.env.ADMIN_PASSWORD || 'Admin@12345' });
    cookie = r.cookie;
    console.log('admin login ok');
  } catch (e) { console.log('admin login failed:', e.message); }

  // حساب بحث
  try {
    await call('/api/admin/users', { name: 'أ. طارق عبد الحميد', email: 'search@registry.local', password: 'Search@12345' }, cookie);
    console.log('viewer account created');
  } catch (e) { console.log('viewer:', e.message); }

  // شركة + عاملين
  let managerCookie;
  try {
    const r = await call('/api/auth/register', {
      name: 'محمد أحمد علي', companyName: 'شركة النور للمقاولات', companyAddress: 'الزقازيق - شارع الجيش - برج النور', nationalId: '28801011234560',
      residence: 'الزقازيق - الشرقية', phone: '01001234567', email: 'manager@nour.com', password: 'Manager@12345'
    });
    managerCookie = r.cookie;
    console.log('company registered');
  } catch (e) {
    console.log('company:', e.message);
    const r = await call('/api/auth/login', { email: 'manager@nour.com', password: 'Manager@12345' });
    managerCookie = r.cookie;
  }

  // شركة تانية فيها عامل بنفس الرقم القومي (لاختبار تنبيه التسجيل السابق)
  let deltaCookie;
  try {
    const r = await call('/api/auth/register', {
      name: 'سامي حسن عبد الحميد', companyName: 'شركة الدلتا للإنشاءات', companyAddress: 'بلبيس - طريق الإسماعيلية - عمارة 7', nationalId: '28701011239999',
      residence: 'الزقازيق - الشرقية', phone: '01011112222', email: 'manager@delta.com', password: 'Delta@12345'
    });
    deltaCookie = r.cookie;
    console.log('second company registered');
  } catch (e) {
    console.log('second company:', e.message);
    const r = await call('/api/auth/login', { email: 'manager@delta.com', password: 'Delta@12345' });
    deltaCookie = r.cookie;
  }
  try {
    await call('/api/workers', {
      name: 'سامي حسن عبد الحميد', job: 'مهندس تنفيذ', residence: 'الزقازيق - الشرقية', nationalId: '28806151234511',
      address: 'شارع المديرية - عمارة 4', maritalStatus: 'متزوج', phone: '01066554433', companyName: 'شركة الدلتا للإنشاءات',
      idFront: b64('w4-front.jpg'), idBack: b64('w4-back.jpg')
    }, deltaCookie);
    console.log('delta worker 1 added');
  } catch (e) { console.log('delta worker 1:', e.message); }
  try {
    await call('/api/workers', {
      name: 'أحمد محمد السيد', job: 'فني كهرباء', residence: 'الزقازيق - الشرقية', nationalId: '29001011234567',
      address: 'شارع الجيش - عمارة 12', maritalStatus: 'متزوج', phone: '01012345678', companyName: 'شركة الدلتا للإنشاءات',
      idFront: b64('w1-front.jpg'), idBack: b64('w1-back.jpg')
    }, deltaCookie);
    console.log('delta worker 2 added (duplicate national id)');
  } catch (e) { console.log('delta worker 2:', e.message); }

  for (const w of workers) {
    const body = Object.assign({}, w, { idFront: b64(w.imgs[0]), idBack: b64(w.imgs[1]) });
    delete body.imgs;
    try {
      await call('/api/workers', body, managerCookie);
      console.log('worker added:', w.name);
    } catch (e) { console.log('worker skipped:', w.name, '-', e.message); }
  }
  // فصل عامل واحد لتجربة حالة «مفصول»
  try {
    const list = await call('/api/workers', null, managerCookie);
    const target = (list.data.workers || []).find((w) => w.name.includes('مصطفى'));
    if (target) {
      await fetch(BASE + '/api/workers/' + target.id + '/terminate', { method: 'POST', headers: { cookie: managerCookie } });
      console.log('terminated worker:', target.name);
    }
  } catch (e) { console.log('terminate:', e.message); }

  console.log('done');
})();
