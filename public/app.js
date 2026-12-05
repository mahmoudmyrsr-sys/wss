/* WSS — واجهة التطبيق (Vanilla JS، بدون مكتبات) */
'use strict';

/* معرّف الجهاز: بيتحفظ في كوكي طويل وفي التخزين المحلي. حسابات البحث بتحتاج موافقة الإدارة على كل جهاز. */
(function () {
  const m = /(?:^|; )wssdev=([a-f0-9]{32})/.exec(document.cookie || '');
  let id = m ? m[1] : '';
  try { if (!id) id = localStorage.getItem('wss_dev') || ''; } catch (e) { /* ignore */ }
  if (!/^[a-f0-9]{32}$/.test(id)) id = Array.from(crypto.getRandomValues(new Uint8Array(16))).map((b) => b.toString(16).padStart(2, '0')).join('');
  try { localStorage.setItem('wss_dev', id); } catch (e) { /* ignore */ }
  document.cookie = 'wssdev=' + id + '; Path=/; Max-Age=315360000; SameSite=Lax' + (location.protocol === 'https:' ? '; Secure' : '');
})();

const app = document.getElementById('app');
const state = { user: null, workers: [], admin: null, q: '', by: 'auto', tab: 'search', viewerResults: null };

/* ------------------------------ أدوات ------------------------------ */

async function api(path, opts = {}) {
  const res = await fetch(path, {
    method: opts.method || 'GET',
    headers: opts.body ? { 'content-type': 'application/json' } : {},
    body: opts.body ? JSON.stringify(opts.body) : undefined,
    credentials: 'same-origin'
  });
  let data = {};
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok) {
    const err = new Error(data.error || 'حصل خطأ، جرب تاني');
    err.field = data.field;
    err.status = res.status;
    err.code = data.code;
    if (data.code === 'device' && typeof state !== 'undefined' && state.user && state.user.role === 'viewer') { state.user.device = data.device || 'pending'; setTimeout(() => router(), 0); }
    if ((data.code === 'pending' || data.code === 'rejected') && typeof state !== 'undefined' && state.user) { state.user.approval = data.code; setTimeout(() => router(), 0); }
    throw err;
  }
  return data;
}

function toast(msg, isErr) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast show' + (isErr ? ' err' : '');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.className = 'toast'; }, 2600);
}

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const RE_NID = /^[0-9]{14}$/;
const RE_PHONE = /^01[0125][0-9]{8}$/;
const msgNid = 'الرقم القومي لازم يكون 14 رقم بالظبط (أرقام إنجليزي فقط)';
const msgNidOrder = 'الرقم القومي مش مطابق لترتيب الكارنيه (أول رقم 2 أو 3، وبعده السنة ثم الشهر ثم اليوم ثم كود المحافظة)';
// نفس قواعد السيرفر: 14 رقم إنجليزي، وأول رقم 2 أو 3، والسنة والشهر واليوم وكود المحافظة
function nidProblem(v) {
  const s = String(v == null ? '' : v).trim();
  if (!RE_NID.test(s)) return msgNid;
  if (s[0] !== '2' && s[0] !== '3') return msgNidOrder;
  const yy = +s.slice(1, 3), mm = +s.slice(3, 5), dd = +s.slice(5, 7), gov = +s.slice(7, 9);
  if (yy < 1 || mm < 1 || mm > 12 || dd < 1 || dd > 31) return msgNidOrder;
  const govOk = (gov >= 1 && gov <= 4) || (gov >= 11 && gov <= 19) || (gov >= 21 && gov <= 29) || (gov >= 31 && gov <= 35) || gov === 88;
  return govOk ? '' : msgNidOrder;
}
const msgPhone = 'رقم الموبايل لازم يكون 11 رقم بالظبط (أرقام إنجليزي فقط) ويبدأ بـ 010 أو 011 أو 012 أو 015';
const initials = (name) => (name || '؟').trim().charAt(0);
const fmtDate = (iso) => new Date(iso).toLocaleDateString('ar-EG', { day: 'numeric', month: 'short', year: 'numeric' });

/* ------------------------------ العلامة المائية ------------------------------ */
/* ستايل 1: نص مائل خفيف متكرر على الشاشة. فيه اسم الحساب وإيميله والتاريخ والوقت.
   بتظهر لكل الحسابات ما عدا الأدمن. مفيش رقم موبايل. */
const WM_ROWS = 18, WM_COLS = 3;
let wmTimer = null;
function wmShouldShow() {
  const u = state.user;
  if (!u || !u.role || u.role === 'admin') return false;
  // شاشات مالهاش فايدة من العلامة: كلمة السر، الشروط، شاشات الانتظار، الإشعارات
  if (u.isHelper && u.needsTerms) return false;
  if (u.mustChange) return false;
  if (u.role === 'viewer' && u.device !== 'approved') return false;
  if (u.role === 'manager' && u.approval && u.approval !== 'approved') return false;
  if (u.needsTerms) return false;
  const h = location.hash || '';
  if (h === '' || h === '#/login' || h === '#/register' || h === '#/forgot' || h === '#/password' || h === '#/support') return false;
  // شاشات إدخال ورفع الصور: مفيش علامة (الكاميرا وشاشة إضافة/تعديل العامل)
  if (/^#\/worker\/(new|[0-9a-f-]{36}\/edit)(\/|$)/.test(h)) return false;
  if (document.querySelector('.cam-ov')) return false;
  return true;
}
function wmLabel() {
  const u = state.user || {};
  const d = new Date();
  const date = d.toLocaleDateString('ar-EG', { day: '2-digit', month: '2-digit', year: 'numeric' });
  const time = d.toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' });
  return [String(u.name || '').trim(), String(u.email || '').trim(), date + ' · ' + time].filter(Boolean).join(' · ');
}
function wmRender() {
  let layer = document.getElementById('wm-layer');
  if (!wmShouldShow()) { if (layer) layer.remove(); if (wmTimer) { clearInterval(wmTimer); wmTimer = null; } return; }
  if (!layer) { layer = document.createElement('div'); layer.id = 'wm-layer'; layer.setAttribute('aria-hidden', 'true'); document.body.appendChild(layer); }
  const label = esc(wmLabel());
  let html = '';
  for (let i = 0; i < WM_ROWS * WM_COLS; i++) html += '<span dir="auto">' + label + '</span>';
  layer.innerHTML = html;
  if (!wmTimer) wmTimer = setInterval(wmRender, 30000);
}

function go(hash) {
  location.hash = hash;
  window.scrollTo({ top: 0 });
}

/* رجوع بيستبدل الخطوة الحالية بدل ما يضيف خطوة جديدة، عشان زرار رجوع الموبايل ميعملش لوب */
function goReplace(hash) {
  if (location.hash === hash) return router();
  history.replaceState(null, '', hash);
  window.scrollTo({ top: 0 });
  router();
}

const ICON_PHONE = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.5 16.9v2.6a1.9 1.9 0 0 1-2.1 1.9 18.9 18.9 0 0 1-8.2-2.9 18.6 18.6 0 0 1-5.7-5.7A18.9 18.9 0 0 1 2.6 4.6 1.9 1.9 0 0 1 4.5 2.5h2.6a1.9 1.9 0 0 1 1.9 1.6c.1.9.3 1.8.7 2.6a1.9 1.9 0 0 1-.4 2L8.1 10.2a15.2 15.2 0 0 0 5.7 5.7l1.5-1.2a1.9 1.9 0 0 1 2-.4c.8.3 1.7.6 2.6.7a1.9 1.9 0 0 1 1.6 1.9z"/></svg>';
const ICON_WA = '<svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true"><path fill="#25D366" d="M12 2.05A9.95 9.95 0 0 0 2.05 12c0 1.76.46 3.42 1.27 4.86L2 22l5.27-1.3A9.95 9.95 0 1 0 12 2.05z"/><path fill="#ffffff" d="M15.9 13.72c-.25-.13-1.46-.72-1.69-.8-.23-.08-.4-.13-.56.13-.17.25-.65.8-.8.97-.14.17-.29.19-.54.06-.25-.13-.94-.35-1.79-1.11-.66-.59-1.1-1.32-1.23-1.57-.13-.25-.02-.38.11-.5.11-.11.25-.29.37-.43.12-.14.16-.25.25-.42.08-.17.04-.31-.02-.43-.06-.13-.56-1.34-.77-1.83-.2-.48-.4-.42-.56-.43h-.47c-.17 0-.43.06-.66.31-.23.25-.86.84-.86 2.05 0 1.21.88 2.38 1 2.55.13.17 1.74 2.66 4.21 3.63 2.47.97 2.47.65 2.92.61.45-.04 1.45-.59 1.65-1.16.2-.57.2-1.06.14-1.16-.06-.1-.23-.16-.47-.29z"/></svg>';
const ICON_HEAD = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 13.5v-1.7a8 8 0 0 1 16 0v1.7"/><rect x="2.4" y="13" width="4.2" height="6.2" rx="1.7"/><rect x="17.4" y="13" width="4.2" height="6.2" rx="1.7"/><path d="M19.5 19.2v.5a2.3 2.3 0 0 1-2.3 2.3H13"/></svg>';

function topbar(title, sub, opts = {}) {
  const u = state.user || {};
  const sup = (u.role === 'manager' || u.role === 'viewer')
    ? `<button class="avatar" data-act="support" title="خدمة العملاء" aria-label="خدمة العملاء" style="margin-inline-end:8px;background:rgba(241,217,138,.16);border:1px solid rgba(241,217,138,.45)"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#f1d98a" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 13.5v-1.7a8 8 0 0 1 16 0v1.7"/><rect x="2.4" y="13" width="4.2" height="6.2" rx="1.7"/><rect x="17.4" y="13" width="4.2" height="6.2" rx="1.7"/><path d="M19.5 19.2v.5a2.3 2.3 0 0 1-2.3 2.3H13"/></svg></button>`
    : '';
  return `
  <div class="topbar">
    <div class="topbar-row">
      <div class="brand">
        <img class="brand-mark" src="/icons/logo.png" alt="WSS">
        <div>
          <div class="brand-title">${esc(title)}</div>
          <div class="brand-sub">${esc(sub)}</div>
        </div>
      </div>
      <div style="display:flex;align-items:center">${sup}${opts.right || `<button class="avatar" data-act="menu" title="حسابي" aria-label="حسابي">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.9" stroke-linecap="round"><circle cx="12" cy="8.5" r="3.6"/><path d="M4.8 20c1.1-3.6 3.9-5.4 7.2-5.4s6.1 1.8 7.2 5.4"/></svg>
      </button>`}</div>
    </div>
    ${opts.search || ''}
  </div>`;
}

/* ------------------------------ الدخول والتسجيل ------------------------------ */

function loginView() {
  app.innerHTML = `
  <div class="screen">
    <div class="auth-hero">
      <img class="auth-logo" src="/icons/logo.png" alt="WSS">
      <h1 class="auth-name">WSS</h1>
      <p>سجل العاملين — بيانات العاملين وبطاقات الرقم القومي في مكان واحد</p>
    </div>

    <div class="card auth-card">
      <h2 style="font-size:18px; margin-bottom:4px">تسجيل الدخول</h2>
      <p class="muted small" style="margin-bottom:16px">ادخل بالإيميل أو رقم الموبايل أو الرقم القومي</p>
      <form id="login-form" novalidate>
        <div class="field" data-f="email">
          <label for="lg-email">الإيميل أو الموبايل أو الرقم القومي</label>
          <input id="lg-email" name="email" type="text" dir="ltr" placeholder="name@company.com أو 01012345678" autocomplete="username">
          <div class="err">اكتب بيانات الدخول</div>
        </div>
        <div class="field" data-f="password">
          <label for="lg-pass">كلمة السر</label>
          <input id="lg-pass" name="password" type="password" placeholder="••••••••" autocomplete="current-password">
          <div class="err">كلمة السر مطلوبة</div>
        </div>
        <button class="btn btn-red" type="submit" id="lg-btn">دخول</button>
      </form>
      <div class="divider"></div>
      <button class="btn btn-ghost" data-act="to-forgot" style="margin-bottom:10px">نسيت كلمة السر أو الإيميل؟</button>
      <button class="btn btn-ghost" data-act="to-register">تسجيل شركة جديدة</button>
      <button class="btn btn-ghost" data-act="support" style="margin-top:10px;display:flex;align-items:center;justify-content:center;gap:8px">${ICON_HEAD}<span>خدمة العملاء</span></button>
    </div>

    <div class="auth-foot">
      بياناتك محفوظة ومشفّرة، وكلمات السر متخزنة مشفّرة ولا يمكن الاطلاع عليها.
    </div>
  </div>`;

  document.querySelector('[data-act="to-register"]').onclick = () => go('#/register');
  document.querySelector('[data-act="to-forgot"]').onclick = () => go('#/forgot');
  const form = document.getElementById('login-form');
  form.onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    const btn = document.getElementById('lg-btn');
    btn.disabled = true; btn.textContent = 'جاري الدخول…';
    try {
      const { user } = await api('/api/auth/login', { method: 'POST', body: { email: fd.get('email'), password: fd.get('password') } });
      state.user = user;
      go(user.mustChange ? '#/password' : homeRoute(user));
    } catch (err) {
      toast(err.message, true);
      btn.disabled = false; btn.textContent = 'دخول';
    }
  };
}

function showFieldErrors(form, errors) {
  form.querySelectorAll('.field').forEach((f) => {
    f.classList.remove('invalid');
    const e = f.querySelector('.err');
    if (e) e.textContent = '';
  });
  const keys = Object.keys(errors);
  keys.forEach((k) => {
    const f = form.querySelector(`[data-f="${k}"]`);
    if (f) { f.classList.add('invalid'); const e = f.querySelector('.err'); if (e) e.textContent = errors[k]; }
  });
  if (keys.length) {
    const first = form.querySelector(`[data-f="${keys[0]}"]`);
    if (first) first.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }
  return keys.length === 0;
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

const SINAI_CITIES = ['أول شرم', 'ثان شرم', 'طور سيناء', 'أبو رديس', 'أبو زنيمة', 'رأس سدر', 'دهب', 'نويبع', 'طابا', 'سانت كاترين'];
const cityFilterOptions = (cur) => ['<option value="">كل المدن</option>']
  .concat(SINAI_CITIES.map((c) => `<option value="${esc(c)}"${cur === c ? ' selected' : ''}>${esc(c)}</option>`)).join('');
const cityOptions = (cur) => ['<option value="">اختر المدينة</option>']
  .concat(SINAI_CITIES.map((c) => `<option value="${esc(c)}"${cur === c ? ' selected' : ''}>${esc(c)}</option>`)).join('');

function checkRegister(body) {
  const e = {};
  if ((body.name || '').trim().length < 3) e.name = 'اكتب الاسم بالكامل';
  if ((body.companyName || '').trim().length < 2) e.companyName = 'اكتب اسم الشركة';
  if ((body.companyAddress || '').trim().length < 3) e.companyAddress = 'اكتب عنوان الشركة';
  { const m = nidProblem(body.nationalId); if (m) e.nationalId = m; }
  if ((body.residence || '').trim().length < 3) e.residence = 'اكتب محل الإقامة';
  if (!SINAI_CITIES.includes((body.city || '').trim())) e.city = 'اختر المدينة بجنوب سيناء';
  if (!RE_PHONE.test((body.phone || '').trim())) e.phone = msgPhone;
  { const mp = emailProblem(body.email); if (mp) e.email = mp; }
  if ((body.password || '').length < 8) e.password = 'كلمة السر لازم 8 حروف أو أرقام على الأقل';
  if (!body.acceptTerms) e.terms = 'لازم توافق على الشروط والأحكام والضوابط الأول';
  return e;
}

function checkWorker(body, opts) {
  const e = {};
  if ((body.name || '').trim().length < 3) e.name = 'اكتب اسم العامل';
  if ((body.job || '').trim().length < 2) e.job = 'اكتب الوظيفة';
  if (!body.maritalStatus) e.maritalStatus = 'اختر الحالة الاجتماعية';
  // العامل القديم لو رقمه متغيرش، منعيدش فحصه بقواعد جديدة
  const nidUnchanged = !!(opts && opts.originalNid && String(opts.originalNid) === String(body.nationalId || '').trim());
  if (!nidUnchanged) { const m = nidProblem(body.nationalId); if (m) e.nationalId = m; }
  if ((body.residence || '').trim().length < 3) e.residence = 'اكتب محل الإقامة';
  if (opts && opts.requireCity && !SINAI_CITIES.includes((body.city || '').trim())) e.city = 'اختر المدينة بجنوب سيناء';
  if ((body.address || '').trim().length < 3) e.address = 'اكتب عنوان السكن بالتفصيل';
  if (!RE_PHONE.test((body.phone || '').trim())) e.phone = msgPhone;
  return e;
}

/* بوكس التواصل في شاشات الانتظار */
const SUPPORT_PHONE = '01121156900';
const contactBox = () => `<div style="margin-top:16px;border:1px solid rgba(241,217,138,.28);border-radius:14px;padding:14px 12px;background:rgba(241,217,138,.05)">
      <div class="muted small" style="line-height:1.9">التأخير مش مقصود. لو محتاج الموافقة بسرعة، كلمنا على <b dir="ltr" style="color:#f1d98a;letter-spacing:.5px">${SUPPORT_PHONE}</b>.</div>
      <div style="display:flex;gap:8px;margin-top:12px">
        <a class="btn btn-sm" href="tel:+201121156900" style="flex:1;display:inline-flex;align-items:center;justify-content:center;gap:7px;text-decoration:none">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.5 16.9v2.6a1.9 1.9 0 0 1-2.1 1.9 18.9 18.9 0 0 1-8.2-2.9 18.6 18.6 0 0 1-5.7-5.7A18.9 18.9 0 0 1 2.6 4.6 1.9 1.9 0 0 1 4.5 2.5h2.6a1.9 1.9 0 0 1 1.9 1.6c.1.9.3 1.8.7 2.6a1.9 1.9 0 0 1-.4 2L8.1 10.2a15.2 15.2 0 0 0 5.7 5.7l1.5-1.2a1.9 1.9 0 0 1 2-.4c.8.3 1.7.6 2.6.7a1.9 1.9 0 0 1 1.6 1.9z"/></svg>
          <span>اتصل بينا</span>
        </a>
        <a class="btn btn-ghost btn-sm" href="https://wa.me/201121156900" target="_blank" rel="noopener" style="flex:1;display:inline-flex;align-items:center;justify-content:center;gap:7px;text-decoration:none">
          <svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true"><path fill="#25D366" d="M12 2.05A9.95 9.95 0 0 0 2.05 12c0 1.76.46 3.42 1.27 4.86L2 22l5.27-1.3A9.95 9.95 0 1 0 12 2.05z"/><path fill="#ffffff" d="M15.9 13.72c-.25-.13-1.46-.72-1.69-.8-.23-.08-.4-.13-.56.13-.17.25-.65.8-.8.97-.14.17-.29.19-.54.06-.25-.13-.94-.35-1.79-1.11-.66-.59-1.1-1.32-1.23-1.57-.13-.25-.02-.38.11-.5.11-.11.25-.29.37-.43.12-.14.16-.25.25-.42.08-.17.04-.31-.02-.43-.06-.13-.56-1.34-.77-1.83-.2-.48-.4-.42-.56-.43h-.47c-.17 0-.43.06-.66.31-.23.25-.86.84-.86 2.05 0 1.21.88 2.38 1 2.55.13.17 1.74 2.66 4.21 3.63 2.47.97 2.47.65 2.92.61.45-.04 1.45-.59 1.65-1.16.2-.57.2-1.06.14-1.16-.06-.1-.23-.16-.47-.29z"/></svg>
          <span>واتساب</span>
        </a>
      </div>
    </div>`;

/* شاشة خدمة العملاء */
async function supportView() {
  const u = state.user || {};
  // التحية على توقيت القاهرة من السيرفر، مش ساعة الجهاز
  let hour = new Date().getHours();
  try { const t = await api('/api/time'); if (t && Number.isFinite(t.hour)) hour = t.hour; } catch (e) { /* ساعة الجهاز كخطة بديلة */ }
  const greet = hour < 12 ? 'صباح الخير' : 'مساء الخير';
  const guest = !u.role;
  const who = u.role === 'manager' ? `${u.name || ''} من ${u.companyName || ''}`.trim() : String(u.name || '').trim();
  const text = guest ? `${greet}، أنا عندي استفسار عن التطبيق` : `${greet}، أنا ${who}`.trim();
  const wa = 'https://wa.me/201121156900?text=' + encodeURIComponent(text);
  app.innerHTML = `
  <div class="screen" id="support-scr">
    <div class="topbar" style="border-radius:0 0 22px 22px">
      <div class="topbar-row">
        <button class="link" style="color:#fff" data-act="back">‹ رجوع</button>
        <div class="brand-title">خدمة العملاء</div>
        <span style="width:50px"></span>
      </div>
    </div>
    <div class="card" style="text-align:center;padding:26px 18px">
      <div style="margin-bottom:10px"><svg width="54" height="54" viewBox="0 0 24 24" fill="none" stroke="#f1d98a" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 13.5v-1.7a8 8 0 0 1 16 0v1.7"/><rect x="2.4" y="13" width="4.2" height="6.2" rx="1.7"/><rect x="17.4" y="13" width="4.2" height="6.2" rx="1.7"/><path d="M19.5 19.2v.5a2.3 2.3 0 0 1-2.3 2.3H13"/></svg></div>
      <h3 style="margin-bottom:8px">إحنا معاك، اختار اللي يناسبك</h3>
      <p class="muted small" style="line-height:1.9;margin-bottom:18px">كلمنا على <b dir="ltr" style="color:#f1d98a">01121156900</b> أو راسلنا على واتساب، وهنرد عليك في أقرب وقت.</p>
      <a class="btn" href="tel:+201121156900" style="display:flex;align-items:center;justify-content:center;gap:8px;text-decoration:none;padding:15px 16px">${ICON_PHONE}<span>اتصل بينا</span></a>
      <a class="btn btn-ghost" href="${wa}" target="_blank" rel="noopener" style="display:flex;align-items:center;justify-content:center;gap:8px;text-decoration:none;padding:15px 16px;margin-top:10px">${ICON_WA}<span>واتساب</span></a>
    </div>
  </div>`;
  document.querySelector('[data-act="back"]').onclick = () => history.length > 1 ? history.back() : go(!u.role ? '#/login' : u.role === 'viewer' ? '#/search' : u.role === 'admin' ? '#/admin' : '#/workers');
}

function companyPendingView() {
  const rej = state.user.approval === 'rejected';
  app.innerHTML = `
  <div class="screen" id="co-pend">
    <div class="topbar" style="border-radius:0 0 22px 22px"><div class="topbar-row"><span style="width:50px"></span><div class="brand-title">حساب الشركة</div><span style="width:50px"></span></div></div>
    <div class="card" style="text-align:center;padding:28px 18px">
      <div style="font-size:46px;margin-bottom:10px">${rej ? '🚫' : '⏳'}</div>
      <h3 style="margin-bottom:10px">${rej ? 'الحساب مش معتمد' : 'حسابك في انتظار الموافقة'}</h3>
      <p class="muted small" style="line-height:1.9">${rej ? 'الإدارة ماوافقتش على الحساب ده. كلم إدارة السجل لو محتاج توضيح.' : 'وصلنا تسجيل شركتك، ومستنيين موافقة الإدارة. لما يتوافق عليه هتفتح الشاشة لوحدها وتقدر تضيف عمالك. ممنوع إدخال أي بيانات قبل الموافقة.'}</p>
      <p class="muted small" style="margin-top:10px">الشركة: ${esc(state.user.companyName || '')}</p>
      <p class="muted small">المسؤول: ${esc(state.user.name || '')}</p>
      ${contactBox()}
      <button class="btn btn-ghost" id="co-ref" style="margin-top:16px">تحديث الحالة</button>
      <button class="link" id="co-out" style="margin-top:12px">تسجيل الخروج</button>
    </div>
  </div>`;
  const check = async () => {
    try { const { user } = await api('/api/me'); if (!user) { state.user = null; location.hash = '#/login'; return router(); } if (user.approval !== state.user.approval) { state.user = user; return router(); } } catch (e) { if (e && e.status === 401) { state.user = null; location.hash = '#/login'; return router(); } }
  };
  document.getElementById('co-ref').onclick = check;
  document.getElementById('co-out').onclick = async () => { await api('/api/auth/logout', { method: 'POST' }).catch(() => {}); state.user = null; location.hash = '#/login'; router(); };
  if (!rej) { const t = setInterval(() => { if (!document.getElementById('co-pend')) { clearInterval(t); return; } check(); }, 8000); }
}

const TERMS = [
  ['أولاً: طبيعة التطبيق', ['التطبيق أداة تقنية لحفظ البيانات فقط. مالك التطبيق ليس طرفاً في علاقة العمل بين المسؤول والعمال، ولا يراجع ولا يضمن صحة البيانات المدخلة.']],
  ['ثانياً: التزامات المسؤول (مدير الشركة)', [
    'أنت المسؤول الوحيد عن الحصول على موافقة كتابية صريحة وموقّعة من كل عامل قبل إدخال بياناته أو صورة بطاقته في التطبيق، توضح أن البيانات ستُحفظ في التطبيق وتُعرض على حسابات البحث والإدارة.',
    'تحتفظ بأصل الموافقات وتقدمها عند طلب أي جهة رسمية أو مالك التطبيق.',
    'تُدخل بيانات صحيحة فقط لعمال شركتك أنت.',
    'لا تُدخل بيانات شخص دون موافقته، أو أقل من 18 سنة، أو بيانات مزوّرة.',
    'إذا سحب عامل موافقته أو طلب تعديل بياناته أو حذفها، تتصرف فوراً وتبلّغ مالك التطبيق.',
    'تحافظ على سرية بيانات دخولك ولا تشارك كلمة السر مع أحد. وأي إجراء يتم من حسابك يُحسب عليك.',
    'تلتزم بالقوانين المعمول بها في مصر، ومنها قانون حماية البيانات الشخصية.']],
  ['ثالثاً: استخدام البيانات', [
    'تُعرض البيانات على حسابات البحث والإدارة فقط، ولا يستخدمها مالك التطبيق لغير تشغيل التطبيق.',
    'رقم الهاتف لا يظهر لحسابات البحث.',
    'يجوز لمالك التطبيق الإفصاح عن البيانات للجهات الرسمية إذا طلب القانون ذلك.']],
  ['رابعاً: إخلاء المسؤولية', [
    'مالك التطبيق غير مسؤول عن أي ضرر ينتج عن بيانات أدخلها المسؤول، أو عن غياب موافقة العامل، أو عن استخدام المسؤول للتطبيق بشكل مخالف.',
    'أي مطالبة أو شكوى أو دعوى من عامل أو غيره بسبب بيانات المسؤول يتحملها المسؤول، ويعوّض مالك التطبيق عن أي خسارة أو تكلفة بسببها.',
    'التطبيق يعمل "كما هو"، ولا يوجد ضمان لعمله دون أعطال أو انقطاع، ولا ضمان ضد فقدان البيانات رغم النسخ الاحتياطي.',
    'مالك التطبيق غير مسؤول عن استخدام جهات البحث للبيانات بعد الاطلاع عليها.']],
  ['خامساً: الإيقاف', ['لمالك التطبيق الحق في إيقاف أو حذف أي حساب يخالف هذه الشروط دون إنذار مسبق.']],
  ['سادساً: التعديل والقبول', [
    'يجوز تعديل هذه الشروط، وأي تعديل يتطلب موافقتك من جديد.',
    'بتعليم المربع تقر بأنك قرأت الشروط وفهمتها ووافقت عليها بالكامل، وأنك ستلتزم بجمع الموافقات الكتابية من العمال.']]
];

function showTerms() {
  const wrap = document.createElement('div');
  wrap.className = 'sheet-wrap';
  wrap.innerHTML = `<div class="sheet" style="max-height:85vh;overflow:auto"><h3>الشروط والأحكام والضوابط</h3>
    ${TERMS.map(([h, items]) => `<div style="font-weight:700;margin:12px 0 4px">${h}</div>` + (items.length === 1 ? `<p style="margin:0 0 6px;line-height:1.9">${items[0]}</p>` : `<ol style="margin:0;padding-inline-start:20px;line-height:1.9;font-size:13.5px">${items.map((t) => `<li>${t}</li>`).join('')}</ol>`)).join('')}
    <button class="btn btn-red" id="terms-ok" style="margin-top:14px">فهمت</button></div>`;
  document.body.appendChild(wrap);
  wrap.onclick = (e) => { if (e.target === wrap) wrap.remove(); };
  wrap.querySelector('#terms-ok').onclick = () => wrap.remove();
}

function termsGateView() {
  app.innerHTML = `
  <div class="screen">
    <div class="topbar" style="border-radius:0 0 22px 22px"><div class="topbar-row"><span style="width:50px"></span><div class="brand-title">الشروط والأحكام</div><span style="width:50px"></span></div></div>
    <div class="card">
      <p class="muted small" style="margin-bottom:14px;line-height:1.8">لازم توافق على الشروط والأحكام والضوابط قبل ما تكمل استخدام التطبيق.</p>
      <label class="terms-row"><input type="checkbox" id="terms-chk"><span>الموافقة على <a href="#" id="terms-open" class="terms-link">الشروط والأحكام والضوابط</a></span></label>
      <button class="btn btn-red" id="terms-go" disabled style="margin-top:14px">متابعة</button>
      <button class="link" id="terms-out" style="margin-top:12px">تسجيل الخروج</button>
    </div>
  </div>`;
  const chk = document.getElementById('terms-chk'), go_ = document.getElementById('terms-go');
  chk.onchange = () => { go_.disabled = !chk.checked; };
  document.getElementById('terms-open').onclick = (e) => { e.preventDefault(); showTerms(); };
  document.getElementById('terms-out').onclick = async () => { await api('/api/auth/logout', { method: 'POST' }).catch(() => {}); state.user = null; location.hash = '#/login'; router(); };
  go_.onclick = async () => {
    go_.disabled = true;
    try { const { user } = await api('/api/auth/accept-terms', { method: 'POST', body: { accept: true } }); state.user = user; location.hash = '#/workers'; router(); }
    catch (err) { toast(err.message, true); go_.disabled = false; }
  };
}

function registerView() {
  app.innerHTML = `
  <div class="screen">
    <div class="topbar" style="border-radius:0 0 22px 22px">
      <div class="topbar-row">
        <button class="link" style="color:#fff" data-act="back">‹ رجوع</button>
        <div class="brand-title">تسجيل شركة جديدة</div>
        <div style="width:52px"></div>
      </div>
    </div>
    <div class="card">
      <p class="muted small" style="margin-bottom:16px">سجّل بياناتك مرة واحدة، وبعدها تقدر تدخل بالإيميل وكلمة السر وتضيف عاملين شركتك.</p>
      <form id="reg-form" novalidate>
        <div class="field" data-f="name"><label>الاسم بالكامل</label><input name="name" autocomplete="name" placeholder="مثال: محمد أحمد علي"><div class="err"></div></div>
        <div class="field" data-f="companyName"><label>اسم الشركة</label><input name="companyName" placeholder="مثال: شركة النور للمقاولات"><div class="err"></div></div>
        <div class="field" data-f="companyAddress"><label>عنوان الشركة</label><input name="companyAddress" placeholder="مثال: شرم الشيخ - شارع الجيش - برج النور"><div class="err"></div></div>
        <div class="field" data-f="nationalId"><label>الرقم القومي <span class="hint">14 رقم</span></label><input name="nationalId" inputmode="numeric" maxlength="14" dir="ltr" placeholder="29001011234567"><div class="err"></div></div>
        <div class="field" data-f="residence"><label>محل الإقامة</label><input name="residence" placeholder="مثال: شرم الشيخ - جنوب سيناء"><div class="err"></div></div>
        <div class="field" data-f="city"><label>المدينة بجنوب سيناء</label><select name="city">${cityOptions('')}</select><div class="err"></div></div>
        <div class="field" data-f="phone"><label>رقم الهاتف المحمول <span class="hint">11 رقم</span></label><input name="phone" inputmode="tel" maxlength="11" dir="ltr" placeholder="01012345678"><div class="err"></div></div>
        <div class="field" data-f="email"><label>البريد الإلكتروني</label><input name="email" type="email" dir="ltr" placeholder="name@company.com"><div class="err"></div></div>
        <div class="field" data-f="password"><label>كلمة السر <span class="hint">8 حروف على الأقل</span></label><input name="password" type="password" placeholder="••••••••"><div class="err"></div></div>
        <div class="section-title"><span>صور بطاقة المسؤول</span></div>
        <div class="row" style="gap:12px;margin-bottom:6px">
          <div class="field" data-f="idFront" style="margin:0">
            <label>الوجه (أمام) <span class="hint">مطلوب</span></label>
            <div class="upload" id="rup-front" data-side="front" role="button" tabindex="0"><span class="uico">📷</span><span class="utext">التقط أو ارفع صورة</span></div>
            <div class="err"></div>
          </div>
          <div class="field" data-f="idBack" style="margin:0">
            <label>الضهر (خلف) <span class="hint">مطلوب</span></label>
            <div class="upload" id="rup-back" data-side="back" role="button" tabindex="0"><span class="uico">📷</span><span class="utext">التقط أو ارفع صورة</span></div>
            <div class="err"></div>
          </div>
        </div>
        <p class="muted small" style="margin:0 0 14px;line-height:1.8">بطاقتك مطلوبة للتحقق من هويتك، وبتظهر للإدارة وحسابات البحث.</p>
        <p class="muted small" style="margin:6px 0 12px;line-height:1.8">بتسجيلك بتوافق إن بياناتك وبيانات العاملين (بما فيها صور البطاقات) تتستخدم لأغراض التسجيل والتحقق فقط، ومش بتتشارك مع أي جهة تانية. تقدر تطلب تعديل أو حذف بياناتك من إدارة السجل في أي وقت. وكل حساب خاص بصاحبه، ممنوع مشاركة الإيميل أو كلمة السر مع حد.</p>
        <div class="field" data-f="terms"><label class="terms-row"><input type="checkbox" name="acceptTerms" id="reg-terms"><span>الموافقة على <a href="#" id="terms-open" class="terms-link">الشروط والأحكام والضوابط</a></span></label><div class="err"></div></div>
        <button class="btn btn-red" type="submit" id="reg-btn">إنشاء الحساب</button>
      </form>
    </div>
    <div class="auth-foot">بتسجيلك أنت مسؤول عن الحصول على موافقة العاملين على تسجيل بياناتهم.</div>
  </div>`;

  document.querySelector('[data-act="back"]').onclick = () => go('#/login');
  document.getElementById('terms-open').onclick = (e) => { e.preventDefault(); showTerms(); };
  const rphotos = { front: null, back: null };
  app.querySelectorAll('.upload[data-side]').forEach((box) => {
    box.onclick = async () => {
      const dataUrl = await captureCard(box.dataset.side === 'front' ? 'وش البطاقة' : 'ضهر البطاقة');
      if (!dataUrl) return;
      rphotos[box.dataset.side] = dataUrl;
      box.classList.add('has');
      box.querySelector('.uico')?.remove();
      let img = box.querySelector('img');
      if (!img) { img = document.createElement('img'); box.prepend(img); }
      img.src = dataUrl;
      const t = box.querySelector('.utext');
      if (t) t.textContent = 'تم اختيار الصورة — اضغط للتغيير';
      const f = box.closest('.field'); if (f) { f.classList.remove('invalid'); const er = f.querySelector('.err'); if (er) er.textContent = ''; }
    };
  });
  const form = document.getElementById('reg-form');
  form.onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    const body = Object.fromEntries(fd.entries());
    body.acceptTerms = document.getElementById('reg-terms').checked;
    const errs = checkRegister(body);
    if (!showFieldErrors(form, errs)) {
      toast(Object.values(errs)[0], true);
      return;
    }
    if (!rphotos.front || !rphotos.back) {
      const key = !rphotos.front ? 'idFront' : 'idBack';
      const f = form.querySelector(`[data-f="${key}"]`);
      if (f) { f.classList.add('invalid'); f.querySelector('.err').textContent = 'صور بطاقة المسؤول (وش وضهر) مطلوبة'; }
      toast('صور بطاقة المسؤول (وش وضهر) مطلوبة', true);
      return;
    }
    body.idFront = rphotos.front;
    body.idBack = rphotos.back;
    const btn = document.getElementById('reg-btn');
    btn.disabled = true; btn.textContent = 'جاري التسجيل…';
    try {
      const { user } = await api('/api/auth/register', { method: 'POST', body });
      state.user = user;
      toast('تم إنشاء الحساب');
      go('#/workers');
    } catch (err) {
      if (err.field) {
        const f = form.querySelector(`[data-f="${err.field}"]`);
        if (f) { f.classList.add('invalid'); f.querySelector('.err').textContent = err.message; }
      }
      toast(err.message, true);
      btn.disabled = false; btn.textContent = 'إنشاء الحساب';
    }
  };
}

/* ------------------------------ مسؤول الشركة ------------------------------ */

async function workersView() {
  app.innerHTML = `${topbar('WSS', 'جاري التحميل…')}<div class="empty">تحميل…</div>`;
  const [{ workers, dismissed = [] }, rem] = await Promise.all([api('/api/workers'), api('/api/reminders').catch(() => ({ items: [] }))]);
  state.workers = workers;
  const list = workers;
  const remHtml = (rem.items || []).length ? `<div class="section-title"><span>🔔 تنبيهات كارنيه البحث</span><span class="count">${rem.items.length}</span></div><div class="pad">${rem.items.map((r) => `<div class="card" data-worker="${r.workerId}" style="padding:12px;margin-bottom:8px;border-right:4px solid ${r.kind === 'expired' ? '#d7263d' : '#b26a00'};cursor:pointer"><b>${esc(r.title)}</b><div class="muted small" style="margin-top:4px;line-height:1.7">${esc(r.body)}</div></div>`).join('')}</div>` : '';

  app.innerHTML = `
  <div class="screen">
    ${topbar(state.user.companyName || 'شركتي', `${workers.length} عامل مسجّل`)}
    ${remHtml}
    <div class="section-title"><span>العاملين</span><span class="count">${list.length}</span></div>
    <div class="pad">
      ${list.length ? `<a class="btn btn-ghost btn-sm" style="display:block;text-align:center;text-decoration:none;margin-bottom:12px" href="/api/workers/export.csv" download>⬇ تحميل بيانات كل العاملين (ملف CSV)</a>` : ''}
      ${list.length ? list.map(workerRow).join('') : `<div class="empty"><div class="eico">🗂️</div><p>لسه مفيش عاملين. اضغط «إضافة عامل» وابدأ.</p></div>`}
    </div>
    ${dismissed.length ? `<div class="section-title"><span>المفصولين</span><span class="count">${dismissed.length}</span></div><div class="pad">${dismissed.map((w) => workerRow(w).replace('data-worker="', 'data-dismissed="')).join('')}<p class="muted small">اضغط على العامل المفصول لو عايز تعيد تعيينه.</p></div>` : ''}
    <button class="fab" data-act="add">＋ إضافة عامل</button>
  </div>`;

  document.querySelectorAll('[data-dismissed]').forEach((el) => { el.onclick = () => go('#/worker/' + el.dataset.dismissed + '/edit'); });
  document.querySelector('[data-act="add"]').onclick = () => go('#/worker/new');
  document.querySelector('[data-act="menu"]').onclick = () => accountSheet();
  document.querySelectorAll('[data-worker]').forEach((el) => {
    el.onclick = () => go('#/worker/' + el.dataset.worker);
  });
}

function workerRow(w) {
  return `
  <div class="worker${expCls(w)}" data-worker="${w.id}">
    <div class="wavatar">${esc(initials(w.name))}</div>
    <div class="worker-main">
      <div class="worker-name">${esc(w.name)}</div>
      <div class="worker-meta">${esc(w.job)} · ${esc(w.nationalId)}</div>
      <div class="worker-meta">${esc(w.residence || '')}${w.city ? ' · ' + esc(w.city) : ''}</div>
      <div class="worker-meta">${esc(w.address || '')}</div>
      ${searchCardChip(w)}${statusChip(w)}
    </div>
    <div class="chev">›</div>
  </div>`;
}

async function workerFormView(id) {
  let w = { name: '', job: '', residence: '', city: '', nationalId: '', address: '', maritalStatus: '', phone: '', companyName: state.user.companyName || '' };
  if (id) {
    const res = await api('/api/workers/' + id);
    w = res.worker;
  }
  const marital = ['أعزب', 'متزوج', 'مطلق', 'أرمل'];
  app.innerHTML = `
  <div class="screen">
    <div class="topbar" style="border-radius:0 0 22px 22px">
      <div class="topbar-row">
        <button class="link" style="color:#fff" data-act="back">‹ رجوع</button>
        <div class="brand-title">${id ? 'تعديل بيانات العامل' : 'إضافة عامل جديد'}</div>
        <div style="width:52px"></div>
      </div>
    </div>
    <form id="wform" novalidate>
      <div class="card">
        <div class="field" data-f="name"><label>اسم العامل</label><input name="name" value="${esc(w.name)}" placeholder="الاسم بالكامل"><div class="err"></div></div>
        <div class="row">
          <div class="field" data-f="job"><label>الوظيفة</label><input name="job" value="${esc(w.job)}" placeholder="مثال: فني كهرباء"><div class="err"></div></div>
          <div class="field" data-f="maritalStatus"><label>الحالة الاجتماعية</label>
            <select name="maritalStatus">
              <option value="">اختر</option>
              ${marital.map((m) => `<option ${w.maritalStatus === m ? 'selected' : ''}>${m}</option>`).join('')}
            </select><div class="err"></div></div>
        </div>
        <div class="field" data-f="nationalId"><label>الرقم القومي <span class="hint">14 رقم</span></label><input name="nationalId" inputmode="numeric" maxlength="14" dir="ltr" value="${esc(w.nationalId)}"><div class="err"></div></div>
        <div class="field" data-f="residence"><label>محل الإقامة</label><input name="residence" value="${esc(w.residence)}" placeholder="مثال: شرم الشيخ - جنوب سيناء"><div class="err"></div></div>
        <div class="field" data-f="city"><label>المدينة بجنوب سيناء${id ? '' : ' <span class="hint">مطلوب</span>'}</label><select name="city">${cityOptions(w.city || '')}</select><div class="err"></div></div>
        <div class="field" data-f="address"><label>عنوان السكن <span class="hint">بالتفصيل</span></label><input name="address" value="${esc(w.address)}" placeholder="الشارع - رقم العمارة - الدور"><div class="err"></div></div>
        <div class="row">
          <div class="field" data-f="phone"><label>رقم الهاتف <span class="hint">11 رقم</span></label><input name="phone" inputmode="tel" maxlength="11" dir="ltr" value="${esc(w.phone)}"><div class="err"></div></div>
          <div class="field"><label>اسم الشركة</label><div style="padding:11px 12px;border:1px dashed rgba(212,175,55,.55);border-radius:12px;background:rgba(255,255,255,.05);color:#d8c98f">${esc(state.user.companyName || w.companyName || '')}</div><div class="hint" style="margin-top:4px">بيتحدد من حسابك، مينفعش يتغير من هنا</div></div>
        </div>
      </div>

      <div class="section-title"><span>صور بطاقة الرقم القومي</span></div>
      <div class="card">
        <div class="row" style="gap:12px">
          <div class="field" data-f="idFront" style="margin:0">
            <label>الوجه (أمام)</label>
            <div class="upload ${id && w.idFront ? 'has' : ''}" id="up-front" data-side="front" role="button" tabindex="0">
              <span class="uico">📷</span><span class="utext">${id && w.idFront ? 'صورة محفوظة — اضغط للتغيير' : 'التقط أو ارفع صورة'}</span>
            </div>
            <div class="err"></div>
          </div>
          <div class="field" data-f="idBack" style="margin:0">
            <label>الضهر (خلف)</label>
            <div class="upload ${id && w.idBack ? 'has' : ''}" id="up-back" data-side="back" role="button" tabindex="0">
              <span class="uico">📷</span><span class="utext">${id && w.idBack ? 'صورة محفوظة — اضغط للتغيير' : 'التقط أو ارفع صورة'}</span>
            </div>
            <div class="err"></div>
          </div>
        </div>
        <p class="muted small" style="margin-top:10px">الصور تتحفظ على السيرفر ومحدش يشوفها غيرك.</p>
      </div>

      <div class="pad">
        <button class="btn btn-red" type="submit" id="wbtn">${id ? 'حفظ التعديلات' : 'حفظ بيانات العامل'}</button>
        ${id && !state.user.isHelper ? (w.status === 'terminated' ? `<button class="btn btn-red" type="button" id="rehirebtn" style="margin-top:10px">إعادة تعيين</button>` : `<button class="btn btn-danger" type="button" id="termbtn" style="margin-top:10px">تم فصله</button>`) : ''}
      </div>
      <div style="height:24px"></div>
    </form>
  </div>`;

  document.querySelector('[data-act="back"]').onclick = () => history.length > 1 ? history.back() : go('#/workers');

  const photos = { front: null, back: null };
  app.querySelectorAll('.upload[data-side]').forEach((box) => {
    box.onclick = async () => {
      const dataUrl = await captureCard(box.dataset.side === 'front' ? 'وش البطاقة' : 'ضهر البطاقة');
      if (!dataUrl) return;
      photos[box.dataset.side] = dataUrl;
      box.classList.add('has');
      box.querySelector('.uico')?.remove();
      let img = box.querySelector('img');
      if (!img) { img = document.createElement('img'); box.prepend(img); }
      img.src = dataUrl;
      const t = box.querySelector('.utext');
      if (t) t.textContent = 'تم اختيار الصورة — اضغط للتغيير';
    };
  });

  const form = document.getElementById('wform');
  form.onsubmit = async (e) => {
    e.preventDefault();
    form.querySelectorAll('.field').forEach((f) => f.classList.remove('invalid'));
    const body = Object.fromEntries(new FormData(form).entries());
    if (photos.front) body.idFront = photos.front;
    if (photos.back) body.idBack = photos.back;
    const errs = checkWorker(body, { requireCity: !id, originalNid: id ? w.nationalId : '' });
    if (!id) { if (!body.idFront) errs.idFront = 'صورة وجه البطاقة مطلوبة'; if (!body.idBack) errs.idBack = 'صورة ضهر البطاقة مطلوبة'; }
    if (!showFieldErrors(form, errs)) {
      toast(Object.values(errs)[0], true);
      return;
    }
    const btn = document.getElementById('wbtn');
    btn.disabled = true; btn.textContent = 'جاري الحفظ…';
    try {
      if (id) await api('/api/workers/' + id, { method: 'PUT', body });
      else await api('/api/workers', { method: 'POST', body });
      toast(id ? 'تم حفظ التعديلات' : 'تم إضافة العامل');
      go('#/workers');
    } catch (err) {
      if (err.field) {
        const f = form.querySelector(`[data-f="${err.field}"]`);
        if (f) { f.classList.add('invalid'); const e = f.querySelector('.err'); if (e) e.textContent = err.message; }
      }
      toast(err.message, true);
      btn.disabled = false; btn.textContent = id ? 'حفظ التعديلات' : 'حفظ بيانات العامل';
    }
  };

  const reh = document.getElementById('rehirebtn');
  if (reh) reh.onclick = () => {
    const today = new Date(); today.setMinutes(today.getMinutes() - today.getTimezoneOffset());
    const iso = today.toISOString().slice(0, 10);
    const wrap = document.createElement('div'); wrap.className = 'sheet-wrap';
    wrap.innerHTML = `<div class="sheet"><h3>إعادة تعيين العامل؟</h3><p>${esc(w.name)} هيرجع «على رأس العمل» بنفس بياناته وصور بطاقته، وتاريخ الفصل القديم هيفضل محفوظ في سجله.</p>
      <label class="scard-hint" style="display:block;font-weight:700;margin-top:6px">تاريخ إعادة التعيين</label>
      <input id="rehireDate" type="date" value="${iso}" max="${iso}" style="width:100%;padding:11px 12px;border:1px solid #dfe6ee;border-radius:12px;margin:6px 0 12px;font:inherit">
      <button class="btn btn-red" data-a="yes">تأكيد إعادة التعيين</button><button class="btn btn-ghost" data-a="no" style="margin-top:10px">إلغاء</button></div>`;
    document.body.appendChild(wrap);
    wrap.querySelector('[data-a="no"]').onclick = () => wrap.remove();
    wrap.querySelector('[data-a="yes"]').onclick = async () => {
      const d = wrap.querySelector('#rehireDate').value;
      try {
        await api('/api/workers/' + id + '/rehire', { method: 'POST', body: { rehiredAt: d } });
        wrap.remove(); toast('تم إعادة تعيين العامل'); go('#/workers');
      } catch (err) { toast(err.message, true); }
    };
  };

  const term = document.getElementById('termbtn');
  if (term) term.onclick = () => {
    const today = new Date(); today.setMinutes(today.getMinutes() - today.getTimezoneOffset());
    const iso = today.toISOString().slice(0, 10);
    const wrap = document.createElement('div'); wrap.className = 'sheet-wrap';
    wrap.innerHTML = `<div class="sheet"><h3>تسجيل فصل العامل؟</h3><p>${esc(w.name)} هيتشال من قائمة العاملين الحاليين، وسجله وصور بطاقته هتفضل محفوظة وبتظهر للإدارة والبحث بحالة «مفصول».</p>
      <label class="scard-hint" style="display:block;font-weight:700;margin-top:6px">تاريخ الفصل</label>
      <input id="termDate" type="date" value="${iso}" max="${iso}" style="width:100%;padding:11px 12px;border:1px solid #dfe6ee;border-radius:12px;margin:6px 0 12px;font:inherit">
      <button class="btn btn-danger" data-a="yes">تسجيل الفصل</button><button class="btn btn-ghost" data-a="no" style="margin-top:10px">إلغاء</button></div>`;
    document.body.appendChild(wrap);
    wrap.querySelector('[data-a="no"]').onclick = () => wrap.remove();
    wrap.querySelector('[data-a="yes"]').onclick = async () => {
      const d = wrap.querySelector('#termDate').value;
      try {
        await api('/api/workers/' + id + '/terminate', { method: 'POST', body: { terminatedAt: d } });
        wrap.remove(); toast('تم تسجيل فصل العامل'); go('#/workers');
      } catch (err) { toast(err.message, true); }
    };
  };
}

async function companyView(id) {
  const { company: c } = await api('/api/companies/' + id);
  const isViewer = state.user.role === 'viewer';
  app.innerHTML = `
  <div class="screen">
    <div class="topbar" style="border-radius:0 0 22px 22px">
      <div class="topbar-row">
        <button class="link" style="color:#fff" data-act="back">‹ رجوع</button>
        <div class="brand-title">بيانات المسؤول عن الشركة</div>
        <span style="width:50px"></span>
      </div>
    </div>
    <div class="card">
      <div class="detail-head">
        <div class="wavatar">${esc(initials(c.companyName))}</div>
        <div>
          <div style="font-size:18px; font-weight:700">${esc(c.companyName)}</div>
          <div class="muted small">${c.workers} عامل · على رأس العمل ${c.workersActive}</div>
        </div>
      </div>
      <div class="divider"></div>
      ${kv('اسم المسؤول', c.managerName)}
      ${state.user.role === 'admin' ? kv('الرقم القومي', c.nationalId || '—') : `<div class="kv"><span class="k">الرقم القومي</span><span class="v" id="mgr-nid">${esc(c.hasMgrPhotos ? maskNid(c.nationalId) : (c.nationalId || '—'))}</span></div>`}
      ${kv('محل الإقامة', c.residence || '—')}
      ${kv('المدينة بجنوب سيناء', c.city || '—')}
      ${isViewer ? '' : kv('رقم الهاتف', c.phone || '—')}
      ${kv('البريد الإلكتروني', c.email || '—')}
      ${kv('عنوان الشركة', c.companyAddress || '—')}
      ${kv('حالة الحساب', c.active ? 'مفعّل' : 'موقوف')}
      ${kv('تاريخ التسجيل', c.createdAt ? fmtDate(c.createdAt) : '—')}
    </div>
    <div class="section-title"><span>بطاقة مسؤول الشركة</span></div>
    <div class="card">
      ${c.hasMgrPhotos ? `<div class="id-photos locked" id="mgrph">
        <div class="id-photo"><img data-side="front" alt="وجه بطاقة المسؤول"><span class="tag">الوجه</span></div>
        <div class="id-photo"><img data-side="back" alt="ضهر بطاقة المسؤول"><span class="tag">الضهر</span></div>
        <button class="btn btn-sm idph-show" id="mgrph-show">👁 عرض البطاقة</button>
      </div>` : '<p class="muted small">مفيش بطاقة مسجلة للمسؤول.</p>'}
    </div>
    ${state.user.role === 'admin' ? '<div class="pad"><button class="btn btn-danger" id="del-co" style="margin-top:14px">🗑 حذف الشركة</button></div>' : ''}
    <div style="height:30px"></div>
  </div>`;
  document.querySelector('[data-act="back"]').onclick = () => goReplace(state.user.role === 'admin' ? '#/admin' : '#/search');
  const mgrBtn = document.getElementById('mgrph-show');
  if (mgrBtn) {
    mgrBtn.onclick = async () => {
      mgrBtn.disabled = true; mgrBtn.textContent = '… بيتم العرض';
      await loadCompanyPhotos(c.id);
      document.getElementById('mgrph').classList.remove('locked');
      const mn = document.getElementById('mgr-nid'); if (mn) mn.textContent = c.nationalId || '—';
      mgrBtn.remove();
      toast('تم تسجيل العرض في سجل الإدارة');
    };
    document.querySelectorAll('#mgrph .id-photo img').forEach((im, i) => {
      lockImage(im);
      im.onerror = async () => { const u = await mgrPhotoLink(c.id, im.dataset.side, true); if (u) im.src = u; };
      im.onclick = () => {
        if (document.getElementById('mgrph').classList.contains('locked')) return;
        openPhotoViewer([
          { get: () => mgrPhotoLink(c.id, 'front', true), label: 'وجه بطاقة المسؤول' },
          { get: () => mgrPhotoLink(c.id, 'back', true), label: 'ضهر بطاقة المسؤول' }
        ], i);
      };
    });
  }
  const dco = document.getElementById('del-co'); if (dco) dco.onclick = () => deleteSheet('company', id, c.companyName, c.workers, () => { state.tab = 'trash'; go('#/admin'); adminView(); });
}

function historyBlock(w){
  const h = (w.history || []).slice().sort((x,y)=> String(x.at).localeCompare(String(y.at)));
  if (!h.length) return '';
  return `<div class="section-title"><span>سجل الفصل وإعادة التعيين</span></div><div class="card">${h.map((e)=>`<div class="kv"><span class="k">${e.type==='rehired'?'إعادة تعيين':'فصل'}</span><span class="v">${fmtDate(e.at)}${e.by?' · '+esc(e.by):''}</span></div>`).join('')}</div>`;
}
async function workerDetailView(id) {
  const { worker: w } = await api('/api/workers/' + id);
  app.innerHTML = `
  <div class="screen">
    <div class="topbar" style="border-radius:0 0 22px 22px">
      <div class="topbar-row">
        <button class="link" style="color:#fff" data-act="back">‹ رجوع</button>
        <div class="brand-title">بيانات العامل</div>
        ${state.user.role === 'viewer' ? '<span style="width:50px"></span>' : '<button class="link" style="color:#fff" data-act="edit">تعديل</button>'}
      </div>
    </div>
    <div class="card">
      <div class="detail-head">
        <div class="wavatar">${esc(initials(w.name))}</div>
        <div>
          <div style="font-size:18px; font-weight:700">${esc(w.name)}</div>
          <div class="muted small">${esc(w.job)} · ${esc(w.companyName)}</div>
        </div>
      </div>
      <div class="divider"></div>
      ${state.user.role === 'admin' ? kv('الرقم القومي', w.nationalId) : `<div class="kv"><span class="k">الرقم القومي</span><span class="v" id="nid-val">${esc(maskNid(w.nationalId))}</span></div>`}
      ${kv('محل الإقامة', w.residence)}
      ${kv('المدينة بجنوب سيناء', w.city || '—')}
      ${kv('عنوان السكن', w.address)}
      ${kv('الحالة الاجتماعية', w.maritalStatus)}
      ${state.user.role === 'viewer' ? '' : kv('رقم الهاتف', w.phone)}
      ${kv('الشركة', w.companyName)}
      ${kv('عنوان الشركة', w.companyAddress || '—')}
      ${kv('الحالة', w.status === 'terminated' ? `مفصول بتاريخ ${fmtDate(w.terminatedAt)}` : 'على رأس العمل')}
      ${kv('أضيف بواسطة', w.createdBy)}
      ${kv('تاريخ الإضافة', fmtDate(w.createdAt))}
    </div>
    ${searchCardBlock(w)}
    ${historyBlock(w)}
    <div class="section-title"><span>بطاقة الرقم القومي</span></div>
    <div class="card">
      <div class="id-photos locked" id="idph">
        <div class="id-photo"><img data-side="front" alt="وجه البطاقة"><span class="tag">الوجه</span></div>
        <div class="id-photo"><img data-side="back" alt="ضهر البطاقة"><span class="tag">الضهر</span></div>
        <button class="btn btn-sm idph-show" id="idph-show">👁 عرض البطاقة</button>
      </div>
    </div>
    ${state.user.role === 'admin' ? '<div class="pad"><button class="btn btn-danger" id="del-w" style="margin-top:14px">🗑 حذف العامل</button></div>' : ''}
    <div style="height:30px"></div>
  </div>`;
  const dw = document.getElementById('del-w'); if (dw) dw.onclick = () => deleteSheet('worker', id, w.name, 0, () => { state.tab = 'trash'; go('#/admin'); adminView(); });
  document.querySelector('[data-act="back"]').onclick = () => { const back = state.workerBack; state.workerBack = null; goReplace(back || (state.user.role === 'admin' ? '#/admin' : state.user.role === 'viewer' ? '#/search' : '#/workers')); };
  const editBtn = document.querySelector('[data-act="edit"]'); if (editBtn) editBtn.onclick = () => go('#/worker/' + id + '/edit');
  const showBtn = document.getElementById('idph-show');
  if (showBtn) showBtn.onclick = async () => {
    showBtn.disabled = true;
    showBtn.textContent = '… بيتم العرض';
    await loadCardPhotos(w.id);
    document.getElementById('idph').classList.remove('locked');
    showBtn.remove();
    const nv = document.getElementById('nid-val'); if (nv) nv.textContent = w.nationalId;
    toast('تم تسجيل العرض في سجل الإدارة');
  };
  document.querySelectorAll('.id-photo img').forEach((im, i) => {
    lockImage(im);
    im.style.cursor = 'zoom-in';
    im.onerror = async () => { const u = await photoLink(w.id, im.dataset.side, true); if (u) im.src = u; };
    im.onclick = () => { if (im.closest('.id-photos').classList.contains('locked')) return; openPhotoViewer([
      { get: () => photoLink(w.id, 'front', true), label: 'وجه البطاقة' },
      { get: () => photoLink(w.id, 'back', true), label: 'ضهر البطاقة' }
    ], i); };
  });
  const sv = document.getElementById('scSave');
  if (sv) sv.onclick = async () => { try { await saveCard(id, document.getElementById('scExp').value); workerDetailView(id); } catch (e) { toast(e.message, true); } };
}


/* ===== كارنيه البحث ===== */
function fmtDateAr(iso){
  if(!iso) return '—';
  const d=new Date(iso+'T00:00:00');
  if(isNaN(d)) return iso;
  const m=['يناير','فبراير','مارس','أبريل','مايو','يونيو','يوليو','أغسطس','سبتمبر','أكتوبر','نوفمبر','ديسمبر'];
  return `${d.getDate()} ${m[d.getMonth()]} ${d.getFullYear()}`;
}
function cardState(w){
  if(!w.searchCardExpiry) return {k:'none',label:'مش متسجل',cls:'lock'};
  const exp=new Date(w.searchCardExpiry+'T00:00:00');
  const today=new Date(); today.setHours(0,0,0,0);
  const days=Math.round((exp-today)/86400000);
  if(days<0) return {k:'exp',label:`منتهي منذ ${Math.abs(days)} يوم`,cls:'exp',days};
  if(days<=60) return {k:'soon',label:days===0?'ينتهي النهارده':`ينتهي خلال ${days} يوم`,cls:'soon',days};
  return {k:'ok',label:'ساري',cls:'ok',days};
}
function canEditCard(){ return state.user && (state.user.role==='admin' || state.user.canEditCard); }
function searchCardChip(w){
  const st=cardState(w);
  if(st.k==='none') return '';
  return `<div class="worker-meta"><span class="chip2 ${st.cls}">كارنيه البحث: ${esc(st.label)}</span></div>`;
}
function expCls(w){ return cardState(w).k==='exp' ? ' card-exp' : ''; }
function statusChip(w){
  if((w.status||'active')==='terminated') return `<div class="worker-meta"><span class="chip2 exp">مفصول${w.terminatedAt?' بتاريخ '+fmtDate(w.terminatedAt):''}</span></div>`;
  return `<div class="worker-meta"><span class="chip2 ok">على رأس العمل</span></div>`;
}
async function saveCard(id, val){
  const r = await api(`/api/workers/${id}/search-card`, { method:'PUT', body:{ searchCardExpiry: val || null } });
  toast('تم حفظ تاريخ كارنيه البحث');
  return r.worker;
}
function searchCardBlock(w){
  const st=cardState(w);
  const dateTxt=w.searchCardExpiry?fmtDateAr(w.searchCardExpiry):'—';
  if(!canEditCard()){
    return `
    <div class="section-title"><span>كارنيه البحث</span></div>
    <div class="card">
      <div class="scard">
        <div>
          <div class="scard-date">${esc(dateTxt)}</div>
          <div class="scard-hint">تاريخ انتهاء كارنيه البحث</div>
        </div>
        <span class="chip2 ${st.cls}">${esc(st.label)}</span>
        <span class="chip2 lock">بتتحدد من الإدارة</span>
      </div>
      <div class="scard-hint">التاريخ ده بيتسجل من إدارة السجل فقط، وبيظهر لصاحب الشركة وحسابات البحث للعلم.</div>
    </div>`;
  }
  return `
  <div class="section-title"><span>كارنيه البحث — تعديل الإدارة</span></div>
  <div class="card">
    <div class="scard">
      <div>
        <div class="scard-date">${esc(dateTxt)}</div>
        <div class="scard-hint">تاريخ انتهاء كارنيه البحث الحالي</div>
      </div>
      <span class="chip2 ${st.cls}">${esc(st.label)}</span>
    </div>
    <div class="divider"></div>
    <label class="scard-hint" style="display:block;font-weight:700;color:#0b2239">تحديد تاريخ انتهاء جديد</label>
    <div class="scard" style="margin-top:8px">
      <input id="scExp" type="date" value="${esc(w.searchCardExpiry||'')}" style="flex:1;padding:11px 12px;border:1px solid #dfe6ee;border-radius:12px;background:#f7fafc">
      <button id="scSave" class="btn btn-sm" style="width:auto;padding:11px 18px">حفظ</button>
    </div>
    <div class="scard-hint">الاختيار بيتحفظ على العامل، وصاحب الشركة بيشوف التاريخ بس.</div>
  </div>`;
}

const kv = (k, v) => `<div class="kv"><span class="k">${esc(k)}</span><span class="v">${esc(v || '—')}</span></div>`;

function statusBadges(w) {
  let out = '';
  if (w.status === 'terminated') {
    out += `<span class="badge badge-term">مفصول من ${esc(w.companyName)}${w.terminatedAt ? ' بتاريخ ' + fmtDate(w.terminatedAt) : ''}</span>`;
  }
  if (w.previous) {
    out += `<span class="badge badge-prev">مسجل قبل كده في ${esc((w.previous.companies || []).join('، '))}</span>`;
  }
  return out ? `<div class="badges">${out}</div>` : '';
}

/* ------------------------------ لوحة الإدارة ------------------------------ */


function forgotView() {
  app.innerHTML = `
  <div class="screen">
    <div class="auth-hero"><img class="auth-logo" src="/icons/logo.png" alt="WSS"><h1 class="auth-name">WSS</h1></div>
    <div class="card auth-card">
      <h2 style="font-size:18px; margin-bottom:4px">نسيت كلمة السر أو الإيميل؟</h2>
      <p class="muted small" style="margin-bottom:12px;line-height:1.8">اكتب رقم موبايلك المسجل في الشركة، وهيوصل طلبك لإدارة السجل. هيتواصلوا معاك ويدوك كلمة سر مؤقتة وتغيّرها بعد الدخول.<br>ولو نسيت الإيميل بس: تقدر تدخل برقم الموبايل أو الرقم القومي بدل الإيميل.</p>
      <form id="fg-form" novalidate>
        <div class="field" data-f="phone"><label>رقم الموبايل (المسجل) <span class="hint">11 رقم</span></label><input name="phone" inputmode="tel" maxlength="11" dir="ltr" placeholder="01012345678"><div class="err"></div></div>
        <div class="field" data-f="nationalId"><label>الرقم القومي (اختياري، يساعدنا نتأكد)</label><input name="nationalId" inputmode="numeric" dir="ltr" placeholder="14 رقم"><div class="err"></div></div>
        <div class="field" data-f="name"><label>الاسم أو اسم الشركة (اختياري)</label><input name="name"><div class="err"></div></div>
        <button class="btn btn-red" type="submit" id="fg-btn">إرسال الطلب للإدارة</button>
      </form>
      <div class="divider"></div>
      <button class="btn btn-ghost" data-act="back">رجوع لتسجيل الدخول</button>
    </div>
  </div>`;
  document.querySelector('[data-act="back"]').onclick = () => go('#/login');
  const form = document.getElementById('fg-form');
  form.onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(form); const btn = document.getElementById('fg-btn');
    const phoneErr = RE_PHONE.test(String(fd.get('phone') || '').trim()) ? '' : msgPhone;
    const nidErr = String(fd.get('nationalId') || '').trim() ? nidProblem(fd.get('nationalId')) : '';
    if (phoneErr || nidErr) { const errs = {}; if (phoneErr) errs.phone = phoneErr; if (nidErr) errs.nationalId = nidErr; showFieldErrors(form, errs); return; }
    btn.disabled = true;
    try {
      await api('/api/auth/forgot', { method: 'POST', body: { phone: fd.get('phone'), nationalId: fd.get('nationalId'), name: fd.get('name') } });
      form.innerHTML = '<div class="empty"><div class="eico">✅</div><p style="line-height:1.8">وصل طلبك للإدارة.<br>هيتواصلوا معاك على الموبايل اللي كتبته ويدوك كلمة سر مؤقتة.</p></div>';
    } catch (err) {
      if (err.field) showFieldErrors(form, { [err.field]: err.message }); else toast(err.message, true);
      btn.disabled = false;
    }
  };
}

function passwordView() {
  const forced = state.user && state.user.mustChange;
  app.innerHTML = `
  <div class="screen">
    <div class="auth-hero"><img class="auth-logo" src="/icons/logo.png" alt="WSS"><h1 class="auth-name">WSS</h1></div>
    <div class="card auth-card">
      <h2 style="font-size:18px; margin-bottom:4px">${forced ? 'غيّر كلمة السر المؤقتة' : 'تغيير كلمة السر'}</h2>
      <p class="muted small" style="margin-bottom:12px">${forced ? 'دخلت بكلمة سر مؤقتة. اختار كلمة سر جديدة خاصة بيك (8 حروف أو أرقام على الأقل) عشان تكمل.' : 'اكتب كلمة السر الحالية ثم الجديدة.'}</p>
      <form id="pw-form" novalidate>
        <div class="field" data-f="current"><label>${forced ? 'كلمة السر المؤقتة' : 'كلمة السر الحالية'}</label><input name="current" type="password" autocomplete="current-password"><div class="err"></div></div>
        <div class="field" data-f="password"><label>كلمة السر الجديدة</label><input name="password" type="password" autocomplete="new-password"><div class="err"></div></div>
        <button class="btn btn-red" type="submit" id="pw-btn">حفظ</button>
      </form>
      ${forced ? '' : '<div class="divider"></div><button class="btn btn-ghost" data-act="back">رجوع</button>'}
    </div>
  </div>`;
  const back = document.querySelector('[data-act="back"]'); if (back) back.onclick = () => go(homeRoute(state.user));
  const form = document.getElementById('pw-form');
  form.onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(form); const btn = document.getElementById('pw-btn'); btn.disabled = true;
    try {
      const { user } = await api('/api/auth/change-password', { method: 'POST', body: { current: fd.get('current'), password: fd.get('password') } });
      state.user = user; toast('تم تغيير كلمة السر');
      go(homeRoute(user));
    } catch (err) {
      if (err.field) showFieldErrors(form, { [err.field]: err.message }); else toast(err.message, true);
      btn.disabled = false;
    }
  };
}

async function resetFor(userId, who) {
  confirmSheet('إصدار كلمة سر مؤقتة', `هتتغيّر كلمة سر ${who} فورًا وهيتخرج من أي جهاز. تكمل؟`, async () => {
    try {
      const r = await api(`/api/admin/users/${userId}/reset-password`, { method: 'POST' });
      const wrap = document.createElement('div'); wrap.className = 'sheet-wrap';
      wrap.innerHTML = `<div class="sheet"><h3>كلمة السر المؤقتة</h3>
        <p>${esc(r.name)}${r.companyName ? ' · ' + esc(r.companyName) : ''}</p>
        <div style="font-size:30px;letter-spacing:4px;font-weight:700;text-align:center;direction:ltr;margin:14px 0;user-select:all" id="tmp-pw">${esc(r.tempPassword)}</div>
        <p class="muted small" style="line-height:1.8">اتبعتها له بنفسك (واتساب أو مكالمة). بتظهر مرة واحدة بس. هيدخل بيها بالإيميل <b dir="ltr">${esc(r.email)}</b> أو بالموبايل، وبعدين هيتطلب منه يغيّرها.</p>
        <button class="btn btn-ghost" data-a="copy" style="margin-top:10px">نسخ</button>
        <button class="btn" data-a="close" style="margin-top:10px">تم</button></div>`;
      document.body.appendChild(wrap);
      wrap.querySelector('[data-a="copy"]').onclick = () => { try { navigator.clipboard.writeText(r.tempPassword); toast('اتنسخت'); } catch { toast('انسخها يدويًا', true); } };
      wrap.querySelector('[data-a="close"]').onclick = () => { wrap.remove(); adminView(); };
    } catch (err) { toast(err.message, true); }
  }, 'إصدار');
}

async function renderTermsLog(body) {
  const { items, currentVersion } = await api('/api/admin/terms');
  const fm = (iso) => iso ? new Date(iso).toLocaleString('ar-EG', { timeZone: 'Africa/Cairo', day: 'numeric', month: 'long', year: 'numeric', hour: 'numeric', minute: '2-digit' }) : '';
  body.innerHTML = `<div class="section-title"><span>موافقات الشروط والأحكام</span><span class="count">${items.length}</span></div>
    <div class="pad">
      <p class="muted small" style="margin-bottom:10px">كل مدير شركة وافق على الشروط، بتاريخ ووقت الموافقة (توقيت القاهرة) ورقم نسخة الشروط. النسخة الحالية: ${esc(currentVersion)}.</p>
      <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:12px"><a class="btn btn-sm" style="text-align:center;text-decoration:none" href="/api/admin/terms.csv" download>⬇ تحميل سجل موافقات الشروط والأحكام (ملف CSV)</a><button class="btn btn-ghost btn-sm" id="terms-back">‹ رجوع لسجل البحث</button></div>
      ${items.map((t) => `<div class="card" style="padding:12px;margin-bottom:8px"><div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(t.companyName)}</b><span class="muted small">${t.version ? 'نسخة ' + esc(t.version) : ''}</span></div><div class="muted small" style="margin-top:2px">${esc(t.manager)}</div><div style="margin-top:6px;${t.acceptedAt ? '' : 'color:#e0a030'}">${t.acceptedAt ? 'وافق: ' + fm(t.acceptedAt) : 'لم يوافق بعد'}</div>${t.hash ? `<div class="muted small" style="margin-top:6px;direction:ltr;text-align:right">SHA-256 ${esc(t.hash.slice(0, 16))}…</div><button class="btn btn-ghost btn-sm" data-terms-text="${esc(t.id)}" style="margin-top:8px;width:100%">عرض النص اللي وافق عليه</button>` : ''}</div>`).join('') || '<div class="empty"><p>مفيش شركات.</p></div>'}
    </div>`;
  body.querySelectorAll('[data-terms-text]').forEach((b) => { b.onclick = async () => {
    try {
      const d = await api('/api/admin/terms/text?id=' + encodeURIComponent(b.dataset.termsText));
      const wrap = document.createElement('div'); wrap.className = 'sheet-wrap';
      wrap.innerHTML = `<div class="sheet" style="max-height:85vh;overflow:auto"><h3>${esc(d.company)} · نسخة ${esc(d.version)}</h3><div class="muted small" style="direction:ltr;text-align:right;word-break:break-all;margin-bottom:8px">SHA-256 ${esc(d.hash)}</div><div style="white-space:pre-wrap;line-height:1.9;font-size:13.5px">${esc(d.text)}</div><button class="btn btn-red" style="margin-top:14px">إغلاق</button></div>`;
      document.body.appendChild(wrap);
      wrap.onclick = (e) => { if (e.target === wrap || e.target.tagName === 'BUTTON') wrap.remove(); };
    } catch (e) { toast(e.message || 'تعذر التحميل'); }
  }; });
  document.getElementById('terms-back').onclick = () => renderSearchLog(body);
}

async function renderRevealLog(body) {
  const d = await api('/api/admin/reveals');
  body.innerHTML = `<div class="section-title"><span>سجل عرض البطاقات</span><span class="count">${d.total}</span></div>
    <div class="pad">
      <button class="btn btn-ghost btn-sm" id="rev-back" style="margin-bottom:10px">‹ رجوع لسجل البحث</button>
      <p class="muted small" style="margin-bottom:10px">كل مرة حد يضغط «عرض البطاقة» بتتسجل هنا: مين، امتى، وبطاقة مين. السجل ده محفوظ على السيرفر ومحدش يقدر يمسحه.</p>
      ${d.items.length ? d.items.map((e) => `<div class="card" style="padding:12px;margin-bottom:8px"><div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(e.user)}</b><span class="muted small">${e.side === 'back' ? 'ضهر البطاقة' : e.side === 'front' ? 'وش البطاقة' : 'الوش والضهر'}</span></div><div style="margin-top:4px">${esc(e.worker)} · ${esc(e.company || '')}</div><div class="muted small" style="margin-top:4px">${new Date(e.t).toLocaleString('ar-EG', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })}</div></div>`).join('') : '<div class="empty"><div class="eico">👁</div><p>مفيش عمليات عرض لسه.</p></div>'}
    </div>`;
  document.getElementById('rev-back').onclick = () => renderSearchLog(body);
}

async function renderSearchLog(body) {
  const f = state.logF || (state.logF = { user: '', q: '', from: '', to: '' });
  const KIND = { trash: 'سلة المحذوفات', device: 'جهاز', helper: 'مساعد', search: 'بحث', open: 'فتح بيانات عامل', photo: 'فتح صورة بطاقة', reveal: 'عرض صورة بطاقة', company: 'فتح بيانات شركة', deleted: 'حذف حساب' };
  const load = async () => {
    const p = new URLSearchParams();
    if (f.user) p.set('user', f.user);
    if (f.q) p.set('q', f.q);
    if (f.from) p.set('from', new Date(f.from + 'T00:00:00').toISOString());
    if (f.to) p.set('to', new Date(f.to + 'T23:59:59').toISOString());
    return api('/api/admin/searchlog?' + p.toString());
  };
  const draw = async () => {
    const d = await load();
    const row = (e) => {
      const what = (e.kind === 'deleted' || e.kind === 'helper' || e.kind === 'device' || e.kind === 'trash') ? esc(e.q) : e.kind === 'search' ? `«${esc(e.q)}» ${e.by && e.by !== 'auto' ? '(' + (e.by === 'nid' ? 'رقم قومي' : 'اسم') + ')' : ''} · ${e.n} نتيجة`
        : e.kind === 'photo' ? `${esc(e.worker)} · ${e.side === 'back' ? 'ضهر' : 'وش'} البطاقة`
        : e.kind === 'open' ? `${esc(e.worker)} · ${esc(e.company || '')}`
        : esc(e.company || '');
      return `<div class="card" style="padding:12px;margin-bottom:8px"><div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(e.user)}</b><span class="muted small">${esc(KIND[e.kind] || e.kind)}</span></div><div style="margin-top:4px">${what}</div><div class="muted small" style="margin-top:4px">${new Date(e.t).toLocaleString('ar-EG', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })}</div></div>`;
    };
    document.getElementById('log-list').innerHTML = (d.items.length ? d.items.map(row).join('') : '<div class="empty"><div class="eico">📋</div><p>مفيش سجلات بالفلاتر دي.</p></div>')
      + (d.total > d.items.length ? `<p class="muted small" style="text-align:center">معروض آخر ${d.items.length} من ${d.total}. ضيّق الفلتر لتشوف الباقي.</p>` : '');
    document.getElementById('log-count').textContent = d.total;
    const sel = document.getElementById('log-user');
    if (sel.options.length <= 1) d.users.forEach((u) => { const o = document.createElement('option'); o.value = u.id; o.textContent = u.name; sel.appendChild(o); });
    sel.value = f.user;
  };
  body.innerHTML = `<div class="section-title"><span>سجل البحث</span><span class="count" id="log-count">…</span></div>
    <div class="pad">
      <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:10px"><a class="btn btn-sm" style="text-align:center;text-decoration:none" href="/api/admin/searchlog.csv" download>⬇ تحميل سجل البحث (ملف CSV)</a><button class="btn btn-ghost btn-sm" id="log-reveals">سجل عرض بطاقات العمال ›</button><button class="btn btn-ghost btn-sm" id="log-terms">عرض سجل موافقات الشروط والأحكام ›</button></div>
      <p class="muted small" style="margin-bottom:10px">كل بحث أو فتح بيانات/صور من حسابات البحث بيتسجل تلقائياً في السيرفر ومحدش يقدر يمسحه.</p>
      <select id="log-user" class="input" style="width:100%;margin-bottom:8px"><option value="">كل حسابات البحث</option></select>
      <input id="log-q" class="input" placeholder="اسم العامل أو الشركة أو كلمة البحث" value="${esc(f.q)}" style="width:100%;margin-bottom:8px">
      <div style="display:flex;gap:8px;margin-bottom:12px"><input id="log-from" type="date" class="input" value="${f.from}" style="flex:1"><input id="log-to" type="date" class="input" value="${f.to}" style="flex:1"></div>
      <div id="log-list"><div class="empty">تحميل…</div></div>
    </div>`;
  document.getElementById('log-terms').onclick = () => renderTermsLog(body);
  document.getElementById('log-reveals').onclick = () => renderRevealLog(body);
  document.getElementById('log-user').onchange = (e) => { f.user = e.target.value; draw(); };
  let tm; document.getElementById('log-q').oninput = (e) => { f.q = e.target.value.trim(); clearTimeout(tm); tm = setTimeout(draw, 400); };
  document.getElementById('log-from').onchange = (e) => { f.from = e.target.value; draw(); };
  document.getElementById('log-to').onchange = (e) => { f.to = e.target.value; draw(); };
  draw();
}

async function renderResets(body) {
  body.innerHTML = '<div class="empty">تحميل…</div>';
  const { items } = await api('/api/admin/resets');
  body.innerHTML = `<div class="section-title"><span>طلبات نسيان كلمة السر</span><span class="count">${items.length}</span></div><div class="pad">${items.length ? items.map((r) => `
    <div class="card" style="padding:12px;margin-bottom:10px">
      ${r.matched ? `<b>${esc(r.user.companyName)}</b><div class="muted small">${esc(r.user.name)} · ${esc(r.user.phone)}</div><div class="muted small" dir="ltr" style="text-align:right">${esc(r.user.email)}</div>` : `<b>رقم غير مسجل: <span dir="ltr">${esc(r.phone)}</span></b><div class="muted small">${esc(r.note)}${r.nationalId ? ' · ' + esc(r.nationalId) : ''} (مفيش حساب مطابق)</div>`}
      <div class="muted small" style="margin-top:4px">${new Date(r.createdAt).toLocaleString('ar-EG')}</div>
      <div style="margin-top:10px">
        ${r.matched ? `<button class="btn btn-red" data-reset="${r.user.id}" data-who="${esc(r.user.companyName)}" style="margin-bottom:8px">إصدار كلمة سر مؤقتة</button>` : ''}
        <button class="btn btn-ghost" data-dismiss="${r.id}">تجاهل</button>
      </div></div>`).join('') : '<div class="empty"><div class="eico">🔑</div><p>مفيش طلبات دلوقتي.</p></div>'}</div>`;
  body.querySelectorAll('[data-reset]').forEach((b) => { b.onclick = () => resetFor(b.dataset.reset, b.dataset.who); });
  body.querySelectorAll('[data-dismiss]').forEach((b) => { b.onclick = async () => { await api(`/api/admin/resets/${b.dataset.dismiss}/dismiss`, { method: 'POST' }); renderResets(body); }; });
}

async function adminView() {
  app.innerHTML = `${topbar('لوحة التحكم', 'كل بيانات الشركات')}<div class="empty">تحميل…</div>`;
  const data = await api('/api/admin/overview');
  state.admin = data;

  app.innerHTML = `
  <div class="screen">
    ${topbar('لوحة التحكم', 'كل الشركات والعاملين في مكان واحد')}
    <div class="stats">
      <div class="stat"><b>${data.stats.workers}</b><span>عامل</span></div>
      <div class="stat"><b>${data.stats.companies}</b><span>شركة</span></div>
      <div class="stat"><b>${data.stats.viewers}</b><span>حساب بحث</span></div>
    </div>
    <div class="tabs">
      <button class="tab ${state.tab === 'search' ? 'on' : ''}" data-tab="search">البحث</button>
      <button class="tab ${state.tab === 'companies' ? 'on' : ''}" data-tab="companies">الشركات${data.stats.pending ? '<span class="tab-badge">' + data.stats.pending + '</span>' : ''}</button>
      <button class="tab ${state.tab === 'accounts' ? 'on' : ''}" data-tab="accounts">حسابات البحث</button>
      <button class="tab ${state.tab === 'notify' ? 'on' : ''}" data-tab="notify">إشعارات</button>
      <button class="tab ${state.tab === 'devices' ? 'on' : ''}" data-tab="devices">الأجهزة${data.stats.devices ? ' (' + data.stats.devices + ')' : ''}</button>
      <button class="tab ${state.tab === 'trash' ? 'on' : ''}" data-tab="trash">المحذوفات${data.stats.trash ? ' (' + data.stats.trash + ')' : ''}</button>
      <button class="tab ${state.tab === 'log' ? 'on' : ''}" data-tab="log">السجل</button>
      <button class="tab ${state.tab === 'helpers' ? 'on' : ''}" data-tab="helpers">المساعدين</button>
      <button class="tab ${state.tab === 'resets' ? 'on' : ''}" data-tab="resets">استرجاع${data.stats.resets ? ' (' + data.stats.resets + ')' : ''}</button>
    </div>
    <div id="admin-body"></div>
  </div>`;

  document.querySelector('[data-act="menu"]').onclick = () => accountSheet();
  { const on = document.querySelector('.tab.on'); if (on && on.scrollIntoView) on.scrollIntoView({ inline: 'center', block: 'nearest' }); }
  document.querySelectorAll('[data-tab]').forEach((b) => {
    b.onclick = () => {
      state.tab = b.dataset.tab;
      try { history.replaceState(null, '', '#/admin/' + state.tab); } catch (e) { }
      adminView();
    };
  });
  const body = document.getElementById('admin-body');
  if (state.tab === 'search') renderAdminSearch(body);
  if (state.tab === 'companies') renderCompanies(body, data);
  if (state.tab === 'accounts') renderAccounts(body, data);
  if (state.tab === 'notify') renderNotify(body);
  if (state.tab === 'resets') renderResets(body);
  if (state.tab === 'log') renderSearchLog(body);
  if (state.tab === 'trash') renderTrash(body);
  if (state.tab === 'devices') renderDevices(body);
  if (state.tab === 'helpers') renderHelpers(body);
}

function renderAdminSearch(body) {
  body.innerHTML = `
    <div class="pad" style="margin-top:8px">
      <select id="acity" class="input" style="width:100%;margin-bottom:10px">${cityFilterOptions(state.city)}</select>
      <div class="search light">
        <span class="ico">🔍</span>
        <input id="aq" placeholder="اسم / رقم قومي / اسم شركة" value="${esc(state.q)}">
      </div>
    </div>
    <div class="chips" style="margin-top:10px">
      ${['auto|الكل', 'name|بالاسم', 'nid|بالرقم القومي', 'company|بالشركة'].map((c) => {
        const [v, label] = c.split('|');
        return `<button class="chip ${state.by === v ? 'on' : ''}" data-by="${v}">${label}</button>`;
      }).join('')}
    </div>
    <div id="aresults" class="pad" style="margin-top:12px"></div>
    <div class="pad" style="margin-top:6px"><a class="btn btn-ghost btn-sm" id="aexport" style="display:block;text-align:center;text-decoration:none" href="/api/admin/export.csv" download>تصدير النتائج (CSV)</a></div>`;

  const input = document.getElementById('aq');
  const run = async () => {
    const q = input.value.trim();
    state.q = q;
    const box = document.getElementById('aresults');
    if (q.length < 3) {
      box.innerHTML = `<div class="empty"><div class="eico">🔎</div><p>اكتب 3 حروف على الأقل للبحث في كل بيانات الشركات.</p></div>`;
      return;
    }
    box.innerHTML = `<p class="muted small">جاري البحث…</p>`;
    const res = await api(`/api/search?q=${encodeURIComponent(q)}&by=${state.by}${state.city ? '&city=' + encodeURIComponent(state.city) : ''}`);
    const ex = document.getElementById('aexport');
    if (ex) ex.href = `/api/admin/export.csv?q=${encodeURIComponent(q)}&by=${encodeURIComponent(state.by)}${state.city ? '&city=' + encodeURIComponent(state.city) : ''}`;
    box.innerHTML = res.count
      ? companyTotalsBox(res.companies) + `<div class="section-title" style="margin:0 0 8px"><span>النتائج${state.city ? ' · المدينة: ' + esc(state.city) : ''}</span><span class="count">${res.count}</span></div>` + res.results.map(adminResultRow).join('')
      : `<div class="empty"><div class="eico">🙁</div><p>مفيش نتائج مطابقة${state.city ? ' في ' + esc(state.city) : ''}.</p></div>`;
    box.querySelectorAll('[data-worker]').forEach((el) => { el.onclick = () => go('#/worker/' + el.dataset.worker); });
    box.querySelectorAll('[data-company]').forEach((el) => { el.onclick = () => go('#/company/' + el.dataset.company); });
  };
  input.oninput = () => { clearTimeout(input._t); input._t = setTimeout(run, 260); };
  body.querySelectorAll('[data-by]').forEach((c) => {
    c.onclick = () => { state.by = c.dataset.by; body.querySelectorAll('[data-by]').forEach((x) => x.classList.toggle('on', x === c)); run(); };
  });
  document.getElementById('acity').onchange = (e) => { state.city = e.target.value; run(); };
  if (state.q.length >= 3) run();
}

function companyTotalsBox(list) {
  if (!list || !list.length) return '';
  return list.map((c) => `<div class="ctotal" ${c.companyId ? `data-company="${esc(c.companyId)}" style="cursor:pointer"` : ''}><div class="ctotal-name">${esc(c.name)}${c.companyId ? '<span class="ctotal-sub">بيانات المسؤول ‹</span>' : ''}</div><div class="ctotal-num"><b>${c.total}</b> عامل<span class="ctotal-sub">على رأس العمل ${c.active}${c.terminated ? ' · مفصول ' + c.terminated : ''}</span></div></div>`).join('');
}

function adminResultRow(w) {
  return `
  <div class="worker${expCls(w)}" data-worker="${w.id}">
    <div class="wavatar">${esc(initials(w.name))}</div>
    <div class="worker-main">
      <div class="worker-name">${esc(w.name)}</div>
      <div class="worker-meta">${esc(w.companyName)} · ${esc(w.job)}</div>
      <div class="worker-meta">${esc(w.companyAddress || '')}</div>
      <div class="worker-meta" dir="ltr" style="text-align:right">${esc(w.nationalId)}</div>
      <div class="worker-meta">الإقامة: ${esc(w.residence || '—')}${w.city ? ' · ' + esc(w.city) : ''}</div>
      <div class="worker-meta">السكن: ${esc(w.address || '—')}</div>
      ${searchCardChip(w)}${statusChip(w)}
      ${statusBadges(w)}
    </div>
    <div class="chev">›</div>
  </div>`;
}

async function companyApproval(id, action) {
  try {
    await api('/api/admin/users/' + id + '/approval', { method: 'POST', body: { action } });
    toast(action === 'approve' ? 'تم اعتماد الشركة' : 'تم رفض الشركة');
    state.tab = 'companies';
    adminView();
  } catch (e) { toast(e.message, true); }
}

function renderCompanies(body, data) {
  if (typeof state.coQ !== 'string') state.coQ = '';
  const digits = (x) => String(x || '').replace(/\D/g, '');
  const isPend = (c) => (c.approval || 'approved') === 'pending';
  const pendingAll = data.companies.filter(isPend);
  // الافتراضي: المعلقة لو فيه حاجة معلقة، وغير كده الكل
  if (!pendingAll.length) state.coFilter = 'all';
  else if (state.coFilter !== 'all') state.coFilter = 'pending';
  body.innerHTML = `
    ${pendingAll.length ? `<div class="chips" style="margin:12px 0 0">
      <button class="chip ${state.coFilter === 'pending' ? 'on' : ''}" data-cof="pending">معلقة ${pendingAll.length}</button>
      <button class="chip ${state.coFilter === 'all' ? 'on' : ''}" data-cof="all">الكل</button>
    </div>` : ''}
    <div class="pad" style="margin-top:12px">
      <div style="display:flex;gap:8px;margin:0 0 10px">
        <input id="co-q" class="input" style="flex:1;margin:0" placeholder="اسم الشركة / المسؤول / الموبايل" value="${esc(state.coQ)}" autocomplete="off" autocorrect="off" spellcheck="false">
        <select id="co-city" class="input" style="width:130px;margin:0">${cityFilterOptions(state.coCity || '')}</select>
      </div>
      <div id="co-list"></div>
    </div>`;
  const list = body.querySelector('#co-list'), q = body.querySelector('#co-q');
  const coCard = (c) => `
        <div class="worker" style="align-items:flex-start">
          <div class="wavatar">${esc(initials(c.companyName))}</div>
          <div class="worker-main">
            <div class="worker-name" data-company="${c.id}" style="cursor:pointer;text-decoration:underline dotted">${esc(c.companyName)}${(c.approval || 'approved') === 'pending' ? ' <span style="display:inline-block;white-space:nowrap;vertical-align:middle;margin-inline-start:6px;background:#fff4e0;color:#a86a00;border:1px solid #f0c060;border-radius:8px;padding:1px 7px;font-size:11px">معلقة</span>' : (c.approval === 'rejected' ? ' <span style="display:inline-block;white-space:nowrap;vertical-align:middle;margin-inline-start:6px;background:#ffe8e8;color:#c8102e;border-radius:8px;padding:1px 7px;font-size:11px">مرفوضة</span>' : '')}</div>
            <div class="worker-meta">${esc(c.name)} · ${esc(c.phone)}</div>
            <div class="worker-meta">${esc(c.companyAddress || 'بدون عنوان')}${c.city ? ' · ' + esc(c.city) : ''}</div>
            <div class="worker-meta" dir="ltr" style="text-align:right">${esc(c.email)}</div>
            ${(c.approval || 'approved') === 'pending' ? `<div style="display:flex;gap:6px;margin-top:8px"><button class="btn" data-appr="${c.id}" style="padding:6px 10px;font-size:13px;background:#0f7b4f;color:#fff;border:0">✔ موافقة</button><button class="btn btn-ghost" data-rej="${c.id}" style="padding:6px 10px;font-size:13px;color:#c8102e;border-color:#c8102e">✕ رفض</button></div>` : ''}
            <button class="btn btn-ghost" data-reset="${c.id}" data-who="${esc(c.companyName)}" style="margin-top:8px;padding:6px 10px;font-size:13px">إصدار كلمة سر مؤقتة</button>
            <button class="btn btn-ghost" data-delco="${c.id}" data-who="${esc(c.companyName)}" data-n="${c.workerCount}" style="margin-top:8px;padding:6px 10px;font-size:13px;color:#e05a4f">🗑 حذف</button>
          </div>
          <button class="badge-role" data-cw="${c.id}" style="border:1px solid rgba(212,175,55,.45);cursor:pointer;font-family:inherit">${c.workerCount} عامل ‹</button>
        </div>`;
  const paint = () => {
    const term0 = normConfirm(state.coQ);
    const wantCity = SINAI_CITIES.includes(state.coCity || '') ? state.coCity : '';
    const hit = (c) => {
      if (wantCity && c.city !== wantCity) return false;
      if (!term0) return true;
      if (normConfirm(c.companyName).includes(term0) || normConfirm(c.name).includes(term0) || normConfirm(c.email || '').includes(term0) || normConfirm(c.city || '').includes(term0)) return true;
      const d = digits(state.coQ);
      return d.length >= 3 && (digits(c.phone).includes(d) || digits(c.email).includes(d));
    };
    const rows = data.companies.filter(hit);
    const pend = rows.filter(isPend);
    const searching = !!(term0 || wantCity);
    const noMatch = `<div class="empty"><div class="eico">🔎</div><p>مفيش شركة مطابقة${term0 ? ' لـ «' + esc(state.coQ) + '»' : ''}${wantCity ? ' في ' + esc(wantCity) : ''}.</p></div>`;
    const noCompanies = `<div class="empty"><div class="eico">🏢</div><p>لسه مفيش شركات مسجلة.</p></div>`;
    let html = '';
    // قسم المعلقة فوق دايمًا، وبيظهر بس لما يكون فيه شركة بتنتظر
    if (pend.length) {
      html += `<div class="section-title" style="margin:0 0 8px"><span>بتنتظر موافقتك</span><span class="count">${pend.length}</span></div>` + pend.map(coCard).join('');
    }
    if (state.coFilter === 'all') {
      html += `<div class="section-title" style="margin:${pend.length ? '20px' : '0'} 0 8px"><span>كل الشركات</span><span class="count">${searching ? rows.length + ' / ' + data.companies.length : rows.length}</span></div>` + (rows.length ? rows.map(coCard).join('') : (searching ? noMatch : noCompanies));
    } else if (!pend.length) {
      html = searching ? noMatch : `<div class="empty"><div class="eico">✅</div><p>مفيش شركات بتنتظر موافقتك دلوقتي.</p></div>`;
    }
    list.innerHTML = html;
    list.querySelectorAll('[data-reset]').forEach((b) => { b.onclick = () => resetFor(b.dataset.reset, b.dataset.who); });
    list.querySelectorAll('[data-appr]').forEach((b) => { b.onclick = () => companyApproval(b.dataset.appr, 'approve'); });
    list.querySelectorAll('[data-rej]').forEach((b) => { b.onclick = () => companyApproval(b.dataset.rej, 'reject'); });
    list.querySelectorAll('[data-company]').forEach((el) => { el.onclick = () => go('#/company/' + el.dataset.company); });
    list.querySelectorAll('[data-cw]').forEach((b) => { b.onclick = () => go('#/company/' + b.dataset.cw + '/workers'); });
    list.querySelectorAll('[data-delco]').forEach((b) => { b.onclick = () => deleteSheet('company', b.dataset.delco, b.dataset.who, b.dataset.n, () => { state.tab = 'trash'; adminView(); }); });
  };
  body.querySelectorAll('[data-cof]').forEach((b) => {
    b.onclick = () => {
      state.coFilter = b.dataset.cof;
      body.querySelectorAll('[data-cof]').forEach((x) => x.classList.toggle('on', x === b));
      paint();
    };
  });
  q.oninput = () => { state.coQ = q.value; paint(); };
  body.querySelector('#co-city').onchange = (e) => { state.coCity = e.target.value; paint(); };
  paint();
}

async function companyWorkersView(id) {
  const d = await api('/api/companies/' + id + '/workers');
  app.innerHTML = `
  <div class="screen">
    <div class="topbar" style="border-radius:0 0 22px 22px">
      <div class="topbar-row">
        <button class="link" style="color:#fff" data-act="back">‹ رجوع</button>
        <div class="brand-title">عمال الشركة</div>
        <span style="width:50px"></span>
      </div>
    </div>
    <div class="pad" style="padding-top:12px">
      <div class="card" style="padding:14px;margin-bottom:12px">
        <div style="font-size:17px;font-weight:700">${esc(d.company.companyName)}</div>
        <div class="muted small">${d.company.workers} عامل · على رأس العمل ${d.company.workersActive}</div>
      </div>
      ${d.workers.length ? d.workers.map((w) => `
        <div class="worker" data-worker="${w.id}" style="cursor:pointer">
          <div class="wavatar">${esc(initials(w.name))}</div>
          <div class="worker-main">
            <div class="worker-name">${esc(w.name)}</div>
            <div class="worker-meta">${esc(w.job || '—')}</div>
            <div class="worker-meta">المدينة: ${esc(w.city || '—')}</div>
            <div class="worker-meta" dir="ltr" style="text-align:right">${esc(w.nationalId || '')}</div>
          </div>
          <div class="badge-role"${(w.status || 'active') === 'terminated' ? ' style="color:#e05a4f;border-color:rgba(224,90,79,.5)"' : ''}>${(w.status || 'active') === 'terminated' ? 'منتهي' : 'على رأس العمل'}</div>
        </div>`).join('') : `<div class="empty"><div class="eico">👷</div><p>الشركة دي لسه مفيش فيها عمال.</p></div>`}
      <div style="height:30px"></div>
    </div>
  </div>`;
  document.querySelector('[data-act="back"]').onclick = () => { if (state.user.role === 'admin') { state.tab = 'companies'; return goReplace('#/admin'); } goReplace('#/search'); };
  document.querySelectorAll('[data-worker]').forEach((el) => { el.onclick = () => { state.workerBack = '#/company/' + id + '/workers'; go('#/worker/' + el.dataset.worker); }; });
}

function renderAccounts(body, data) {
  body.innerHTML = `
    <div class="section-title"><span>حسابات البحث فقط</span><span class="count">${data.viewers.length}</span></div>
    <div class="pad">
      <div class="card" style="margin:0 0 12px">
        <h3 style="font-size:15px; margin-bottom:10px">إضافة حساب بحث</h3>
        <form id="vform" novalidate>
          <div class="field" data-f="name"><label>الاسم</label><input name="name" placeholder="اسم صاحب الحساب"><div class="err"></div></div>
          <div class="field" data-f="email"><label>البريد الإلكتروني</label><input name="email" type="email" dir="ltr" placeholder="name@example.com"><div class="err"></div></div>
          <div class="field" data-f="password"><label>كلمة السر</label><input name="password" placeholder="8 حروف على الأقل"><div class="err"></div></div>
          <button class="btn" type="submit">إنشاء الحساب</button>
        </form>
        <p class="muted small" style="margin-top:10px">الحساب ده يشوف الاسم والرقم القومي والشركة والوظيفة وحالة كارنيه البحث فقط — بدون صور أو عناوين أو أرقام هواتف. ولو فعّلت «تعديل الكارنيه» يقدر يكتب تاريخ الانتهاء بس.</p>
      </div>
      ${data.viewers.map((v) => `
        <div class="account">
          <div class="wavatar">${esc(initials(v.name))}</div>
          <div class="worker-main">
            <div class="worker-name">${esc(v.name)}</div>
            <div class="worker-meta" dir="ltr" style="text-align:right">${esc(v.email)}</div>
          </div>
          <div style="display:flex;flex-direction:column;align-items:center;gap:4px"><button class="switch ${v.active ? 'on' : ''}" data-user="${v.id}" data-active="${v.active}" aria-label="تشغيل/إيقاف"></button><span class="scard-hint" style="margin:0">الحساب</span></div>
          <div style="display:flex;flex-direction:column;align-items:center;gap:4px"><button class="switch ${v.canEditCard ? 'on' : ''}" data-cardperm="${v.id}" data-on="${v.canEditCard}" aria-label="صلاحية كارنيه البحث"></button><span class="scard-hint" style="margin:0">تعديل الكارنيه</span></div>
          <div style="display:flex;flex-direction:column;align-items:center;gap:4px"><button class="btn btn-ghost btn-sm" data-delviewer="${v.id}" data-name="${esc(v.name)}" style="color:#e05a4f;padding:6px 10px">حذف</button></div>
        </div>`).join('')}
    </div>`;

  const form = document.getElementById('vform');
  form.onsubmit = async (e) => {
    e.preventDefault();
    form.querySelectorAll('.field').forEach((f) => f.classList.remove('invalid'));
    try {
      await api('/api/admin/users', { method: 'POST', body: Object.fromEntries(new FormData(form).entries()) });
      toast('تم إنشاء حساب البحث');
      adminView();
    } catch (err) {
      if (err.field) {
        const f = form.querySelector(`[data-f="${err.field}"]`);
        if (f) { f.classList.add('invalid'); f.querySelector('.err').textContent = err.message; }
      }
      toast(err.message, true);
    }
  };

  body.querySelectorAll('[data-delviewer]').forEach((b) => {
    b.onclick = () => {
      const wrap = document.createElement('div'); wrap.className = 'sheet-wrap';
      wrap.innerHTML = `<div class="sheet"><h3>حذف حساب البحث</h3><p style="line-height:1.9;margin:8px 0">هتحذف حساب «${esc(b.dataset.name)}» نهائيا وهيفقد الدخول فورا. سجل البحث الخاص بيه هيفضل محفوظ. متأكد؟</p><div style="display:flex;gap:8px;margin-top:12px"><button class="btn btn-ghost" id="dv-no" style="flex:1">إلغاء</button><button class="btn btn-red" id="dv-yes" style="flex:1">نعم، احذف</button></div></div>`;
      document.body.appendChild(wrap);
      wrap.onclick = (e) => { if (e.target === wrap) wrap.remove(); };
      wrap.querySelector('#dv-no').onclick = () => wrap.remove();
      wrap.querySelector('#dv-yes').onclick = async () => {
        try { await api('/api/admin/users/' + b.dataset.delviewer, { method: 'DELETE' }); wrap.remove(); toast('تم حذف الحساب'); adminView(); }
        catch (err) { toast(err.message || 'تعذر الحذف', true); }
      };
    };
  });
  body.querySelectorAll('[data-cardperm]').forEach((sw) => {
    sw.onclick = async () => {
      const on = sw.dataset.on !== 'true';
      await api('/api/admin/users/' + sw.dataset.cardperm, { method: 'PATCH', body: { canEditCard: on } });
      sw.dataset.on = String(on);
      sw.classList.toggle('on', on);
      toast(on ? 'اتدّى صلاحية تعديل كارنيه البحث' : 'اتسحبت صلاحية تعديل الكارنيه');
    };
  });
  body.querySelectorAll('.switch[data-user]').forEach((sw) => {
    sw.onclick = async () => {
      const active = sw.dataset.active !== 'true';
      await api('/api/admin/users/' + sw.dataset.user, { method: 'PATCH', body: { active } });
      sw.dataset.active = String(active);
      sw.classList.toggle('on', active);
      toast(active ? 'تم تشغيل الحساب' : 'تم إيقاف الحساب');
    };
  });
}

/* ------------------------------ حساب البحث فقط ------------------------------ */

function viewerView() {
  app.innerHTML = `
  <div class="screen">
    ${topbar('بحث العاملين', 'حساب بحث فقط')}
    <div class="pad" style="margin-top:14px">
      <select id="vcity" class="input" style="width:100%;margin-bottom:10px">${cityFilterOptions(state.city)}</select>
      <div class="search light">
        <span class="ico">🔍</span>
        <input id="vq" placeholder="اكتب الاسم أو الرقم القومي أو اسم الشركة" value="${esc(state.q)}">
      </div>
      <p class="muted small" style="margin-top:8px">اضغط على العامل لعرض كل بياناته وصور البطاقة (بدون رقم الهاتف).</p>
      <div id="vresults" style="margin-top:14px">
        <div class="empty"><div class="eico">🔎</div><p>ابحث بالاسم أو الرقم القومي أو اسم الشركة.</p></div>
      </div>
    </div>
  </div>`;

  document.querySelector('[data-act="menu"]').onclick = () => accountSheet();
  const input = document.getElementById('vq');
  const run = async () => {
    const q = input.value.trim();
    state.q = q;
    const box = document.getElementById('vresults');
    if (q.length < 3) { box.innerHTML = `<div class="empty"><div class="eico">🔎</div><p>اكتب 3 حروف على الأقل.</p></div>`; return; }
    const res = await api('/api/search?q=' + encodeURIComponent(q) + (state.city ? '&city=' + encodeURIComponent(state.city) : ''));
    box.innerHTML = res.count
      ? companyTotalsBox(res.companies) + `<div class="section-title" style="margin:0 0 8px"><span>النتائج${state.city ? ' · المدينة: ' + esc(state.city) : ''}</span><span class="count">${res.count}</span></div>` + res.results.map((w) => `
        <div class="worker${expCls(w)}" data-open="${w.id}" style="cursor:pointer">
          <div class="wavatar">${esc(initials(w.name))}</div>
          <div class="worker-main">
            <div class="worker-name">${esc(w.name)}</div>
            <div class="worker-meta">${esc(w.companyName)} · ${esc(w.job)}</div>
            <div class="worker-meta">${esc(w.companyAddress || '')}</div>
            <div class="worker-meta" dir="ltr" style="text-align:right">${esc(w.nationalId)}</div>
            ${searchCardChip(w)}${statusChip(w)}
            ${canEditCard() ? `<div class="scard" style="margin-top:8px"><input type="date" data-cardinput="${w.id}" value="${esc(w.searchCardExpiry||'')}" style="flex:1;padding:8px 10px;border:1px solid #dfe6ee;border-radius:10px;background:#f7fafc"><button class="btn btn-sm" data-cardsave="${w.id}" style="width:auto;padding:8px 14px">حفظ الكارنيه</button></div>` : ''}
            ${statusBadges(w)}
          </div>
        </div>`).join('')
      : `<div class="empty"><div class="eico">🙁</div><p>مفيش نتائج${state.city ? ' في ' + esc(state.city) : ''}.</p></div>`;
    box.querySelectorAll('[data-open]').forEach((el) => { el.onclick = (ev) => { if (ev.target.closest('.scard')) return; go('#/worker/' + el.dataset.open); }; });
    box.querySelectorAll('[data-company]').forEach((el) => { el.onclick = () => go('#/company/' + el.dataset.company); });
    box.querySelectorAll('[data-cardsave]').forEach((b) => {
      b.onclick = async () => {
        const id = b.dataset.cardsave;
        try { await saveCard(id, box.querySelector(`[data-cardinput="${id}"]`).value); run(); } catch (e) { toast(e.message, true); }
      };
    });
  };
  input.oninput = () => { clearTimeout(input._t); input._t = setTimeout(run, 260); };
  document.getElementById('vcity').onchange = (e) => { state.city = e.target.value; run(); };
}

/* ------------------------------ عناصر مساعدة ------------------------------ */

function accountSheet() {
  const u = state.user;
  const wrap = document.createElement('div');
  wrap.className = 'sheet-wrap';
  wrap.innerHTML = `
    <div class="sheet">
      <h3>${esc(u.name)}</h3>
      <p>${esc(u.email)}${u.companyName ? ' · ' + esc(u.companyName) : ''}</p>
      <div class="badge-role">${u.role === 'admin' ? 'إدارة السجل' : u.role === 'viewer' ? 'بحث فقط' : u.isHelper ? 'مساعد مسؤول الشركة' : 'مسؤول شركة'}</div>
      <div id="push-box" style="margin-top:14px"></div>
      <div style="height:16px"></div>
      ${u.role === 'manager' && !u.isHelper ? '<button class="btn btn-ghost" data-a="helpers" style="margin-bottom:10px">👥 المساعدين</button>' : ''}
      <button class="btn btn-ghost" data-a="pw" style="margin-bottom:10px">تغيير كلمة السر</button>
      <button class="btn btn-ghost" data-a="close">إغلاق</button>
      <button class="btn btn-danger" data-a="logout" style="margin-top:10px">تسجيل الخروج</button>
    </div>`;
  document.body.appendChild(wrap);
  pushBox(wrap.querySelector('#push-box'));
  wrap.onclick = (e) => { if (e.target === wrap) wrap.remove(); };
  wrap.querySelector('[data-a="close"]').onclick = () => wrap.remove();
  wrap.querySelector('[data-a="pw"]').onclick = () => { wrap.remove(); go('#/password'); };
  const hb = wrap.querySelector('[data-a="helpers"]'); if (hb) hb.onclick = () => { wrap.remove(); helpersSheet(); };
  wrap.querySelector('[data-a="logout"]').onclick = async () => {
    await api('/api/auth/logout', { method: 'POST' });
    state.user = null; pushAsked = false; state.q = '';
    wrap.remove();
    go('#/login');
  };
}

function fmtDT(iso) {
  if (!iso) return '';
  try { return new Date(iso).toLocaleString('ar-EG', { timeZone: 'Africa/Cairo', day: 'numeric', month: 'long', year: 'numeric', hour: 'numeric', minute: '2-digit' }); } catch { return iso; }
}

function helperTermsView() {
  const u = state.user;
  app.innerHTML = `
  <div class="screen">
    <div class="topbar" style="border-radius:0 0 22px 22px"><div class="topbar-row"><span style="width:50px"></span><div class="brand-title">الشروط والأحكام · الخطوة 1 من 2</div><span style="width:50px"></span></div></div>
    <div class="card" style="line-height:1.9;font-size:14px"><b>شروط استخدام حساب المساعد</b><ol style="padding-right:18px;margin-top:8px">${(u.helperTerms || []).map((t) => `<li>${esc(t)}</li>`).join('')}</ol></div>
    <div class="card">
      <p class="muted small" style="margin-bottom:10px">أهلا ${esc(u.name)}، تم إنشاء حسابك بواسطة مسؤول ${esc(u.companyName || 'الشركة')}. لازم توافق على الشروط قبل ما تكمل.</p>
      <label class="terms-row"><input type="checkbox" id="ht-chk"><span>قرأت الشروط وأوافق عليها</span></label>
      <button class="btn btn-red" id="ht-go" disabled style="margin-top:14px">أوافق وأتابع</button>
      <p class="muted small" style="margin-top:10px;text-align:center">هيتسجل تاريخ ووقت موافقتك ويظهر لمسؤول الشركة وللإدارة.</p>
      <button class="link" id="ht-out" style="margin-top:12px">تسجيل الخروج</button>
    </div>
  </div>`;
  const chk = document.getElementById('ht-chk'), go_ = document.getElementById('ht-go');
  chk.onchange = () => { go_.disabled = !chk.checked; };
  document.getElementById('ht-out').onclick = async () => { await api('/api/auth/logout', { method: 'POST' }).catch(() => {}); state.user = null; location.hash = '#/login'; router(); };
  go_.onclick = async () => {
    go_.disabled = true;
    try { const { user } = await api('/api/auth/accept-helper-terms', { method: 'POST', body: { accept: true } }); state.user = user; location.hash = user.mustChange ? '#/password' : '#/workers'; router(); }
    catch (err) { toast(err.message, true); go_.disabled = false; }
  };
}

async function helpersSheet(temp) {
  const wrap = document.querySelector('.sheet-wrap.hs') || document.createElement('div');
  wrap.className = 'sheet-wrap hs';
  if (!wrap.parentNode) document.body.appendChild(wrap);
  wrap.onclick = (e) => { if (e.target === wrap) wrap.remove(); };
  let d; try { d = await api('/api/helpers'); } catch (e) { toast(e.message, true); wrap.remove(); return; }
  const act = d.helpers.filter((h) => h.active).length;
  wrap.innerHTML = `<div class="sheet" style="max-height:88vh;overflow:auto">
    <h3>المساعدين</h3>
    <p>المساعد يقدر يضيف ويعدّل عمال شركتك ويحمّل الملف، لكن مش يقدر يفصل أو يعيد تعيين أو يغيّر بيانات الشركة. أنت المسؤول عن شغله. (${act} من ${d.max})</p>
    ${temp ? `<div class="card" style="padding:12px;margin-bottom:12px;border-color:#d4af37"><b>كلمة السر المؤقتة لـ ${esc(temp.name)}</b><div dir="ltr" style="font-size:22px;font-weight:800;letter-spacing:2px;margin:8px 0;text-align:center">${esc(temp.pw)}</div><div class="muted small">اكتبها وسلّمها له دلوقتي، مش هتظهر تاني. هيغيّرها أول دخول.</div></div>` : ''}
    ${d.helpers.length ? d.helpers.map((h) => `<div class="card" style="padding:12px;margin-bottom:8px"><div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(h.name)}</b><span class="muted small">${h.active ? 'شغّال' : 'موقوف'}</span></div><div class="muted small" dir="ltr" style="text-align:right">${esc(h.email)} · ${esc(h.phone)}</div><div class="muted small">وافق على الشروط: ${h.termsAt ? esc(fmtDT(h.termsAt)) : 'لسه ما وافقش'}</div><div style="display:flex;gap:8px;margin-top:8px"><button class="btn btn-ghost" data-tg="${h.id}" data-on="${h.active ? 1 : 0}" style="padding:6px 10px;font-size:13px">${h.active ? 'إيقاف' : 'تفعيل'}</button><button class="btn btn-ghost" data-rp="${h.id}" data-n="${esc(h.name)}" style="padding:6px 10px;font-size:13px">كلمة سر مؤقتة جديدة</button></div></div>`).join('') : '<p class="muted small">لسه مفيش مساعدين.</p>'}
    <form id="hform" style="margin-top:10px">
      <div class="section-title"><span>إضافة مساعد</span></div>
      <div class="field" data-f="name"><label>الاسم</label><input name="name" autocomplete="off"><div class="err"></div></div>
      <div class="field" data-f="email"><label>الإيميل (للدخول)</label><input name="email" type="email" dir="ltr" autocomplete="off"><div class="err"></div></div>
      <div class="field" data-f="phone"><label>رقم الموبايل (11 رقم)</label><input name="phone" inputmode="tel" maxlength="11" dir="ltr" autocomplete="off"><div class="err"></div></div>
      <button class="btn" type="submit" ${act >= d.max ? 'disabled' : ''}>إضافة المساعد</button>
    </form>
    <button class="btn btn-ghost" data-a="close" style="margin-top:10px">إغلاق</button></div>`;
  wrap.querySelector('[data-a="close"]').onclick = () => wrap.remove();
  wrap.querySelectorAll('[data-tg]').forEach((b) => b.onclick = async () => {
    try { await api('/api/helpers/' + b.dataset.tg, { method: 'PATCH', body: { active: b.dataset.on !== '1' } }); helpersSheet(); } catch (e) { toast(e.message, true); }
  });
  wrap.querySelectorAll('[data-rp]').forEach((b) => b.onclick = async () => {
    try { const r = await api('/api/helpers/' + b.dataset.rp, { method: 'PATCH', body: { resetPassword: true } }); helpersSheet({ name: b.dataset.n, pw: r.tempPassword }); } catch (e) { toast(e.message, true); }
  });
  const f = wrap.querySelector('#hform');
  f.onsubmit = async (ev) => {
    ev.preventDefault();
    if (!RE_PHONE.test(String(f.phone.value || '').trim())) { showFieldErrors(f, { phone: msgPhone }); return; }
    try { const r = await api('/api/helpers', { method: 'POST', body: { name: f.name.value, email: f.email.value, phone: f.phone.value } }); helpersSheet({ name: r.helper.name, pw: r.tempPassword }); }
    catch (e) { if (e.field) showFieldErrors(f, { [e.field]: e.message }); else toast(e.message, true); }
  };
}

async function renderHelpers(body) {
  body.innerHTML = '<div class="empty">تحميل…</div>';
  let d; try { d = await api('/api/admin/helpers'); } catch (e) { body.innerHTML = '<div class="empty">' + esc(e.message) + '</div>'; return; }
  const draw = (q) => {
    const rows = d.helpers.filter((h) => !q || (h.name + ' ' + h.company + ' ' + h.phone).includes(q));
    document.getElementById('hl').innerHTML = rows.length ? rows.map((h) => `<div class="card" style="padding:12px;margin-bottom:8px"><div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(h.name)}</b><div style="display:flex;flex-direction:column;align-items:center;gap:4px"><button class="switch ${h.active ? 'on' : ''}" data-hid="${h.id}" data-on="${h.active ? 1 : 0}" aria-label="تشغيل/إيقاف"></button><span class="scard-hint" style="margin:0">${h.active ? 'شغّال' : 'موقوف'}</span></div></div><div class="worker-meta">الشركة: ${esc(h.company)}</div><div class="worker-meta" dir="ltr" style="text-align:right">${esc(h.phone)}</div><div class="worker-meta">وافق على الشروط: <b>${h.termsAt ? esc(fmtDT(h.termsAt)) : 'لسه ما وافقش'}</b></div></div>`).join('') : '<div class="empty"><div class="eico">👥</div><p>مفيش مساعدين.</p></div>';
    document.querySelectorAll('[data-hid]').forEach((b) => b.onclick = async () => { try { await api('/api/admin/helpers/' + b.dataset.hid, { method: 'PATCH', body: { active: b.dataset.on !== '1' } }); renderHelpers(body); } catch (e) { toast(e.message, true); } });
  };
  body.innerHTML = `<div class="section-title"><span>كل المساعدين</span><span class="count">${d.helpers.length}</span></div><div class="pad"><input class="input" id="hq" placeholder="بحث باسم المساعد أو الشركة أو الموبايل" style="width:100%;margin-bottom:10px"><div id="hl"></div></div>`;
  draw('');
  document.getElementById('hq').oninput = (e) => draw(e.target.value.trim());
}

function devicePendingView() {
  const st = state.user.device;
  const msg = st === 'pending' || !st ? ['في انتظار موافقة الإدارة', 'ده جهاز جديد على حساب البحث. بعتنا طلب للإدارة، ولما توافق هتفتح الشاشة لوحدها. ممنوع عرض أي بيانات قبل الموافقة.']
    : st === 'missing' ? ['مش قادر أحدد الجهاز', 'فعّل الكوكيز في المتصفح وافتح الصفحة تاني.']
    : ['الجهاز ده مش مسموح له', 'الإدارة رفضت الجهاز ده أو ألغت اعتماده. كلم الإدارة لو محتاج تدخل منه.'];
  app.innerHTML = `
  <div class="screen" id="dev-pend">
    <div class="topbar" style="border-radius:0 0 22px 22px"><div class="topbar-row"><span style="width:50px"></span><div class="brand-title">اعتماد الجهاز</div><span style="width:50px"></span></div></div>
    <div class="card" style="text-align:center;padding:28px 18px">
      <div style="font-size:46px;margin-bottom:10px">${st === 'pending' || !st ? '⏳' : '🔒'}</div>
      <h3 style="margin-bottom:10px">${msg[0]}</h3>
      <p class="muted small" style="line-height:1.9">${msg[1]}</p>
      <p class="muted small" style="margin-top:10px">الحساب: ${esc(state.user.name || '')}</p>
      ${contactBox()}
      <button class="btn btn-ghost" id="dev-ref" style="margin-top:16px">تحديث الحالة</button>
      <button class="link" id="dev-out" style="margin-top:12px">تسجيل الخروج</button>
    </div>
  </div>`;
  const check = async () => {
    try { const { user } = await api('/api/me'); if (!user) { state.user = null; location.hash = '#/login'; return router(); } if (user.device !== state.user.device) { state.user = user; router(); } } catch (e) { /* ignore */ }
  };
  document.getElementById('dev-ref').onclick = check;
  document.getElementById('dev-out').onclick = async () => { await api('/api/auth/logout', { method: 'POST' }).catch(() => {}); state.user = null; location.hash = '#/login'; router(); };
  if (st === 'pending' || !st) { const t = setInterval(() => { if (!document.getElementById('dev-pend')) { clearInterval(t); return; } check(); }, 5000); }
}

async function renderDevices(body) {
  body.innerHTML = '<div class="empty">تحميل…</div>';
  let d; try { d = await api('/api/admin/devices'); } catch (e) { body.innerHTML = '<div class="empty">' + esc(e.message) + '</div>'; return; }
  const ST = { pending: 'في الانتظار', approved: 'معتمد', rejected: 'مرفوض', revoked: 'ملغي' };
  const btns = (x) => x.status === 'pending' ? `<button class="btn btn-sm" data-dv="${x.id}" data-act="approve">موافقة</button><button class="btn btn-ghost btn-sm" data-dv="${x.id}" data-act="reject" style="color:#e05a4f">رفض</button>`
    : x.status === 'approved' ? `<button class="btn btn-ghost btn-sm" data-dv="${x.id}" data-act="revoke" style="color:#e05a4f">إلغاء الاعتماد</button>`
    : `<button class="btn btn-ghost btn-sm" data-dv="${x.id}" data-act="approve">موافقة</button>`;
  body.innerHTML = `<div class="section-title"><span>أجهزة حسابات البحث</span><span class="count">${d.devices.length}</span></div><div class="pad">
    <p class="muted small" style="margin-bottom:10px">أي جهاز جديد بيدخل بحساب بحث بيستنى موافقتك قبل ما يشوف أي بيانات.</p>
    ${d.devices.length ? d.devices.map((x) => `<div class="card" style="padding:12px;margin-bottom:8px;${x.status === 'pending' ? 'border-color:#d4af37' : ''}"><div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(x.account)}</b><span class="muted small">${ST[x.status] || x.status}</span></div><div class="worker-meta">${esc(x.label)}</div><div class="worker-meta">طلب: ${esc(fmtDT(x.createdAt))}${x.approvedAt ? ' · اعتماد: ' + esc(fmtDT(x.approvedAt)) : ''}</div>${x.lastSeen ? `<div class="worker-meta">آخر استخدام: ${esc(fmtDT(x.lastSeen))}</div>` : ''}<div style="display:flex;gap:8px;margin-top:8px">${btns(x)}</div></div>`).join('') : '<div class="empty"><div class="eico">📱</div><p>مفيش أجهزة لسه.</p></div>'}</div>`;
  body.querySelectorAll('[data-dv]').forEach((b) => b.onclick = async () => {
    try { await api('/api/admin/devices/' + b.dataset.dv, { method: 'POST', body: { action: b.dataset.act } }); toast('تم'); renderDevices(body); } catch (e) { toast(e.message, true); }
  });
}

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

function deleteSheet(kind, id, name, extra, done) {
  const wrap = document.createElement('div'); wrap.className = 'sheet-wrap';
  const isCo = kind === 'company';
  const OK = 'حذف';
  wrap.innerHTML = `<div class="sheet"><h3>${isCo ? 'حذف الشركة' : 'حذف العامل'}</h3>
    <p style="line-height:1.9;margin:8px 0">هتحذف «${esc(name)}»${isCo ? ` ومعاها <b>${extra} عامل</b> وكل مساعديها` : ''}. العنصر بيروح لسلة المحذوفات وتقدر ترجعه خلال 30 يوم، وبعدها بيتمسح نهائي هو وصور البطاقات.</p>
    <label class="scard-hint" style="display:block;font-weight:700;margin-top:6px">اكتب «حذف» أو ${isCo ? 'اسم الشركة' : 'اسم العامل'} للتأكيد</label>
    <input id="dl-typed" class="input" style="width:100%;margin:6px 0 4px" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" placeholder="حذف">
    <div id="dl-state" class="scard-hint" style="display:block;min-height:20px;margin-bottom:4px;font-weight:700"></div>
    <button class="btn btn-ghost btn-sm" data-a="fill" style="margin:0 0 10px">اكتب «حذف» بدالي</button>
    <button class="btn btn-danger" data-a="go" disabled>${isCo ? 'التالي' : 'حذف'}</button>
    <button class="btn btn-ghost" data-a="no" style="margin-top:10px">إلغاء</button></div>`;
  document.body.appendChild(wrap);
  const inp = wrap.querySelector('#dl-typed'), go_ = wrap.querySelector('[data-a="go"]'), st = wrap.querySelector('#dl-state');
  let step = 1;
  const matches = () => { const t = normConfirm(inp.value); return t === normConfirm(OK) || t === normConfirm(name); };
  const sync = () => {
    const raw = inp.value.trim(), ok = matches();
    go_.disabled = !ok;
    go_.style.opacity = '1';
    go_.style.color = ok ? '' : 'rgba(255,255,255,.32)';
    go_.style.borderColor = ok ? '' : 'rgba(255,255,255,.14)';
    go_.style.background = ok ? 'rgba(201,48,44,.16)' : 'transparent';
    st.style.color = ok ? '#7bd88f' : '#ff8a98';
    st.textContent = !raw ? '' : ok ? '✓ تمام' : 'مش مطابق — اكتب «حذف» أو الاسم زي ما هو مكتوب فوق';
  };
  ['input', 'change', 'keyup', 'paste', 'blur', 'compositionend'].forEach((evn) => inp.addEventListener(evn, () => setTimeout(sync, 30)));
  const iv = setInterval(() => { if (!document.body.contains(wrap)) return clearInterval(iv); sync(); }, 250);
  const close = () => { clearInterval(iv); wrap.remove(); };
  sync();
  wrap.querySelector('[data-a="fill"]').onclick = () => { inp.value = OK; sync(); };
  wrap.querySelector('[data-a="no"]').onclick = close;
  go_.onclick = async () => {
    sync();
    if (!matches()) { st.style.color = '#ff8a98'; st.textContent = 'لسه محتاج تكتب «حذف» أو الاسم بالظبط'; return; }
    if (isCo && step === 1) {
      step = 2;
      wrap.querySelector('h3').textContent = 'تأكيد أخير';
      wrap.querySelector('p').innerHTML = `آخر تأكيد: حذف الشركة «${esc(name)}» هيشيل <b>${extra} عامل</b> معاها. هتلاقيها في سلة المحذوفات 30 يوم.`;
      wrap.querySelector('label').style.display = 'none'; inp.style.display = 'none'; st.style.display = 'none';
      wrap.querySelector('[data-a="fill"]').style.display = 'none';
      go_.textContent = 'تأكيد حذف الشركة وعمالها'; go_.disabled = false; go_.style.color = ''; go_.style.borderColor = ''; go_.style.background = 'rgba(201,48,44,.16)'; return;
    }
    go_.disabled = true;
    try { await api('/api/admin/trash/delete', { method: 'POST', body: { kind, id, confirm: inp.value.trim(), confirm2: isCo } }); close(); toast('اتنقل لسلة المحذوفات'); done(); }
    catch (e) { st.style.display = 'block'; st.textContent = e.message; go_.disabled = false; }
  };
}

async function renderTrash(body) {
  body.innerHTML = '<div class="empty">تحميل…</div>';
  let d; try { d = await api('/api/admin/trash'); } catch (e) { body.innerHTML = '<div class="empty">' + esc(e.message) + '</div>'; return; }
  body.innerHTML = `<div class="section-title"><span>سلة المحذوفات</span><span class="count">${d.items.length}</span></div><div class="pad">
    <p class="muted small" style="margin-bottom:10px">أي عامل أو شركة تحذفها بتفضل هنا ${d.days} يوم وتقدر ترجعها، وبعدها بتتمسح نهائي مع صور البطاقات.</p>
    ${d.items.length ? d.items.map((x) => `<div class="card" style="padding:12px;margin-bottom:8px"><div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(x.label)}</b><span class="muted small">${x.kind === 'company' ? 'شركة' : 'عامل'}</span></div>${x.kind === 'worker' ? `<div class="worker-meta">الشركة: ${esc(x.companyName)}</div>` : `<div class="worker-meta">${x.workers} عامل · ${x.helpers} مساعد</div>`}<div class="worker-meta">اتحذف: ${esc(fmtDT(x.deletedAt))} · بواسطة ${esc(x.deletedBy)}</div><div class="worker-meta">باقي ${x.daysLeft} يوم قبل المسح النهائي</div><div style="margin-top:8px"><button class="btn btn-sm" data-rs="${x.id}">استرجاع</button></div></div>`).join('') : '<div class="empty"><div class="eico">🗑️</div><p>السلة فاضية.</p></div>'}</div>`;
  body.querySelectorAll('[data-rs]').forEach((b) => b.onclick = async () => {
    try { await api('/api/admin/trash/' + b.dataset.rs + '/restore', { method: 'POST' }); toast('اترجع'); renderTrash(body); } catch (e) { toast(e.message, true); }
  });
}

function confirmSheet(title, text, onYes, yesLabel) {
  const wrap = document.createElement('div');
  wrap.className = 'sheet-wrap';
  wrap.innerHTML = `
    <div class="sheet">
      <h3>${esc(title)}</h3>
      <p>${esc(text)}</p>
      <button class="btn btn-danger" data-a="yes">${esc(yesLabel || 'نعم، احذف')}</button>
      <button class="btn btn-ghost" data-a="no" style="margin-top:10px">إلغاء</button>
    </div>`;
  document.body.appendChild(wrap);
  wrap.querySelector('[data-a="no"]').onclick = () => wrap.remove();
  wrap.querySelector('[data-a="yes"]').onclick = async () => { wrap.remove(); await onYes(); };
}

/* تصوير البطاقة داخل إطار بحجم البطاقة وقص الصورة على حدودها قبل الرفع (أصغر حجم من غير ما الكتابة تتأثر) */
const CARD_RATIO = 1.586, CARD_OUT_W = 1000, CARD_Q = 0.82;
// سقف حجم صورة الكارنيه بعد الضغط وقبل الرفع: بننزّل الجودة الأول وبعدين العرض،
// وبنسيب أرضية للاتنين عشان أرقام البطاقة تفضل واضحة للبحث بالرقم القومي.
const CARD_MAX_BYTES = 200 * 1024, CARD_MIN_Q = 0.55, CARD_MIN_W = 640;
function captureCard(title) {
  return new Promise((resolve) => {
    const ov = document.createElement('div');
    ov.className = 'cam-ov';
    ov.innerHTML = `
      <div class="cam-top"><button type="button" class="cam-x" data-a="cancel">إلغاء</button><span>${esc(title)}</span><span style="width:48px"></span></div>
      <div class="cam-stage"><video playsinline muted autoplay></video><img class="cam-img" alt="" style="display:none"><div class="cam-frame"></div></div>
      <div class="cam-hint">حط البطاقة جوه الإطار بحيث تملاه</div>
      <div class="cam-zoom" style="display:none"><input type="range" min="1" max="4" step="0.01" value="1"></div>
      <div class="cam-bar">
        <button type="button" class="cam-alt" data-a="file">من الموبايل</button>
        <button type="button" class="cam-shot" data-a="shot" aria-label="تصوير"></button>
        <button type="button" class="cam-alt" data-a="ok" style="visibility:hidden">تم ✓</button>
      </div>
      <input type="file" accept="image/*" capture="environment" style="display:none">`;
    document.body.appendChild(ov);
    const wl = document.getElementById('wm-layer'); if (wl) wl.remove();
    const q = (s) => ov.querySelector(s);
    const video = q('video'), frame = q('.cam-frame'), stage = q('.cam-stage'), img = q('.cam-img'), fileIn = q('input[type=file]');
    const zoomWrap = q('.cam-zoom'), zoom = zoomWrap.querySelector('input');
    let stream = null, mode = 'cam', done = false;
    const finish = (v) => { if (done) return; done = true; if (stream) stream.getTracks().forEach((t) => t.stop()); ov.remove(); try { wmRender(); } catch (e) {} resolve(v); };
    const frameRect = () => { const s = stage.getBoundingClientRect(), f = frame.getBoundingClientRect(); return { x: f.left - s.left, y: f.top - s.top, w: f.width, h: f.height, sw: s.width, sh: s.height }; };
    const dataUrlBytes = (u) => {
      const b = String(u || '').split(',')[1] || '';
      return Math.floor(b.length * 3 / 4) - (b.endsWith('==') ? 2 : b.endsWith('=') ? 1 : 0);
    };
    // بيعيد ترميز الصورة لحد ما تنزل تحت السقف: الجودة الأول، وبعدين العرض.
    // لو وصلنا لأقل جودة وأقل عرض ومازالت كبيرة، بنرفعها زي ما هي (السيرفر بيسيب 5 ميجا كحماية).
    const outCanvas = (src, sx, sy, sw, sh) => {
      const c = document.createElement('canvas');
      const ctx = c.getContext('2d');
      let w = Math.min(CARD_OUT_W, Math.round(sw));
      let q = CARD_Q;
      let out = '';
      for (let i = 0; i < 14; i++) {
        c.width = w; c.height = Math.round(w / CARD_RATIO);
        ctx.drawImage(src, sx, sy, sw, sh, 0, 0, c.width, c.height);
        out = c.toDataURL('image/jpeg', q);
        if (dataUrlBytes(out) <= CARD_MAX_BYTES) break;
        if (q > CARD_MIN_Q + 0.001) q = Math.max(CARD_MIN_Q, q - 0.07);
        else if (w > CARD_MIN_W) w = Math.max(CARD_MIN_W, Math.round(w * 0.88));
        else break;
      }
      return out;
    };
    // وضع تعديل صورة جاهزة: اسحب الصورة وكبّر لحد ما البطاقة تملا الإطار
    let st = { s: 1, base: 1, x: 0, y: 0 };
    const applyImg = () => { img.style.transform = `translate(${st.x}px,${st.y}px) scale(${st.s})`; };
    const enterEdit = (src) => {
      mode = 'edit';
      if (stream) { stream.getTracks().forEach((t) => t.stop()); stream = null; }
      video.style.display = 'none';
      img.onload = () => {
        const r = frameRect();
        st.base = Math.min(r.sw / img.naturalWidth, r.sh / img.naturalHeight);
        st.s = st.base; zoom.value = 1;
        st.x = (r.sw - img.naturalWidth * st.s) / 2; st.y = (r.sh - img.naturalHeight * st.s) / 2;
        img.style.width = img.naturalWidth + 'px'; img.style.height = img.naturalHeight + 'px';
        applyImg();
      };
      img.style.display = 'block'; img.src = src;
      zoomWrap.style.display = ''; q('[data-a="shot"]').style.display = 'none';
      const ok = q('[data-a="ok"]'); ok.style.visibility = 'visible';
      q('.cam-hint').textContent = 'اسحب الصورة وكبّرها لحد ما البطاقة تملا الإطار';
    };
    zoom.oninput = () => {
      const r = frameRect(), cx = r.x + r.w / 2, cy = r.y + r.h / 2;
      const ns = st.base * Number(zoom.value), k = ns / st.s;
      st.x = cx - (cx - st.x) * k; st.y = cy - (cy - st.y) * k; st.s = ns; applyImg();
    };
    const pts = new Map();
    stage.addEventListener('pointerdown', (e) => { if (mode !== 'edit') return; stage.setPointerCapture(e.pointerId); pts.set(e.pointerId, [e.clientX, e.clientY]); });
    stage.addEventListener('pointermove', (e) => { if (mode !== 'edit' || !pts.has(e.pointerId)) return; const p = pts.get(e.pointerId); st.x += e.clientX - p[0]; st.y += e.clientY - p[1]; pts.set(e.pointerId, [e.clientX, e.clientY]); applyImg(); });
    const up = (e) => pts.delete(e.pointerId);
    stage.addEventListener('pointerup', up); stage.addEventListener('pointercancel', up);
    fileIn.onchange = () => {
      const f = fileIn.files && fileIn.files[0]; if (!f) return;
      const rd = new FileReader(); rd.onload = () => enterEdit(rd.result); rd.readAsDataURL(f);
    };
    ov.onclick = (e) => {
      const a = e.target.closest('[data-a]'); if (!a) return;
      const act = a.dataset.a;
      if (act === 'cancel') finish(null);
      else if (act === 'file') fileIn.click();
      else if (act === 'shot') {
        if (!video.videoWidth) return;
        const r = frameRect(), vw = video.videoWidth, vh = video.videoHeight;
        const s = Math.max(r.sw / vw, r.sh / vh), ox = (vw * s - r.sw) / 2, oy = (vh * s - r.sh) / 2;
        finish(outCanvas(video, (r.x + ox) / s, (r.y + oy) / s, r.w / s, r.h / s));
      } else if (act === 'ok') {
        const r = frameRect();
        finish(outCanvas(img, (r.x - st.x) / st.s, (r.y - st.y) / st.s, r.w / st.s, r.h / st.s));
      }
    };
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
      navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 3840 }, height: { ideal: 2160 } }, audio: false })
        .then((s) => { if (done) { s.getTracks().forEach((t) => t.stop()); return; } stream = s; video.srcObject = s; video.play().catch(() => {}); })
        .catch((err) => { if (!done) q('.cam-hint').textContent = 'الكاميرا مفتحتش (' + ((err && err.name) || 'خطأ') + '). اسمح للتطبيق باستخدام الكاميرا من إعدادات الموبايل، أو اضغط "من الموبايل"'; });
    } else q('.cam-hint').textContent = 'الكاميرا مش متاحة هنا. اضغط "من الموبايل"';
  });
}

/* تصغير الصورة قبل الرفع */
function downscale(file, maxSide, quality) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const reader = new FileReader();
    reader.onload = () => { img.src = reader.result; };
    reader.onerror = reject;
    img.onload = () => {
      const scale = Math.min(1, maxSide / Math.max(img.width, img.height));
      const w = Math.round(img.width * scale), h = Math.round(img.height * scale);
      const canvas = document.createElement('canvas');
      canvas.width = w; canvas.height = h;
      canvas.getContext('2d').drawImage(img, 0, 0, w, h);
      resolve(canvas.toDataURL('image/jpeg', quality));
    };
    img.onerror = reject;
    reader.readAsDataURL(file);
  });
}

/* ------------------------------ التوجيه ------------------------------ */

const ADMIN_TABS = ['search', 'companies', 'accounts', 'notify', 'devices', 'trash', 'log', 'helpers', 'resets'];
function homeRoute(user) {
  if (user.role === 'admin') return '#/admin';
  if (user.role === 'viewer') return '#/search';
  return '#/workers';
}

document.addEventListener('click', (e) => {
  const b = e.target.closest && e.target.closest('[data-act="support"]');
  if (b) { e.preventDefault(); go('#/support'); }
});

async function router() { try { return await routerInner(); } finally { wmRender(); } }
async function routerInner() {
  const hash = location.hash || '#/login';
  if (!state.user) {
    const { user } = await api('/api/me').catch(() => ({ user: null }));
    state.user = user;
  }
  if (!state.user) {
    if (hash === '#/register') return registerView();
    if (hash === '#/forgot') return forgotView();
    if (hash === '#/support') return supportView();
    return loginView();
  }
  if (state.user.isHelper && state.user.needsTerms) return helperTermsView();
  if (state.user.mustChange || hash === '#/password') return passwordView();
  if (state.user.role === 'viewer' && state.user.device !== 'approved') return devicePendingView();
  if (state.user.role === 'manager' && state.user.approval && state.user.approval !== 'approved') return companyPendingView();
  if (state.user.needsTerms) return termsGateView();
  showAnnouncement();
  maybeAskPush();
  const parts = hash.replace(/^#\//, '').split('/');
  try {
    if (parts[0] === 'workers' && state.user.role === 'manager') return workersView();
    if (parts[0] === 'worker' && parts[1] === 'new' && state.user.role === 'manager') return workerFormView(null);
    if (parts[0] === 'worker' && parts[2] === 'edit' && state.user.role === 'manager') return workerFormView(parts[1]);
    if (parts[0] === 'worker' && parts[1]) return workerDetailView(parts[1]);
    if (parts[0] === 'company' && parts[1] && parts[2] === 'workers' && ['admin', 'viewer'].includes(state.user.role)) return companyWorkersView(parts[1]);
    if (parts[0] === 'company' && parts[1] && ['admin', 'viewer'].includes(state.user.role)) return companyView(parts[1]);
    if (parts[0] === 'admin' && state.user.role === 'admin') {
      if (ADMIN_TABS.includes(parts[1])) state.tab = parts[1];
      return adminView();
    }
    if (parts[0] === 'support') return supportView();
    if (parts[0] === 'search' && state.user.role === 'viewer') return viewerView();
  } catch (err) {
    if (err.status === 401) { state.user = null; return loginView(); }
    app.innerHTML = `<div class="empty"><div class="eico">⚠️</div><p>${esc(err.message)}</p></div>`;
    return;
  }
  go(homeRoute(state.user));
}

window.addEventListener('hashchange', router);
router();

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(() => {}));
}


/* ===== عرض الصورة بملء الشاشة مع تكبير ===== */
/* قفل الصور: منع كليك يمين والضغط المطول والسحب */
function lockImage(im) {
  if (!im || im.dataset.locked) return;
  im.dataset.locked = '1';
  im.setAttribute('draggable', 'false');
  im.addEventListener('contextmenu', (e) => { e.preventDefault(); toast('الصور محمية: مش مسموح بالحفظ أو النسخ', true); });
  im.addEventListener('dragstart', (e) => e.preventDefault());
  let t = null;
  im.addEventListener('touchstart', () => { clearTimeout(t); t = setTimeout(() => toast('الضغط المطول مش مسموح على الصور', true), 600); }, { passive: true });
  im.addEventListener('touchend', () => clearTimeout(t));
  im.addEventListener('touchmove', () => clearTimeout(t));
  im.addEventListener('touchcancel', () => clearTimeout(t));
}
const maskNid = (v) => { const s = String(v || ''); return s.length > 4 ? '•'.repeat(s.length - 4) + s.slice(-4) : s; };

/* لينك الصورة المؤقت (دقيقة واحدة) - بيتجاب من السيرفر قبل كل عرض */
const photoLinkCache = {};
async function photoLink(wid, side, force) {
  const key = wid + ':' + side;
  const c = photoLinkCache[key];
  if (!force && c && c.exp > Date.now()) return c.url;
  try {
    const r = await fetch(`/api/workers/${wid}/photo-links?side=${encodeURIComponent(side)}`, { credentials: 'same-origin' });
    if (!r.ok) return null;
    const j = await r.json();
    const o = j[side];
    if (!o || !o.url) return null;
    photoLinkCache[key] = { url: o.url, exp: Date.now() + 20000 };
    return o.url;
  } catch { return null; }
}
/* بطاقة مسؤول الشركة: نفس فكرة لينك الصورة المؤقت */
const mgrLinkCache = {};
async function mgrPhotoLink(cid, side, force) {
  const key = cid + ':' + side;
  const c = mgrLinkCache[key];
  if (!force && c && c.exp > Date.now()) return c.url;
  try {
    const r = await fetch(`/api/companies/${cid}/manager-photo-links?side=${encodeURIComponent(side)}`, { credentials: 'same-origin' });
    if (!r.ok) return null;
    const j = await r.json();
    const o = j[side];
    if (!o || !o.url) return null;
    mgrLinkCache[key] = { url: o.url, exp: Date.now() + 20000 };
    return o.url;
  } catch { return null; }
}
async function loadCompanyPhotos(cid) {
  try {
    const r = await fetch(`/api/companies/${cid}/manager-photo-links`, { credentials: 'same-origin' });
    if (!r.ok) return;
    const j = await r.json();
    for (const side of ['front', 'back']) {
      const im = document.querySelector(`#mgrph .id-photo img[data-side="${side}"]`);
      if (!im || !j[side] || !j[side].url) continue;
      mgrLinkCache[cid + ':' + side] = { url: j[side].url, exp: Date.now() + 20000 };
      im.src = j[side].url;
    }
  } catch { /* الشبكة وقعت */ }
}

async function loadCardPhotos(wid) {
  // طلب واحد للوش والضهر مع بعض، عشان العرض يتسجل مرة واحدة في السجل
  try {
    const r = await fetch(`/api/workers/${wid}/photo-links`, { credentials: 'same-origin' });
    if (!r.ok) return;
    const j = await r.json();
    for (const side of ['front', 'back']) {
      const im = document.querySelector(`.id-photo img[data-side="${side}"]`);
      if (!im || !j[side] || !j[side].url) continue;
      photoLinkCache[wid + ':' + side] = { url: j[side].url, exp: Date.now() + 20000 };
      im.src = j[side].url;
    }
  } catch { /* الشبكة وقعت: الصورة تفضل مغبشة */ }
}

function openPhotoViewer(items, start) {
  let idx = start || 0, scale = 1, tx = 0, ty = 0;
  const ov = document.createElement('div');
  ov.style.cssText = 'position:fixed;inset:0;z-index:9999;background:#000;display:flex;align-items:center;justify-content:center;touch-action:none;overflow:hidden';
  ov.innerHTML = '<img id="pv-img" style="max-width:100%;max-height:100%;transform-origin:center;user-select:none;-webkit-user-drag:none" draggable="false">' +
    '<button id="pv-x" aria-label="إغلاق" style="position:absolute;top:calc(12px + env(safe-area-inset-top));inset-inline-start:12px;width:44px;height:44px;border-radius:22px;border:0;background:rgba(255,255,255,.2);color:#fff;font-size:24px">✕</button>' +
    '<div id="pv-lbl" style="position:absolute;top:calc(20px + env(safe-area-inset-top));left:0;right:0;text-align:center;color:#fff;font-size:15px;pointer-events:none"></div>' +
    '<div style="position:absolute;bottom:calc(18px + env(safe-area-inset-bottom));left:0;right:0;display:flex;justify-content:center;gap:10px">' +
    '<button id="pv-f" style="padding:10px 22px;border:0;border-radius:12px;background:rgba(255,255,255,.2);color:#fff;font-size:15px">الوجه</button>' +
    '<button id="pv-b" style="padding:10px 22px;border:0;border-radius:12px;background:rgba(255,255,255,.2);color:#fff;font-size:15px">الضهر</button>' +
    '<button id="pv-r" style="padding:10px 22px;border:0;border-radius:12px;background:rgba(255,255,255,.2);color:#fff;font-size:15px">تصغير</button></div>';
  document.body.appendChild(ov);
  const img = ov.querySelector('#pv-img');
  lockImage(img);
  const apply = () => { img.style.transform = `translate(${tx}px,${ty}px) scale(${scale})`; };
  const reset = () => { scale = 1; tx = 0; ty = 0; apply(); };
  const show = async (i) => { idx = i; const it = items[i]; ov.querySelector('#pv-lbl').textContent = it.label; reset();
    const src = it.get ? await it.get() : it.src; if (src) img.src = src; ov.querySelector('#pv-f').style.background = i === 0 ? '#c8102e' : 'rgba(255,255,255,.2)'; ov.querySelector('#pv-b').style.background = i === 1 ? '#c8102e' : 'rgba(255,255,255,.2)'; };
  const close = () => { ov.remove(); document.removeEventListener('keydown', onKey); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  document.addEventListener('keydown', onKey);
  ov.querySelector('#pv-x').onclick = close;
  ov.querySelector('#pv-f').onclick = () => show(0);
  ov.querySelector('#pv-b').onclick = () => show(1);
  ov.querySelector('#pv-r').onclick = reset;
  const pts = new Map(); let lastDist = 0, lastTap = 0;
  const dist = () => { const p = [...pts.values()]; return Math.hypot(p[0].x - p[1].x, p[0].y - p[1].y); };
  ov.addEventListener('pointerdown', (e) => { if (e.target.closest('button')) return; ov.setPointerCapture(e.pointerId); pts.set(e.pointerId, { x: e.clientX, y: e.clientY }); if (pts.size === 2) lastDist = dist();
    if (pts.size === 1) { const now = Date.now(); if (now - lastTap < 300) { if (scale > 1) reset(); else { scale = 2.5; apply(); } } lastTap = now; } });
  ov.addEventListener('pointermove', (e) => { if (!pts.has(e.pointerId)) return; const prev = pts.get(e.pointerId); pts.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (pts.size === 2) { const d = dist(); if (lastDist) { scale = Math.min(8, Math.max(1, scale * d / lastDist)); apply(); } lastDist = d; }
    else if (scale > 1) { tx += e.clientX - prev.x; ty += e.clientY - prev.y; apply(); } });
  const up = (e) => { pts.delete(e.pointerId); lastDist = 0; if (scale === 1) { tx = 0; ty = 0; apply(); } };
  ov.addEventListener('pointerup', up); ov.addEventListener('pointercancel', up);
  ov.addEventListener('wheel', (e) => { e.preventDefault(); scale = Math.min(8, Math.max(1, scale * (e.deltaY < 0 ? 1.15 : 0.87))); apply(); }, { passive: false });
  show(idx);
}


/* ===== الإشعارات ===== */
var inApk = /WSSApp\//.test(navigator.userAgent);
var isIos = /iphone|ipad|ipod/i.test(navigator.userAgent);
var isStandalone = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;

async function pushEnable() {
  const reg = await navigator.serviceWorker.ready;
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') throw new Error('الإشعارات اتمنعت من إعدادات الموبايل أو المتصفح');
  const { key } = await api('/api/push/key');
  let sub = await reg.pushManager.getSubscription();
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: Uint8Array.from(atob(key.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)) });
  await api('/api/push/subscribe', { method: 'POST', body: { subscription: sub.toJSON() } });
}

async function pushBox(box) {
  if (!box) return;
  if (inApk) {
    box.innerHTML = '<div class="muted small">الإشعارات شغالة من التطبيق. لو مش بتوصلك، افتح إعدادات الموبايل &gt; التطبيقات &gt; WSS &gt; الإشعارات وفعّلها.</div><button class="btn btn-ghost" id="pb-apk" style="margin-top:8px">تفعيل الإشعارات</button>';
    box.querySelector('#pb-apk').onclick = () => { try { WSSApp.enableNotifications(); } catch (e) { toast('حدّث التطبيق لآخر نسخة', true); } };
    return;
  }
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
    box.innerHTML = '<div class="muted small">' + (isIos && !isStandalone ? 'على الآيفون: من Safari اضغط مشاركة ثم Add to Home Screen، وافتح البرنامج من الأيقونة، وبعدين فعّل الإشعارات من هنا. (محتاج iOS 16.4 أو أحدث)' : 'المتصفح ده مش بيدعم الإشعارات.') + '</div>';
    return;
  }
  const reg = await navigator.serviceWorker.ready.catch(() => null);
  const sub = reg ? await reg.pushManager.getSubscription() : null;
  const on = Notification.permission === 'granted' && sub;
  box.innerHTML = on
    ? '<div class="muted small" style="color:#0f8a5f">الإشعارات شغالة على الجهاز ده ✓</div><button class="btn btn-ghost" id="pb-off" style="margin-top:8px">إيقاف الإشعارات</button>'
    : '<button class="btn btn-red" id="pb-on">تفعيل الإشعارات</button><div class="muted small" style="margin-top:6px">عشان توصلك رسائل الإدارة حتى لو البرنامج مقفول.</div>';
  const bOn = box.querySelector('#pb-on'), bOff = box.querySelector('#pb-off');
  if (bOn) bOn.onclick = async () => { try { await pushEnable(); toast('تم تفعيل الإشعارات'); pushBox(box); } catch (e) { toast(e.message || 'مقدرتش أفعّل الإشعارات', true); } };
  if (bOff) bOff.onclick = async () => { try { await api('/api/push/unsubscribe', { method: 'POST', body: { endpoint: sub.endpoint } }); await sub.unsubscribe(); toast('اتوقفت الإشعارات'); pushBox(box); } catch (e) { toast('حصل خطأ', true); } };
}

async function showAnnouncement() {
  if (!state.user || state.user.role === 'admin') return;
  try {
    const { items } = await api('/api/announcements');
    const a = items && items[0];
    if (!a || localStorage.getItem('wss_seen_ann') === a.id) return;
    document.getElementById('ann-bar')?.remove();
    const bar = document.createElement('div');
    bar.id = 'ann-bar';
    bar.style.cssText = 'position:fixed;top:calc(8px + env(safe-area-inset-top));left:10px;right:10px;z-index:10100;background:#0b2239;color:#fff;border-radius:14px;padding:12px 14px;box-shadow:0 10px 30px rgba(0,0,0,.3);display:flex;gap:10px;align-items:flex-start;border-right:4px solid #d7263d';
    bar.innerHTML = '<div style="flex:1"><div style="font-weight:800;margin-bottom:3px"></div><div style="font-size:14px;line-height:1.6;color:#d6e0ea"></div></div><button aria-label="إغلاق" style="background:none;border:0;color:#fff;font-size:20px;padding:0 4px">✕</button>';
    bar.children[0].children[0].textContent = a.title; bar.children[0].children[1].textContent = a.body;
    bar.querySelector('button').onclick = () => { localStorage.setItem('wss_seen_ann', a.id); bar.remove(); try { wmRender(); } catch (e) {} };
    document.body.appendChild(bar);
    try { wmRender(); } catch (e) {}
  } catch (e) { /* مش مهم */ }
}

/* نص مختصر: كام جهاز ويب وكام موبايل وصله الإشعار */
function reachText(a) {
  const parts = [];
  if (a.devices) parts.push('وصل ' + a.sent + ' من ' + a.devices + ' جهاز');
  if (a.androidDevices) parts.push('موبايل ' + a.androidSent + ' من ' + a.androidDevices);
  return parts.length ? parts.join(' · ') : 'مفيش أجهزة متسجلة';
}

function renderNotify(body) {
  body.innerHTML = `
    <div class="pad" style="margin-top:10px">
      <div id="fcmcard"></div>
      <div class="card" style="padding:14px">
        <h3 style="margin:0 0 10px;font-size:16px">إرسال إشعار</h3>
        <div class="field"><label>العنوان</label><input id="nt" maxlength="60" placeholder="مثال: تنبيه مهم"></div>
        <div class="field"><label>الرسالة</label><textarea id="nb" maxlength="300" rows="3" style="width:100%;padding:10px;border:1px solid var(--line);border-radius:12px;font:inherit" placeholder="اكتب الرسالة هنا"></textarea></div>
        <div class="field"><label>يوصل لمين</label>
          <select id="na" style="width:100%;padding:11px;border:1px solid var(--line);border-radius:12px;font:inherit;background:#fff"><option value="all">كل المستخدمين</option><option value="managers">الشركات فقط</option><option value="viewers">حسابات البحث فقط</option><option value="company">شركة واحدة بس</option></select></div>
        <div class="field" id="ncwrap" style="display:none"><label>الشركة</label>
          <select id="nc" style="width:100%;padding:11px;border:1px solid var(--line);border-radius:12px;font:inherit;background:#fff"><option value="">جاري التحميل…</option></select></div>
        <button class="btn btn-red" id="nsend">إرسال</button>
        <div class="muted small" style="margin-top:8px">بيوصل كإشعار على الأجهزة اللي فعّلت الإشعارات، وكشريط جوه البرنامج لما يفتحوه.</div>
      </div>
      <div class="section-title" style="margin-top:16px"><span>آخر الإشعارات</span></div>
      <div id="nhist"></div>
    </div>`;
  const aud = { all: 'الكل', managers: 'الشركات', viewers: 'حسابات البحث' };
  const loadHist = async () => {
    const { items } = await api('/api/announcements');
    document.getElementById('nhist').innerHTML = items.length ? items.map((a) => `<div class="card" style="padding:12px;margin-bottom:8px"><b>${esc(a.title)}</b><div class="muted small" style="margin:4px 0">${esc(a.body)}</div><div class="muted small">${a.companyName ? esc(a.companyName) : (aud[a.audience] || '')} · ${reachText(a)} · ${a.users} حساب · ${fmtDate(a.createdAt)}</div><button class="btn btn-ghost btn-sm" data-delann="${esc(a.id)}" style="margin-top:8px;color:#c8102e;border-color:#c8102e">حذف</button></div>`).join('') + (items.length > 1 ? '<button class="btn btn-ghost btn-sm" id="delall" style="color:#c8102e;border-color:#c8102e;margin-top:4px">حذف كل الإشعارات</button>' : '') : '<div class="empty">لسه ما بعتش إشعارات</div>';
    const host = document.getElementById('nhist');
    host.querySelectorAll('[data-delann]').forEach((b) => { b.onclick = () => confirmSheet('حذف الإشعار؟', 'هيتشال من قايمة الإشعارات جوه التطبيق عند كل اللي استلموه ومن السجل ده. لو ظهر على شاشة موبايل حد فعلا مش هيتشال من هناك.', async () => { try { await api('/api/admin/announcements/' + b.dataset.delann, { method: 'DELETE' }); toast('اتحذف الإشعار'); loadHist(); } catch (e) { toast(e.message, true); } }, 'نعم، احذف'); });
    const da = document.getElementById('delall');
    if (da) da.onclick = () => confirmSheet('حذف كل الإشعارات؟', 'كل الإشعارات اللي بعتها بإيدك هتتشال من قايمة الإشعارات عند الكل ومن السجل ده. تنبيهات انتهاء الكارنيه التلقائية مش هتتأثر.', async () => { try { await api('/api/admin/announcements', { method: 'DELETE' }); toast('اتحذفت كل الإشعارات'); loadHist(); } catch (e) { toast(e.message, true); } }, 'نعم، احذف الكل');
  };
  loadHist();
  renderFcmCard();
  document.getElementById('na').onchange = () => { document.getElementById('ncwrap').style.display = document.getElementById('na').value === 'company' ? '' : 'none'; };
  api('/api/admin/overview').then(({ companies }) => {
    const list = companies.filter((c) => c.active).sort((x, y) => String(x.companyName).localeCompare(String(y.companyName), 'ar'));
    document.getElementById('nc').innerHTML = '<option value="">اختار الشركة</option>' + list.map((c) => `<option value="${esc(c.id)}">${esc(c.companyName || c.name)} — ${esc(c.name)}</option>`).join('');
  }).catch(() => {});
  document.getElementById('nsend').onclick = () => {
    const title = document.getElementById('nt').value.trim(), text = document.getElementById('nb').value.trim(), audience = document.getElementById('na').value;
    const companyId = document.getElementById('nc').value;
    if (title.length < 2 || text.length < 2) return toast('اكتب العنوان والرسالة', true);
    if (audience === 'company' && !companyId) return toast('اختار الشركة', true);
    const cname = audience === 'company' ? document.getElementById('nc').selectedOptions[0].textContent : '';
    confirmSheet('إرسال الإشعار؟', 'هيوصل لـ ' + (audience === 'company' ? cname : aud[audience]) + ' دلوقتي.', async () => {
      try { const { announcement: a } = await api('/api/admin/announce', { method: 'POST', body: { title, body: text, audience, companyId } }); toast('اتبعت: ' + reachText(a)); document.getElementById('nt').value = ''; document.getElementById('nb').value = ''; loadHist(); } catch (e) { toast(e.message, true); }
    }, 'نعم، ابعت');
  };
}


/* الإشعارات الفورية على أندرويد عن طريق فايربيز: ربط المفتاح وحالة الأجهزة */
async function renderFcmCard() {
  const box = document.getElementById('fcmcard');
  if (!box) return;
  let st = null;
  try { st = await api('/api/admin/fcm'); } catch (e) { box.innerHTML = ''; return; }
  const ok = !!(st && st.configured);
  box.innerHTML = `
    <div class="card" style="padding:14px;margin-bottom:12px">
      <h3 style="margin:0 0 8px;font-size:16px">الإشعارات الفورية (أندرويد)</h3>
      <div class="muted small" style="line-height:1.8">${ok
        ? 'متربطة بمشروع فايربيز <b>' + esc(st.projectId || '') + '</b> · أجهزة أندرويد مسجلة: <b>' + esc(st.devices || 0) + '</b>'
        : 'لسه مش متربطة. ارفع ملف مفتاح حساب الخدمة من فايربيز (Project settings ← Service accounts ← Generate new private key) عشان الإشعارات توصل على الموبايل في ثانية بدل ما تستنى ربع ساعة.'}</div>
      ${ok ? '<button class="btn btn-ghost btn-sm" id="fcm-test" style="margin-top:10px">إرسال إشعار تجريبي</button>' : ''}
      <div class="field" style="margin-top:10px"><label>${ok ? 'تغيير المفتاح' : 'ملف المفتاح (JSON)'}</label><input type="file" id="fcm-file" style="width:100%;font:inherit"></div>
      <button class="btn ${ok ? 'btn-ghost' : 'btn-red'}" id="fcm-save">${ok ? 'ارفع مفتاح جديد' : 'ارفع المفتاح'}</button>
      <div class="muted small" style="margin-top:10px;line-height:1.8">لو الملف مش ظاهر في قايمة الملفات على الموبايل: افتحه على الكمبيوتر أو من تطبيق ملفات بيقرا نص، انسخ كل اللي جواه، والصقه في الخانة اللي تحت.</div>
      <div class="field"><label>أو الصق نص المفتاح هنا</label><textarea id="fcm-text" rows="3" placeholder='{ "type": "service_account", ... }' style="width:100%;padding:10px;border:1px solid var(--line);border-radius:12px;font:inherit;direction:ltr;text-align:left"></textarea></div>
      <button class="btn btn-ghost btn-sm" id="fcm-save-text">ارفع النص الملصوق</button>
      <div class="muted small" style="margin-top:8px">المفتاح بيتحفظ على السيرفر بس، وعمره ما بيظهر على الشاشة ولا في السجل.</div>
    </div>`;
  const t = box.querySelector('#fcm-test');
  if (t) t.onclick = async () => {
    try {
      const r = await api('/api/admin/fcm-test', { method: 'POST' });
      toast(r.sent ? 'اتبعت إشعار تجريبي لـ ' + r.sent + ' جهاز' : 'مفيش أجهزة أندرويد مسجلة لحد دلوقتي', !r.sent);
    } catch (e) { toast(e.message || 'حصل خطأ', true); }
  };
  const uploadKey = async (text) => {
    if (!text || text.length < 40) return toast('مفيش نص كفاية — انسخ الملف كله', true);
    if (text.length > 20000) return toast('النص كبير أوي — مش شكله مفتاح فايربيز', true);
    try {
      const r = await api('/api/admin/fcm-key', { method: 'POST', body: { json: text } });
      toast('تم ربط الإشعارات بمشروع ' + r.projectId);
      renderFcmCard();
    } catch (e) { toast(e.message || 'الملف مش صالح', true); }
  };
  box.querySelector('#fcm-save').onclick = async () => {
    const f = box.querySelector('#fcm-file').files[0];
    if (!f) return toast('اختار ملف المفتاح الأول، أو الصق نصه في الخانة اللي تحت', true);
    if (f.size > 20000) return toast('الملف كبير أوي — مش شكله مفتاح فايربيز', true);
    let text = '';
    try { text = await f.text(); } catch (e) { return toast('مقدرتش أقرا الملف ده — الصق نصه في الخانة اللي تحت', true); }
    uploadKey(text);
  };
  box.querySelector('#fcm-save-text').onclick = () => uploadKey(box.querySelector('#fcm-text').value.trim());
}

/* طلب إذن الإشعارات تلقائي بعد الدخول (نافذة ودية + زر السماح، ويتكرر بعد 3 أيام لو اتأجل) */
let pushAsked = false;
async function maybeAskPush() {
  if (pushAsked || !state.user) return;
  pushAsked = true;
  try {
    if (inApk) { try { WSSApp.enableNotifications(); } catch (e) { /* نسخة قديمة */ } return; }
    if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return;
    if (isIos && !isStandalone) return; // الآيفون محتاج الأيقونة من الشاشة الرئيسية الأول
    const reg = await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.getSubscription();
    if (Notification.permission === 'granted') {
      if (!sub) await pushEnable().catch(() => {}); // مسموح قبل كده: نسجّل الجهاز بهدوء
      else await api('/api/push/subscribe', { method: 'POST', body: { subscription: sub.toJSON() } }).catch(() => {}); // يربط الجهاز بالحساب الحالي
      return;
    }
    if (Notification.permission === 'denied') return;
    const last = Number(localStorage.getItem('wss_push_later') || 0);
    if (Date.now() - last < 3 * 24 * 3600 * 1000) return;
    setTimeout(() => {
      if (document.getElementById('push-ask')) return;
      const wrap = document.createElement('div');
      wrap.id = 'push-ask';
      wrap.className = 'sheet-wrap';
      wrap.innerHTML = `
        <div class="sheet" style="text-align:center">
          <div style="font-size:44px;line-height:1">🔔</div>
          <h3 style="margin-top:8px">تفعيل الإشعارات</h3>
          <p>عشان توصلك رسائل وتنبيهات إدارة السجل فورًا، حتى لو البرنامج مقفول.</p>
          <button class="btn btn-red" data-a="allow">السماح بالإشعارات</button>
          <button class="btn btn-ghost" data-a="later" style="margin-top:10px">مش دلوقتي</button>
        </div>`;
      document.body.appendChild(wrap);
      wrap.querySelector('[data-a="later"]').onclick = () => { localStorage.setItem('wss_push_later', String(Date.now())); wrap.remove(); };
      wrap.querySelector('[data-a="allow"]').onclick = async () => {
        try { await pushEnable(); toast('تم تفعيل الإشعارات'); } catch (e) { localStorage.setItem('wss_push_later', String(Date.now())); toast(e.message || 'مقدرتش أفعّل الإشعارات', true); }
        wrap.remove();
      };
    }, 2200);
  } catch (e) { /* مش مهم */ }
}

/* ---- علامة العين: إظهار/إخفاء كلمة السر في كل خانة كلمة سر ---- */
(function pwEyes() {
  const EYE = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1.5 12S5.5 5 12 5s10.5 7 10.5 7-4 7-10.5 7S1.5 12 1.5 12z"/><circle cx="12" cy="12" r="3"/></svg>';
  const EYE_OFF = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18"/><path d="M10.6 5.1A10.7 10.7 0 0 1 12 5c6.5 0 10.5 7 10.5 7a17.6 17.6 0 0 1-3.2 3.9M6.6 6.6A17.4 17.4 0 0 0 1.5 12S5.5 19 12 19c1.7 0 3.2-.4 4.5-1"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';
  function enhance() {
    document.querySelectorAll('input[type="password"]').forEach((inp) => {
      if (inp.dataset.eye) return;
      inp.dataset.eye = '1';
      const wrap = document.createElement('div');
      wrap.className = 'pw-wrap';
      inp.parentNode.insertBefore(wrap, inp);
      wrap.appendChild(inp);
      const b = document.createElement('button');
      b.type = 'button'; b.className = 'pw-eye'; b.setAttribute('aria-label', 'إظهار كلمة السر'); b.innerHTML = EYE;
      b.onclick = () => {
        const show = inp.type === 'password';
        inp.type = show ? 'text' : 'password';
        b.innerHTML = show ? EYE_OFF : EYE;
        b.setAttribute('aria-label', show ? 'إخفاء كلمة السر' : 'إظهار كلمة السر');
        b.classList.toggle('on', show);
      };
      wrap.appendChild(b);
    });
  }
  new MutationObserver(enhance).observe(document.body, { childList: true, subtree: true });
  enhance();
})();


/* تنبيه نسخة جديدة للأندرويد القديم (1.6 وأقدم): الغلاف القديم مفيهوش تنبيه داخلي، فبنعرضه من الصفحة */
(function legacyApkNotice(){
  try {
    if (!/WSSApp\/1\.0(\s|$)/.test(navigator.userAgent)) return;
    if (sessionStorage.getItem('apkNoticeHidden')) return;
    fetch('/api/app-version').then((r) => r.json()).then((d) => {
      if (!d || !d.android || !d.android.url) return;
      const bar = document.createElement('div');
      bar.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:99999;background:#d4af37;color:#111;padding:12px 14px;display:flex;gap:10px;align-items:center;justify-content:space-between;font:700 14px system-ui,sans-serif;direction:rtl';
      const t = document.createElement('span'); t.textContent = 'في نسخة جديدة من التطبيق (' + d.android.versionName + ')';
      const a = document.createElement('a'); a.href = d.android.url; a.textContent = 'تحميل'; a.style.cssText = 'background:#111;color:#f1d98a;padding:8px 16px;border-radius:10px;text-decoration:none';
      const x = document.createElement('button'); x.textContent = '✕'; x.style.cssText = 'background:none;border:0;font-size:18px;color:#111';
      x.onclick = () => { sessionStorage.setItem('apkNoticeHidden', '1'); bar.remove(); };
      bar.append(t, a, x); document.body.appendChild(bar);
    }).catch(() => {});
  } catch (e) {}
})();
