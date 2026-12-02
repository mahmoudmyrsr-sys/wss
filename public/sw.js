/* Service worker: يخلي التطبيق يفتح ويشتغل كتطبيق مثبّت */
const CACHE = 'wss-v27';
const SHELL = ['/', '/index.html', '/styles.css', '/app.js', '/manifest.webmanifest', '/icons/icon-192.png', '/icons/icon-512.png', '/icons/logo.png', '/icons/apple-touch-icon.png', '/fonts/kufi-400.woff', '/fonts/kufi-700.woff', '/fonts/kufi-800.woff', '/fonts/kufi-900.woff', '/fonts/naskh-400.woff', '/fonts/naskh-700.woff'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.pathname.startsWith('/api/')) return; // بيانات مباشرة من السيرفر
  // الشبكة الأول (عشان التحديثات تظهر فورا)، والكاش بس لو مفيش نت
  e.respondWith(
    fetch(e.request, { cache: 'no-cache' }).then((res) => {
      if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)).catch(() => {}); }
      return res;
    }).catch(() => caches.match(e.request).then((hit) => hit || caches.match('/index.html')))
  );
});

/* إشعارات الموبايل (Web Push) */
self.addEventListener('push', (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch { d = { title: 'WSS', body: e.data ? e.data.text() : '' }; }
  e.waitUntil(self.registration.showNotification(d.title || 'WSS', {
    body: d.body || '', icon: '/icons/icon-192.png', badge: '/icons/favicon-32.png', dir: 'rtl', lang: 'ar',
    tag: d.id ? 'wss-' + d.id : 'wss', data: { url: d.url || '/' }
  }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
    for (const c of list) { if ('focus' in c) return c.focus(); }
    return self.clients.openWindow(url);
  }));
});
