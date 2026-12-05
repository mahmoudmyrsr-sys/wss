/* حرق العلامة المائية في صورة البطاقة على السيرفر.
   الأصل بيتخزن زي ما هو، والنسخة اللي بتتبعت للمستخدم بتتعمل لحظيًا وعليها العلامة.
   مفيش مكتبات خارجية: jpeg-js متضمنة في vendor، والخط bitmap في vendor/wssfont.json. */
const jpeg = require('./vendor/jpeg-js');
const FONT = require('./vendor/wssfont.json');

const GLYPHS = FONT.glyphs;

// يرسم نص إنجليزي في بفر RGBA (بدون دوران)
function textLayer(text, scale) {
  const chars = Array.from(text);
  let w = 0;
  for (const c of chars) w += ((GLYPHS[c] || GLYPHS['?'] || { w: 6 }).w + 1) * scale;
  const h = (FONT.h + 4) * scale;
  const buf = new Uint8Array(w * h * 4);
  let x = 0;
  for (const c of chars) {
    const g = GLYPHS[c] || GLYPHS['?'];
    if (!g) { x += 6 * scale; continue; }
    if (g.rows && g.rows.length) {
      for (let gy = 0; gy < g.rows.length; gy++) {
        const row = g.rows[gy];
        for (let gx = 0; gx < row.length; gx++) {
          if (row[gx] !== '1') continue;
          for (let sy = 0; sy < scale; sy++) {
            const py = (2 + gy) * scale + sy;
            if (py < 0 || py >= h) continue;
            for (let sx = 0; sx < scale; sx++) {
              const px = x + gx * scale + sx;
              if (px < 0 || px >= w) continue;
              const i = (py * w + px) * 4;
              buf[i] = 255; buf[i + 1] = 255; buf[i + 2] = 255; buf[i + 3] = 255;
            }
          }
        }
      }
    }
    x += (g.w + 1) * scale;
  }
  return { buf, w, h };
}

// يركّب طبقة نص فوق الصورة بدوران وزاوية، بلون وألفا محددة
function compositeRotated(img, W, H, layer, lw, lh, cx, cy, deg, alpha, gray) {
  const rad = (deg * Math.PI) / 180;
  const cos = Math.cos(rad), sin = Math.sin(rad);
  const half = Math.ceil(Math.hypot(lw, lh) / 2) + 2;
  const x0 = Math.max(0, Math.floor(cx - half)), x1 = Math.min(W - 1, Math.ceil(cx + half));
  const y0 = Math.max(0, Math.floor(cy - half)), y1 = Math.min(H - 1, Math.ceil(cy + half));
  for (let y = y0; y <= y1; y++) {
    for (let x = x0; x <= x1; x++) {
      const dx = x - cx, dy = y - cy;
      // تحويل عكسي: من إحداثيات الصورة إلى إحداثيات الطبقة
      const sx = Math.round(dx * cos + dy * sin + lw / 2);
      const sy = Math.round(-dx * sin + dy * cos + lh / 2);
      if (sx < 0 || sy < 0 || sx >= lw || sy >= lh) continue;
      const li = (sy * lw + sx) * 4;
      if (layer[li + 3] === 0) continue;
      const i = (y * W + x) * 4;
      img[i] = Math.round(img[i] * (1 - alpha) + gray * alpha);
      img[i + 1] = Math.round(img[i + 1] * (1 - alpha) + gray * alpha);
      img[i + 2] = Math.round(img[i + 2] * (1 - alpha) + gray * alpha);
    }
  }
}

/* يرجع JPEG عليه العلامة.
   opts: { email, code, at (Date), angle (درجة), offsetX, offsetY, bandAngle, bandOffsetY } */
function markPhoto(jpegBuf, opts = {}) {
  const raw = jpeg.decode(jpegBuf, { useTArray: true, formatAsRGBA: true });
  const W = raw.width, H = raw.height;
  const img = raw.data;
  const email = String(opts.email || '').slice(0, 60);
  const code = String(opts.code || '').slice(0, 8);
  const d = opts.at || new Date();
  const stamp = String(d.getDate()).padStart(2, '0') + '/' + String(d.getMonth() + 1).padStart(2, '0') + ' ' +
    String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  const label = (email + '  ' + code + '  ' + stamp).trim();

  const baseScale = Math.max(1, Math.round(Math.min(W, H) / 360));
  // 1) شبكة نص مائلة خفيفة على الصورة كلها
  const gridScale = baseScale;
  const g = textLayer(label, gridScale);
  const angle = Number.isFinite(opts.angle) ? opts.angle : -24;
  const step = Math.round(g.h * 3.2);
  const diag = Math.ceil(Math.hypot(W, H));
  const cols = Math.ceil(diag / (g.w * 0.9)) + 1;
  const rows = Math.ceil(diag / step) + 1;
  const rad = (angle * Math.PI) / 180;
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const lx = (c * g.w * 0.9) - diag / 2;
      const ly = (r * step) - diag / 2;
      const px = W / 2 + lx * Math.cos(rad) - ly * Math.sin(rad) + (opts.offsetX || 0);
      const py = H / 2 + lx * Math.sin(rad) + ly * Math.cos(rad) + (opts.offsetY || 0);
      if (px < -g.w || px > W + g.w || py < -g.h || py > H + g.h) continue;
      compositeRotated(img, W, H, g.buf, g.w, g.h, px, py, angle, 0.07, 96);
    }
  }

  // 2) خط رفيع مايل بشفافية قليلة فوق منطقة الاسم والرقم القومي في الكارت
  const line = textLayer(label, 1);
  const lineAngle = Number.isFinite(opts.bandAngle) ? opts.bandAngle : -7;
  const lineY = H * (Number.isFinite(opts.bandOffsetY) ? opts.bandOffsetY : 0.36);
  const lineAlpha = Number.isFinite(opts.bandAlpha) ? opts.bandAlpha : 0.34;
  const reps = Math.max(1, Math.ceil(W / (line.w * 0.8)) + 1);
  for (let i = 0; i < reps; i++) {
    const lx = (i - (reps - 1) / 2) * line.w * 0.8 + (opts.bandOffsetX || 0);
    compositeRotated(img, W, H, line.buf, line.w, line.h, W / 2 + lx, lineY, lineAngle, lineAlpha, 32);
  }

  return jpeg.encode({ data: Buffer.from(img.buffer, img.byteOffset, img.byteLength), width: W, height: H }, 80).data;
}

module.exports = { markPhoto };
