// OSKA-BOT site server — بدون أي مكتبات خارجية (Node 16+)
// التشغيل:  node server.js
// كلمة المرور: ضع ADMIN_PASSWORD في متغيرات البيئة، وإلا تُولَّد كلمة عشوائية وتظهر مرة واحدة في السجل.
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || process.env.SERVER_PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const CONFIG_FILE = path.join(DATA_DIR, 'config.json');
const AUTH_FILE = path.join(DATA_DIR, 'auth.json');
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
fs.mkdirSync(DATA_DIR, { recursive: true });

/* ---------- المفاتيح المسموحة فقط ---------- */
const URL_KEYS = ['image', 'video', 'music', 'github', 'channel', 'session', 'deploy'];
const SCHEMA = {
  name: 60, badge: 60, desc: 400, phone: 20, musicTitle: 40,
  f1t: 40, f1d: 200, f2t: 40, f2d: 200, f3t: 40, f3d: 200,
  devName: 40, devRole: 80, devBio: 400, footer: 160, splashTitle: 60, splashSub: 120,
};
URL_KEYS.forEach(k => (SCHEMA[k] = 500));

/* ---------- التخزين ---------- */
function readJSON(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function writeJSON(file, obj) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file); // كتابة آمنة لا تُفسد الملف
}
let config = readJSON(CONFIG_FILE, {});

/* ---------- كلمة المرور (scrypt) ---------- */
function hashPw(pw, salt) {
  return crypto.scryptSync(pw, salt, 64).toString('hex');
}
function setPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  writeJSON(AUTH_FILE, { salt, hash: hashPw(pw, salt) });
}
function checkPassword(pw) {
  const a = readJSON(AUTH_FILE, null);
  if (!a) return false;
  const h = Buffer.from(hashPw(pw, a.salt), 'hex');
  const g = Buffer.from(a.hash, 'hex');
  return h.length === g.length && crypto.timingSafeEqual(h, g);
}
if (!fs.existsSync(AUTH_FILE)) {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  setPassword(pw);
  if (!process.env.ADMIN_PASSWORD) {
    console.log('\n==============================================');
    console.log(' كلمة مرور لوحة التحكم (تظهر مرة واحدة فقط):');
    console.log('   ' + pw);
    console.log(' غيّرها من اللوحة > الأمان بعد أول دخول');
    console.log('==============================================\n');
  }
}

/* ---------- الجلسات + حد المحاولات ---------- */
const sessions = new Map(); // token -> expiry
const SESSION_MS = 2 * 60 * 60 * 1000;
const fails = new Map(); // ip -> {n, until}
function newSession() {
  const t = crypto.randomBytes(32).toString('hex');
  sessions.set(t, Date.now() + SESSION_MS);
  return t;
}
function authed(req) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
  if (!m) return false;
  const exp = sessions.get(m[1]);
  if (!exp || exp < Date.now()) { sessions.delete(m[1]); return false; }
  return m[1];
}
setInterval(() => {
  const now = Date.now();
  for (const [t, e] of sessions) if (e < now) sessions.delete(t);
  for (const [ip, f] of fails) if (f.until && f.until < now) fails.delete(ip);
}, 60 * 1000).unref();
function clientIp(req) {
  if (TRUST_PROXY) return String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress;
  return req.socket.remoteAddress;
}

/* ---------- أدوات ---------- */
function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > 100 * 1024) { reject(new Error('too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(new Error('bad json')); }
    });
    req.on('error', reject);
  });
}
function validUrl(v) {
  try { const u = new URL(v); return u.protocol === 'https:' || u.protocol === 'http:'; } catch { return false; }
}
function sanitize(input) {
  const out = {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('bad body');
  for (const key of Object.keys(input)) {
    if (!Object.prototype.hasOwnProperty.call(SCHEMA, key)) continue;
    let v = input[key];
    if (typeof v !== 'string') throw new Error('bad value: ' + key);
    v = v.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim();
    if (v.length > SCHEMA[key]) throw new Error('too long: ' + key);
    if (v && URL_KEYS.includes(key) && !validUrl(v)) throw new Error('bad url: ' + key);
    if (v && key === 'phone' && !/^\+?\d{6,15}$/.test(v)) throw new Error('bad phone');
    out[key] = v;
  }
  return out;
}

const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://unpkg.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com https://unpkg.com",
    "font-src https://fonts.gstatic.com https://cdnjs.cloudflare.com",
    "img-src 'self' https: data:",
    "media-src 'self' https:",
    "connect-src 'self'",
    "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'",
  ].join('; '),
};

/* ---------- السيرفر ---------- */
const server = http.createServer(async (req, res) => {
  for (const [k, v] of Object.entries(SEC_HEADERS)) res.setHeader(k, v);
  const url = req.url.split('?')[0];
  try {
    if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
      const html = fs.readFileSync(path.join(__dirname, 'index.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      return res.end(html);
    }
    if (req.method === 'GET' && url === '/api/config') return send(res, 200, config);

    if (req.method === 'POST' && url === '/api/login') {
      const ip = clientIp(req);
      const f = fails.get(ip) || { n: 0, until: 0 };
      if (f.until > Date.now()) return send(res, 429, { error: 'locked', wait: Math.ceil((f.until - Date.now()) / 1000) });
      const body = await readBody(req);
      if (typeof body.password === 'string' && body.password.length < 200 && checkPassword(body.password)) {
        fails.delete(ip);
        return send(res, 200, { token: newSession() });
      }
      f.n += 1;
      if (f.n >= 5) { f.until = Date.now() + 15 * 60 * 1000; f.n = 0; }
      fails.set(ip, f);
      await new Promise(r => setTimeout(r, 600)); // تبطيء التخمين
      return send(res, 401, { error: 'invalid' });
    }

    if (req.method === 'POST' && url === '/api/config') {
      if (!authed(req)) return send(res, 401, { error: 'unauthorized' });
      const clean = sanitize(await readBody(req));
      for (const [k, v] of Object.entries(clean)) { if (v === '') delete config[k]; else config[k] = v; }
      writeJSON(CONFIG_FILE, config);
      return send(res, 200, config);
    }

    if (req.method === 'POST' && url === '/api/password') {
      const tok = authed(req);
      if (!tok) return send(res, 401, { error: 'unauthorized' });
      const b = await readBody(req);
      if (typeof b.current !== 'string' || !checkPassword(b.current)) return send(res, 403, { error: 'wrong current' });
      if (typeof b.next !== 'string' || b.next.length < 8 || b.next.length > 100) return send(res, 400, { error: 'weak' });
      setPassword(b.next);
      sessions.clear();               // إنهاء كل الجلسات القديمة
      return send(res, 200, { token: newSession() });
    }

    if (req.method === 'POST' && url === '/api/logout') {
      const tok = authed(req);
      if (tok) sessions.delete(tok);
      return send(res, 200, { ok: true });
    }

    send(res, 404, { error: 'not found' });
  } catch (e) {
    send(res, 400, { error: String(e.message || e) });
  }
});
server.listen(PORT, '0.0.0.0', () => console.log('OSKA site running on port ' + PORT));
