'use strict';
const crypto = require('crypto');
const RURL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const RTOK = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

async function redis(...cmd) {
  if (!RURL || !RTOK) throw new Error('storage not configured');
  const r = await fetch(RURL, { method: 'POST', headers: { Authorization: 'Bearer ' + RTOK, 'Content-Type': 'application/json' }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}

const URL_KEYS = ['image', 'video', 'music', 'github', 'channel', 'session', 'deploy'];
const SCHEMA = { name: 60, badge: 60, desc: 400, phone: 20, musicTitle: 40, f1t: 40, f1d: 200, f2t: 40, f2d: 200, f3t: 40, f3d: 200, devName: 40, devRole: 80, devBio: 400, footer: 160, splashTitle: 60, splashSub: 120 };
URL_KEYS.forEach(k => (SCHEMA[k] = 500));

function validUrl(v) { try { const u = new URL(v); return u.protocol === 'https:' || u.protocol === 'http:'; } catch { return false; } }
function sanitize(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('bad body');
  const out = {};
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

/* كلمة المرور */
const sha = s => crypto.createHash('sha256').update(s).digest();
const safeEq = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
async function checkPassword(pw) {
  const raw = await redis('GET', 'oska:auth');
  if (raw) {
    const a = JSON.parse(raw);
    const h = Buffer.from(crypto.scryptSync(pw, a.salt, 64).toString('hex'), 'hex');
    const g = Buffer.from(a.hash, 'hex');
    return h.length === g.length && crypto.timingSafeEqual(h, g);
  }
  const env = process.env.ADMIN_PASSWORD;
  return !!env && safeEq(pw, env);
}
async function setPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  await redis('SET', 'oska:auth', JSON.stringify({ salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') }));
  await redis('INCR', 'oska:authver'); // يُبطل كل الجلسات القديمة
}

/* رموز موقّعة (بدون ذاكرة) */
const SECRET = process.env.TOKEN_SECRET || sha('oska' + (RTOK || '')).toString('hex');
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
async function makeToken() {
  const ver = (await redis('GET', 'oska:authver')) || '0';
  const p = (Date.now() + 2 * 3600 * 1000) + '.' + ver;
  return p + '.' + sign(p);
}
async function verifyToken(req) {
  const m = /^Bearer (\d+\.\d+\.[a-f0-9]{64})$/.exec(req.headers.authorization || '');
  if (!m) return false;
  const [exp, ver, sig] = m[1].split('.');
  if (Number(exp) < Date.now()) return false;
  const good = sign(exp + '.' + ver);
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return false;
  return ver === ((await redis('GET', 'oska:authver')) || '0');
}

function ip(req) { return String(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown'; }
function send(res, code, obj) { res.status(code).setHeader('Cache-Control', 'no-store').json(obj); }
function handler(fn) {
  return async (req, res) => {
    try { await fn(req, res); }
    catch (e) { send(res, e.message === 'storage not configured' ? 500 : 400, { error: String(e.message || e) }); }
  };
}
module.exports = { redis, sanitize, checkPassword, setPassword, makeToken, verifyToken, ip, send, handler };
