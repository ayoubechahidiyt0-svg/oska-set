'use strict';
/* كل مسارات الـ API في ملف واحد:  /api?r=config | login | password | logout | ai | health */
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

/* ---------- المفاتيح المسموحة ---------- */
const URL_KEYS = ['image', 'video', 'music', 'github', 'channel', 'session', 'deploy'];
const SCHEMA = {
  name: 60, badge: 60, desc: 400, phone: 20, musicTitle: 40, words: 200,
  f1t: 40, f1d: 200, f2t: 40, f2d: 200, f3t: 40, f3d: 200,
  devName: 40, devRole: 80, devBio: 400, footer: 160, splashTitle: 60, splashSub: 120,
  s1v: 12, s1l: 40, s2v: 12, s2l: 40, s3v: 12, s3l: 40,
};
URL_KEYS.forEach(k => (SCHEMA[k] = 500));
const validUrl = v => { try { const u = new URL(v); return u.protocol === 'https:' || u.protocol === 'http:'; } catch { return false; } };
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

/* ---------- كلمة المرور ---------- */
const sha = s => crypto.createHash('sha256').update(s).digest();
const safeEq = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
async function checkPassword(pw) {
  const env = process.env.ADMIN_PASSWORD;
  // وضع الاستعادة: ADMIN_RESET=1 يجعل كلمة ADMIN_PASSWORD تعمل دائمًا
  if (process.env.ADMIN_RESET === '1' && env && safeEq(pw, env)) return true;
  const raw = await redis('GET', 'oska:auth');
  if (raw) {
    const a = JSON.parse(raw);
    const h = Buffer.from(crypto.scryptSync(pw, a.salt, 64).toString('hex'), 'hex');
    const g = Buffer.from(a.hash, 'hex');
    return h.length === g.length && crypto.timingSafeEqual(h, g);
  }
  return !!env && safeEq(pw, env);
}
async function setPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  await redis('SET', 'oska:auth', JSON.stringify({ salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') }));
  await redis('INCR', 'oska:authver'); // يُبطل كل الجلسات القديمة
}

/* ---------- رموز موقّعة (تعمل على Vercel بدون ذاكرة) ---------- */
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
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(sign(exp + '.' + ver)))) return false;
  return ver === ((await redis('GET', 'oska:authver')) || '0');
}

/* ---------- المساعد الذكي ---------- */
const AI_URL = 'https://oska-dev.ar-dv.web.id/api/ai/claude?text=';
function pick(j) {
  if (typeof j === 'string') return j;
  if (!j || typeof j !== 'object') return '';
  for (const k of ['result', 'response', 'message', 'answer', 'reply', 'text', 'content', 'output', 'data']) {
    const v = j[k];
    if (typeof v === 'string' && v.trim()) return v;
    if (v && typeof v === 'object') { const r = pick(v); if (r) return r; }
  }
  return '';
}

const ipOf = req => String(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
const send = (res, code, obj) => res.status(code).json(obj);

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const r = String((req.query && req.query.r) || '');
    const body = req.body && typeof req.body === 'object' ? req.body : {};

    if (r === 'health') {
      let reachable = false;
      try { reachable = (await redis('PING')) === 'PONG'; } catch {}
      return send(res, 200, { storageConfigured: !!(RURL && RTOK), storageReachable: reachable, adminPasswordEnv: !!process.env.ADMIN_PASSWORD, resetMode: process.env.ADMIN_RESET === '1' });
    }

    if (r === 'config') {
      const cfg = JSON.parse((await redis('GET', 'oska:config')) || '{}');
      if (req.method === 'GET') return send(res, 200, cfg);
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      if (!(await verifyToken(req))) return send(res, 401, { error: 'unauthorized' });
      const clean = sanitize(body);
      for (const [k, v] of Object.entries(clean)) { if (v === '') delete cfg[k]; else cfg[k] = v; }
      await redis('SET', 'oska:config', JSON.stringify(cfg));
      return send(res, 200, cfg);
    }

    if (req.method !== 'POST') return send(res, 405, { error: 'method' });

    if (r === 'login') {
      const key = 'oska:fail:' + ipOf(req);
      if (Number(await redis('GET', key)) >= 5) return send(res, 429, { error: 'locked', wait: await redis('TTL', key) });
      const pw = body.password;
      if (typeof pw === 'string' && pw.length < 200 && (await checkPassword(pw))) {
        await redis('DEL', key);
        return send(res, 200, { token: await makeToken() });
      }
      if ((await redis('INCR', key)) === 1) await redis('EXPIRE', key, 900);
      await new Promise(x => setTimeout(x, 600));
      return send(res, 401, { error: 'invalid' });
    }

    if (r === 'password') {
      if (!(await verifyToken(req))) return send(res, 401, { error: 'unauthorized' });
      if (typeof body.current !== 'string' || !(await checkPassword(body.current))) return send(res, 403, { error: 'wrong current' });
      if (typeof body.next !== 'string' || body.next.length < 8 || body.next.length > 100) return send(res, 400, { error: 'weak' });
      await setPassword(body.next);
      return send(res, 200, { token: await makeToken() });
    }

    if (r === 'logout') return send(res, 200, { ok: true });

    if (r === 'ai') {
      const text = body.text;
      if (typeof text !== 'string' || !text.trim() || text.length > 300) return send(res, 400, { error: 'bad text' });
      const key = 'oska:ai:' + ipOf(req);
      const n = await redis('INCR', key);
      if (n === 1) await redis('EXPIRE', key, 60);
      if (n > 8) return send(res, 429, { error: 'slow down' });
      const prompt = 'أنت مساعد موقع بوت واتساب اسمه OSKA-BOT. أجب باختصار وبالعربية عن: ' + text.trim();
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 20000);
      try {
        const u = await fetch(AI_URL + encodeURIComponent(prompt), { signal: ctl.signal });
        const raw = await u.text();
        if (!u.ok) return send(res, 502, { error: 'upstream ' + u.status });
        let reply = '';
        try { reply = pick(JSON.parse(raw)); } catch { reply = raw.trim(); }
        if (!reply) return send(res, 502, { error: 'empty reply' });
        return send(res, 200, { reply: reply.slice(0, 2000) });
      } catch { return send(res, 504, { error: 'timeout' }); }
      finally { clearTimeout(timer); }
    }

    send(res, 404, { error: 'unknown route' });
  } catch (e) {
    send(res, e.message === 'storage not configured' ? 500 : 400, { error: String(e.message || e) });
  }
};
