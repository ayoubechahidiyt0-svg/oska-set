const { redis, ip, send, handler } = require('../lib/shared');
const AI_URL = 'https://oska-dev.ar-dv.web.id/api/ai/claude?text=';

// يستخرج نص الرد من أي شكل JSON شائع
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

module.exports = handler(async (req, res) => {
  if (req.method !== 'POST') return send(res, 405, { error: 'method' });
  const text = req.body && req.body.text;
  if (typeof text !== 'string' || !text.trim() || text.length > 300) return send(res, 400, { error: 'bad text' });

  // حد: 8 رسائل في الدقيقة لكل زائر
  const key = 'oska:ai:' + ip(req);
  const n = await redis('INCR', key);
  if (n === 1) await redis('EXPIRE', key, 60);
  if (n > 8) return send(res, 429, { error: 'slow down' });

  const prompt = 'أنت مساعد موقع بوت واتساب اسمه OSKA-BOT. أجب باختصار وبالعربية عن: ' + text.trim();
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 20000);
  try {
    const r = await fetch(AI_URL + encodeURIComponent(prompt), { signal: ctl.signal });
    const raw = await r.text();
    if (!r.ok) return send(res, 502, { error: 'upstream ' + r.status });
    let reply = '';
    try { reply = pick(JSON.parse(raw)); } catch { reply = raw.trim(); }
    if (!reply) return send(res, 502, { error: 'empty reply' });
    send(res, 200, { reply: reply.slice(0, 2000) });
  } catch {
    send(res, 504, { error: 'timeout' });
  } finally { clearTimeout(timer); }
});
