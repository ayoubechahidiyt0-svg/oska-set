const { redis, sanitize, verifyToken, send, handler } = require('../lib/shared');
module.exports = handler(async (req, res) => {
  const cfg = JSON.parse((await redis('GET', 'oska:config')) || '{}');
  if (req.method === 'GET') return send(res, 200, cfg);
  if (req.method !== 'POST') return send(res, 405, { error: 'method' });
  if (!(await verifyToken(req))) return send(res, 401, { error: 'unauthorized' });
  const clean = sanitize(req.body);
  for (const [k, v] of Object.entries(clean)) { if (v === '') delete cfg[k]; else cfg[k] = v; }
  await redis('SET', 'oska:config', JSON.stringify(cfg));
  send(res, 200, cfg);
});

