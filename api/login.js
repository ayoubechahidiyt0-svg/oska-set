const { redis, checkPassword, makeToken, ip, send, handler } = require('../lib/shared');
module.exports = handler(async (req, res) => {
  if (req.method !== 'POST') return send(res, 405, { error: 'method' });
  const key = 'oska:fail:' + ip(req);
  if (Number(await redis('GET', key)) >= 5) return send(res, 429, { error: 'locked', wait: await redis('TTL', key) });
  const pw = req.body && req.body.password;
  if (typeof pw === 'string' && pw.length < 200 && (await checkPassword(pw))) {
    await redis('DEL', key);
    return send(res, 200, { token: await makeToken() });
  }
  if ((await redis('INCR', key)) === 1) await redis('EXPIRE', key, 900);
  await new Promise(r => setTimeout(r, 600));
  send(res, 401, { error: 'invalid' });
});
