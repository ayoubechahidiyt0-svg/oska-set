const { checkPassword, setPassword, makeToken, verifyToken, send, handler } = require('../lib/shared');
module.exports = handler(async (req, res) => {
  if (req.method !== 'POST') return send(res, 405, { error: 'method' });
  if (!(await verifyToken(req))) return send(res, 401, { error: 'unauthorized' });
  const b = req.body || {};
  if (typeof b.current !== 'string' || !(await checkPassword(b.current))) return send(res, 403, { error: 'wrong current' });
  if (typeof b.next !== 'string' || b.next.length < 8 || b.next.length > 100) return send(res, 400, { error: 'weak' });
  await setPassword(b.next);
  send(res, 200, { token: await makeToken() });
});
