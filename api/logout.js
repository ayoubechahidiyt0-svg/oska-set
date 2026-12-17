const { send, handler } = require('../lib/shared');
module.exports = handler(async (req, res) => send(res, 200, { ok: true }));
