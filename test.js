// Smoke test: register/login, ciphertext-only storage, message delivery.
process.env.DB_PATH = ':memory:'; process.env.PORT = 0;
const assert = require('assert'); const WebSocket = require('ws');
const { server, db } = require('./server');
server.listen(0, async () => {
  const base = 'http://localhost:' + server.address().port;
  const post = (p, b, t) => fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(t ? { Authorization: 'Bearer ' + t } : {}) }, body: JSON.stringify(b) }).then(async r => [r.status, await r.json()]);
  const pw = 'a'.repeat(64);
  const [s1, a] = await post('/api/register', { username: 'ali', password: pw, publicKey: '{}', encPrivateKey: '{}' });
  const [, b] = await post('/api/register', { username: 'sara', password: pw, publicKey: '{}', encPrivateKey: '{}' });
  assert.equal(s1, 200);
  assert.equal((await post('/api/register', { username: 'ali', password: pw, publicKey: '{}', encPrivateKey: '{}' }))[0], 409);
  assert.equal((await post('/api/login', { username: 'ali', password: 'b'.repeat(64) }))[0], 401);
  const ws = new WebSocket(base.replace('http', 'ws') + '/ws?token=' + b.token);
  const got = new Promise(r => ws.on('message', d => r(JSON.parse(d))));
  const wa = new WebSocket(base.replace('http', 'ws') + '/ws?token=' + a.token);
  await Promise.all([wa, ws].map(w => new Promise(r => w.on('open', r))));
  wa.send(JSON.stringify({ to: 'sara', iv: 'iv', ct: 'CIPHERTEXT' }));
  const m = await got; assert.equal(m.ct, 'CIPHERTEXT');
  const eve = await post('/api/register', { username: 'eve', password: pw, publicKey: '{}', encPrivateKey: '{}' });
  const r = await fetch(base + '/api/messages?with=ali', { headers: { Authorization: 'Bearer ' + eve[1].token } });
  assert.deepEqual(await r.json(), []); // third party sees nothing
  console.log('OK'); process.exit(0);
});
