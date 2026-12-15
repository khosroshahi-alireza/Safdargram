'use strict';
// Safdargram server: stores only ciphertext. Private keys never leave clients unencrypted.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'safdargram.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, pass_salt TEXT, pass_hash TEXT,
  public_key TEXT, enc_private_key TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, username TEXT, expires INTEGER);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT, recipient TEXT,
  iv TEXT, ct TEXT, ts INTEGER);
CREATE INDEX IF NOT EXISTS idx_msg ON messages(sender, recipient);
`);

const USER_RE = /^[a-z0-9_]{3,20}$/;
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const SESSION_MS = 7 * 24 * 3600 * 1000;
const MAX_FIELD = 20000;

// simple in-memory rate limiter
const hits = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now); hits.set(key, arr);
  return arr.length > max;
}
setInterval(() => hits.clear(), 3600 * 1000).unref();

function hashPass(pw, salt) {
  return crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
}
function newSession(username) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(token), username, Date.now() + SESSION_MS);
  return token;
}
function userFromToken(token) {
  if (!token) return null;
  const r = db.prepare('SELECT username, expires FROM sessions WHERE token_hash=?').get(sha(token));
  if (!r || r.expires < Date.now()) return null;
  return r.username;
}

const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'self'; connect-src 'self' ws: wss:; style-src 'self'; script-src 'self'; frame-ancestors 'none'",
  'Strict-Transport-Security': 'max-age=31536000',
};
function send(res, code, obj, type = 'application/json') {
  res.writeHead(code, { 'Content-Type': type, ...SEC_HEADERS });
  res.end(type === 'application/json' ? JSON.stringify(obj) : obj);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > 100000) { reject(new Error('big')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || '{}')); } catch (e) { reject(e); } });
  });
}
const str = (v, max = MAX_FIELD) => typeof v === 'string' && v.length > 0 && v.length <= max;

const sockets = new Map(); // username -> Set<ws>
function deliver(user, payload) {
  for (const s of sockets.get(user) || []) if (s.readyState === 1) s.send(JSON.stringify(payload));
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const ip = req.socket.remoteAddress;
  try {
    if (url.pathname.startsWith('/api/')) {
      if (req.method === 'POST' && (url.pathname === '/api/register' || url.pathname === '/api/login')) {
        if (limited('auth:' + ip, 20, 15 * 60 * 1000)) return send(res, 429, { error: 'تلاش زیاد؛ بعداً دوباره امتحان کنید' });
        const b = await readBody(req);
        const username = typeof b.username === 'string' ? b.username.toLowerCase() : '';
        if (!USER_RE.test(username) || !str(b.password, 200)) return send(res, 400, { error: 'ورودی نامعتبر' });
        if (url.pathname === '/api/register') {
          if (b.password.length < 8) return send(res, 400, { error: 'رمز حداقل ۸ کاراکتر' });
          if (!str(b.publicKey) || !str(b.encPrivateKey)) return send(res, 400, { error: 'کلید نامعتبر' });
          if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username)) return send(res, 409, { error: 'این یوزرنیم گرفته شده' });
          const salt = crypto.randomBytes(16).toString('hex');
          db.prepare('INSERT INTO users VALUES(?,?,?,?,?,?)').run(username, salt, hashPass(b.password, salt), b.publicKey, b.encPrivateKey, Date.now());
          return send(res, 200, { token: newSession(username), username });
        }
        const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
        const salt = u ? u.pass_salt : 'x'.repeat(32);
        const h = hashPass(b.password, salt); // constant work even if user missing
        if (!u || !crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.pass_hash))) return send(res, 401, { error: 'یوزرنیم یا رمز اشتباه است' });
        return send(res, 200, { token: newSession(username), username, publicKey: u.public_key, encPrivateKey: u.enc_private_key });
      }
      const me = userFromToken((req.headers.authorization || '').replace('Bearer ', ''));
      if (!me) return send(res, 401, { error: 'unauthorized' });
      if (req.method === 'POST' && url.pathname === '/api/logout') {
        db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha((req.headers.authorization || '').replace('Bearer ', '')));
        return send(res, 200, { ok: true });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/api/user/')) {
        if (limited('lookup:' + me, 60, 60 * 1000)) return send(res, 429, { error: 'محدودیت' });
        const name = decodeURIComponent(url.pathname.slice(10)).toLowerCase();
        const u = USER_RE.test(name) && db.prepare('SELECT username, public_key FROM users WHERE username=?').get(name);
        if (!u) return send(res, 404, { error: 'کاربری با این یوزرنیم نیست' });
        return send(res, 200, { username: u.username, publicKey: u.public_key });
      }
      if (req.method === 'GET' && url.pathname === '/api/conversations') {
        const rows = db.prepare(`SELECT CASE WHEN sender=? THEN recipient ELSE sender END AS peer, MAX(ts) AS last
          FROM messages WHERE sender=? OR recipient=? GROUP BY peer ORDER BY last DESC`).all(me, me, me);
        return send(res, 200, rows);
      }
      if (req.method === 'GET' && url.pathname === '/api/messages') {
        const peer = (url.searchParams.get('with') || '').toLowerCase();
        const rows = db.prepare(`SELECT id, sender, recipient, iv, ct, ts FROM messages
          WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?) ORDER BY id DESC LIMIT 200`).all(me, peer, peer, me);
        return send(res, 200, rows.reverse());
      }
      return send(res, 404, { error: 'not found' });
    }
    // static
    let p = url.pathname === '/' ? '/index.html' : url.pathname;
    const file = path.normalize(path.join(__dirname, 'public', p));
    if (!file.startsWith(path.join(__dirname, 'public') + path.sep) || !fs.existsSync(file)) return send(res, 404, 'Not found', 'text/plain');
    send(res, 200, fs.readFileSync(file), MIME[path.extname(file)] || 'application/octet-stream');
  } catch (e) {
    send(res, 400, { error: 'bad request' });
  }
});

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 64 * 1024 });
wss.on('connection', (ws, req) => {
  const token = new URL(req.url, 'http://x').searchParams.get('token');
  const me = userFromToken(token);
  if (!me) return ws.close(4401);
  if (!sockets.has(me)) sockets.set(me, new Set());
  sockets.get(me).add(ws);
  ws.on('close', () => sockets.get(me)?.delete(ws));
  ws.on('message', data => {
    try {
      if (limited('msg:' + me, 60, 60 * 1000)) return;
      const m = JSON.parse(data.toString());
      const to = typeof m.to === 'string' ? m.to.toLowerCase() : '';
      if (!str(m.iv, 100) || !str(m.ct, 16000) || !USER_RE.test(to)) return;
      if (!db.prepare('SELECT 1 FROM users WHERE username=?').get(to)) return;
      const ts = Date.now();
      const r = db.prepare('INSERT INTO messages(sender,recipient,iv,ct,ts) VALUES(?,?,?,?,?)').run(me, to, m.iv, m.ct, ts);
      const out = { type: 'msg', id: Number(r.lastInsertRowid), sender: me, recipient: to, iv: m.iv, ct: m.ct, ts };
      deliver(to, out); deliver(me, out);
    } catch (e) { /* ignore malformed */ }
  });
});

if (require.main === module) server.listen(PORT, () => console.log('Safdargram on :' + PORT));
module.exports = { server, db };
