'use strict';
// All cryptography happens here. The server only ever receives ciphertext + public keys.
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };

let token = null, me = null, privKey = null, ws = null, current = null;
const peerKeys = new Map(); // username -> AES key

async function api(path, method = 'GET', body) {
  const r = await fetch('/api' + path, {
    method, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || 'خطا');
  return j;
}

// Derive 64 bytes from password: first half wraps the private key (never sent),
// second half is the login secret sent to the server (server can't decrypt the key with it).
async function derive(username, password) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt: enc.encode('safdargram:v1:' + username) }, base, 512));
  const wrap = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const auth = [...bits.slice(32)].map(x => x.toString(16).padStart(2, '0')).join('');
  return { wrap, auth };
}

async function register(u, pw) {
  const { wrap, auth } = await derive(u, pw);
  const kp = await crypto.subtle.generateKey(ECDH, true, ['deriveKey']);
  const pub = JSON.stringify(await crypto.subtle.exportKey('jwk', kp.publicKey));
  const privJwk = enc.encode(JSON.stringify(await crypto.subtle.exportKey('jwk', kp.privateKey)));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrap, privJwk);
  const r = await api('/register', 'POST', { username: u, password: auth, publicKey: pub, encPrivateKey: JSON.stringify({ iv: b64(iv), ct: b64(ct) }) });
  token = r.token; privKey = kp.privateKey;
}

async function login(u, pw) {
  const { wrap, auth } = await derive(u, pw);
  const r = await api('/login', 'POST', { username: u, password: auth });
  const e = JSON.parse(r.encPrivateKey);
  const jwk = JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(e.iv) }, wrap, unb64(e.ct))));
  privKey = await crypto.subtle.importKey('jwk', jwk, ECDH, false, ['deriveKey']);
  token = r.token;
}

async function sharedKey(peer) {
  if (peerKeys.has(peer)) return peerKeys.get(peer);
  const r = await api('/user/' + encodeURIComponent(peer));
  const pub = await crypto.subtle.importKey('jwk', JSON.parse(r.publicKey), ECDH, false, []);
  const k = await crypto.subtle.deriveKey({ name: 'ECDH', public: pub }, privKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  peerKeys.set(peer, k); return k;
}

async function decryptMsg(m) {
  const peer = m.sender === me ? m.recipient : m.sender;
  try {
    const k = await sharedKey(peer);
    return dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m.iv) }, k, unb64(m.ct)));
  } catch { return null; }
}

async function addBubble(m) {
  const text = await decryptMsg(m);
  const d = document.createElement('div');
  d.className = 'm' + (m.sender === me ? ' me' : '') + (text === null ? ' bad' : '');
  d.textContent = text === null ? '⚠ پیام قابل رمزگشایی نیست' : text; // textContent: no XSS
  $('msgs').appendChild(d); $('msgs').scrollTop = 1e9;
}

async function openChat(peer) {
  current = peer;
  $('title').textContent = '@' + peer; $('composer').hidden = false; $('msgs').textContent = '';
  const hist = await api('/messages?with=' + encodeURIComponent(peer));
  for (const m of hist) await addBubble(m);
  loadConvs();
}

async function loadConvs() {
  const rows = await api('/conversations');
  const ul = $('convs'); ul.textContent = '';
  for (const r of rows) {
    const li = document.createElement('li'); li.textContent = '@' + r.peer;
    if (r.peer === current) li.className = 'on';
    li.onclick = () => openChat(r.peer); ul.appendChild(li);
  }
}

function connect() {
  ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws?token=' + token);
  ws.onmessage = async ev => {
    const m = JSON.parse(ev.data);
    if (m.type !== 'msg') return;
    const peer = m.sender === me ? m.recipient : m.sender;
    if (peer === current) await addBubble(m);
    loadConvs();
  };
}

function enter() {
  $('auth').hidden = true; $('app').hidden = false; $('me').textContent = '@' + me;
  connect(); loadConvs();
}

async function doAuth(fn) {
  const u = $('u').value.trim().toLowerCase(), p = $('p').value;
  $('autherr').textContent = '';
  if (!/^[a-z0-9_]{3,20}$/.test(u)) return $('autherr').textContent = 'یوزرنیم نامعتبر (۳ تا ۲۰ کاراکتر a-z 0-9 _)';
  if (p.length < 8) return $('autherr').textContent = 'رمز حداقل ۸ کاراکتر';
  $('login').disabled = $('register').disabled = true;
  try { await fn(u, p); me = u; $('p').value = ''; enter(); }
  catch (e) { $('autherr').textContent = e.name === 'OperationError' ? 'رمز اشتباه است' : e.message; }
  $('login').disabled = $('register').disabled = false;
}
$('login').onclick = () => doAuth(login);
$('register').onclick = () => doAuth(register);
$('logout').onclick = async () => { try { await api('/logout', 'POST'); } catch {} location.reload(); };

$('find').onsubmit = async e => {
  e.preventDefault(); $('finderr').textContent = '';
  const peer = $('peer').value.trim().toLowerCase().replace(/^@/, '');
  try { await sharedKey(peer); $('peer').value = ''; openChat(peer); }
  catch (err) { $('finderr').textContent = err.message; }
};

$('composer').onsubmit = async e => {
  e.preventDefault();
  const text = $('text').value; if (!text || !current) return;
  const k = await sharedKey(current), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, enc.encode(text));
  ws.send(JSON.stringify({ to: current, iv: b64(iv), ct: b64(ct) }));
  $('text').value = '';
};
