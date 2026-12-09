'use strict';
/* GhostKey – everything secret is locked here, in the phone, before it leaves.
   The server only ever receives scrambled data. */

const $ = (s, r = document) => r.querySelector(s);
const C = crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------------- byte helpers ----------------
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
function b64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(s + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
}
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const wipe = (u8) => { if (u8 && u8.fill) u8.fill(0); };

// ---------------- crypto ----------------
const MASTER_ITER = 600000;
const PIN_ITER = 210000;
const REC_ITER = 100000;
const SALT = enc.encode('ghostkey-v1');

async function pbkdf(secret, salt, iter) {
  const k = await C.importKey('raw', typeof secret === 'string' ? enc.encode(secret.normalize('NFKC')) : secret, 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await C.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, 256));
}
async function hkdfBits(ikm, info) {
  const k = await C.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await C.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: SALT, info: enc.encode(info) }, k, 256));
}
async function hkdfKey(ikm, info) {
  const k = await C.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return C.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: SALT, info: enc.encode(info) }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, bytes) {
  const iv = rand(12);
  return cat(iv, new Uint8Array(await C.encrypt({ name: 'AES-GCM', iv }, key, bytes)));
}
async function unseal(key, bytes) {
  return new Uint8Array(await C.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.slice(12)));
}
const P256 = { name: 'ECDH', namedCurve: 'P-256' };

// master password -> login proof + key that opens the account key
async function fromMaster(master, saltB64) {
  const mk = await pbkdf(master, unb64(saltB64), MASTER_ITER);
  const out = { authKey: b64(await hkdfBits(mk, 'auth')), wrapKey: await hkdfKey(mk, 'wrap') };
  wipe(mk);
  return out;
}
async function fromRecovery(code, saltB64) {
  const rk = await pbkdf(normCode(code), unb64(saltB64), REC_ITER);
  const out = { recAuth: b64(await hkdfBits(rk, 'rec-auth')), recWrap: await hkdfKey(rk, 'rec-wrap') };
  wipe(rk);
  return out;
}
// A password inside a folder is locked with the account's public key: it can be
// saved without unlocking, but opening it needs face / code every single time.
async function sealSecret(pubB64, obj) {
  const eph = await C.generateKey(P256, true, ['deriveBits']);
  const pub = await C.importKey('raw', unb64(pubB64), P256, false, []);
  const bits = new Uint8Array(await C.deriveBits({ name: 'ECDH', public: pub }, eph.privateKey, 256));
  const k = await hkdfKey(bits, 'item');
  wipe(bits);
  const ephRaw = new Uint8Array(await C.exportKey('raw', eph.publicKey));
  return b64(cat(ephRaw, await seal(k, enc.encode(JSON.stringify(obj)))));
}
async function openSecret(ak, encPrivB64, secretB64) {
  const privWrap = await hkdfKey(ak, 'priv');
  const pk8 = await unseal(privWrap, unb64(encPrivB64));
  const priv = await C.importKey('pkcs8', pk8, P256, false, ['deriveBits']);
  wipe(pk8);
  const raw = unb64(secretB64);
  const pub = await C.importKey('raw', raw.slice(0, 65), P256, false, []);
  const bits = new Uint8Array(await C.deriveBits({ name: 'ECDH', public: pub }, priv, 256));
  const k = await hkdfKey(bits, 'item');
  wipe(bits);
  return JSON.parse(dec.decode(await unseal(k, raw.slice(65))));
}
async function sealMeta(obj) { return b64(await seal(S.metaKey, enc.encode(JSON.stringify(obj)))); }
async function openMeta(s) { return JSON.parse(dec.decode(await unseal(S.metaKey, unb64(s)))); }

// strong random password, no look-alike characters, every kind included
const SETS = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^&*-_=+?'];
function rint(max) { // unbiased
  const lim = Math.floor(0x100000000 / max) * max;
  const a = new Uint32Array(1);
  do crypto.getRandomValues(a); while (a[0] >= lim);
  return a[0] % max;
}
function genPassword(len = 20) {
  const all = SETS.join('');
  const out = SETS.map(s => s[rint(s.length)]);
  while (out.length < len) out.push(all[rint(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = rint(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join('');
}
const CODE_ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function genRecovery() {
  let s = '';
  for (let i = 0; i < 20; i++) s += CODE_ABC[rint(32)] + (i % 4 === 3 && i < 19 ? '-' : '');
  return s;
}
const normCode = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

// ---------------- server ----------------
async function api(path, body, method) {
  const r = await fetch(path, {
    method: method || (body ? 'POST' : 'GET'),
    headers: body ? { 'x-gk': '1', 'content-type': 'application/json' } : { 'x-gk': '1' },
    body: body ? JSON.stringify(body) : undefined,
    credentials: 'same-origin', cache: 'no-store',
  });
  let d = {};
  try { d = await r.json(); } catch { /* empty */ }
  if (!r.ok) { const e = new Error(d.error || 'אין חיבור. נסה שוב'); e.status = r.status; e.data = d; throw e; }
  return d;
}

// ---------------- state ----------------
const S = { user: null, keys: null, metaKey: null, items: [], view: [], idx: 0, dev: null, q: '' };
const devKey = (u) => 'gk_dev_' + u;
function loadDev(u) { try { return JSON.parse(localStorage.getItem(devKey(u)) || 'null'); } catch { return null; } }
function saveDev() { try { if (S.dev) localStorage.setItem(devKey(S.user), JSON.stringify(S.dev)); else localStorage.removeItem(devKey(S.user)); } catch { /* private mode */ } }

// The key that opens only the names & links is kept in this phone (it can't be
// read out, only used), so the app opens without face / code. Passwords still
// need face / code every time: they use a different key that is never kept open.
function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('ghostkey', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function idbDo(mode, fn) {
  const db = await idb();
  try {
    return await new Promise((res, rej) => {
      const t = db.transaction('k', mode); const q = fn(t.objectStore('k'));
      t.oncomplete = () => res(q && q.result); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
    });
  } finally { db.close(); }
}
const metaSave = (u, key) => idbDo('readwrite', st => st.put(key, 'meta_' + u)).catch(() => {});
const metaLoad = (u) => idbDo('readonly', st => st.get('meta_' + u)).catch(() => null);
const metaForget = (u) => u ? idbDo('readwrite', st => st.delete('meta_' + u)).catch(() => {}) : Promise.resolve();

// ---------------- ui helpers ----------------
function h(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
function icon(id, cls) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  if (cls) s.setAttribute('class', cls);
  const u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  u.setAttribute('href', '#i-' + id);
  s.appendChild(u);
  return s;
}
function btn(cls, label, ic) { const b = h('button', 'btn ' + cls); if (ic) b.appendChild(icon(ic)); b.appendChild(document.createTextNode(label)); return b; }
let toastT;
function toast(msg, ms = 2600) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('on');
  clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('on'), ms);
}
function busy(on, text = 'מצפין…') { $('#busy-t').textContent = text; $('#busy').classList.toggle('on', on); }
let current = 'boot';
function show(name, back) {
  const prev = $('#s-' + current), next = $('#s-' + name);
  if (prev && prev !== next) prev.classList.remove('on', 'enter', 'enter-back');
  next.classList.remove('enter', 'enter-back');
  void next.offsetWidth;
  next.classList.add('on', back ? 'enter-back' : 'enter');
  current = name;
}
const haptic = () => { try { navigator.vibrate && navigator.vibrate(12); } catch { /* none */ } };

// sheet
let sheetClose = null;
function openSheet(build, onClose) {
  const inner = $('#sheet-in');
  inner.replaceChildren();
  build(inner);
  sheetClose = onClose || null;
  $('#dim').classList.add('on');
  $('#sheet').classList.add('on');
}
function closeSheet() {
  $('#dim').classList.remove('on');
  $('#sheet').classList.remove('on');
  const fn = sheetClose; sheetClose = null;
  if (fn) fn();
  setTimeout(() => { if (!$('#sheet').classList.contains('on')) $('#sheet-in').replaceChildren(); }, 500);
}
$('#dim').addEventListener('click', closeSheet);
(() => { // drag sheet down to close
  const sh = $('#sheet'); let y0 = null, dy = 0;
  sh.addEventListener('touchstart', e => { if (sh.scrollTop <= 0) { y0 = e.touches[0].clientY; dy = 0; } }, { passive: true });
  sh.addEventListener('touchmove', e => { if (y0 == null) return; dy = Math.max(0, e.touches[0].clientY - y0); if (dy > 0) { sh.style.transition = 'none'; sh.style.transform = `translateY(${dy}px)`; } }, { passive: true });
  sh.addEventListener('touchend', () => { if (y0 == null) return; sh.style.transition = ''; sh.style.transform = ''; if (dy > 110) closeSheet(); y0 = null; });
})();

// ---------------- pin pad ----------------
// opts: { host, onDone(pin) -> Promise<boolean|string>, face: fn|null }
function pinPad(host, { onDone, face }) {
  host.replaceChildren();
  let pin = '';
  let lock = false;
  const dots = h('div', 'pin-dots');
  for (let i = 0; i < 6; i++) dots.appendChild(h('i'));
  const msg = h('p', 'pin-msg');
  const keys = h('div', 'keys');
  const draw = () => [...dots.children].forEach((d, i) => d.classList.toggle('on', i < pin.length));
  const press = async (k) => {
    if (lock) return;
    haptic();
    if (k === 'del') { pin = pin.slice(0, -1); draw(); return; }
    if (pin.length >= 6) return;
    pin += k; draw(); msg.textContent = '';
    if (pin.length === 6) {
      lock = true;
      const res = await onDone(pin).catch(e => e.message || 'שגיאה');
      if (res !== true) {
        dots.classList.add('shake'); msg.textContent = typeof res === 'string' ? res : '';
        setTimeout(() => { dots.classList.remove('shake'); pin = ''; draw(); lock = false; }, 450);
      } else { pin = ''; lock = false; }
    }
  };
  for (const k of ['1', '2', '3', '4', '5', '6', '7', '8', '9', face ? 'face' : 'blank', '0', 'del']) {
    const b = h('button', 'key');
    b.type = 'button';
    if (k === 'del') { b.classList.add('fn'); b.appendChild(icon('delete')); b.setAttribute('aria-label', 'מחיקה'); b.onclick = () => press('del'); }
    else if (k === 'face') { b.classList.add('fn', 'face'); b.appendChild(icon('face')); b.setAttribute('aria-label', 'פתיחה בפנים'); b.onclick = face; }
    else if (k === 'blank') b.classList.add('blank');
    else { b.textContent = k; b.onclick = () => press(k); }
    keys.appendChild(b);
  }
  host.append(dots, msg, keys);
  const onKey = (e) => { if (!host.isConnected || !host.offsetParent) return; if (/^\d$/.test(e.key)) press(e.key); else if (e.key === 'Backspace') press('del'); };
  document.addEventListener('keydown', onKey);
  return { msg, destroy: () => document.removeEventListener('keydown', onKey) };
}

// ---------------- device: quick code & face ----------------
async function pinMaterial(pin, saltB64) {
  const pk = await pbkdf(pin, unb64(saltB64), PIN_ITER);
  return { pk, proof: b64(await hkdfBits(pk, 'pin-proof')) };
}
async function setupPin(ak, pin) {
  const id = S.dev?.id || b64(rand(16));
  const pinSalt = b64(rand(16));
  const { pk, proof } = await pinMaterial(pin, pinSalt);
  const { pepper } = await api('/api/device', { deviceId: id, proof });
  const key = await hkdfKey(cat(pk, unb64(pepper)), 'pin-wrap');
  wipe(pk);
  S.dev = { id, pinSalt, wrapPin: b64(await seal(key, ak)), face: S.dev?.face || null };
  saveDev();
}
async function akFromPin(pin) {
  const { pk, proof } = await pinMaterial(pin, S.dev.pinSalt);
  let r;
  try { r = await api('/api/device/unlock', { deviceId: S.dev.id, proof }); }
  catch (e) {
    wipe(pk);
    if (e.data?.reset) { S.dev = null; saveDev(); metaForget(S.user); S.metaKey = null; toast(e.message, 4200); setTimeout(() => { closeSheet(); startMaster(); }, 400); return null; }
    if (e.status === 403) return e.data.left === 1 ? 'קוד שגוי · נשאר ניסיון אחד' : `קוד שגוי · נשארו ${e.data.left} ניסיונות`;
    throw e;
  }
  const key = await hkdfKey(cat(pk, unb64(r.pepper)), 'pin-wrap');
  wipe(pk);
  return unseal(key, unb64(S.dev.wrapPin));
}

async function faceAvailable() {
  try { return !!(window.PublicKeyCredential && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch { return false; }
}
function faceGetRaw(credB64, saltB64) {
  // called straight from a tap, with nothing awaited before it (iPhone requires that)
  return navigator.credentials.get({ publicKey: {
    challenge: rand(32), rpId: location.hostname, timeout: 60000, userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id: unb64(credB64), transports: ['internal', 'hybrid'] }],
    extensions: { prf: { eval: { first: unb64(saltB64) } } },
  } }).then(a => {
    const r = a.getClientExtensionResults().prf?.results?.first;
    if (!r) throw new Error('noprf');
    return new Uint8Array(r);
  });
}
async function faceEnable(ak) {
  const salt = rand(32);
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { name: 'GhostKey', id: location.hostname },
    user: { id: rand(16), name: S.user, displayName: S.user },
    challenge: rand(32),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' },
    timeout: 60000,
    extensions: { prf: { eval: { first: salt } } },
  } });
  const ext = cred.getClientExtensionResults();
  if (ext.prf && ext.prf.enabled === false) throw new Error('noprf');
  const credB64 = b64(new Uint8Array(cred.rawId));
  let out = ext.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : await faceGetRaw(credB64, b64(salt));
  const key = await hkdfKey(out, 'face-wrap');
  wipe(out);
  S.dev.face = { cred: credB64, salt: b64(salt), wrap: b64(await seal(key, ak)) };
  saveDev();
}
async function akFromFaceOut(out) {
  const key = await hkdfKey(out, 'face-wrap');
  wipe(out);
  return unseal(key, unb64(S.dev.face.wrap));
}
function faceErr(e) {
  if (e && e.message === 'noprf') return 'הטלפון הזה לא תומך בפתיחה בפנים לאתרים. נשתמש בקוד.';
  if (e && e.name === 'NotAllowedError') return null; // user cancelled
  return 'הפתיחה בפנים לא הצליחה. נסה שוב או הקלד קוד';
}

// ---------------- account ----------------
async function createAccount(user, master) {
  const kdfSalt = b64(rand(16)), recSalt = b64(rand(16));
  const code = genRecovery();
  const m = await fromMaster(master, kdfSalt);
  const r = await fromRecovery(code, recSalt);
  const ak = rand(32);
  const pair = await C.generateKey(P256, true, ['deriveBits']);
  const pubKey = b64(new Uint8Array(await C.exportKey('raw', pair.publicKey)));
  const pk8 = new Uint8Array(await C.exportKey('pkcs8', pair.privateKey));
  const encPriv = b64(await seal(await hkdfKey(ak, 'priv'), pk8));
  wipe(pk8);
  await api('/api/register', {
    username: user, kdfSalt, authKey: m.authKey, wrapMaster: b64(await seal(m.wrapKey, ak)),
    recSalt, recAuth: r.recAuth, wrapRec: b64(await seal(r.recWrap, ak)), pubKey, encPriv,
  });
  S.user = user;
  S.keys = { username: user, kdfSalt, wrapMaster: '', pubKey, encPriv };
  return { ak, code };
}
async function newRecoveryBlobs(ak, master) {
  const kdfSalt = b64(rand(16)), recSalt = b64(rand(16));
  const code = genRecovery();
  const m = await fromMaster(master, kdfSalt);
  const r = await fromRecovery(code, recSalt);
  return { code, body: { kdfSalt, authKey: m.authKey, wrapMaster: b64(await seal(m.wrapKey, ak)), recSalt, recAuth: r.recAuth, wrapRec: b64(await seal(r.recWrap, ak)) } };
}

// open the list: only names & links are opened here; passwords stay locked
async function enterVault(ak) {
  S.metaKey = await hkdfKey(ak, 'meta');
  wipe(ak);
  await metaSave(S.user, S.metaKey);
  await openList();
}
async function openList() {
  const { items } = await api('/api/items');
  const list = [];
  for (const it of items) {
    try { const m = await openMeta(it.meta); list.push({ id: it.id, name: m.n, url: m.u || '', secret: it.secret, created: it.created }); }
    catch { /* damaged item – skip */ }
  }
  S.items = list;
  S.idx = 0; S.q = ''; $('#h-q').value = '';
  renderHome();
  $('#s-home').scrollTop = 0;
  show('home');
}

// ---------------- flows ----------------
async function boot() {
  try {
    const k = await api('/api/keys');
    S.user = k.username; S.keys = k; S.dev = loadDev(k.username);
    const mk = S.dev ? await metaLoad(k.username) : null;
    if (mk) {
      S.metaKey = mk;
      try { await openList(); return; } catch (e) { if (e.status === 401) throw e; S.metaKey = null; }
    }
    if (S.dev) showLock(); else startMaster();
  } catch (e) {
    if (e.status === 401) showAuth(); else { toast(e.message, 5000); showAuth(); }
  }
}

// sign in / sign up
let mode = 'login';
function showAuth() { show('auth'); }
document.querySelectorAll('.seg-b').forEach(b => b.onclick = () => {
  mode = b.dataset.mode;
  document.querySelectorAll('.seg-b').forEach(x => x.classList.toggle('on', x === b));
  $('.seg').classList.toggle('reg', mode === 'register');
  $('#a-go').textContent = mode === 'register' ? 'יצירת חשבון' : 'כניסה';
  $('#a-pass').autocomplete = mode === 'register' ? 'new-password' : 'current-password';
  $('#a-err').textContent = '';
});
function strength(p) {
  let s = 0;
  if (p.length >= 10) s++; if (p.length >= 14) s++;
  if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s++; if (/\d/.test(p)) s++; if (/[^A-Za-z0-9]/.test(p)) s++;
  if (p.length < 10) s = Math.min(s, 1);
  return s;
}
$('#a-pass').addEventListener('input', () => {
  const p = $('#a-pass').value, s = strength(p);
  const lab = p.length < 10 ? 'לפחות 10 תווים' : ['חלשה', 'חלשה', 'בינונית', 'טובה', 'חזקה', 'חזקה מאוד'][s];
  const col = ['#d23a5b', '#d23a5b', '#e8a23a', '#2a9df4', '#1d6bff', '#13945a'][s];
  const m = $('.meter i');
  m.style.setProperty('--m', Math.max(8, s * 20) + '%');
  m.style.setProperty('--mc', col);
  $('#a-meter').textContent = lab;
});
$('#f-auth').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('#a-err'); err.textContent = '';
  const user = $('#a-user').value.trim().toLowerCase();
  const pass = $('#a-pass').value;
  if (!/^[a-z0-9._@-]{3,40}$/.test(user)) { err.textContent = 'שם משתמש: 3–40 תווים באנגלית, מספרים או . _ - @'; return; }
  if (mode === 'register') {
    if (pass.length < 10) { err.textContent = 'הסיסמה הראשית צריכה לפחות 10 תווים'; return; }
    if (pass !== $('#a-pass2').value) { err.textContent = 'שתי הסיסמאות לא זהות'; return; }
    busy(true, 'בונה לך כספת מוצפנת…');
    try {
      const { ak, code } = await createAccount(user, pass);
      $('#a-pass').value = $('#a-pass2').value = '';
      busy(false);
      showCode(code, ak);
    } catch (x) { busy(false); err.textContent = x.message; }
    return;
  }
  if (!pass) { err.textContent = 'הקלד את הסיסמה הראשית'; return; }
  busy(true, 'פותח…');
  try {
    const { kdfSalt } = await api('/api/salt?u=' + encodeURIComponent(user));
    const m = await fromMaster(pass, kdfSalt);
    const k = await api('/api/login', { username: user, authKey: m.authKey });
    const ak = await unseal(m.wrapKey, unb64(k.wrapMaster));
    S.user = k.username; S.keys = k; S.dev = loadDev(k.username);
    $('#a-pass').value = '';
    busy(false);
    if (k.failed > 0) toast(k.failed === 1 ? 'שים לב: היה ניסיון כניסה שגוי אחד לחשבון מאז הכניסה הקודמת' : `שים לב: היו ${k.failed} ניסיונות כניסה שגויים לחשבון מאז הכניסה הקודמת`, 6000);
    startPinSet(ak);
  } catch (x) { busy(false); err.textContent = x.message; }
});

// recovery code screen
function showCode(code, ak) {
  $('#c-code').replaceChildren(...code.split('-').map(g => h('span', 'grp', g)));
  $('#c-ok').checked = false; $('#c-next').disabled = true;
  $('#c-copy').onclick = () => copyText(code, 'קוד השחזור הועתק');
  $('#c-ok').onchange = () => { $('#c-next').disabled = !$('#c-ok').checked; };
  $('#c-next').onclick = () => { $('#c-code').textContent = ''; startPinSet(ak); };
  show('code');
}

// choose quick code (twice), then offer face
let padRef = null;
function startPinSet(ak, back) {
  let first = null;
  $('#ps-title').textContent = 'בחר קוד מהיר';
  $('#ps-sub').textContent = '6 ספרות לפתיחת הכספות בטלפון הזה';
  if (padRef) padRef.destroy();
  padRef = pinPad($('#ps-pad'), {
    onDone: async (pin) => {
      if (!first) {
        if (/^(\d)\1{5}$/.test(pin) || '0123456789'.includes(pin) || '9876543210'.includes(pin)) return 'קוד קל מדי לניחוש. בחר אחר';
        first = pin; $('#ps-title').textContent = 'שוב את אותו קוד'; $('#ps-sub').textContent = 'לאישור'; return true;
      }
      if (pin !== first) { first = null; $('#ps-title').textContent = 'בחר קוד מהיר'; $('#ps-sub').textContent = '6 ספרות לפתיחת הכספות בטלפון הזה'; return 'הקודים לא זהים. נסה שוב'; }
      busy(true, 'נועל…');
      try { await setupPin(ak, pin); } catch (e) { busy(false); first = null; return e.message; }
      busy(false);
      if (!S.dev.face && await faceAvailable()) offerFace(ak);
      else await enterVault(ak);
      return true;
    },
  });
  show('pinset', back);
}
function offerFace(ak) {
  $('#f-err').textContent = '';
  $('#f-yes').onclick = async () => {
    $('#f-err').textContent = '';
    try { await faceEnable(ak); toast('הפתיחה בפנים פעילה'); await enterVault(ak); }
    catch (e) { const m = faceErr(e); if (m) $('#f-err').textContent = m; if (e.message === 'noprf') setTimeout(() => enterVault(ak), 1800); }
  };
  $('#f-no').onclick = () => enterVault(ak);
  show('face');
}

// master password on a phone that has no quick code yet
function startMaster() {
  $('#m-name').textContent = S.user || '';
  $('#m-user').value = S.user || '';
  $('#m-err').textContent = ''; $('#m-pass').value = '';
  show('master');
}
$('#f-master').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('#m-err'); err.textContent = '';
  const pass = $('#m-pass').value;
  if (!pass) return;
  busy(true, 'פותח…');
  try {
    const m = await fromMaster(pass, S.keys.kdfSalt);
    let ak;
    try { ak = await unseal(m.wrapKey, unb64(S.keys.wrapMaster)); } catch { throw new Error('הסיסמה הראשית לא נכונה'); }
    $('#m-pass').value = '';
    busy(false);
    startPinSet(ak);
  } catch (x) { busy(false); err.textContent = x.message; }
});
$('#m-out').onclick = () => logout();

// lock screen
let lockPad = null;
function showLock() {
  const fb = $('#l-face');
  fb.classList.toggle('show', !!S.dev?.face);
  let faceBusy = false;
  const tryFace = (auto) => {
    if (faceBusy || !S.dev?.face) return;
    faceBusy = true;
    faceGetRaw(S.dev.face.cred, S.dev.face.salt)
      .then(akFromFaceOut).then(enterVault)
      .catch(e => { if (auto && e && e.name === 'NotAllowedError') return; const m = faceErr(e); if (m && lockPad) lockPad.msg.textContent = m; })
      .finally(() => { faceBusy = false; });
  };
  fb.onclick = () => tryFace(false);
  if (lockPad) lockPad.destroy();
  lockPad = pinPad($('#l-pad'), {
    face: S.dev?.face ? () => fb.click() : null,
    onDone: async (pin) => {
      const ak = await akFromPin(pin);
      if (ak == null) return true;
      if (typeof ak === 'string') return ak;
      await enterVault(ak);
      return true;
    },
  });
  $('#l-master').onclick = () => startMaster();
  show('lock');
  // scan the face right away; if it fails, the quick code pad is already there
  if (S.dev?.face && document.visibilityState === 'visible') setTimeout(() => { if (current === 'lock') tryFace(true); }, 350);
}

// forgot master password
$('#a-forgot').onclick = () => { $('#r-err').textContent = ''; $('#r-user').value = $('#a-user').value; show('recover'); };
document.querySelectorAll('[data-go="auth"]').forEach(b => b.onclick = () => show('auth', true));
$('#f-rec').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('#r-err'); err.textContent = '';
  const user = $('#r-user').value.trim().toLowerCase();
  const code = $('#r-code').value;
  const p1 = $('#r-pass').value, p2 = $('#r-pass2').value;
  if (!/^[a-z0-9._@-]{3,40}$/.test(user)) { err.textContent = 'שם משתמש לא תקין'; return; }
  if (normCode(code).length !== 20) { err.textContent = 'קוד השחזור הוא 20 תווים'; return; }
  if (p1.length < 10) { err.textContent = 'הסיסמה הראשית צריכה לפחות 10 תווים'; return; }
  if (p1 !== p2) { err.textContent = 'שתי הסיסמאות לא זהות'; return; }
  busy(true, 'משחזר…');
  try {
    const { recSalt } = await api('/api/salt?u=' + encodeURIComponent(user));
    const r = await fromRecovery(code, recSalt);
    const st = await api('/api/recover/start', { username: user, recAuth: r.recAuth });
    const ak = await unseal(r.recWrap, unb64(st.wrapRec));
    const fresh = await newRecoveryBlobs(ak, p1);
    const k = await api('/api/recover/finish', { token: st.token, ...fresh.body });
    S.user = k.username; S.keys = k;
    S.dev = null; try { localStorage.removeItem(devKey(user)); } catch { /* none */ }
    await metaForget(user);
    $('#r-code').value = $('#r-pass').value = $('#r-pass2').value = '';
    busy(false);
    toast('הסיסמה הראשית הוחלפה. זה קוד השחזור החדש שלך', 4500);
    showCode(fresh.code, ak);
  } catch (x) { busy(false); err.textContent = x.message; }
});

// ---------------- ask for face / code (every folder) ----------------
// Returns the account key, or null if cancelled. faceOut is a promise already
// started from the tap (so iPhone shows Face ID right away).
function verifySheet(title, faceOut) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (done) return; done = true; if (pad) pad.destroy(); resolve(v); if (v) closeSheet(); };
    let pad;
    openSheet((el) => {
      el.append(h('h3', 'sh-title', title), h('p', 'sh-sub', S.dev.face ? 'מבט לטלפון או הקלדת הקוד המהיר' : 'הקלד את הקוד המהיר'));
      const host = h('div', 'pin-host');
      el.appendChild(host);
      const tryFace = () => faceGetRaw(S.dev.face.cred, S.dev.face.salt).then(akFromFaceOut).then(finish)
        .catch(e => { const m = faceErr(e); if (m && pad) pad.msg.textContent = m; });
      pad = pinPad(host, {
        face: S.dev.face ? tryFace : null,
        onDone: async (pin) => {
          const ak = await akFromPin(pin);
          if (ak == null) { finish(null); return true; }
          if (typeof ak === 'string') return ak;
          finish(ak); return true;
        },
      });
      if (faceOut) faceOut.then(akFromFaceOut).then(finish).catch(e => { const m = faceErr(e); if (m && pad) pad.msg.textContent = m; });
    }, () => finish(null));
  });
}
function startFace() { // must run synchronously inside the tap
  if (!S.dev?.face) return null;
  try { return faceGetRaw(S.dev.face.cred, S.dev.face.salt); } catch { return null; }
}

// ---------------- home ----------------
const COLORS = 5;
function colorOf(id) { let n = 0; for (const c of id) n = (n * 31 + c.charCodeAt(0)) >>> 0; return n % COLORS; }
function filtered() {
  const q = S.q.trim().toLowerCase();
  return q ? S.items.filter(i => i.name.toLowerCase().includes(q) || i.url.toLowerCase().includes(q)) : S.items;
}
function renderHome(newId) {
  $('#h-me').textContent = (S.user || '?')[0].toUpperCase();
  const st = $('#h-stack');
  st.replaceChildren();
  S.view = filtered();
  if (S.idx > S.view.length - 1) S.idx = Math.max(0, S.view.length - 1);
  const n = S.items.length;
  const cnt = n === 0 ? '' : n === 1 ? 'כספת אחת' : `${n} כספות`;
  $('#h-count').textContent = '';
  $('#h-search').hidden = n < 1;
  $('#h-hint').textContent = S.view.length > 1 ? cnt + ' · החלק לצדדים · לחץ לפתיחה' : S.view.length === 1 ? cnt + ' · לחץ על הכספת כדי לפתוח' : '';
  if (!S.view.length) {
    const e = h('div', 'empty');
    const eg = h('div', 'eg'); eg.appendChild(icon('ghost'));
    if (n) e.append(eg, h('b', null, 'לא נמצאה כספת בשם הזה'));
    else e.append(eg, h('b', null, 'עוד אין כאן סיסמאות'), h('span', null, 'עלה למעלה ולחץ על הכפתור הכחול, תן שם, וסיסמה חזקה תינעל בכספת משלה.'));
    st.appendChild(e);
    $('#h-rail').replaceChildren();
    return;
  }
  S.view.forEach((it, i) => {
    const v = h('div', 'vault c' + colorOf(it.id));
    v.dataset.i = i;
    v.setAttribute('role', 'button');
    v.setAttribute('aria-label', 'כספת ' + it.name);
    const top = h('div', 'v-top');
    const mono = h('div', 'v-mono', [...it.name][0] || '•');
    const lk = h('div', 'v-lock'); lk.appendChild(icon('lock'));
    top.append(mono, lk);
    const bottom = h('div');
    const sub = h('div', 'v-sub'); sub.append(h('i'), document.createTextNode(S.dev?.face ? 'נעולה · פנים או קוד' : 'נעולה · קוד'));
    bottom.append(h('div', 'v-name', it.name), sub);
    v.append(top, bottom);
    if (it.id === newId) { v.classList.add('new-in'); v.addEventListener('animationend', () => v.classList.remove('new-in'), { once: true }); }
    st.appendChild(v);
  });
  layout();
}
function layout(drag = 0) {
  const cards = [...$('#h-stack').querySelectorAll('.vault')];
  const rail = $('#h-rail');
  cards.forEach((c) => {
    const pos = Number(c.dataset.i) - S.idx;
    // RTL: the cards behind peek out on the left; a card you pass flies off to the right
    const OUT = 380, STEP = 26;
    let tx, rot = 0, sc, op, z, blur = 0;
    if (pos < 0) { tx = OUT; rot = 12; sc = 1; op = 0; z = 50; }
    else { tx = -pos * STEP; sc = 1 - pos * 0.065; op = pos > 3 ? 0 : 1 - pos * 0.12; z = 40 - pos; blur = pos > 0 ? Math.min(pos, 3) * 0.6 : 0; }
    if (pos === 0 && drag) { tx += drag; rot = drag / 22; sc = 1 - Math.min(Math.abs(drag), 200) / 2000; }
    if (pos === 1 && drag > 0) { const k = Math.min(1, drag / 160); tx = -STEP * (1 - k); sc = 0.935 + 0.065 * k; }
    if (pos === -1 && drag < 0) { const k = Math.min(1, -drag / 160); tx = OUT * (1 - k); rot = 12 * (1 - k); op = k; }
    c.style.transform = `translate3d(${tx}px,0,0) rotate(${rot}deg) scale(${sc})`;
    c.style.opacity = op;
    c.style.zIndex = z;
    c.style.filter = blur ? `blur(${blur}px) saturate(.9)` : '';
    c.classList.toggle('front', pos === 0);
    c.classList.toggle('out', op === 0);
    c.tabIndex = pos === 0 ? 0 : -1;
  });
  // dots under the stack (max 7)
  const n = S.view.length;
  rail.replaceChildren();
  if (n > 1) {
    const max = 7, start = Math.max(0, Math.min(S.idx - 3, n - max));
    for (let i = start; i < Math.min(n, start + max); i++) { const d = h('i'); if (i === S.idx) d.classList.add('on'); rail.appendChild(d); }
  }
}
function go(d) {
  const ni = Math.max(0, Math.min(S.view.length - 1, S.idx + d));
  if (ni !== S.idx) { S.idx = ni; haptic(); }
  layout();
}
(() => { // swipe between vaults
  const st = $('#h-stack');
  let y0 = null, dy = 0, moved = false, t0 = 0, downCard = null; // y0/dy hold the sideways position
  const cards = () => st.querySelectorAll('.vault');
  st.addEventListener('pointerdown', (e) => {
    if (!S.view.length) return;
    y0 = e.clientX; dy = 0; moved = false; t0 = Date.now(); downCard = e.target.closest('.vault');
  });
  window.addEventListener('pointermove', (e) => {
    if (y0 == null) return;
    dy = e.clientX - y0;
    if (Math.abs(dy) > 6) { moved = true; cards().forEach(c => c.classList.add('drag')); layout(dy); }
  });
  const end = (e) => {
    if (y0 == null) return;
    y0 = null;
    cards().forEach(c => c.classList.remove('drag'));
    const fast = Math.abs(dy) > 30 && Date.now() - t0 < 250;
    if (moved && (dy > 60 || (fast && dy > 0))) go(1);
    else if (moved && (dy < -60 || (fast && dy < 0))) go(-1);
    else if (!moved && e.type === 'pointerup' && downCard) {
      const i = Number(downCard.dataset.i);
      if (i === S.idx) openFolder(S.view[i]); else { S.idx = i; layout(); }
    } else layout();
    downCard = null;
  };
  window.addEventListener('pointerup', end);
  window.addEventListener('pointercancel', end);
  st.addEventListener('wheel', (e) => { if (Math.abs(e.deltaX) <= Math.abs(e.deltaY)) return; e.preventDefault(); const d = -e.deltaX; if (Math.abs(d) > 8) { clearTimeout(st._w); st._w = setTimeout(() => go(d > 0 ? 1 : -1), 40); } }, { passive: false });
  st.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft') go(1); else if (e.key === 'ArrowRight') go(-1);
    else if ((e.key === 'Enter' || e.key === ' ') && S.view[S.idx]) openFolder(S.view[S.idx]);
  });
})();
$('#h-q').addEventListener('input', () => { S.q = $('#h-q').value; S.idx = 0; renderHome(); });
$('#h-search').addEventListener('click', () => $('#h-q').focus());

// ---------------- new password ----------------
$('#h-new').onclick = () => {
  haptic();
  openSheet((el) => newPwSheet(el));
};
function sheetHead(el, title, sub, switchLabel, onSwitch) {
  const head = h('div', 'sh-head');
  const sw = h('button', 'mini-link', switchLabel);
  sw.onclick = () => { haptic(); onSwitch(); };
  head.append(h('h3', 'sh-title', title), sw);
  el.append(head, h('p', 'sh-sub', sub));
}
function nameInput(ph, keep) {
  const i = h('input', 'input'); i.placeholder = ph; i.maxLength = 60;
  i.autocomplete = 'off'; i.name = 'gk-label'; i.spellcheck = false;
  i.value = keep || '';
  return i;
}
function newPwSheet(el, keep) {
  el.replaceChildren();
  sheetClose = null;
  let inp;
  sheetHead(el, 'סיסמה חדשה', 'תן לה שם, ואנחנו ניצור סיסמה חזקה וננעל אותה בכספת משלה.', 'כבר יש לי סיסמה', () => importPwSheet(el, inp.value));
  const col = h('div', 'sh-col');
  inp = nameInput('למשל: אינסטגרם', keep); inp.enterKeyHint = 'done';
  const go2 = btn('primary big', 'צור', 'key'); go2.disabled = !inp.value.trim();
  inp.oninput = () => { go2.disabled = !inp.value.trim(); };
  inp.onkeydown = (e) => { if (e.key === 'Enter' && !go2.disabled) go2.click(); };
  go2.onclick = async () => {
    const name = inp.value.trim().slice(0, 60);
    go2.disabled = true;
    try {
      const pw = genPassword();
      const item = await saveItem(name, pw);
      showCreated(el, item, pw);
    } catch (e) { toast(e.message); go2.disabled = false; }
  };
  col.append(inp, go2);
  el.appendChild(col);
  setTimeout(() => inp.focus(), 380);
}
async function saveItem(name, pw) {
  const meta = await sealMeta({ n: name, u: '' });
  const secret = await sealSecret(S.keys.pubKey, { p: pw });
  const r = await api('/api/items', { meta, secret });
  const item = { id: r.id, name, url: '', secret, created: r.created };
  S.items.unshift(item);
  S.q = ''; $('#h-q').value = ''; S.idx = 0;
  setTimeout(() => renderHome(item.id), 250);
  return item;
}
// Save a password the user already has. Sealed in the phone exactly like a generated one.
function importPwSheet(el, keep) {
  el.replaceChildren();
  let name;
  sheetHead(el, 'סיסמה קיימת', 'הכנס סיסמה שכבר יש לך, והיא תינעל בכספת משלה.', 'סיסמה חדשה', () => { secret = ''; pin.value = ''; newPwSheet(el, name.value); });
  const col = h('div', 'sh-col');
  name = nameInput('שם, למשל: אינסטגרם', keep); name.enterKeyHint = 'next';
  const wrap = h('div', 'pw-field');
  // An ordinary text box that we fill with dots ourselves, keeping the real password
  // only in memory. Anything that looks like a password box (even a dotted style)
  // makes the iPhone's password manager jump in and ask for Face ID.
  const pin = h('input', 'input'); pin.type = 'text'; pin.name = 'gk-note'; pin.placeholder = 'הסיסמה'; pin.maxLength = 128;
  pin.setAttribute('data-1p-ignore', ''); pin.setAttribute('data-lpignore', 'true');
  let secret = '', masked = true;
  const BUL = '\u2022';
  const paint = (caret) => { pin.value = masked ? BUL.repeat(secret.length) : secret; if (caret != null) { try { pin.setSelectionRange(caret, caret); } catch { /* none */ } } };
  const sync = () => {
    const v = pin.value;
    if (!masked) { secret = v.slice(0, 128); return; }
    const L = secret.length, caret = pin.selectionStart ?? v.length;
    let st = caret; while (st > 0 && v[st - 1] !== BUL) st--;
    const ins = v.slice(st, caret).replaceAll(BUL, '');
    const tail = Math.max(0, Math.min(L - st, v.length - caret));
    secret = (secret.slice(0, Math.min(st, L)) + ins + secret.slice(L - tail)).slice(0, 128);
    paint(Math.min(st + ins.length, secret.length));
  };
  pin.addEventListener('input', (e) => { if (!e.isComposing) { sync(); upd(); } });
  pin.addEventListener('compositionend', () => { sync(); upd(); });
  pin.autocomplete = 'off'; pin.spellcheck = false; pin.setAttribute('autocapitalize', 'off'); pin.setAttribute('autocorrect', 'off');
  pin.dir = 'ltr'; pin.enterKeyHint = 'done';
  const eye = h('button', 'pw-eye'); eye.type = 'button'; eye.setAttribute('aria-label', 'הצג סיסמה'); eye.appendChild(icon('eye'));
  eye.onclick = () => {
    const on = masked;
    masked = !masked; paint();
    eye.replaceChildren(icon(on ? 'eyeoff' : 'eye'));
    eye.setAttribute('aria-label', on ? 'הסתר סיסמה' : 'הצג סיסמה');
  };
  wrap.append(pin, eye);
  const save = btn('primary big', 'שמירה', 'lock'); save.disabled = true;
  const upd = () => { save.disabled = !name.value.trim() || !secret; };
  name.oninput = upd;
  name.onkeydown = (e) => { if (e.key === 'Enter') pin.focus(); };
  pin.onkeydown = (e) => { if (e.key === 'Enter' && !save.disabled) save.click(); };
  save.onclick = async () => {
    const n = name.value.trim().slice(0, 60), pw = secret.slice(0, 128);
    save.disabled = true;
    try {
      const item = await saveItem(n, pw);
      secret = ''; pin.value = ''; sheetClose = null;
      el.replaceChildren();
      el.append(h('h3', 'sh-title', item.name), h('p', 'sh-sub', 'הסיסמה נשמרה. אפשר לפתוח אותה מהכספת בכל רגע.'));
      const ok = h('div', 'saved'); ok.append(icon('lock'), document.createTextNode('נשמרה ונעולה בכספת משלה'));
      const done = btn('soft big', 'סיום'); done.onclick = closeSheet;
      el.append(ok, done);
    } catch (e) { toast(e.message); upd(); }
  };
  sheetClose = () => { secret = ''; pin.value = ''; };
  col.append(name, wrap, save);
  el.appendChild(col);
  upd();
  setTimeout(() => (name.value ? pin : name).focus(), 120);
}
function scramble(node, finalText) {
  const all = SETS.join('');
  let f = 0;
  const steps = 16;
  const tick = () => {
    f++;
    const fixed = Math.floor(finalText.length * f / steps);
    let s = finalText.slice(0, fixed);
    for (let i = fixed; i < finalText.length; i++) s += all[rint(all.length)];
    node.textContent = s;
    if (f < steps) requestAnimationFrame(() => setTimeout(tick, 28));
  };
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) node.textContent = finalText; else tick();
}
function showCreated(el, item, pw) {
  el.replaceChildren();
  el.append(h('h3', 'sh-title', item.name), h('p', 'sh-sub', 'הסיסמה נוצרה. העתק אותה והדבק באתר.'));
  const box = h('div', 'pw-box');
  const t = h('div', 'pw-text');
  const tools = h('div', 'pw-tools');
  const cp = btn('glassy', 'העתקה', 'copy');
  cp.onclick = () => copyText(pw, 'הסיסמה הועתקה', cp);
  tools.appendChild(cp);
  box.append(t, tools);
  const ok = h('div', 'saved'); ok.append(icon('lock'), document.createTextNode('נשמרה ונעולה בכספת משלה'));
  const done = btn('soft big', 'סיום');
  done.onclick = closeSheet;
  el.append(box, ok, done);
  scramble(t, pw);
  sheetClose = () => { t.textContent = ''; pw = null; };
}

// ---------------- open a folder ----------------
// The folder opens without asking. The password itself stays locked until
// "show" / "copy" (or replace / delete) is tapped: then face, and if that fails, the quick code.
function openFolder(item) {
  if (!item) return;
  haptic();
  folderSheet(item);
}
function cleanUrl(v) {
  v = String(v || '').trim();
  if (!v) return '';
  if (!/^https?:\/\//i.test(v)) v = 'https://' + v;
  try { const u = new URL(v); if (!/^https?:$/.test(u.protocol) || !u.hostname.includes('.')) return null; return u.href.slice(0, 300); } catch { return null; }
}
function folderSheet(item) {
  let left = 90, timer = null;
  let shown = false, pw = null, busyOpen = false, pad = null;
  openSheet((el) => {
    const head = h('div', 'folder-head');
    const ic = h('div', 'folder-ic', [...item.name][0] || '•');
    const ul = h('span', 'ul locked'); ul.appendChild(icon('lock')); ic.appendChild(ul);
    const addMini = h('button', 'mini-link'); addMini.append(icon('plus'), document.createTextNode('קישור'));
    addMini.setAttribute('aria-label', 'הוספת קישור לאתר');
    head.append(ic, h('h3', 'sh-title', item.name), addMini);
    const box = h('div', 'pw-box');
    const t = h('div', 'pw-text masked', '•'.repeat(12));
    const tools = h('div', 'pw-tools');
    const eye = btn('glassy', 'הצג', 'eye');
    const cp = btn('glassy', 'העתקה', 'copy');
    tools.append(cp, eye);
    box.append(t, tools);
    const padHost = h('div', 'unlock-pad');
    const tm = h('p', 'timer');

    const gotAk = async (ak, after) => {
      let data;
      try { data = await openSecret(ak, S.keys.encPriv, item.secret); }
      catch { toast('לא הצלחנו לפתוח את הכספת'); busyOpen = false; return; }
      finally { wipe(ak); }
      pw = data.p; busyOpen = false;
      if (pad) { pad.destroy(); pad = null; }
      padHost.replaceChildren(); padHost.classList.remove('on');
      ul.classList.remove('locked'); ul.replaceChildren(icon('unlock'));
      haptic();
      const tick = () => { tm.textContent = `הכספת תינעל שוב בעוד ${left} שניות`; if (left-- <= 0) closeSheet(); };
      tick(); timer = setInterval(tick, 1000);
      if (after) after();
    };
    const showPad = (after, msg) => {
      if (pad) pad.destroy();
      padHost.replaceChildren(h('p', 'sh-sub', 'הקלד את הקוד המהיר'));
      const host = h('div');
      padHost.appendChild(host);
      padHost.classList.add('on');
      pad = pinPad(host, {
        face: S.dev?.face ? () => faceTry(after) : null,
        onDone: async (pin) => {
          const ak = await akFromPin(pin);
          if (ak == null) return true;
          if (typeof ak === 'string') return ak;
          await gotAk(ak, after);
          return true;
        },
      });
      if (msg) pad.msg.textContent = msg;
      setTimeout(() => padHost.scrollIntoView({ block: 'nearest', behavior: 'smooth' }), 60);
    };
    // must run straight inside the tap (iPhone shows Face ID only from a tap)
    const faceTry = (after) => {
      if (busyOpen) return;
      const fo = startFace();
      if (!fo) { showPad(after); return; }
      busyOpen = true;
      fo.then(akFromFaceOut).then(ak => gotAk(ak, after))
        .catch(e => { busyOpen = false; showPad(after, faceErr(e)); });
    };
    const need = (after) => { if (pw) after(); else faceTry(after); };

    const reveal = () => {
      shown = !shown;
      t.classList.toggle('masked', !shown);
      t.textContent = shown ? pw : '•'.repeat(12);
      eye.replaceChildren(icon(shown ? 'eyeoff' : 'eye'), document.createTextNode(shown ? 'הסתר' : 'הצג'));
    };
    eye.onclick = () => need(reveal);
    cp.onclick = () => need(() => copyText(pw, 'הסיסמה הועתקה', cp));

    const linkSep = h('div', 'sep');
    const linkArea = h('div', 'sh-col');
    const drawLink = (editing) => {
      linkArea.replaceChildren();
      addMini.hidden = editing || !!item.url;
      if (editing) {
        const inp = h('input', 'input'); inp.dir = 'ltr'; inp.placeholder = 'instagram.com'; inp.value = item.url; inp.inputMode = 'url'; inp.autocapitalize = 'none';
        const row = h('div', 'sh-row');
        const save = btn('primary', 'שמירה'), cancel = btn('soft', 'ביטול');
        cancel.onclick = () => drawLink(false);
        save.onclick = async () => {
          const u = cleanUrl(inp.value);
          if (u === null) { toast('הכתובת לא תקינה'); return; }
          save.disabled = true;
          try { await api('/api/items/' + item.id, { meta: await sealMeta({ n: item.name, u }) }, 'PUT'); item.url = u; drawLink(false); toast(u ? 'הקישור נשמר' : 'הקישור הוסר'); }
          catch (e) { toast(e.message); save.disabled = false; }
        };
        inp.onkeydown = (e) => { if (e.key === 'Enter') save.click(); };
        row.append(save, cancel);
        linkArea.append(inp, row);
        setTimeout(() => inp.focus(), 50);
      } else if (item.url) {
        const site = h('div', 'site');
        const a = h('a'); a.href = item.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
        let host = item.url; try { host = new URL(item.url).hostname.replace(/^www\./, ''); } catch { /* keep */ }
        a.append(icon('link'), h('span', null, host));
        const ed = h('button', 'ib'); ed.appendChild(icon('edit')); ed.setAttribute('aria-label', 'עריכת קישור'); ed.onclick = () => drawLink(true);
        site.append(a, ed);
        linkArea.appendChild(site);
      }
      linkSep.hidden = !linkArea.childElementCount;
    };
    addMini.onclick = () => drawLink(true);
    drawLink(false);

    const row = h('div', 'sh-row');
    const regen = btn('ghost', 'החלפה', 'refresh');
    const del = btn('danger', 'מחיקה', 'trash');
    const doRegen = async () => {
      regen.disabled = true;
      try {
        const npw = genPassword();
        const secret = await sealSecret(S.keys.pubKey, { p: npw });
        await api('/api/items/' + item.id, { secret }, 'PUT');
        item.secret = secret; pw = npw;
        shown = true; t.classList.remove('masked'); scramble(t, pw);
        eye.replaceChildren(icon('eyeoff'), document.createTextNode('הסתר'));
        toast('נוצרה סיסמה חדשה – אל תשכח לעדכן אותה באתר');
      } catch (e) { toast(e.message); }
      regen.disabled = false; delete regen.dataset.sure; regen.lastChild.textContent = 'החלפה';
    };
    regen.onclick = () => {
      if (!regen.dataset.sure) { regen.dataset.sure = '1'; regen.lastChild.textContent = 'בטוח?'; setTimeout(() => { if (regen.isConnected) { delete regen.dataset.sure; regen.lastChild.textContent = 'החלפה'; } }, 3500); return; }
      need(doRegen);
    };
    const doDel = async () => {
      del.disabled = true;
      try {
        await api('/api/items/' + item.id, null, 'DELETE');
        S.items = S.items.filter(x => x.id !== item.id);
        closeSheet(); renderHome(); toast('הכספת נמחקה');
      } catch (e) { toast(e.message); del.disabled = false; }
    };
    del.onclick = () => {
      if (!del.dataset.sure) { del.dataset.sure = '1'; del.lastChild.textContent = 'למחוק לתמיד?'; setTimeout(() => { if (del.isConnected) { delete del.dataset.sure; del.lastChild.textContent = 'מחיקה'; } }, 3500); return; }
      need(doDel);
    };
    row.append(regen, del);
    tm.textContent = S.dev?.face ? 'הצגה או העתקה נפתחות בפנים, ואם לא – בקוד' : 'הצגה או העתקה נפתחות בקוד המהיר';
    el.append(head, box, padHost, linkSep, linkArea, h('div', 'sep'), row, tm);
  }, () => { clearInterval(timer); if (pad) pad.destroy(); pw = null; });
}

// ---------------- copy ----------------
let clipT;
async function copyText(text, msg, button) {
  try {
    await navigator.clipboard.writeText(text);
    toast(msg + ' · תימחק מההעתקה בעוד דקה');
    if (button) { button.classList.add('ok'); setTimeout(() => button.classList.remove('ok'), 1400); }
    clearTimeout(clipT);
    clipT = setTimeout(() => { navigator.clipboard.writeText(' ').catch(() => {}); }, 60000);
  } catch { toast('ההעתקה לא הצליחה. נסה שוב'); }
}

// ---------------- settings ----------------
$('#h-me').onclick = async () => {
  const faceOk = await faceAvailable();
  openSheet((el) => {
    const me = h('div', 'me');
    const av = h('div', 'avatar', (S.user || '?')[0].toUpperCase());
    const info = h('div'); info.append(h('b', null, S.user), h('span', null, `${S.items.length} כספות נעולות`));
    me.append(av, info);
    const col = h('div', 'sh-col');
    if (faceOk) {
      const o = h('button', 'opt'); o.append(icon('face'), h('span', null, 'פתיחה בפנים בטלפון הזה'));
      const tg = h('i', 'tog' + (S.dev?.face ? ' on' : '')); o.appendChild(tg);
      o.onclick = async () => {
        if (S.dev.face) { S.dev.face = null; saveDev(); tg.classList.remove('on'); toast('הפתיחה בפנים כובתה'); renderHome(); return; }
        const ak = await verifySheet('הפעלת פתיחה בפנים');
        if (!ak) return;
        try { await faceEnable(ak); toast('הפתיחה בפנים פעילה'); renderHome(); } catch (e) { const m = faceErr(e); if (m) toast(m, 4000); }
        finally { wipe(ak); }
      };
      col.appendChild(o);
    }
    const pinO = h('button', 'opt'); pinO.append(icon('lock'), h('span', null, 'החלפת הקוד המהיר'));
    pinO.onclick = async () => { const ak = await verifySheet('הקוד הנוכחי'); if (ak) { S.metaKey = null; setTimeout(() => startPinSet(ak), 350); } };
    const outO = h('button', 'opt'); outO.append(icon('out'), h('span', null, 'יציאה מהחשבון'));
    outO.onclick = () => { closeSheet(); logout(); };
    const delO = h('button', 'opt red'); delO.append(icon('trash'), h('span', null, 'מחיקת החשבון'));
    delO.onclick = () => deleteAccountSheet();
    col.append(pinO, outO, delO);
    const facts = h('p', 'facts', 'כל סיסמה ננעלת בטלפון שלך לפני שהיא נשמרת. גם אנחנו לא יכולים לראות אותה. כל הצגה או העתקה של סיסמה נפתחת רק בפנים או בקוד, וכספת פתוחה ננעלת שוב אחרי 90 שניות.');
    el.append(me, col, facts);
  });
};
function deleteAccountSheet() {
  openSheet((el) => {
    el.append(h('h3', 'sh-title', 'מחיקת החשבון'), h('p', 'sh-sub', 'כל הכספות והסיסמאות יימחקו לתמיד ואי אפשר יהיה לשחזר אותן. להמשך הקלד את הסיסמה הראשית.'));
    const col = h('div', 'sh-col');
    const inp = h('input', 'input'); inp.type = 'password'; inp.dir = 'ltr'; inp.autocomplete = 'current-password'; inp.placeholder = 'סיסמה ראשית';
    const b = btn('danger big', 'מחיקה לתמיד', 'trash');
    b.onclick = async () => {
      if (!inp.value) return;
      busy(true, 'מוחק…');
      try {
        const m = await fromMaster(inp.value, S.keys.kdfSalt);
        await api('/api/account/delete', { authKey: m.authKey });
        try { localStorage.removeItem(devKey(S.user)); } catch { /* none */ }
        await metaForget(S.user);
        busy(false); closeSheet();
        Object.assign(S, { user: null, keys: null, metaKey: null, items: [], dev: null });
        toast('החשבון נמחק'); showAuth();
      } catch (e) { busy(false); toast(e.message); }
    };
    col.append(inp, b);
    el.appendChild(col);
  });
}
async function logout() {
  try { await api('/api/logout', { deviceId: S.dev?.id || '' }); } catch { /* ignore */ }
  try { localStorage.removeItem(devKey(S.user)); } catch { /* none */ }
  await metaForget(S.user);
  Object.assign(S, { user: null, keys: null, metaKey: null, items: [], dev: null });
  showAuth();
}

// ---------------- leaving the app closes an open vault ----------------
document.addEventListener('visibilitychange', () => {
  if (document.hidden && $('#sheet').classList.contains('on')) closeSheet();
});

// ---------------- feels like an app: no pinch or double-tap zoom ----------------
['gesturestart', 'gesturechange', 'gestureend'].forEach(ev => document.addEventListener(ev, e => e.preventDefault(), { passive: false }));
document.addEventListener('touchmove', e => { if (e.touches.length > 1) e.preventDefault(); }, { passive: false });

// ---------------- page 1: circuit lines wired into the button ----------------
$('#h-down').onclick = () => $('#h-list').scrollIntoView({ behavior: 'smooth' });
(() => {
  const cv = $('#h-circuit'), hero = $('#h-hero'), x = cv.getContext('2d');
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let W = 0, H = 0, P = [], raf = 0, seen = true;
  const build = () => {
    const r = hero.getBoundingClientRect(); if (!r.width) return;
    const dpr = Math.min(2, devicePixelRatio || 1);
    W = r.width; H = r.height; cv.width = W * dpr; cv.height = H * dpr; x.setTransform(dpr, 0, 0, dpr, 0, 0);
    const CX = W / 2, CY = H / 2, M = 100;
    const fx = (f) => f * W, fy = (f) => f * H;
    const ends = [[0, fy(.16)], [0, fy(.33)], [0, fy(.7)], [0, fy(.86)], [W, fy(.2)], [W, fy(.42)], [W, fy(.63)], [W, fy(.83)],
      [fx(.2), H], [fx(.52), H * 1.02], [fx(.8), H], [fx(.14), 0], [fx(.86), 0]];
    let seed = 7; const rnd = () => (seed = (seed * 9301 + 49297) % 233280) / 233280;
    P = ends.map(([ex, ey]) => {
      const pts = [[ex, ey]];
      const mx = ex === 0 ? 34 + rnd() * 40 : ex === W ? W - 34 - rnd() * 40 : ex;
      const my = ey >= H ? H - 120 - rnd() * 50 : ey === 0 ? fy(.17) + rnd() * 30 : ey;
      pts.push([mx, my]);
      const dx = CX - mx, dy = CY - my, k = Math.min(Math.abs(dx), Math.abs(dy)) * .7;
      const gx = mx + Math.sign(dx) * k, gy = my + Math.sign(dy) * k;
      pts.push([gx, gy]);
      const a = Math.atan2(CY - gy, CX - gx), c = Math.cos(a), s = Math.sin(a);
      pts.push(Math.abs(c) > Math.abs(s) ? [CX - Math.sign(c) * M, CY - s * M / Math.abs(c)] : [CX - c * M / Math.abs(s), CY - Math.sign(s) * M]);
      const segs = []; let L = 0;
      for (let i = 1; i < pts.length; i++) { const l = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]); segs.push(l); L += l; }
      return { pts, segs, L, off: rnd(), sp: .16 + rnd() * .12 };
    });
  };
  const at = (p, t) => { let d = t * p.L; for (let i = 0; i < p.segs.length; i++) { if (d <= p.segs[i]) { const f = d / p.segs[i]; return [p.pts[i][0] + (p.pts[i + 1][0] - p.pts[i][0]) * f, p.pts[i][1] + (p.pts[i + 1][1] - p.pts[i][1]) * f]; } d -= p.segs[i]; } return p.pts[p.pts.length - 1]; };
  const draw = (t) => {
    x.clearRect(0, 0, W, H); x.lineJoin = 'round';
    for (const p of P) {
      x.beginPath(); p.pts.forEach((q, i) => i ? x.lineTo(q[0], q[1]) : x.moveTo(q[0], q[1]));
      x.strokeStyle = 'rgba(29,107,255,.17)'; x.lineWidth = 1.4; x.stroke();
      x.beginPath(); x.arc(p.pts[1][0], p.pts[1][1], 3, 0, 7); x.fillStyle = 'rgba(29,107,255,.3)'; x.fill();
      const ph = (t * p.sp + p.off) % 1;
      for (let k = 0; k < 10; k++) { const q = at(p, Math.max(0, ph - k * .012)); x.beginPath(); x.arc(q[0], q[1], 2.6 - k * .2, 0, 7); x.fillStyle = `rgba(124,198,255,${.95 - k * .09})`; x.fill(); }
      const hd = at(p, ph), g = x.createRadialGradient(hd[0], hd[1], 0, hd[0], hd[1], 12);
      g.addColorStop(0, 'rgba(29,107,255,.45)'); g.addColorStop(1, 'rgba(29,107,255,0)'); x.fillStyle = g; x.fillRect(hd[0] - 12, hd[1] - 12, 24, 24);
    }
  };
  const loop = (ms) => { draw(ms / 1000); raf = requestAnimationFrame(loop); };
  const run = () => {
    cancelAnimationFrame(raf); raf = 0;
    if (!$('#s-home').classList.contains('on') || document.hidden || !seen) return;
    if (!W) build();
    if (still) draw(0); else raf = requestAnimationFrame(loop);
  };
  new IntersectionObserver((e) => { seen = e[0].isIntersecting; run(); }).observe(hero);
  new ResizeObserver(() => { W = 0; run(); }).observe(hero);
  new MutationObserver(run).observe($('#s-home'), { attributes: true, attributeFilter: ['class'] });
  document.addEventListener('visibilitychange', run);
})();

boot();
