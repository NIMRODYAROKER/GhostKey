// GhostKey – server logic. Runs inside one SQLite Durable Object.
// The server never sees a real password: everything arrives already encrypted
// in the user's phone. The server stores only locked data and login proofs.

const SESSION_DAYS = 30;
const PBKDF2_ITER = 100000;
const MAX_ITEMS = 500;
const PIN_TRIES = 5;
const RESET_MINUTES = 10;

class HttpError extends Error {
  constructor(status, msg, extra) { super(msg); this.status = status; this.extra = extra; }
}
const fail = (status, msg, extra) => { throw new HttpError(status, msg, extra); };

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra },
  });
}

const enc = new TextEncoder();
function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(s + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
}
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const randomId = (n = 12) => b64url(rand(n));
async function sha256(text) {
  return b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(text))));
}
async function pbkdf2(secret, saltB64, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations: iter }, key, 256);
  return b64url(new Uint8Array(bits));
}
async function hashSecret(secret) {
  const salt = randomId(16);
  return `pbkdf2$${PBKDF2_ITER}$${salt}$${await pbkdf2(secret, salt, PBKDF2_ITER)}`;
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function checkSecret(secret, stored) {
  if (!stored) { await pbkdf2(secret, 'AAAAAAAAAAAAAAAAAAAAAA', PBKDF2_ITER); return false; } // same timing
  const [, iter, salt, hash] = stored.split('$');
  return safeEqual(await pbkdf2(secret, salt, Number(iter)), hash);
}
async function hmac(keyB64, text) {
  const key = await crypto.subtle.importKey('raw', unb64(keyB64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(text)));
}

// ---- input checks (everything is checked here, not only in the browser) ----
function username(v) {
  if (typeof v !== 'string') fail(400, 'שם משתמש לא תקין');
  v = v.trim().toLowerCase();
  if (!/^[a-z0-9._@-]{3,40}$/.test(v)) fail(400, 'שם משתמש: 3–40 תווים באנגלית, מספרים או . _ - @');
  return v;
}
function blob(v, name, max, min = 16) {
  if (typeof v !== 'string' || v.length < min || v.length > max || !/^[A-Za-z0-9_-]+$/.test(v)) fail(400, `${name} לא תקין`);
  return v;
}
function idParam(v) {
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{8,40}$/.test(v)) fail(400, 'מזהה לא תקין');
  return v;
}

export class Store {
  constructor(sql) {
    this.sql = sql;
    this.migrate();
  }
  q(s, ...a) { return this.sql.exec(s, ...a).toArray(); }
  one(s, ...a) { return this.q(s, ...a)[0]; }
  run(s, ...a) { this.sql.exec(s, ...a); }

  migrate() {
    this.run(`CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)`);
    const ver = Number(this.one(`SELECT v FROM meta WHERE k='schema'`)?.v || 0);
    if (ver < 1) {
      for (const s of [
        `CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, kdf_salt TEXT NOT NULL, auth TEXT NOT NULL, wrap_master TEXT NOT NULL, rec_salt TEXT NOT NULL, rec_auth TEXT NOT NULL, wrap_rec TEXT NOT NULL, pub_key TEXT NOT NULL, enc_priv TEXT NOT NULL, failed INTEGER DEFAULT 0, created INTEGER)`,
        `CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL)`,
        `CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, meta TEXT NOT NULL, secret TEXT NOT NULL, created INTEGER, updated INTEGER)`,
        `CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, proof TEXT NOT NULL, pepper TEXT NOT NULL, tries INTEGER DEFAULT 0, created INTEGER)`,
        `CREATE TABLE IF NOT EXISTS resets (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL)`,
        `CREATE TABLE IF NOT EXISTS hits (k TEXT PRIMARY KEY, n INTEGER, since INTEGER)`,
        `CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, user_id TEXT, kind TEXT, ip TEXT, created INTEGER)`,
        `CREATE INDEX IF NOT EXISTS i_items_user ON items(user_id)`,
        `CREATE INDEX IF NOT EXISTS i_sessions_user ON sessions(user_id)`,
        `CREATE INDEX IF NOT EXISTS i_devices_user ON devices(user_id)`,
      ]) this.run(s);
      this.run(`INSERT OR REPLACE INTO meta VALUES ('pepper', ?)`, randomId(32));
      this.run(`INSERT OR REPLACE INTO meta VALUES ('schema', '1')`);
    }
  }

  // ---- rate limits & alerts ----
  limit(key, max, minutes) {
    const now = Date.now();
    const row = this.one(`SELECT n, since FROM hits WHERE k=?`, key);
    if (!row || now - row.since > minutes * 60000) {
      this.run(`INSERT OR REPLACE INTO hits VALUES (?, 1, ?)`, key, now);
      return;
    }
    if (row.n >= max) fail(429, 'יותר מדי ניסיונות. נסה שוב בעוד כמה דקות');
    this.run(`UPDATE hits SET n=n+1 WHERE k=?`, key);
  }
  alert(kind, userId, ip) {
    this.run(`INSERT INTO alerts VALUES (?,?,?,?,?)`, randomId(), userId || null, kind, ip || '', Date.now());
    console.warn('security-alert', kind, userId || '-', ip || '-');
  }
  cleanup() {
    const now = Date.now();
    this.run(`DELETE FROM sessions WHERE expires < ?`, now);
    this.run(`DELETE FROM resets WHERE expires < ?`, now);
    this.run(`DELETE FROM hits WHERE since < ?`, now - 2 * 86400000);
    this.run(`DELETE FROM alerts WHERE created < ?`, now - 90 * 86400000);
  }

  // ---- sessions ----
  async newSession(userId) {
    const token = randomId(32);
    const expires = Date.now() + SESSION_DAYS * 86400000;
    this.run(`INSERT INTO sessions VALUES (?,?,?)`, await sha256(token), userId, expires);
    return `gk_s=${token}; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}`;
  }
  async currentUser(req) {
    const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)gk_s=([A-Za-z0-9_-]{20,80})/);
    if (!m) return null;
    const s = this.one(`SELECT user_id, expires FROM sessions WHERE token=?`, await sha256(m[1]));
    if (!s || s.expires < Date.now()) return null;
    return this.one(`SELECT * FROM users WHERE id=?`, s.user_id) || null;
  }
  clearCookie() { return 'gk_s=; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=0'; }

  // ---- router ----
  async handle(req) {
    const url = new URL(req.url);
    const ip = req.headers.get('x-real-ip') || '';
    const method = req.method;
    try {
      // Requests that change data must come from this site itself (CSRF protection).
      if (method !== 'GET') {
        const origin = req.headers.get('origin');
        if (req.headers.get('x-gk') !== '1' || (origin && origin !== url.origin)) {
          this.alert('bad-origin', null, ip);
          fail(403, 'הבקשה נחסמה');
        }
        const len = Number(req.headers.get('content-length') || 0);
        if (len > 32 * 1024) fail(413, 'הבקשה גדולה מדי');
      }
      if (Math.random() < 0.02) this.cleanup();
      const p = url.pathname;
      const body = method === 'GET' || method === 'DELETE' ? {} : await req.json().catch(() => fail(400, 'בקשה לא תקינה'));

      if (p === '/api/salt' && method === 'GET') return json(await this.salt(url.searchParams.get('u'), ip));
      if (p === '/api/register' && method === 'POST') return await this.register(body, ip);
      if (p === '/api/login' && method === 'POST') return await this.login(body, ip);
      if (p === '/api/recover/start' && method === 'POST') return json(await this.recoverStart(body, ip));
      if (p === '/api/recover/finish' && method === 'POST') return await this.recoverFinish(body, ip);

      const user = await this.currentUser(req);
      if (p === '/api/logout' && method === 'POST') {
        const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)gk_s=([A-Za-z0-9_-]{20,80})/);
        if (m) this.run(`DELETE FROM sessions WHERE token=?`, await sha256(m[1]));
        if (user && typeof body.deviceId === 'string') this.run(`DELETE FROM devices WHERE id=? AND user_id=?`, body.deviceId, user.id);
        return json({ ok: true }, 200, { 'set-cookie': this.clearCookie() });
      }
      if (!user) fail(401, 'צריך להתחבר');
      this.limit(`api:${user.id}`, 300, 10);

      if (p === '/api/keys' && method === 'GET') return json(this.keys(user));
      if (p === '/api/items' && method === 'GET') return json(this.items(user));
      if (p === '/api/items' && method === 'POST') return json(this.addItem(user, body));
      const im = p.match(/^\/api\/items\/([A-Za-z0-9_-]+)$/);
      if (im && method === 'PUT') return json(this.updateItem(user, idParam(im[1]), body));
      if (im && method === 'DELETE') return json(this.deleteItem(user, idParam(im[1])));
      if (p === '/api/device' && method === 'POST') return json(await this.addDevice(user, body, ip));
      if (p === '/api/device/unlock' && method === 'POST') return json(await this.unlockDevice(user, body, ip));
      if (p === '/api/device/remove' && method === 'POST') {
        this.run(`DELETE FROM devices WHERE id=? AND user_id=?`, idParam(body.deviceId), user.id);
        return json({ ok: true });
      }
      if (p === '/api/account/delete' && method === 'POST') return await this.deleteAccount(user, body, ip);
      fail(404, 'לא נמצא');
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, ...(e.extra || {}) }, e.status);
      console.error('server-error', e && e.stack || e); // details stay in the server log only
      return json({ error: 'משהו השתבש. נסה שוב' }, 500);
    }
  }

  // Salts are not secret. Unknown names get a stable fake salt so nobody can
  // find out which usernames exist.
  async salt(u, ip) {
    this.limit(`salt:${ip}`, 60, 10);
    const name = username(u || '');
    const row = this.one(`SELECT kdf_salt, rec_salt FROM users WHERE username=?`, name);
    if (row) return { kdfSalt: row.kdf_salt, recSalt: row.rec_salt };
    const pep = this.one(`SELECT v FROM meta WHERE k='pepper'`).v;
    return { kdfSalt: b64url((await hmac(pep, 'k:' + name)).slice(0, 16)), recSalt: b64url((await hmac(pep, 'r:' + name)).slice(0, 16)) };
  }

  async register(b, ip) {
    this.limit(`reg:${ip}`, 5, 60);
    const name = username(b.username);
    const row = {
      kdf_salt: blob(b.kdfSalt, 'מלח', 40), auth: blob(b.authKey, 'מפתח', 64, 40),
      wrap_master: blob(b.wrapMaster, 'מפתח', 200), rec_salt: blob(b.recSalt, 'מלח', 40),
      rec_auth: blob(b.recAuth, 'מפתח', 64, 40), wrap_rec: blob(b.wrapRec, 'מפתח', 200),
      pub_key: blob(b.pubKey, 'מפתח', 200), enc_priv: blob(b.encPriv, 'מפתח', 600),
    };
    if (this.one(`SELECT id FROM users WHERE username=?`, name)) fail(409, 'שם המשתמש תפוס. בחר שם אחר');
    const id = randomId();
    this.run(`INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?,?,0,?)`, id, name, row.kdf_salt, await hashSecret(row.auth),
      row.wrap_master, row.rec_salt, await hashSecret(row.rec_auth), row.wrap_rec, row.pub_key, row.enc_priv, Date.now());
    return json({ ok: true }, 200, { 'set-cookie': await this.newSession(id) });
  }

  async login(b, ip) {
    this.limit(`login:${ip}`, 20, 10);
    const name = username(b.username);
    this.limit(`login-u:${name}`, 8, 10);
    const authKey = blob(b.authKey, 'מפתח', 64, 40);
    const user = this.one(`SELECT * FROM users WHERE username=?`, name);
    const ok = await checkSecret(authKey, user?.auth);
    if (!ok) {
      if (user) { this.run(`UPDATE users SET failed=failed+1 WHERE id=?`, user.id); this.alert('login-failed', user.id, ip); }
      fail(401, 'שם משתמש או סיסמה ראשית לא נכונים');
    }
    const failed = user.failed;
    this.run(`UPDATE users SET failed=0 WHERE id=?`, user.id);
    return json({ ...this.keys(user), failed }, 200, { 'set-cookie': await this.newSession(user.id) });
  }

  keys(user) {
    return { username: user.username, kdfSalt: user.kdf_salt, wrapMaster: user.wrap_master, pubKey: user.pub_key, encPriv: user.enc_priv };
  }

  items(user) {
    return { items: this.q(`SELECT id, meta, secret, created FROM items WHERE user_id=? ORDER BY created DESC`, user.id) };
  }
  addItem(user, b) {
    this.limit(`add:${user.id}`, 60, 10);
    const n = this.one(`SELECT COUNT(*) AS n FROM items WHERE user_id=?`, user.id).n;
    if (n >= MAX_ITEMS) fail(400, 'הגעת למספר התיקיות המקסימלי');
    const id = randomId();
    const now = Date.now();
    this.run(`INSERT INTO items VALUES (?,?,?,?,?,?)`, id, user.id, blob(b.meta, 'תיקייה', 4000), blob(b.secret, 'סיסמה', 2000), now, now);
    return { id, created: now };
  }
  updateItem(user, id, b) {
    const it = this.one(`SELECT id FROM items WHERE id=? AND user_id=?`, id, user.id);
    if (!it) fail(404, 'התיקייה לא נמצאה');
    if (b.meta !== undefined) this.run(`UPDATE items SET meta=?, updated=? WHERE id=?`, blob(b.meta, 'תיקייה', 4000), Date.now(), id);
    if (b.secret !== undefined) this.run(`UPDATE items SET secret=?, updated=? WHERE id=?`, blob(b.secret, 'סיסמה', 2000), Date.now(), id);
    return { ok: true };
  }
  deleteItem(user, id) {
    this.run(`DELETE FROM items WHERE id=? AND user_id=?`, id, user.id);
    return { ok: true };
  }

  // ---- quick code on a phone ----
  // The phone keeps the locked key; the server keeps the "pepper" needed to open it
  // and gives it out only for the right code, at most 5 wrong tries.
  async addDevice(user, b) {
    this.limit(`dev:${user.id}`, 10, 60);
    const id = idParam(b.deviceId);
    const proof = blob(b.proof, 'קוד', 64, 40);
    const pepper = randomId(32);
    this.run(`DELETE FROM devices WHERE id=?`, id);
    this.run(`INSERT INTO devices VALUES (?,?,?,?,0,?)`, id, user.id, await hashSecret(proof), pepper, Date.now());
    return { pepper };
  }
  async unlockDevice(user, b, ip) {
    const id = idParam(b.deviceId);
    const proof = blob(b.proof, 'קוד', 64, 40);
    const dev = this.one(`SELECT * FROM devices WHERE id=? AND user_id=?`, id, user.id);
    if (!dev) fail(410, 'הקוד המהיר בוטל. היכנס עם הסיסמה הראשית', { reset: true });
    if (!(await checkSecret(proof, dev.proof))) {
      const tries = dev.tries + 1;
      this.alert('pin-failed', user.id, ip);
      if (tries >= PIN_TRIES) {
        this.run(`DELETE FROM devices WHERE id=?`, id);
        this.alert('pin-locked', user.id, ip);
        fail(410, 'יותר מדי ניסיונות. הקוד המהיר בוטל – היכנס עם הסיסמה הראשית', { reset: true });
      }
      this.run(`UPDATE devices SET tries=? WHERE id=?`, tries, id);
      fail(403, 'קוד שגוי', { left: PIN_TRIES - tries });
    }
    this.run(`UPDATE devices SET tries=0 WHERE id=?`, id);
    return { pepper: dev.pepper };
  }

  // ---- forgot master password: one-time recovery code ----
  async recoverStart(b, ip) {
    this.limit(`rec:${ip}`, 10, 60);
    const name = username(b.username);
    this.limit(`rec-u:${name}`, 5, 60);
    const recAuth = blob(b.recAuth, 'קוד', 64, 40);
    const user = this.one(`SELECT * FROM users WHERE username=?`, name);
    if (!(await checkSecret(recAuth, user?.rec_auth))) {
      if (user) this.alert('recover-failed', user.id, ip);
      fail(401, 'שם משתמש או קוד שחזור לא נכונים');
    }
    const token = randomId(32);
    this.run(`DELETE FROM resets WHERE user_id=?`, user.id);
    this.run(`INSERT INTO resets VALUES (?,?,?)`, await sha256(token), user.id, Date.now() + RESET_MINUTES * 60000);
    return { token, wrapRec: user.wrap_rec };
  }
  async recoverFinish(b, ip) {
    this.limit(`recf:${ip}`, 10, 60);
    if (typeof b.token !== 'string' || !/^[A-Za-z0-9_-]{40,60}$/.test(b.token)) fail(400, 'הקישור לא תקין');
    const th = await sha256(b.token);
    const r = this.one(`SELECT * FROM resets WHERE token=?`, th);
    this.run(`DELETE FROM resets WHERE token=?`, th); // single use
    if (!r || r.expires < Date.now()) fail(401, 'עבר יותר מדי זמן. התחל שוב');
    const v = {
      kdf: blob(b.kdfSalt, 'מלח', 40), auth: blob(b.authKey, 'מפתח', 64, 40), wm: blob(b.wrapMaster, 'מפתח', 200),
      rs: blob(b.recSalt, 'מלח', 40), ra: blob(b.recAuth, 'מפתח', 64, 40), wr: blob(b.wrapRec, 'מפתח', 200),
    };
    this.run(`UPDATE users SET kdf_salt=?, auth=?, wrap_master=?, rec_salt=?, rec_auth=?, wrap_rec=?, failed=0 WHERE id=?`,
      v.kdf, await hashSecret(v.auth), v.wm, v.rs, await hashSecret(v.ra), v.wr, r.user_id);
    // log out everywhere and cancel every quick code
    this.run(`DELETE FROM sessions WHERE user_id=?`, r.user_id);
    this.run(`DELETE FROM devices WHERE user_id=?`, r.user_id);
    this.alert('master-reset', r.user_id, ip);
    const user = this.one(`SELECT * FROM users WHERE id=?`, r.user_id);
    return json(this.keys(user), 200, { 'set-cookie': await this.newSession(r.user_id) });
  }

  async deleteAccount(user, b, ip) {
    this.limit(`del:${user.id}`, 5, 60);
    if (!(await checkSecret(blob(b.authKey, 'מפתח', 64, 40), user.auth))) {
      this.alert('delete-failed', user.id, ip);
      fail(401, 'הסיסמה הראשית לא נכונה');
    }
    for (const t of ['items', 'sessions', 'devices', 'resets']) this.run(`DELETE FROM ${t} WHERE user_id=?`, user.id);
    this.run(`DELETE FROM users WHERE id=?`, user.id);
    return json({ ok: true }, 200, { 'set-cookie': this.clearCookie() });
  }
}
