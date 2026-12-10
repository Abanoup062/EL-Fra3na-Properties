'use strict';
// EL Fra3na Properties - backend. No npm dependencies. Needs Node 22.13+ (built-in SQLite).
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = +process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const COOKIE_SECURE = process.env.COOKIE_SECURE === '1';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const KEEP_BACKUPS = +process.env.KEEP_BACKUPS || 7;
const SESSION_DAYS = 14;
const MAX_BODY = 8 * 1024 * 1024;
fs.mkdirSync(path.join(DATA_DIR, 'backups'), { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, 'app.db'));
db.exec(`
PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN('owner','partner','viewer')), pass TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS doc(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, json TEXT NOT NULL, updated_by INTEGER, updated TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY, version INTEGER NOT NULL, json TEXT NOT NULL, user_id INTEGER, note TEXT, ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT NOT NULL, user_id INTEGER, action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
`);
const now = () => new Date().toISOString();
const audit = (uid, action, detail) => db.prepare('INSERT INTO audit(ts,user_id,action,detail) VALUES(?,?,?,?)').run(now(), uid || null, action, detail || '');

// ---- passwords ----
function hashPw(pw) { const salt = crypto.randomBytes(16); const h = crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 }); return 's1$' + salt.toString('hex') + '$' + h.toString('hex'); }
function checkPw(pw, stored) { const [v, s, h] = stored.split('$'); if (v !== 's1') return false; const x = crypto.scryptSync(pw, Buffer.from(s, 'hex'), 64, { N: 16384, r: 8, p: 1 }); return crypto.timingSafeEqual(x, Buffer.from(h, 'hex')); }
const DUMMY = hashPw('x-dummy-password');
function pwProblem(pw) { if (typeof pw !== 'string' || pw.length < 8) return 'كلمة السر لازم تكون 8 حروف على الأقل'; if (pw.length > 200) return 'كلمة السر طويلة'; return ''; }

// ---- setup code (first owner) ----
let setupCode = null;
function ensureSetupCode() {
  const n = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  if (n > 0) return;
  setupCode = process.env.SETUP_CODE || crypto.randomBytes(5).toString('hex');
  fs.writeFileSync(path.join(DATA_DIR, 'setup-code.txt'), setupCode + '\n', { mode: 0o600 });
  console.log('\n=== أول تشغيل: كود إنشاء حساب المالك: ' + setupCode + ' (محفوظ في ' + path.join(DATA_DIR, 'setup-code.txt') + ') ===\n');
}
ensureSetupCode();

// ---- sessions ----
const sha = t => crypto.createHash('sha256').update(t).digest('hex');
function newSession(uid) { const t = crypto.randomBytes(32).toString('hex'); db.prepare('INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)').run(sha(t), uid, Date.now() + SESSION_DAYS * 864e5); return t; }
function cookies(req) { const o = {}; (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }); return o; }
function authUser(req) {
  const t = cookies(req).efp_s; if (!t) return null;
  const r = db.prepare('SELECT u.id,u.username,u.name,u.role,u.active,s.expires FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?').get(sha(t));
  if (!r || !r.active || r.expires < Date.now()) return null; return r;
}
function setCookie(req, res, token, maxAge) { res.setHeader('Set-Cookie', `efp_s=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}` + (isHttps(req) ? '; Secure' : '')); }

function clientIp(req) { if (TRUST_PROXY) { const x = String(req.headers['x-forwarded-for'] || '').split(',').pop().trim(); if (x) return x; } return req.socket.remoteAddress || ''; }
const isHttps = req => COOKIE_SECURE || (TRUST_PROXY && req.headers['x-forwarded-proto'] === 'https');
// ---- login rate limit ----
const fails = new Map();
function limited(key) { const f = fails.get(key); return f && f.n >= (key.startsWith('ip:') ? 40 : 5) && Date.now() - f.t < 15 * 60e3; }
function noteFail(key) { const f = fails.get(key); if (!f || Date.now() - f.t > 15 * 60e3) fails.set(key, { n: 1, t: Date.now() }); else { f.n++; f.t = Date.now(); } }

// ---- state helpers ----
const ARR = ['people', 'projects', 'custody', 'expenses', 'sales', 'pays', 'suppliers', 'bills', 'spays'];
const IDKEYS = new Set(['id', 'by', 'who', 'project', 'supplier', 'bill', 'unit', 'sel', 'sale', 'inst']);
const SAFE_ID = /^[^\u0000-\u001f]{1,200}$/, SAFE_KEY = /^(?!__proto__$|constructor$|prototype$)[^\u0000-\u001f]{1,128}$/;
function deepOk(v, depth, key) {
  if (depth > 14) return false;
  if (v === null || typeof v === 'boolean') return true;
  if (typeof v === 'number') return Number.isFinite(v) && Math.abs(v) < 1e18;
  if (typeof v === 'string') return v.length <= 20000 && (!IDKEYS.has(key) || SAFE_ID.test(v));
  if (Array.isArray(v)) return v.length <= 200000 && v.every(x => deepOk(x, depth + 1, key));
  if (typeof v === 'object') { const ks = Object.keys(v); if (ks.length > 500) return false; return ks.every(k => SAFE_KEY.test(k) && deepOk(v[k], depth + 1, k)); }
  return false;
}
function whyBad(s, path) {
  path = path || '$';
  if (s === null || typeof s === 'boolean') return '';
  if (typeof s === 'number') return Number.isFinite(s) && Math.abs(s) < 1e18 ? '' : path + ' (رقم غير صالح)';
  if (typeof s === 'string') { const k = path.split('.').pop(); if (s.length > 20000) return path + ' (نص طويل)'; if (IDKEYS.has(k) && !SAFE_ID.test(s)) return path + ' (قيمة غير صالحة للحقل)'; return ''; }
  if (Array.isArray(s)) { for (let i = 0; i < s.length; i++) { const r = whyBad(s[i], path + '[' + i + ']'); if (r) return r; } return ''; }
  if (typeof s === 'object') { for (const k of Object.keys(s)) { if (!SAFE_KEY.test(k)) return path + ' (اسم حقل غير صالح: ' + k.slice(0, 20) + ')'; const r = whyBad(s[k], path + '.' + k); if (r) return r; } return ''; }
  return path + ' (نوع غير معروف)';
}
function validState(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s) || !deepOk(s, 0, '')) return false;
  for (const k of ARR) { if (!Array.isArray(s[k])) return false; if (s[k].some(x => !x || typeof x !== 'object' || Array.isArray(x) || typeof x.id !== 'string')) return false; }
  if (s.recon !== undefined && (!Array.isArray(s.recon) || s.recon.some(x => !x || typeof x !== 'object' || Array.isArray(x) || typeof x.id !== 'string'))) return false; // optional: cash reconciliation records
  return true;
}
function clean(s) { const o = { ...s }; delete o.tab; delete o.sel; delete o.demo; return o; }
function getDoc() { return db.prepare('SELECT version,json,updated,updated_by FROM doc WHERE id=1').get(); }
function snapshot(version, json, uid, note) { db.prepare('INSERT INTO snapshots(version,json,user_id,note,ts) VALUES(?,?,?,?,?)').run(version, json, uid || null, note || '', now()); db.exec('DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT 300)'); }
function saveDoc(state, expectVersion, uid, note, force) {
  const json = JSON.stringify(clean(state));
  db.exec('BEGIN IMMEDIATE');
  try {
    const cur = getDoc();
    const curV = cur ? cur.version : 0;
    if (!force && expectVersion !== curV) { db.exec('ROLLBACK'); return { conflict: true, version: curV }; }
    const v = curV + 1;
    if (cur) {
      const last = db.prepare('SELECT ts FROM snapshots ORDER BY id DESC LIMIT 1').get();
      const cnt = j => { try { const o = JSON.parse(j); return ARR.reduce((a, k) => a + (o[k] || []).length, 0); } catch (e) { return 0; } };
      const shrink = cnt(cur.json) >= 10 && cnt(json) < cnt(cur.json) * 0.7;
      if (note || shrink || !last || Date.now() - Date.parse(last.ts) > 5 * 60e3) snapshot(curV, cur.json, cur.updated_by, note || (shrink ? 'before-large-delete' : 'auto'));
      db.prepare('UPDATE doc SET version=?,json=?,updated_by=?,updated=? WHERE id=1').run(v, json, uid, now());
    } else db.prepare('INSERT INTO doc(id,version,json,updated_by,updated) VALUES(1,?,?,?,?)').run(v, json, uid, now());
    db.exec('COMMIT'); scheduleBackup(); return { version: v };
  } catch (e) { try { db.exec('ROLLBACK'); } catch (_) {} throw e; }
}

// ---- backups: one file per day, refreshed hourly when data changed (KEEP_BACKUPS days kept) ----
let lastBackupV = -1;
function backup() {
  try {
    const d = getDoc(); const v = d ? d.version : 0; if (v === lastBackupV) return;
    const day = now().slice(0, 10), dir = path.join(DATA_DIR, 'backups'), f = path.join(dir, 'app-' + day + '.db'), tmp = path.join(dir, 'tmp-' + process.pid + '.db');
    try { fs.unlinkSync(tmp); } catch (_) {}
    db.exec(`VACUUM INTO '${tmp.replace(/'/g, "''")}'`); fs.renameSync(tmp, f); lastBackupV = v;
    const all = fs.readdirSync(dir).filter(x => /^app-\d{4}-\d\d-\d\d\.db$/.test(x)).sort();
    all.slice(0, Math.max(0, all.length - KEEP_BACKUPS)).forEach(x => fs.unlinkSync(path.join(dir, x)));
  } catch (e) { console.error('backup failed', e.message); }
}
let bkT = null;
function scheduleBackup() { if (bkT) return; bkT = setTimeout(() => { bkT = null; backup(); }, +process.env.BACKUP_DELAY_MS || 60000); bkT.unref(); }
backup(); setInterval(backup, 3600e3).unref();
setInterval(() => db.prepare('DELETE FROM sessions WHERE expires<?').run(Date.now()), 3600e3).unref();

// ---- http ----
const MIME = { '.html': 'text/html; charset=utf-8', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json', '.js': 'text/javascript' };
const SEC = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'" };
function send(res, code, obj) { const b = JSON.stringify(obj); res.writeHead(code, { ...SEC, ...(COOKIE_SECURE ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}), 'Content-Type': 'application/json; charset=utf-8' }); res.end(b); }
function body(req) { return new Promise((ok, no) => { let n = 0; const c = []; let over = false; req.on('data', d => { n += d.length; if (over) return; if (n > MAX_BODY) { over = true; c.length = 0; no(Object.assign(new Error('too large'), { code: 413 })); } else c.push(d); }); req.on('end', () => { try { ok(c.length ? JSON.parse(Buffer.concat(c).toString()) : {}); } catch (e) { no(Object.assign(new Error('bad json'), { code: 400 })); } }); }); }
const canWrite = u => u.role === 'owner' || u.role === 'partner';

async function api(req, res, url) {
  const m = req.method, p = url.pathname;
  if (m !== 'GET') {
    if (req.headers['x-requested-with'] !== 'efp') return send(res, 403, { error: 'forbidden' });
    const o = req.headers.origin; if (o) { let h = ''; try { h = new URL(o).host; } catch (_) {} const host = String((TRUST_PROXY && req.headers['x-forwarded-host']) || req.headers.host || ''); if (h !== host) return send(res, 403, { error: 'forbidden' }); }
    const sf = req.headers['sec-fetch-site']; if (sf && sf !== 'same-origin' && sf !== 'none') return send(res, 403, { error: 'forbidden' });
  }
  const ip = clientIp(req);
  if (p === '/api/status' && m === 'GET') return send(res, 200, { needsSetup: db.prepare('SELECT COUNT(*) c FROM users').get().c === 0 });
  if (p === '/api/setup' && m === 'POST') {
    if (db.prepare('SELECT COUNT(*) c FROM users').get().c > 0) return send(res, 403, { error: 'تم الإعداد قبل كده' });
    const b = await body(req); const k = 'setup:' + ip; if (limited(k)) return send(res, 429, { error: 'محاولات كتير، استنى شوية' });
    const cb = Buffer.from(String(b.code || '')), sb = Buffer.from(setupCode || ' ');
    if (!setupCode || cb.length !== sb.length || !crypto.timingSafeEqual(cb, sb)) { noteFail(k); return send(res, 403, { error: 'كود الإعداد غلط' }); }
    const un = String(b.username || '').trim().toLowerCase(), nm = String(b.name || '').trim();
    if (!/^[a-z0-9._-]{3,30}$/.test(un) || !nm) return send(res, 400, { error: 'اسم المستخدم (حروف إنجليزي/أرقام 3 على الأقل) والاسم مطلوبين' });
    const pe = pwProblem(b.password); if (pe) return send(res, 400, { error: pe });
    const r = db.prepare('INSERT INTO users(username,name,role,pass,created) VALUES(?,?,?,?,?)').run(un, nm.slice(0, 60), 'owner', hashPw(b.password), now());
    audit(r.lastInsertRowid, 'setup', un); setupCode = null; try { fs.unlinkSync(path.join(DATA_DIR, 'setup-code.txt')); } catch (_) {}
    setCookie(req, res, newSession(r.lastInsertRowid), SESSION_DAYS * 86400); return send(res, 200, { ok: true });
  }
  if (p === '/api/login' && m === 'POST') {
    const b = await body(req); const un = String(b.username || '').trim().toLowerCase(); const k = ip + ':' + un;
    if (limited(k) || limited('ip:' + ip)) return send(res, 429, { error: 'محاولات كتير، جرّب بعد 15 دقيقة' });
    const u = db.prepare('SELECT * FROM users WHERE username=?').get(un);
    const ok = checkPw(String(b.password || ''), u ? u.pass : DUMMY) && u && u.active;
    if (!ok) { noteFail(k); noteFail('ip:' + ip); audit(null, 'login_fail', un.slice(0, 40)); return send(res, 401, { error: 'اسم المستخدم أو كلمة السر غلط' }); }
    fails.delete(k); audit(u.id, 'login', ''); setCookie(req, res, newSession(u.id), SESSION_DAYS * 86400); return send(res, 200, { ok: true });
  }
  const u = authUser(req);
  if (!u) return send(res, 401, { error: 'auth' });
  if (p === '/api/logout' && m === 'POST') { const t = cookies(req).efp_s; db.prepare('DELETE FROM sessions WHERE token=?').run(sha(t)); setCookie(req, res, '', 0); return send(res, 200, { ok: true }); }
  if (p === '/api/me' && m === 'GET') return send(res, 200, { id: u.id, username: u.username, name: u.name, role: u.role });
  if (p === '/api/password' && m === 'POST') {
    const b = await body(req); const row = db.prepare('SELECT pass FROM users WHERE id=?').get(u.id);
    if (!checkPw(String(b.old || ''), row.pass)) return send(res, 400, { error: 'كلمة السر الحالية غلط' });
    const pe = pwProblem(b.password); if (pe) return send(res, 400, { error: pe });
    db.prepare('UPDATE users SET pass=? WHERE id=?').run(hashPw(b.password), u.id);
    db.prepare('DELETE FROM sessions WHERE user_id=? AND token<>?').run(u.id, sha(cookies(req).efp_s)); audit(u.id, 'password_change', ''); return send(res, 200, { ok: true });
  }
  if (p === '/api/state' && m === 'GET') { const d = getDoc(); return send(res, 200, d ? { version: d.version, state: JSON.parse(d.json), updated: d.updated } : { version: 0, state: null }); }
  if (p === '/api/version' && m === 'GET') { const d = getDoc(); return send(res, 200, { version: d ? d.version : 0 }); }
  if (p === '/api/state' && m === 'PUT') {
    if (!canWrite(u)) return send(res, 403, { error: 'صلاحيتك للعرض فقط' });
    const b = await body(req); if (!validState(b.state)) { console.error('PUT /api/state rejected: invalid state', whyBad(b.state)); return send(res, 400, { error: 'بيانات غير صالحة: ' + whyBad(b.state) }); }
    const r = saveDoc(b.state, +b.version, u.id, '', false);
    if (r.conflict) return send(res, 409, { error: 'conflict', version: r.version });
    return send(res, 200, { version: r.version });
  }
  // owner only
  if (u.role !== 'owner') {
    if (p.startsWith('/api/admin')) return send(res, 403, { error: 'للمالك فقط' });
    return send(res, 404, { error: 'not found' });
  }
  if (p === '/api/admin/import' && m === 'POST') {
    const b = await body(req); if (!validState(b.state)) return send(res, 400, { error: 'ملف غير صالح' });
    const r = saveDoc(b.state, 0, u.id, 'before-import', true); audit(u.id, 'import', 'v' + r.version); return send(res, 200, { version: r.version });
  }
  if (p === '/api/admin/users' && m === 'GET') return send(res, 200, { users: db.prepare('SELECT id,username,name,role,active FROM users ORDER BY id').all() });
  if (p === '/api/admin/users' && m === 'POST') {
    const b = await body(req); const un = String(b.username || '').trim().toLowerCase(), nm = String(b.name || '').trim();
    if (!/^[a-z0-9._-]{3,30}$/.test(un) || !nm) return send(res, 400, { error: 'اسم المستخدم (إنجليزي/أرقام) والاسم مطلوبين' });
    if (!['partner', 'viewer', 'owner'].includes(b.role)) return send(res, 400, { error: 'صلاحية غير صالحة' });
    const pe = pwProblem(b.password); if (pe) return send(res, 400, { error: pe });
    if (db.prepare('SELECT 1 FROM users WHERE username=?').get(un)) return send(res, 400, { error: 'اسم المستخدم موجود' });
    db.prepare('INSERT INTO users(username,name,role,pass,created) VALUES(?,?,?,?,?)').run(un, nm.slice(0, 60), b.role, hashPw(b.password), now()); audit(u.id, 'user_add', un + ':' + b.role); return send(res, 200, { ok: true });
  }
  let mm;
  if ((mm = p.match(/^\/api\/admin\/users\/(\d+)$/)) && m === 'POST') {
    const id = +mm[1], b = await body(req); const t = db.prepare('SELECT * FROM users WHERE id=?').get(id); if (!t) return send(res, 404, { error: 'not found' });
    const owners = db.prepare("SELECT COUNT(*) c FROM users WHERE role='owner' AND active=1").get().c;
    const losingOwner = t.role === 'owner' && t.active && ((b.role && b.role !== 'owner') || b.active === false);
    if (losingOwner && owners <= 1) return send(res, 400, { error: 'لازم يفضل مالك واحد نشط على الأقل' });
    if (b.role) { if (!['partner', 'viewer', 'owner'].includes(b.role)) return send(res, 400, { error: 'صلاحية غير صالحة' }); db.prepare('UPDATE users SET role=? WHERE id=?').run(b.role, id); }
    if (typeof b.active === 'boolean') { db.prepare('UPDATE users SET active=? WHERE id=?').run(b.active ? 1 : 0, id); if (!b.active) db.prepare('DELETE FROM sessions WHERE user_id=?').run(id); }
    if (b.password) { const pe = pwProblem(b.password); if (pe) return send(res, 400, { error: pe }); db.prepare('UPDATE users SET pass=? WHERE id=?').run(hashPw(b.password), id); db.prepare('DELETE FROM sessions WHERE user_id=?').run(id); }
    audit(u.id, 'user_edit', t.username); return send(res, 200, { ok: true });
  }
  if (p === '/api/admin/history' && m === 'GET') return send(res, 200, { snapshots: db.prepare('SELECT s.id,s.version,s.note,s.ts,u.name by_name,length(s.json) size FROM snapshots s LEFT JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 60').all() });
  if ((mm = p.match(/^\/api\/admin\/restore\/(\d+)$/)) && m === 'POST') {
    const s = db.prepare('SELECT json FROM snapshots WHERE id=?').get(+mm[1]); if (!s) return send(res, 404, { error: 'not found' });
    const r = saveDoc(JSON.parse(s.json), 0, u.id, 'before-restore', true); audit(u.id, 'restore', 'snapshot ' + mm[1]); return send(res, 200, { version: r.version });
  }
  if (p === '/api/admin/audit' && m === 'GET') return send(res, 200, { rows: db.prepare('SELECT a.ts,a.action,a.detail,u.name FROM audit a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 100').all() });
  if (p === '/api/admin/backup' && m === 'GET') {
    const d = getDoc(); audit(u.id, 'backup_download', '');
    res.writeHead(200, { ...SEC, 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="EL-Fra3na-Properties-backup-' + now().slice(0, 10) + '.json"' });
    return res.end(d ? d.json : '{}');
  }
  return send(res, 404, { error: 'not found' });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname === '/healthz') return send(res, 200, { ok: true });
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'method' });
    const PUBDIR = path.join(__dirname, 'public');
function pickHome(){ try { const cand = fs.readdirSync(PUBDIR).filter(f=>/app-v(\d+)\.html$/.test(f)).map(f=>({f:f,n:+f.match(/app-v(\d+)\.html$/)[1]})).sort((a,b)=>b.n-a.n); if(cand.length) return cand[0].f; } catch(e) {} return '1-index.html'; }
const home = pickHome();
    const f = path.join(__dirname, 'public', url.pathname === '/' ? home : path.normalize(url.pathname).replace(/^(\.\.[\/\\])+/, ''));
    if (!f.startsWith(path.join(__dirname, 'public')) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404, SEC); return res.end('Not found'); }
    res.writeHead(200, { ...SEC, 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream' }); fs.createReadStream(f).pipe(res);
  } catch (e) {
    if (!res.headersSent) { res.setHeader('Connection', 'close'); send(res, e.code === 413 ? 413 : e.code === 400 ? 400 : 500, { error: e.code ? e.message : 'server error' }); } else res.end();
    if (!e.code) console.error(e);
  }
});
server.listen(PORT, () => console.log('EL Fra3na Properties on :' + PORT));
process.on('SIGTERM', () => { server.close(() => { db.close(); process.exit(0); }); });
