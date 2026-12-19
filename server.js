'use strict';
// EL Fra3na Properties - backend.
// Node 22 + Postgres (pg). No filesystem state: users, sessions, the document, snapshots, audit and the
// login rate limit all live in the database. Runs either as a plain node process (`node server.js`) or as
// a single Vercel Node function (api/index.js).
//
// The live schema is the Supabase one: users.id is TEXT (the app allocates the next number as text, because
// the admin page interpolates the id into HTML unquoted), users.pass_hash, users.active BOOLEAN,
// doc.json / snapshots.json are JSONB, and the timestamp columns are timestamptz.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Pool, types } = require('pg');

// int8 (bigint) columns come back as strings by default; ids and epoch-milliseconds fit in a double.
types.setTypeParser(20, v => (v === null ? null : parseInt(v, 10)));

const PORT = +process.env.PORT || 3000;
const COOKIE_SECURE = process.env.COOKIE_SECURE === '1';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const SESSION_DAYS = 14;
const MAX_BODY = 8 * 1024 * 1024;
const MAINTENANCE_MS = (+process.env.MAINTENANCE_MINUTES || 10) * 60e3;
const SNAPSHOT_KEEP = 300;
const RL_WINDOW = 15 * 60e3;

// ---- database (lazy pool: one connection per function instance, SSL on by default) ----
// DATABASE_URL is parsed by hand rather than handed to pg as a connection string: pg lets the URL's
// sslmode override the ssl option, and Supabase's pooler certificate chain is not in Node's CA store, so
// sslmode=require would fail with SELF_SIGNED_CERT_IN_CHAIN.
function pgConfig(url) {
  const u = new URL(url);
  const noSsl = process.env.DATABASE_SSL === '0' || u.searchParams.get('sslmode') === 'disable';
  return {
    host: u.hostname,
    port: u.port ? +u.port : 5432,
    user: decodeURIComponent(u.username),
    password: decodeURIComponent(u.password),
    database: decodeURIComponent(u.pathname.replace(/^\//, '')) || 'postgres',
    ssl: noSsl ? false : { rejectUnauthorized: false },
    max: +process.env.PG_POOL_MAX || 1,
    idleTimeoutMillis: 10e3,
    connectionTimeoutMillis: 15e3,
    application_name: 'el-fra3na-properties'
  };
}
let pool = null;
function db() {
  if (pool) return pool;
  const url = process.env.DATABASE_URL;
  if (!url) throw Object.assign(new Error('DATABASE_URL is not set'), { status: 500 });
  pool = new Pool(pgConfig(url));
  pool.on('error', e => console.error('pg pool error', e.message));
  return pool;
}
const q = (text, params) => db().query(text, params);
const now = () => new Date().toISOString();
const asJsonText = v => (typeof v === 'string' ? v : JSON.stringify(v));
const parseJson = v => (typeof v === 'string' ? JSON.parse(v) : v);
const ms = v => (v instanceof Date ? v.getTime() : new Date(v).getTime());

// audit stores the actor's display name, which is how the table is shaped.
const audit = (actor, action, detail) => q('INSERT INTO audit(action,detail,name) VALUES($1,$2,$3)', [action, detail || '', actor ? actor.name : null]);

// The one table this port adds: the login rate limit used to be an in-memory Map, which does not survive
// short-lived serverless instances. Created on first use; the app connects as the table owner.
let schemaReady = null;
function ensureSchema() {
  if (!schemaReady) {
    schemaReady = q('CREATE TABLE IF NOT EXISTS ratelimit(key TEXT PRIMARY KEY, n INTEGER NOT NULL, ts BIGINT NOT NULL)')
      .catch(e => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

// ---- passwords ----
function hashPw(pw) { const salt = crypto.randomBytes(16); const h = crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 }); return 's1$' + salt.toString('hex') + '$' + h.toString('hex'); }
function checkPw(pw, stored) { const [v, s, h] = stored.split('$'); if (v !== 's1') return false; const x = crypto.scryptSync(pw, Buffer.from(s, 'hex'), 64, { N: 16384, r: 8, p: 1 }); return crypto.timingSafeEqual(x, Buffer.from(h, 'hex')); }
const DUMMY = hashPw('x-dummy-password');
function pwProblem(pw) { if (typeof pw !== 'string' || pw.length < 8) return 'كلمة السر لازم تكون 8 حروف على الأقل'; if (pw.length > 200) return 'كلمة السر طويلة'; return ''; }

// ---- setup code (first owner) ----
// Comes from SETUP_CODE, or is generated and logged once. Never written to disk.
let setupCode = undefined;
let setupCodePromise = null;
function getSetupCode() {
  if (setupCodePromise) return setupCodePromise;
  setupCodePromise = (async () => {
    const n = (await q('SELECT COUNT(*)::int AS c FROM users')).rows[0].c;
    if (n > 0) { setupCode = null; return null; }
    const fromEnv = process.env.SETUP_CODE;
    setupCode = fromEnv || crypto.randomBytes(5).toString('hex');
    if (fromEnv) console.log('=== أول تشغيل: كود الإعداد مقروء من متغير البيئة SETUP_CODE ===');
    else console.log('\n=== أول تشغيل: كود إنشاء حساب المالك: ' + setupCode + ' (مطبوع مرة واحدة، ومش محفوظ في أي ملف) ===\n');
    return setupCode;
  })().catch(e => { setupCodePromise = null; throw e; });
  return setupCodePromise;
}

// users.id is TEXT with no default, and the admin page writes it into HTML unquoted (uEdit(1,{...})), so the
// app allocates the next plain number as text. A rare concurrent insert retries on the primary key.
async function insertUser(username, name, role, pw) {
  for (let i = 0; i < 5; i++) {
    const r = await q('INSERT INTO users(id,username,name,role,pass_hash) SELECT (COALESCE(MAX(id::bigint),0)+1)::text,$1,$2,$3,$4 FROM users ON CONFLICT (id) DO NOTHING RETURNING id', [username, name, role, hashPw(pw)]);
    if (r.rows[0]) return r.rows[0].id;
  }
  throw Object.assign(new Error('could not allocate a user id'), { status: 500 });
}

// ---- sessions ----
const sha = t => crypto.createHash('sha256').update(t).digest('hex');
async function newSession(uid) { const t = crypto.randomBytes(32).toString('hex'); await q('INSERT INTO sessions(token,user_id,expires) VALUES($1,$2,$3)', [sha(t), uid, new Date(Date.now() + SESSION_DAYS * 864e5)]); return t; }
function cookies(req) { const o = {}; (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }); return o; }
async function authUser(req) {
  const t = cookies(req).efp_s; if (!t) return null;
  const r = (await q('SELECT u.id,u.username,u.name,u.role,u.active,s.expires FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=$1', [sha(t)])).rows[0];
  if (!r || !r.active || ms(r.expires) < Date.now()) return null; return r;
}
function setCookie(req, res, token, maxAge) { res.setHeader('Set-Cookie', `efp_s=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}` + (isHttps(req) ? '; Secure' : '')); }

function clientIp(req) { if (TRUST_PROXY) { const x = String(req.headers['x-forwarded-for'] || '').split(',').pop().trim(); if (x) return x; } return req.socket.remoteAddress || ''; }
const isHttps = req => COOKIE_SECURE || (TRUST_PROXY && req.headers['x-forwarded-proto'] === 'https');

// ---- login rate limit (same rules as before, now in the database) ----
async function limited(key) {
  const r = (await q('SELECT n,ts FROM ratelimit WHERE key=$1', [key])).rows[0];
  return !!r && r.n >= (key.startsWith('ip:') ? 40 : 5) && Date.now() - r.ts < RL_WINDOW;
}
async function noteFail(key) {
  const t = Date.now();
  await q('INSERT INTO ratelimit(key,n,ts) VALUES($1,1,$2) ON CONFLICT (key) DO UPDATE SET n=CASE WHEN ratelimit.ts < $3 THEN 1 ELSE ratelimit.n + 1 END, ts=$2', [key, t, t - RL_WINDOW]);
}
async function clearFail(key) { await q('DELETE FROM ratelimit WHERE key=$1', [key]); }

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
// jsonb cannot hold \u0000, so a document containing one would turn a client error into a 500.
const hasNul = j => j.includes('\\u0000');
const getDoc = async () => (await q('SELECT version,json,updated,updated_by FROM doc WHERE id=1')).rows[0];
async function snapshot(client, version, json, byName, note) {
  const c = client || db();
  await c.query('INSERT INTO snapshots(version,json,by_name,note) VALUES($1,$2,$3,$4)', [version, asJsonText(json), byName || null, note || '']);
  await c.query('DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT ' + SNAPSHOT_KEEP + ')');
}
const pruneSnapshots = () => q('DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT ' + SNAPSHOT_KEEP + ')');

// One transaction, version guard inside it. The doc row is locked so two writers cannot both read the same
// version and both commit.
async function saveDoc(state, expectVersion, actor, note, force) {
  const json = JSON.stringify(clean(state));
  if (hasNul(json)) throw Object.assign(new Error('document contains \\u0000'), { code: 400 });
  const byName = actor ? actor.name : null;
  for (let attempt = 0; ; attempt++) {
    const client = await db().connect();
    try {
      await client.query('BEGIN');
      const cur = (await client.query('SELECT version,json,updated,updated_by FROM doc WHERE id=1 FOR UPDATE')).rows[0];
      const curV = cur ? cur.version : 0;
      if (!force && expectVersion !== curV) { await client.query('ROLLBACK'); return { conflict: true, version: curV }; }
      const v = curV + 1;
      if (cur) {
        const last = (await client.query('SELECT (extract(epoch from ts)*1000)::bigint AS ms FROM snapshots ORDER BY id DESC LIMIT 1')).rows[0];
        const cnt = j => { try { const o = parseJson(j); return ARR.reduce((a, k) => a + (o[k] || []).length, 0); } catch (e) { return 0; } };
        const shrink = cnt(cur.json) >= 10 && cnt(json) < cnt(cur.json) * 0.7;
        if (note || shrink || !last || Date.now() - last.ms > 5 * 60e3) await snapshot(client, curV, cur.json, cur.updated_by, note || (shrink ? 'before-large-delete' : 'auto'));
        await client.query('UPDATE doc SET version=$1,json=$2,updated_by=$3,updated=now() WHERE id=1', [v, json, byName]);
      } else {
        // First write ever. If another request won the race for the single row, start over and let the
        // version guard above decide.
        const ins = await client.query('INSERT INTO doc(id,version,json,updated_by) VALUES(1,$1,$2,$3) ON CONFLICT (id) DO NOTHING RETURNING id', [v, json, byName]);
        if (!ins.rows[0]) { if (attempt < 3) { await client.query('ROLLBACK'); continue; } throw new Error('could not create the document row'); }
      }
      await client.query('COMMIT');
      return { version: v };
    } catch (e) { try { await client.query('ROLLBACK'); } catch (_) {} throw e; } finally { client.release(); }
  }
}

// ---- lazy maintenance: expired sessions and snapshot pruning, at most once every MAINTENANCE_MS per
// instance, inside a normal request. No timers, no cron.
let lastMaintenance = 0;
async function maintenance() {
  if (Date.now() - lastMaintenance < MAINTENANCE_MS) return;
  lastMaintenance = Date.now();
  try {
    await ensureSchema();
    await q('DELETE FROM sessions WHERE expires < now()');
    await q('DELETE FROM ratelimit WHERE ts < $1', [Date.now() - 24 * 3600e3]);
    await pruneSnapshots();
  } catch (e) { console.error('maintenance failed', e.message); }
}

// ---- http ----
const MIME = { '.html': 'text/html; charset=utf-8', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json', '.js': 'text/javascript' };
const SEC = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'" };
function send(res, code, obj) { const b = JSON.stringify(obj); res.writeHead(code, { ...SEC, ...(COOKIE_SECURE ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}), 'Content-Type': 'application/json; charset=utf-8' }); res.end(b); }
function body(req) { return new Promise((ok, no) => { let n = 0; const c = []; let over = false; req.on('data', d => { n += d.length; if (over) return; if (n > MAX_BODY) { over = true; c.length = 0; no(Object.assign(new Error('too large'), { code: 413 })); } else c.push(d); }); req.on('end', () => { try { ok(c.length ? JSON.parse(Buffer.concat(c).toString()) : {}); } catch (e) { no(Object.assign(new Error('bad json'), { code: 400 })); } }); }); }
const canWrite = u => u.role === 'owner' || u.role === 'partner';
const userJson = r => ({ id: +r.id, username: r.username, name: r.name, role: r.role, active: r.active });

async function api(req, res, url) {
  const m = req.method, p = url.pathname;
  if (m !== 'GET') {
    if (req.headers['x-requested-with'] !== 'efp') return send(res, 403, { error: 'forbidden' });
    const o = req.headers.origin; if (o) { let h = ''; try { h = new URL(o).host; } catch (_) {} const host = String((TRUST_PROXY && req.headers['x-forwarded-host']) || req.headers.host || ''); if (h !== host) return send(res, 403, { error: 'forbidden' }); }
    const sf = req.headers['sec-fetch-site']; if (sf && sf !== 'same-origin' && sf !== 'none') return send(res, 403, { error: 'forbidden' });
  }
  await ensureSchema();
  const ip = clientIp(req);
  if (p === '/api/status' && m === 'GET') return send(res, 200, { needsSetup: (await q('SELECT COUNT(*)::int AS c FROM users')).rows[0].c === 0 });
  if (p === '/api/setup' && m === 'POST') {
    if ((await q('SELECT COUNT(*)::int AS c FROM users')).rows[0].c > 0) return send(res, 403, { error: 'تم الإعداد قبل كده' });
    const b = await body(req); const k = 'setup:' + ip; if (await limited(k)) return send(res, 429, { error: 'محاولات كتير، استنى شوية' });
    const code = await getSetupCode();
    const cb = Buffer.from(String(b.code || '')), sb = Buffer.from(code || ' ');
    if (!code || cb.length !== sb.length || !crypto.timingSafeEqual(cb, sb)) { await noteFail(k); return send(res, 403, { error: 'كود الإعداد غلط' }); }
    const un = String(b.username || '').trim().toLowerCase(), nm = String(b.name || '').trim();
    if (!/^[a-z0-9._-]{3,30}$/.test(un) || !nm) return send(res, 400, { error: 'اسم المستخدم (حروف إنجليزي/أرقام 3 على الأقل) والاسم مطلوبين' });
    const pe = pwProblem(b.password); if (pe) return send(res, 400, { error: pe });
    const uid = await insertUser(un, nm.slice(0, 60), 'owner', b.password);
    await audit({ name: nm.slice(0, 60) }, 'setup', un); setupCode = null;
    setCookie(req, res, await newSession(uid), SESSION_DAYS * 86400); return send(res, 200, { ok: true });
  }
  if (p === '/api/login' && m === 'POST') {
    const b = await body(req); const un = String(b.username || '').trim().toLowerCase(); const k = ip + ':' + un;
    if (await limited(k) || await limited('ip:' + ip)) return send(res, 429, { error: 'محاولات كتير، جرّب بعد 15 دقيقة' });
    const u = (await q('SELECT * FROM users WHERE username=$1', [un])).rows[0];
    const ok = checkPw(String(b.password || ''), u ? u.pass_hash : DUMMY) && u && u.active;
    if (!ok) { await noteFail(k); await noteFail('ip:' + ip); await audit(null, 'login_fail', un.slice(0, 40)); return send(res, 401, { error: 'اسم المستخدم أو كلمة السر غلط' }); }
    await clearFail(k); await audit(u, 'login', ''); setCookie(req, res, await newSession(u.id), SESSION_DAYS * 86400); return send(res, 200, { ok: true });
  }
  const u = await authUser(req);
  if (!u) return send(res, 401, { error: 'auth' });
  if (p === '/api/logout' && m === 'POST') { const t = cookies(req).efp_s; await q('DELETE FROM sessions WHERE token=$1', [sha(t)]); setCookie(req, res, '', 0); return send(res, 200, { ok: true }); }
  if (p === '/api/me' && m === 'GET') return send(res, 200, { id: +u.id, username: u.username, name: u.name, role: u.role });
  if (p === '/api/password' && m === 'POST') {
    const b = await body(req); const row = (await q('SELECT pass_hash FROM users WHERE id=$1', [u.id])).rows[0];
    if (!checkPw(String(b.old || ''), row.pass_hash)) return send(res, 400, { error: 'كلمة السر الحالية غلط' });
    const pe = pwProblem(b.password); if (pe) return send(res, 400, { error: pe });
    await q('UPDATE users SET pass_hash=$1 WHERE id=$2', [hashPw(b.password), u.id]);
    await q('DELETE FROM sessions WHERE user_id=$1 AND token<>$2', [u.id, sha(cookies(req).efp_s)]); await audit(u, 'password_change', ''); return send(res, 200, { ok: true });
  }
  if (p === '/api/state' && m === 'GET') { const d = await getDoc(); return send(res, 200, d ? { version: d.version, state: parseJson(d.json), updated: d.updated } : { version: 0, state: null }); }
  if (p === '/api/version' && m === 'GET') { const d = await getDoc(); return send(res, 200, { version: d ? d.version : 0 }); }
  if (p === '/api/state' && m === 'PUT') {
    if (!canWrite(u)) return send(res, 403, { error: 'صلاحيتك للعرض فقط' });
    const b = await body(req); if (!validState(b.state)) { console.error('PUT /api/state rejected: invalid state', whyBad(b.state)); return send(res, 400, { error: 'بيانات غير صالحة: ' + whyBad(b.state) }); }
    const r = await saveDoc(b.state, +b.version, u, '', false);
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
    const r = await saveDoc(b.state, 0, u, 'before-import', true); await audit(u, 'import', 'v' + r.version); return send(res, 200, { version: r.version });
  }
  if (p === '/api/admin/users' && m === 'GET') return send(res, 200, { users: (await q('SELECT id,username,name,role,active FROM users ORDER BY id::bigint')).rows.map(userJson) });
  if (p === '/api/admin/users' && m === 'POST') {
    const b = await body(req); const un = String(b.username || '').trim().toLowerCase(), nm = String(b.name || '').trim();
    if (!/^[a-z0-9._-]{3,30}$/.test(un) || !nm) return send(res, 400, { error: 'اسم المستخدم (إنجليزي/أرقام) والاسم مطلوبين' });
    if (!['partner', 'viewer', 'owner'].includes(b.role)) return send(res, 400, { error: 'صلاحية غير صالحة' });
    const pe = pwProblem(b.password); if (pe) return send(res, 400, { error: pe });
    if ((await q('SELECT 1 FROM users WHERE username=$1', [un])).rows[0]) return send(res, 400, { error: 'اسم المستخدم موجود' });
    await insertUser(un, nm.slice(0, 60), b.role, b.password); await audit(u, 'user_add', un + ':' + b.role); return send(res, 200, { ok: true });
  }
  let mm;
  if ((mm = p.match(/^\/api\/admin\/users\/([0-9]{1,18})$/)) && m === 'POST') {
    const id = mm[1], b = await body(req); const t = (await q('SELECT * FROM users WHERE id=$1', [id])).rows[0]; if (!t) return send(res, 404, { error: 'not found' });
    const owners = (await q("SELECT COUNT(*)::int c FROM users WHERE role='owner' AND active=true")).rows[0].c;
    const losingOwner = t.role === 'owner' && t.active && ((b.role && b.role !== 'owner') || b.active === false);
    if (losingOwner && owners <= 1) return send(res, 400, { error: 'لازم يفضل مالك واحد نشط على الأقل' });
    if (b.role) { if (!['partner', 'viewer', 'owner'].includes(b.role)) return send(res, 400, { error: 'صلاحية غير صالحة' }); await q('UPDATE users SET role=$1 WHERE id=$2', [b.role, id]); }
    if (typeof b.active === 'boolean') { await q('UPDATE users SET active=$1 WHERE id=$2', [b.active, id]); if (!b.active) await q('DELETE FROM sessions WHERE user_id=$1', [id]); }
    if (b.password) { const pe = pwProblem(b.password); if (pe) return send(res, 400, { error: pe }); await q('UPDATE users SET pass_hash=$1 WHERE id=$2', [hashPw(b.password), id]); await q('DELETE FROM sessions WHERE user_id=$1', [id]); }
    await audit(u, 'user_edit', t.username); return send(res, 200, { ok: true });
  }
  if (p === '/api/admin/history' && m === 'GET') return send(res, 200, { snapshots: (await q('SELECT s.id,s.version,s.note,s.ts,s.by_name,length(s.json::text) size FROM snapshots s ORDER BY s.id DESC LIMIT 60')).rows });
  if ((mm = p.match(/^\/api\/admin\/restore\/(\d+)$/)) && m === 'POST') {
    const s = (await q('SELECT json FROM snapshots WHERE id=$1', [mm[1]])).rows[0]; if (!s) return send(res, 404, { error: 'not found' });
    const r = await saveDoc(parseJson(s.json), 0, u, 'before-restore', true); await audit(u, 'restore', 'snapshot ' + mm[1]); return send(res, 200, { version: r.version });
  }
  if (p === '/api/admin/audit' && m === 'GET') return send(res, 200, { rows: (await q('SELECT a.ts,a.action,a.detail,a.name FROM audit a ORDER BY a.id DESC LIMIT 100')).rows });
  if (p === '/api/admin/backup' && m === 'GET') {
    const d = await getDoc(); await audit(u, 'backup_download', '');
    res.writeHead(200, { ...SEC, 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="EL-Fra3na-Properties-backup-' + now().slice(0, 10) + '.json"' });
    return res.end(d ? asJsonText(d.json) : '{}');
  }
  return send(res, 404, { error: 'not found' });
}

// ---- static files: fixed home page, no directory scanning ----
const HOME = 'index.html';
function resolvePublic() {
  const cands = [path.join(__dirname, 'public'), path.join(__dirname, '..', 'public'), path.join(process.cwd(), 'public')];
  for (const c of cands) { try { if (fs.statSync(c).isDirectory()) return c; } catch (_) {} }
  return path.join(__dirname, 'public');
}
const PUBDIR = resolvePublic();

async function handler(req, res) {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) { await maintenance(); return await api(req, res, url); }
    if (url.pathname === '/healthz') return send(res, 200, { ok: true });
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'method' });
    const f = path.join(PUBDIR, url.pathname === '/' ? HOME : path.normalize(url.pathname).replace(/^(\.\.[\/\\])+/, ''));
    if (!f.startsWith(PUBDIR) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404, SEC); return res.end('Not found'); }
    res.writeHead(200, { ...SEC, 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream' }); fs.createReadStream(f).pipe(res);
  } catch (e) {
    // Only our own body() errors carry a numeric code and a message safe to return; anything else (a
    // database error, for instance) must not leak its message to the client.
    const appErr = e.code === 413 || e.code === 400;
    if (!res.headersSent) { res.setHeader('Connection', 'close'); send(res, appErr ? e.code : 500, { error: appErr ? e.message : 'server error' }); } else res.end();
    if (!appErr) console.error(e);
  }
}

module.exports = { handler, db, pgConfig, maintenance, saveDoc, snapshot, PUBDIR };

if (require.main === module) {
  const server = http.createServer(handler);
  server.listen(PORT, () => console.log('EL Fra3na Properties on :' + PORT));
  process.on('SIGTERM', () => { server.close(() => { if (pool) pool.end().finally(() => process.exit(0)); else process.exit(0); }); });
}
