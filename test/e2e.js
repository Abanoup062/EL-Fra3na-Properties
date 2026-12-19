'use strict';
// End-to-end test against a real Postgres database. Starts server.js as a child process, drives it over
// HTTP, then seeds the doc table straight from a backup JSON and reads it back through the API.
//   DATABASE_URL=... SETUP_CODE=... node test/e2e.js [--seed /downloads/re-backup-....json] [--keep]
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { Client } = require('pg');
const { pgConfig } = require('../server.js');

const PORT = +process.env.TEST_PORT || 3999;
const BASE = 'http://127.0.0.1:' + PORT;
const SETUP_CODE = process.env.SETUP_CODE || 'test-setup-code-1';
const SEED = (process.argv.includes('--seed') ? process.argv[process.argv.indexOf('--seed') + 1] : null)
  || '/downloads/re-backup-2026-12-19-a0e9acc6.json';
const KEEP = process.argv.includes('--keep');
const RESET = process.argv.includes('--reset');

let fails = 0;
const ok = (cond, what) => { console.log((cond ? '  PASS  ' : '  FAIL  ') + what); if (!cond) fails++; };
function show(label, status, text) {
  const t = text && text.length > 400 ? text.slice(0, 400) + '…' : text;
  console.log('  ' + label + ' -> ' + status + ' ' + t);
}
let cookie = '';
async function call(method, p, body, opts = {}) {
  const headers = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET') headers['x-requested-with'] = 'efp';
  if (cookie && !opts.noCookie) headers.cookie = cookie;
  const res = await fetch(BASE + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' });
  const sc = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  for (const c of sc) { const v = c.split(';')[0]; if (v.startsWith('efp_s=')) cookie = v; }
  const text = await res.text();
  show(method + ' ' + p + (body ? ' ' + JSON.stringify(body).slice(0, 160) : ''), res.status, text);
  let json = null; try { json = JSON.parse(text); } catch (_) {}
  return { status: res.status, text, json, headers: res.headers, setCookies: sc };
}

let cli = null;
async function pgc() { if (!cli) { cli = new Client(pgConfig(process.env.DATABASE_URL)); await cli.connect(); } return cli; }

(async () => {
  if (RESET) {
    console.log('== 0. --reset: clearing users, sessions, doc, snapshots, audit, ratelimit');
    const c = await pgc();
    for (const t of ['sessions', 'ratelimit', 'audit', 'snapshots', 'users', 'doc']) await c.query('DELETE FROM ' + t);
    const r = await c.query('SELECT (SELECT count(*)::int FROM users) u,(SELECT count(*)::int FROM doc) d');
    console.log('  cleared -> ' + JSON.stringify(r.rows[0]));
  }
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(PORT), COOKIE_SECURE: '0', TRUST_PROXY: '1', SETUP_CODE },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const log = [];
  child.stdout.on('data', d => { const s = String(d).trim(); log.push('server: ' + s); console.log('  server| ' + s); });
  child.stderr.on('data', d => { const s = String(d).trim(); log.push('server! ' + s); console.log('  server! ' + s); });
  const up = new Promise((res, rej) => { const t = setTimeout(() => rej(new Error('server did not start')), 20000); child.stdout.on('data', d => { if (String(d).includes('on :' + PORT)) { clearTimeout(t); res(); } }); });

  try {
    await up;
    console.log('\n== 1. status (first run)');
    let r = await call('GET', '/api/status');
    ok(r.json && r.json.needsSetup === true, 'needsSetup true on an empty database');

    console.log('\n== 2. setup with the wrong code');
    r = await call('POST', '/api/setup', { code: 'nope', username: 'owner1', name: 'Owner', password: 'ownerpass1' });
    ok(r.status === 403 && r.json.error === 'كود الإعداد غلط', 'wrong setup code rejected with the Arabic 403');

    console.log('\n== 3. setup with the right code');
    r = await call('POST', '/api/setup', { code: SETUP_CODE, username: 'owner1', name: 'Owner', password: 'ownerpass1' });
    ok(r.status === 200 && r.json.ok === true && /efp_s=/.test(cookie), 'owner created, session cookie set');

    console.log('\n== 4. me / state before any write');
    r = await call('GET', '/api/me');
    ok(r.json && r.json.role === 'owner' && r.json.username === 'owner1', 'GET /api/me returns the owner');
    r = await call('GET', '/api/state');
    ok(r.json && r.json.version === 0 && r.json.state === null, 'empty document reports version 0, state null');

    console.log('\n== 5. first write (creates the doc row)');
    const S1 = { people: [{ id: 'p1', name: 'A' }], projects: [], custody: [], expenses: [], sales: [], pays: [], suppliers: [], bills: [], spays: [] };
    r = await call('PUT', '/api/state', { version: 0, state: S1 });
    ok(r.status === 200 && r.json.version === 1, 'PUT at version 0 -> version 1');

    console.log('\n== 6. stale version must conflict');
    r = await call('PUT', '/api/state', { version: 0, state: S1 });
    ok(r.status === 409 && r.text === '{"error":"conflict","version":1}', '409 body is byte-identical: ' + r.text);

    console.log('\n== 7. write again (this is what forces a snapshot)');
    const S2 = { ...S1, people: [{ id: 'p1', name: 'A' }, { id: 'p2', name: 'B' }] };
    r = await call('PUT', '/api/state', { version: 1, state: S2 });
    ok(r.status === 200 && r.json.version === 2, 'PUT at version 1 -> version 2');
    r = await call('GET', '/api/version');
    ok(r.json && r.json.version === 2, 'GET /api/version agrees');

    console.log('\n== 8. history shows the snapshot of the pre-write document');
    r = await call('GET', '/api/admin/history');
    const snap = r.json && r.json.snapshots && r.json.snapshots[0];
    ok(!!snap && snap.version === 1 && snap.note === 'auto' && snap.size > 0, 'one snapshot, version 1, note auto, size ' + (snap && snap.size));

    console.log('\n== 9. password change');
    r = await call('POST', '/api/password', { old: 'wrong', password: 'ownerpass2' });
    ok(r.status === 400 && r.json.error === 'كلمة السر الحالية غلط', 'wrong current password rejected');
    r = await call('POST', '/api/password', { old: 'ownerpass1', password: 'ownerpass2' });
    ok(r.status === 200, 'password changed');
    cookie = '';
    r = await call('POST', '/api/login', { username: 'owner1', password: 'ownerpass2' });
    ok(r.status === 200 && /efp_s=/.test(cookie), 'login with the new password works');

    console.log('\n== 10. users');
    r = await call('GET', '/api/admin/users');
    const us = (r.json && r.json.users) || [];
    ok(us.length === 1 && us[0].role === 'owner', 'one owner listed');
    r = await call('POST', '/api/admin/users', { username: 'partner1', name: 'Partner', role: 'partner', password: 'partnerpass1' });
    ok(r.status === 200, 'partner created');
    r = await call('POST', '/api/admin/users', { username: 'viewer1', name: 'Viewer', role: 'viewer', password: 'viewerpass1' });
    ok(r.status === 200, 'viewer created');

    console.log('\n== 11. partner may write, may not touch admin');
    const ownerCookie = cookie;
    cookie = '';
    r = await call('POST', '/api/login', { username: 'partner1', password: 'partnerpass1' });
    ok(r.status === 200, 'partner login');
    r = await call('PUT', '/api/state', { version: 2, state: { ...S2, projects: [{ id: 'j1' }] } });
    ok(r.status === 200 && r.json.version === 3, 'partner write -> version 3');
    r = await call('GET', '/api/admin/users');
    ok(r.status === 403 && r.json.error === 'للمالك فقط', 'partner blocked from /api/admin/* with the Arabic 403');

    console.log('\n== 12. viewer may not write');
    cookie = '';
    r = await call('POST', '/api/login', { username: 'viewer1', password: 'viewerpass1' });
    ok(r.status === 200, 'viewer login');
    r = await call('PUT', '/api/state', { version: 3, state: S2 });
    ok(r.status === 403 && r.json.error === 'صلاحيتك للعرض فقط', 'viewer write rejected with the Arabic 403');
    r = await call('GET', '/api/state');
    ok(r.status === 200, 'viewer can read state');

    console.log('\n== 13. audit trail');
    cookie = ownerCookie;
    r = await call('GET', '/api/admin/audit');
    const acts = ((r.json && r.json.rows) || []).map(x => x.action);
    ok(acts.includes('setup') && acts.includes('login') && acts.includes('password_change') && acts.includes('user_add'), 'audit rows: ' + acts.join(','));

    console.log('\n== 14. backup download');
    r = await call('GET', '/api/admin/backup');
    ok(r.status === 200 && r.json && Array.isArray(r.json.people), 'backup is the document JSON, ' + r.text.length + ' bytes');

    console.log('\n== 15. logout');
    r = await call('POST', '/api/logout', {});
    ok(r.status === 200, 'logout');
    cookie = '';
    r = await call('GET', '/api/me');
    ok(r.status === 401 && r.json.error === 'auth', 'session gone');

    console.log('\n== 16. login rate limit (5 tries, then 429)');
    for (let i = 0; i < 5; i++) await call('POST', '/api/login', { username: 'owner1', password: 'bad' });
    r = await call('POST', '/api/login', { username: 'owner1', password: 'ownerpass2' });
    ok(r.status === 429 && r.json.error === 'محاولات كتير، جرّب بعد 15 دقيقة', '6th attempt is 429 even with the right password');

    console.log('\n== 17. seed the doc table from the backup JSON, then read it back');
    const seed = JSON.parse(fs.readFileSync(SEED, 'utf8'));
    const c0 = await pgc();
    await c0.query('INSERT INTO doc(id,version,json,updated_by,updated) VALUES(1,$1,$2,NULL,$3) ON CONFLICT (id) DO UPDATE SET version=$1, json=$2, updated_by=NULL, updated=$3', [7, JSON.stringify(seed), new Date()]);
    const { rows: chk } = await c0.query('SELECT version, length(json::text) len FROM doc WHERE id=1');
    ok(chk[0].version === 7 && chk[0].len > 1000, 'doc row seeded at version 7, ' + chk[0].len + ' bytes');
    await c0.query('DELETE FROM ratelimit');
    cookie = '';
    r = await call('POST', '/api/login', { username: 'owner1', password: 'ownerpass2' });
    ok(r.status === 200, 'login again after clearing the rate limit');
    r = await call('GET', '/api/state');
    const got = r.json && r.json.state;
    const counts = k => (got && got[k] ? got[k].length : -1);
    ok(r.json.version === 7, 'GET /api/state returns version 7');
    ok(counts('people') === seed.people.length && counts('projects') === seed.projects.length && counts('custody') === seed.custody.length && counts('sales') === seed.sales.length && counts('pays') === seed.pays.length, 'record counts match the backup: people ' + counts('people') + ', projects ' + counts('projects') + ', custody ' + counts('custody') + ', sales ' + counts('sales') + ', pays ' + counts('pays'));
    ok(JSON.stringify(got.rates) === JSON.stringify(seed.rates) && got.mig15 === seed.mig15, 'the two new fields (rates, mig15) survived the round trip');
    r = await call('GET', '/api/admin/history');
    ok(Array.isArray(r.json && r.json.snapshots), 'history still readable, ' + ((r.json && r.json.snapshots) || []).length + ' snapshots');

    console.log('\n== 18. static home page and healthz');
    r = await call('GET', '/healthz');
    ok(r.status === 200 && r.json.ok === true, 'healthz');
    const home = await fetch(BASE + '/');
    const homeText = await home.text();
    ok(home.status === 200 && /<html/i.test(homeText), 'GET / serves the home page, ' + homeText.length + ' bytes, ' + home.headers.get('content-type'));
    const missing = await fetch(BASE + '/nope.html');
    ok(missing.status === 404, 'unknown static path is 404');


    console.log('\n== 18b. guards: invalid state, CSRF, import, restore, cookie flags');
    r = await call('PUT', '/api/state', { version: 7, state: { people: [] } });
    ok(r.status === 400 && r.json.error.startsWith('بيانات غير صالحة'), 'invalid state rejected: ' + r.text);
    const csrf = await fetch(BASE + '/api/state', { method: 'PUT', headers: { 'content-type': 'application/json', cookie }, body: '{}' });
    const csrfBody = await csrf.text();
    console.log('  PUT /api/state without x-requested-with -> ' + csrf.status + ' ' + csrfBody);
    ok(csrf.status === 403 && csrfBody === '{"error":"forbidden"}', 'CSRF header still required');
    r = await call('POST', '/api/admin/import', { state: seed });
    ok(r.status === 200 && typeof r.json.version === 'number', 'import accepted, version ' + (r.json && r.json.version));
    r = await call('GET', '/api/admin/history');
    const hist = (r.json && r.json.snapshots) || [];
    ok(hist.some(x => x.note === 'before-import'), 'import wrote a before-import snapshot');
    const sid = (hist.find(x => x.note === 'auto') || {}).id;
    r = await call('POST', '/api/admin/restore/' + sid, {});
    ok(r.status === 200 && typeof r.json.version === 'number', 'restore of snapshot ' + sid + ' -> version ' + (r.json && r.json.version));
    r = await call('POST', '/api/admin/restore/999999', {});
    ok(r.status === 404 && r.json.error === 'not found', 'restore of a missing snapshot is 404');
    const lr = await fetch(BASE + '/api/login', { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'efp' }, body: JSON.stringify({ username: 'owner1', password: 'ownerpass2' }) });
    const sc = lr.headers.getSetCookie ? lr.headers.getSetCookie()[0] : '';
    console.log('  Set-Cookie: ' + sc);
    ok(/HttpOnly/.test(sc) && /SameSite=Strict/.test(sc) && /Path=\//.test(sc) && /Max-Age=1209600/.test(sc), 'cookie flags unchanged (HttpOnly, SameSite=Strict, Path=/, 14 days)');
    const bad = await fetch(BASE + '/', { method: 'POST' });
    ok(bad.status === 405, 'POST to a static path is 405');

    console.log('\n== 19. cleanup (test users, sessions, audit, snapshots, rate limit)');
    if (KEEP) console.log('  --keep given, leaving every row in place');
    else {
      await cli.query('DELETE FROM sessions');
      await c0.query('DELETE FROM ratelimit');
      await cli.query('DELETE FROM audit');
      await cli.query('DELETE FROM snapshots');
      await cli.query('DELETE FROM users');
      // Leave the document holding the real backup again, not the throwaway state the restore test produced.
      await cli.query('INSERT INTO doc(id,version,json,updated_by,updated) VALUES(1,$1,$2,NULL,now()) ON CONFLICT (id) DO UPDATE SET version=$1, json=$2, updated_by=NULL, updated=now()', [7, JSON.stringify(seed)]);
      const { rows } = await cli.query("SELECT (SELECT count(*)::int FROM users) users,(SELECT count(*)::int FROM doc) doc,(SELECT count(*)::int FROM audit) audit,(SELECT count(*)::int FROM snapshots) snapshots,(SELECT version FROM doc WHERE id=1) version,(SELECT jsonb_array_length(json->'people') FROM doc WHERE id=1) people");
      console.log('  left in the database: ' + JSON.stringify(rows[0]));
    }
    if (cli) await cli.end();
  } catch (e) {
    console.error('TEST ERROR', e);
    fails++;
  } finally {
    child.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 500));
    child.kill('SIGKILL');
  }
  console.log('\n' + (fails ? 'FAILED: ' + fails + ' check(s)' : 'ALL CHECKS PASSED'));
  process.exit(fails ? 1 : 0);
})();
