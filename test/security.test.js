const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { setEnv, startServer, client, ADMIN_PASSWORD, ADMIN_PATH, ADMIN_EMAIL } = require('./helpers');

setEnv();
let srv;
before(async () => { srv = await startServer(); });
after(async () => { await srv.close(); });

const user = (n) => ({ name: `User ${n}`, email: `user${n}@example.com`, password: `password-${n}-long`, business: `Biz ${n}`, businessType: 'Cloud kitchen', city: 'Pune' });

test('sends strict security headers', async () => {
  const r = await client(srv.base).req('GET', '/api/options');
  const csp = r.headers.get('content-security-policy');
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('x-powered-by'), null);
});

test('guessable admin URLs and admin APIs without a session are closed', async () => {
  const c = client(srv.base);
  assert.equal((await c.req('GET', '/admin')).status, 404);
  assert.equal((await c.req('GET', `${ADMIN_PATH}/api/stats`)).status, 401);
  assert.equal((await c.req('GET', `${ADMIN_PATH}/api/users`)).status, 401);
  assert.equal((await c.req('DELETE', `${ADMIN_PATH}/api/users/1`)).status, 401);
});

test('blocks cross-site and non-JSON writes', async () => {
  const c = client(srv.base);
  assert.equal((await c.req('POST', '/api/login', { email: 'a@b.co', password: 'x' }, { 'x-mb-request': '' })).status, 403);
  assert.equal((await c.req('POST', '/api/login', { email: 'a@b.co', password: 'x' }, { origin: 'https://evil.example' })).status, 403);
  const r = await fetch(srv.base + '/api/login', { method: 'POST', headers: { 'x-mb-request': '1', 'content-type': 'text/plain' }, body: 'email=a' });
  assert.equal(r.status, 415);
});

test('bad input gets a plain error, never a stack trace', async () => {
  const r = await fetch(srv.base + '/api/login', { method: 'POST', headers: { 'x-mb-request': '1', 'content-type': 'application/json' }, body: '{bad json' });
  assert.equal(r.status, 400);
  const text = await r.text();
  assert.equal(text, '{"error":"Bad request."}');
  const big = await fetch(srv.base + '/api/login', { method: 'POST', headers: { 'x-mb-request': '1', 'content-type': 'application/json' }, body: JSON.stringify({ email: 'x'.repeat(20000) }) });
  assert.equal(big.status, 400);
});

test('signup validates every field on the server', async () => {
  const c = client(srv.base);
  assert.equal((await c.req('POST', '/api/signup', { ...user(9), name: '' })).status, 400);
  assert.equal((await c.req('POST', '/api/signup', { ...user(9), email: 'not-an-email' })).status, 400);
  assert.equal((await c.req('POST', '/api/signup', { ...user(9), password: 'short' })).status, 400);
  assert.equal((await c.req('POST', '/api/signup', { ...user(9), businessType: '<script>' })).status, 400);
  assert.equal((await c.req('POST', '/api/signup', { ...user(9), email: ADMIN_EMAIL })).status, 400);
  assert.equal((await c.req('POST', '/api/signup', { ...user(9), name: { $gt: '' } })).status, 400);
});

test('passwords are stored as bcrypt hashes and never sent back', async () => {
  const c = client(srv.base);
  const r = await c.req('POST', '/api/signup', user(1));
  assert.equal(r.status, 201);
  assert.ok(!('password_hash' in r.json.user) && !('password' in r.json.user));
  const row = await require('../db.js').get('SELECT password_hash FROM users WHERE email = ?', user(1).email);
  assert.match(row.password_hash, /^\$2[aby]\$12\$/);
  assert.ok(!row.password_hash.includes(user(1).password));
});

test('session cookie is httpOnly and SameSite=Strict', async () => {
  const c = client(srv.base);
  const r = await c.req('POST', '/api/login', { email: user(1).email, password: user(1).password });
  assert.equal(r.status, 200);
  const cookie = r.headers.getSetCookie().find((s) => s.startsWith('mb_session='));
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Strict/);
});

test('wrong password and unknown email get the same message; SQL in input does nothing', async () => {
  const c = client(srv.base);
  const a = await c.req('POST', '/api/login', { email: user(1).email, password: 'wrong-password' });
  const b = await c.req('POST', '/api/login', { email: 'nobody@example.com', password: 'wrong-password' });
  const s = await c.req('POST', '/api/login', { email: "' OR '1'='1' --", password: "' OR '1'='1" });
  assert.equal(a.status, 401); assert.equal(b.status, 401); assert.equal(s.status, 401);
  assert.deepEqual(a.json, b.json);
});

test('each user only ever sees and edits their own data', async () => {
  const a = client(srv.base); const b = client(srv.base);
  await a.req('POST', '/api/signup', user(2));
  await b.req('POST', '/api/signup', user(3));
  assert.equal((await a.req('GET', '/api/me')).json.user.email, user(2).email);
  assert.equal((await b.req('GET', '/api/me')).json.user.email, user(3).email);
  // B can't edit A by sending A's details: only B's own row changes.
  await b.req('POST', '/api/profile', { business: 'Changed', businessType: 'Café', city: 'Pune', id: 1, email: user(2).email });
  assert.equal((await a.req('GET', '/api/me')).json.user.business, user(2).business);
  assert.equal((await b.req('GET', '/api/me')).json.user.business, 'Changed');
  // signed out: no data
  assert.equal((await client(srv.base).req('GET', '/api/me')).json.user, null);
  assert.equal((await client(srv.base).req('POST', '/api/profile', { business: 'x', businessType: 'Café' })).status, 401);
});

test('logout ends the session on the server', async () => {
  const c = client(srv.base);
  await c.req('POST', '/api/login', { email: user(2).email, password: user(2).password });
  const token = c.jar.mb_session;
  await c.req('POST', '/api/logout', {});
  const again = await client(srv.base).req('GET', '/api/me', undefined, { cookie: `mb_session=${token}` });
  assert.equal(again.json.user, null);
});

test('a user session can never open the admin panel', async () => {
  const c = client(srv.base);
  await c.req('POST', '/api/login', { email: user(3).email, password: user(3).password });
  const r = await client(srv.base).req('GET', `${ADMIN_PATH}/api/stats`, undefined, { cookie: `mb_admin=${c.jar.mb_session}` });
  assert.equal(r.status, 401);
});

test('admin login works only with the right details, and logout revokes it', async () => {
  const c = client(srv.base);
  assert.equal((await c.req('POST', `${ADMIN_PATH}/api/login`, { email: ADMIN_EMAIL, password: 'nope' })).status, 401);
  const ok = await c.req('POST', `${ADMIN_PATH}/api/login`, { email: ADMIN_EMAIL, password: ADMIN_PASSWORD });
  assert.equal(ok.status, 200);
  const cookie = ok.headers.getSetCookie().find((s) => s.startsWith('mb_admin='));
  assert.match(cookie, new RegExp(`Path=${ADMIN_PATH}`));
  assert.equal((await c.req('GET', `${ADMIN_PATH}/api/stats`)).status, 200);
  const token = c.jar.mb_admin;
  await c.req('POST', `${ADMIN_PATH}/api/logout`, {});
  assert.equal((await client(srv.base).req('GET', `${ADMIN_PATH}/api/stats`, undefined, { cookie: `mb_admin=${token}` })).status, 401);
});
