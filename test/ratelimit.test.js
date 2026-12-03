// On Vercel many short-lived server copies answer requests, so a limit kept in one copy's memory
// resets whenever a new copy starts. These tests restart the server between attempts (same database)
// and check the limits still hold.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { setEnv, startServer, client, ADMIN_PATH, ADMIN_EMAIL } = require('./helpers');

setEnv();

test('failed logins for one email stay blocked across server restarts', async () => {
  let srv = await startServer();
  const victim = { name: 'Victim', email: 'victim@example.com', password: 'the-real-password' };
  assert.equal((await client(srv.base).req('POST', '/api/signup', victim)).status, 201);
  for (let i = 0; i < 10; i++) {
    await srv.close(); srv = await startServer(); // a brand-new copy every attempt
    assert.equal((await client(srv.base).req('POST', '/api/login', { email: victim.email, password: `guess-${i}` })).status, 401);
  }
  await srv.close(); srv = await startServer();
  const blocked = await client(srv.base).req('POST', '/api/login', { email: victim.email, password: victim.password });
  assert.equal(blocked.status, 429);
  assert.equal(blocked.json.error, 'Too many attempts. Try again in a few minutes.');
  await srv.close();
});

test('a burst of simultaneous guesses cannot get past the limit', async () => {
  const srv = await startServer();
  const target = { name: 'Burst', email: 'burst@example.com', password: 'the-real-password' };
  await client(srv.base).req('POST', '/api/signup', target);
  const results = await Promise.all(Array.from({ length: 15 }, (_, i) =>
    client(srv.base).req('POST', '/api/login', { email: target.email, password: `guess-${i}` })));
  const checked = results.filter((r) => r.status === 401).length;
  assert.ok(checked <= 10, `${checked} guesses were checked; the limit is 10`);
  assert.ok(results.some((r) => r.status === 429));
  await srv.close();
});

test('admin login is blocked after 5 failures, across server restarts', async () => {
  let srv = await startServer();
  for (let i = 0; i < 5; i++) {
    await srv.close(); srv = await startServer();
    assert.equal((await client(srv.base).req('POST', `${ADMIN_PATH}/api/login`, { email: ADMIN_EMAIL, password: `guess-${i}` })).status, 401);
  }
  await srv.close(); srv = await startServer();
  assert.equal((await client(srv.base).req('POST', `${ADMIN_PATH}/api/login`, { email: ADMIN_EMAIL, password: 'guess-x' })).status, 429);
  await srv.close();
});

test('mass signups from one address are blocked across server restarts', async () => {
  let srv = await startServer();
  let last;
  for (let i = 0; i < 11; i++) {
    await srv.close(); srv = await startServer();
    last = await client(srv.base).req('POST', '/api/signup', { name: `Bot ${i}`, email: `bot${i}@example.com`, password: 'bot-password-123' });
  }
  assert.equal(last.status, 429);
  await srv.close();
});
