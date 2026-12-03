// Starts the app against a throwaway local database, with test-only admin settings.
const fs = require('fs');
const os = require('os');
const path = require('path');
const bcrypt = require('bcryptjs');

const ADMIN_PASSWORD = 'correct horse battery staple';
const ADMIN_PATH = '/admin-testtesttesttest1234';
const ADMIN_EMAIL = 'owner@example.com';

function setEnv() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'molbhav-test-'));
  Object.assign(process.env, {
    ADMIN_EMAIL,
    ADMIN_PASSWORD_HASH: bcrypt.hashSync(ADMIN_PASSWORD, 4),
    ADMIN_PATH,
    ADMIN_TOTP_SECRET: '',
    GOOGLE_CLIENT_ID: '',
    DB_PATH: path.join(dir, 'test.db'),
    NODE_ENV: 'test',
  });
  return dir;
}

// A fresh copy of the server (its own in-memory state), like a new Vercel instance.
async function startServer() {
  for (const k of Object.keys(require.cache)) if (!k.includes('node_modules')) delete require.cache[k];
  const app = require('../server.js');
  await require('../db.js').ready();
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  server.unref(); // a failed test that never reaches close() must not keep the run hanging
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, close: () => new Promise((r) => { server.close(r); server.closeAllConnections(); }) };
}

// fetch with the same-origin JSON header the site's own pages send.
function client(base) {
  const jar = {};
  const cookieHeader = () => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
  async function req(method, url, body, extra = {}) {
    const headers = { 'x-mb-request': '1', ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...extra };
    if (Object.keys(jar).length && !headers.cookie) headers.cookie = cookieHeader();
    const res = await fetch(base + url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' });
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i); const value = pair.slice(i + 1);
      if (value) jar[name] = value; else delete jar[name];
    }
    let json = null;
    const text = await res.text();
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: res.status, headers: res.headers, json, text };
  }
  return { req, jar };
}

module.exports = { setEnv, startServer, client, ADMIN_PASSWORD, ADMIN_PATH, ADMIN_EMAIL };
