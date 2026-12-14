// Public pages, robots.txt, sitemap.xml and the 404 page.
const test = require('node:test');
const assert = require('node:assert');
const { setEnv, startServer } = require('./helpers');

setEnv();

test('robots, sitemap, legal pages and 404s', async (t) => {
  const { base, close } = await startServer();
  t.after(close);

  const robots = await (await fetch(`${base}/robots.txt`)).text();
  assert.match(robots, /^Sitemap: https:\/\/molbhav-gamma\.vercel\.app\/sitemap\.xml$/m);
  assert.doesNotMatch(robots, /admin/i, 'robots.txt must not reveal the admin path');

  const sitemap = await (await fetch(`${base}/sitemap.xml`)).text();
  for (const page of ['/', '/privacy.html', '/terms.html']) {
    assert.ok(sitemap.includes(`<loc>https://molbhav-gamma.vercel.app${page}</loc>`), `sitemap lists ${page}`);
    const res = await fetch(`${base}${page}`);
    assert.strictEqual(res.status, 200, `${page} is served`);
    const html = await res.text();
    assert.ok(html.includes(`<link rel="canonical" href="https://molbhav-gamma.vercel.app${page}">`), `${page} has a canonical tag`);
    assert.match(html, /<meta name="description" content="[^"]{40,}">/, `${page} has a description`);
  }

  const page404 = await fetch(`${base}/no-such-page`, { headers: { Accept: 'text/html' } });
  assert.strictEqual(page404.status, 404);
  assert.match(await page404.text(), /Page not found/);

  const api404 = await fetch(`${base}/api/no-such-route`, { headers: { Accept: 'text/html' } });
  assert.strictEqual(api404.status, 404);
  assert.strictEqual(await api404.text(), 'Not found');
});
