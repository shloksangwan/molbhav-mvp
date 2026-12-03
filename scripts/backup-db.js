// Daily database backup: copies every table into a compressed SQL file you can restore from.
// Run:  npm run backup        (reads DATABASE_URL + DATABASE_AUTH_TOKEN, or the local DB, from .env)
// Files go to ./backups (git-ignored); the newest 30 are kept.
// Restore into an empty database:  gunzip -c backups/<file>.sql.gz | sqlite3 restored.db
require('dotenv').config({ quiet: true });
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const db = require('../db');

const KEEP = 30;
const dir = path.resolve(process.env.BACKUP_DIR || path.join(__dirname, '..', 'backups'));
const q = (v) => (v === null || v === undefined ? 'NULL'
  : typeof v === 'number' || typeof v === 'bigint' ? String(v)
  : "'" + String(v).replace(/'/g, "''") + "'");

(async () => {
  await db.ready();
  const tables = await db.all("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name");
  const indexes = await db.all("SELECT sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL");
  const out = ['PRAGMA foreign_keys = OFF;', 'BEGIN;'];
  let rows = 0;
  for (const t of tables) {
    out.push(t.sql + ';');
    for (const r of await db.all(`SELECT * FROM "${t.name.replace(/"/g, '""')}"`)) {
      const cols = Object.keys(r);
      out.push(`INSERT INTO "${t.name}"(${cols.map((c) => `"${c}"`).join(',')}) VALUES (${cols.map((c) => q(r[c])).join(',')});`);
      rows++;
    }
  }
  for (const i of indexes) out.push(i.sql + ';');
  out.push('COMMIT;');

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, `molbhav-${new Date().toISOString().replace(/[:.]/g, '-')}.sql.gz`);
  fs.writeFileSync(file, zlib.gzipSync(out.join('\n') + '\n'), { mode: 0o600 });
  const old = fs.readdirSync(dir).filter((f) => /^molbhav-.*\.sql\.gz$/.test(f)).sort().slice(0, -KEEP);
  for (const f of old) fs.unlinkSync(path.join(dir, f));
  console.log(`[backup] ${tables.length} tables, ${rows} rows -> ${file}`);
})().catch((e) => { console.error('[backup] failed:', e.message); process.exit(1); });
