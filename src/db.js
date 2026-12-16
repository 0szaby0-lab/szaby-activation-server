'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createClient } = require('@libsql/client');

/**
 * Adatbázis kapcsolat.
 * - Renderen: TURSO_DATABASE_URL + TURSO_AUTH_TOKEN (Turso / libSQL felhő)
 * - Helyben:  DATABASE_URL vagy alapból file:./data/activation.db
 */
function resolveDbConfig(overrides = {}) {
  const url =
    overrides.databaseUrl ||
    process.env.TURSO_DATABASE_URL ||
    process.env.DATABASE_URL ||
    'file:./data/activation.db';
  const authToken = overrides.databaseAuthToken || process.env.TURSO_AUTH_TOKEN || undefined;
  return { url, authToken };
}

function ensureLocalDir(url) {
  if (!url.startsWith('file:')) return;
  const filePath = url.slice('file:'.length);
  if (!filePath || filePath === ':memory:') return;
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true });
}

async function openDatabase(overrides = {}) {
  const { url, authToken } = resolveDbConfig(overrides);
  ensureLocalDir(url);
  const db = createClient(authToken ? { url, authToken } : { url });
  await migrate(db);
  return db;
}

async function migrate(db) {
  await db.batch(
    [
      `CREATE TABLE IF NOT EXISTS server_secrets (
         name TEXT PRIMARY KEY,
         value TEXT NOT NULL,
         created_at INTEGER NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS activation_keys (
         id TEXT PRIMARY KEY,
         key_hash TEXT NOT NULL UNIQUE,
         key_hint TEXT NOT NULL,
         label TEXT NOT NULL DEFAULT '',
         kind TEXT NOT NULL DEFAULT 'normal',
         max_devices INTEGER NOT NULL DEFAULT 1,
         expires_at INTEGER,
         revoked_at INTEGER,
         created_at INTEGER NOT NULL,
         last_used_at INTEGER
       )`,
      `CREATE TABLE IF NOT EXISTS devices (
         id TEXT PRIMARY KEY,
         key_id TEXT NOT NULL REFERENCES activation_keys(id) ON DELETE CASCADE,
         installation_id TEXT NOT NULL,
         app_version TEXT,
         device_model TEXT,
         first_seen INTEGER NOT NULL,
         last_seen INTEGER NOT NULL,
         UNIQUE (key_id, installation_id)
       )`,
      `CREATE TABLE IF NOT EXISTS audit_log (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         action TEXT NOT NULL,
         key_id TEXT,
         detail TEXT,
         ip TEXT,
         created_at INTEGER NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS error_reports (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         key_id TEXT,
         app_version TEXT,
         type TEXT NOT NULL,
         message TEXT,
         stack TEXT,
         created_at INTEGER NOT NULL
       )`,
      `CREATE INDEX IF NOT EXISTS idx_devices_key ON devices(key_id)`,
      `CREATE INDEX IF NOT EXISTS idx_error_reports_created ON error_reports(created_at)`,
      `CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at)`,
    ],
    'write'
  );
  // Dev keys: existing databases get the kind column ('normal' | 'dev').
  const devCols = await db.execute('PRAGMA table_info(devices)');
  if (!devCols.rows.some((row) => row.name === 'hwid')) {
    await db.execute('ALTER TABLE devices ADD COLUMN hwid TEXT');
  }
  if (!devCols.rows.some((row) => row.name === 'last_ip')) {
    await db.execute('ALTER TABLE devices ADD COLUMN last_ip TEXT');
  }
  if (!devCols.rows.some((row) => row.name === 'geo_city')) {
    await db.execute('ALTER TABLE devices ADD COLUMN geo_city TEXT');
  }
  if (!devCols.rows.some((row) => row.name === 'geo_country')) {
    await db.execute('ALTER TABLE devices ADD COLUMN geo_country TEXT');
  }
  const cols = await db.execute('PRAGMA table_info(activation_keys)');
  if (!cols.rows.some((row) => row.name === 'kind')) {
    await db.execute("ALTER TABLE activation_keys ADD COLUMN kind TEXT NOT NULL DEFAULT 'normal'");
  }
}

module.exports = { openDatabase, resolveDbConfig };
