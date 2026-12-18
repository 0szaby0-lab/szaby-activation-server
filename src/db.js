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
      // Reklám statisztika napi bontásban (day = YYYY-MM-DD, Europe/Bucharest).
      `CREATE TABLE IF NOT EXISTS ad_stats_daily (
         day TEXT NOT NULL,
         installation_id TEXT NOT NULL,
         network TEXT NOT NULL,
         type TEXT NOT NULL,
         count INTEGER NOT NULL DEFAULT 0,
         updated_at INTEGER NOT NULL,
         PRIMARY KEY (day, installation_id, network, type)
       )`,
      // Appba küldött üzenetek (target_type: all | key | installation;
      // mode: dialog | notification | both, alap dialog = régi viselkedés).
      `CREATE TABLE IF NOT EXISTS app_messages (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         target_type TEXT NOT NULL DEFAULT 'all',
         target_id TEXT,
         title TEXT NOT NULL,
         body TEXT NOT NULL,
         mode TEXT NOT NULL DEFAULT 'dialog',
         created_at INTEGER NOT NULL,
         expires_at INTEGER
       )`,
      // Nézett videók (eszköz+videó páronként 5 perces ablakban egy nézés).
      `CREATE TABLE IF NOT EXISTS watch_events (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         installation_id TEXT NOT NULL,
         video_id TEXT NOT NULL,
         title TEXT,
         created_at INTEGER NOT NULL
       )`,
      `CREATE INDEX IF NOT EXISTS idx_devices_key ON devices(key_id)`,
      `CREATE INDEX IF NOT EXISTS idx_devices_installation ON devices(installation_id)`,
      `CREATE INDEX IF NOT EXISTS idx_error_reports_created ON error_reports(created_at)`,
      `CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at)`,
      `CREATE INDEX IF NOT EXISTS idx_ad_stats_day ON ad_stats_daily(day)`,
      `CREATE INDEX IF NOT EXISTS idx_app_messages_created ON app_messages(created_at)`,
      `CREATE INDEX IF NOT EXISTS idx_watch_events_video ON watch_events(video_id)`,
      `CREATE INDEX IF NOT EXISTS idx_watch_events_installation ON watch_events(installation_id, video_id, created_at)`,
    ],
    'write'
  );
  // Eszköz oszlopok: meglévő adatbázisok ALTER TABLE-lel kapják meg őket.
  const devCols = await db.execute('PRAGMA table_info(devices)');
  const deviceColumns = {
    hwid: 'TEXT',
    last_ip: 'TEXT',
    geo_city: 'TEXT',
    geo_country: 'TEXT',
    geo_country_code: 'TEXT',
    geo_lat: 'REAL',
    geo_lon: 'REAL',
    channel: 'TEXT',
    last_heartbeat: 'INTEGER',
    now_playing: 'INTEGER NOT NULL DEFAULT 0',
    now_playing_video_id: 'TEXT',
    now_playing_title: 'TEXT',
  };
  for (const [name, type] of Object.entries(deviceColumns)) {
    if (!devCols.rows.some((row) => row.name === name)) {
      await db.execute(`ALTER TABLE devices ADD COLUMN ${name} ${type}`);
    }
  }
  const msgCols = await db.execute('PRAGMA table_info(app_messages)');
  if (!msgCols.rows.some((row) => row.name === 'mode')) {
    await db.execute("ALTER TABLE app_messages ADD COLUMN mode TEXT NOT NULL DEFAULT 'dialog'");
  }
  const cols = await db.execute('PRAGMA table_info(activation_keys)');
  if (!cols.rows.some((row) => row.name === 'kind')) {
    await db.execute("ALTER TABLE activation_keys ADD COLUMN kind TEXT NOT NULL DEFAULT 'normal'");
  }
}

module.exports = { openDatabase, resolveDbConfig };
