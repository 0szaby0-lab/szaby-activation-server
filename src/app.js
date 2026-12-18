'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { openDatabase } = require('./db');

const TOKEN_ISSUER = 'szaby-activation';
const TOKEN_AUDIENCE = 'morphe-youtube-ads';
const SESSION_COOKIE = 'szaby_admin_session';
const SESSION_TTL_SECONDS = 12 * 60 * 60;
// Crockford-szerű ábécé: nincs benne I, L, O, U (nem összekeverhető).
const KEY_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
// Online = az utolsó 10 percben aktív eszköz; élő néző = 2 percen belüli
// playing=true heartbeat.
const ONLINE_WINDOW_SECONDS = 10 * 60;
const LIVE_WINDOW_SECONDS = 2 * 60;
// Legújabb app verziók (kis verziószám, pl. "2.1"). Env: LATEST_MAIN /
// LATEST_DEV, adminból is állítható (DB-ben marad meg).
const DEFAULT_LATEST_MAIN = '2.2';
const DEFAULT_LATEST_DEV = '2.7';
const AD_NETWORKS = new Set(['hilltop', 'promo', 'all']);
const AD_TYPES = new Set(['impression', 'skip', 'complete', 'click']);

/** "2.1" -> [2, 1]; érvénytelenre null. */
function parseVersion(value) {
  if (typeof value !== 'string') return null;
  const match = value.trim().match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?$/);
  if (!match) return null;
  return match.slice(1).filter((part) => part !== undefined).map(Number);
}

function isValidVersion(value) {
  return parseVersion(value) !== null;
}

/** -1 / 0 / 1, vagy null ha valamelyik nem értelmezhető. */
function compareVersions(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return null;
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * Frissítés állapota kis verziószám alapján:
 * 'up_to_date' | 'update_available' | 'unknown'.
 * A YouTube alapverzió (pl. 21.35.448) nem kis verziószám -> unknown.
 */
function updateStatusFor(appVersion, latestVersion) {
  const parsed = parseVersion(appVersion);
  if (!parsed || parsed[0] >= 10) return 'unknown';
  const cmp = compareVersions(appVersion, latestVersion);
  if (cmp === null) return 'unknown';
  return cmp >= 0 ? 'up_to_date' : 'update_available';
}

/** Naptári nap kulcs Europe/Bucharest szerint: "2026-12-18". */
function dayKey(unixSeconds) {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Europe/Bucharest', year: 'numeric', month: '2-digit', day: '2-digit',
  }).format(new Date(unixSeconds * 1000));
}

function recentDayKeys(days, fromUnixSeconds) {
  const keys = [];
  for (let i = days - 1; i >= 0; i--) keys.push(dayKey(fromUnixSeconds - i * 86400));
  return [...new Set(keys)];
}

const nowSeconds = () => Math.floor(Date.now() / 1000);
const toIso = (unixSeconds) =>
  unixSeconds == null ? null : new Date(unixSeconds * 1000).toISOString();
const b64url = (buf) => Buffer.from(buf).toString('base64url');

// ---------------------------------------------------------------------------
// Aktiváló kulcs segédfüggvények
// ---------------------------------------------------------------------------

function generateActivationKey() {
  let raw = '';
  for (let i = 0; i < 16; i++) {
    raw += KEY_ALPHABET[crypto.randomInt(KEY_ALPHABET.length)];
  }
  return `SZABY-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}`;
}

/** Kisbetű, kötőjel, szóköz és összekeverhető karakterek egységesítése. */
function normalizeKey(input) {
  if (typeof input !== 'string') return '';
  return input
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1')
    .replace(/U/g, 'V');
}

function hashKey(normalizedKey, pepper) {
  return crypto.createHmac('sha256', pepper).update(normalizedKey).digest('hex');
}

// ---------------------------------------------------------------------------
// Jelszó (scrypt) segédfüggvények
// ---------------------------------------------------------------------------

function hashPasswordScrypt(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return ['scrypt', 16384, 8, 1, salt.toString('base64'), hash.toString('base64')].join('$');
}

function verifyPasswordScrypt(password, stored) {
  try {
    const [scheme, n, r, p, saltB64, hashB64] = String(stored).split('$');
    if (scheme !== 'scrypt') return false;
    const expected = Buffer.from(hashB64, 'base64');
    const actual = crypto.scryptSync(password, Buffer.from(saltB64, 'base64'), expected.length, {
      N: Number(n),
      r: Number(r),
      p: Number(p),
    });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function timingSafeStringEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) {
    // Hossz-szivárgás ellen dummy összehasonlítás.
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

// ---------------------------------------------------------------------------
// Rate limit (memóriában, IP alapján)
// ---------------------------------------------------------------------------

function createRateLimiter({ limit, windowMs }) {
  const hits = new Map();
  return function check(ip) {
    const now = Date.now();
    const cutoff = now - windowMs;
    const list = (hits.get(ip) || []).filter((t) => t > cutoff);
    if (list.length >= limit) {
      hits.set(ip, list);
      return false;
    }
    list.push(now);
    hits.set(ip, list);
    if (hits.size > 10000) {
      for (const [key, value] of hits) {
        if (value.every((t) => t <= cutoff)) hits.delete(key);
      }
    }
    return true;
  };
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

async function createApp(overrides = {}) {
  const isProduction = (overrides.nodeEnv || process.env.NODE_ENV) === 'production';
  const tokenDays = Number(overrides.tokenDays || process.env.TOKEN_DAYS || 30);
  const graceDays = Number(overrides.graceDays || process.env.GRACE_DAYS || 7);

  const db = overrides.db || (await openDatabase(overrides));
  const serverStartedAt = Date.now();
  // Legújabb verziók: felülírás > env > DB-ben mentett admin érték > alap.
  let latestMain = overrides.latestMain || process.env.LATEST_MAIN || null;
  let latestDev = overrides.latestDev || process.env.LATEST_DEV || null;
  const latestFromEnv = { main: Boolean(latestMain), dev: Boolean(latestDev) };

  // --- Titkok: env-ből, vagy egyszer generálva és DB-ben tárolva -----------
  async function getOrCreateSecret(name, envValue, generate) {
    if (envValue) return envValue;
    const existing = await db.execute({
      sql: 'SELECT value FROM server_secrets WHERE name = ?',
      args: [name],
    });
    if (existing.rows.length > 0) return existing.rows[0].value;
    const value = generate();
    await db.execute({
      sql: 'INSERT OR IGNORE INTO server_secrets (name, value, created_at) VALUES (?, ?, ?)',
      args: [name, value, nowSeconds()],
    });
    const stored = await db.execute({
      sql: 'SELECT value FROM server_secrets WHERE name = ?',
      args: [name],
    });
    return stored.rows[0].value;
  }

  const keyPepper = await getOrCreateSecret(
    'key_pepper',
    overrides.keyPepper || process.env.KEY_PEPPER,
    () => crypto.randomBytes(32).toString('base64')
  );
  const sessionSecret = await getOrCreateSecret(
    'session_secret',
    overrides.sessionSecret || process.env.SESSION_SECRET,
    () => crypto.randomBytes(32).toString('base64')
  );

  // Aláíró kulcspár (EC P-256). Env-ből vagy DB-ben őrzött privát kulcsból.
  let privateKeyPem;
  const envSigningKey = overrides.signingPrivateKeyPemB64 || process.env.SIGNING_PRIVATE_KEY_PEM_B64;
  if (envSigningKey) {
    privateKeyPem = Buffer.from(envSigningKey, 'base64').toString('utf8');
  } else {
    privateKeyPem = await getOrCreateSecret('signing_private_key_pem', null, () => {
      const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      return privateKey.export({ type: 'pkcs8', format: 'pem' });
    });
  }
  if (!latestMain || !latestDev) {
    const stored = await db.execute(
      "SELECT name, value FROM server_secrets WHERE name IN ('latest_main', 'latest_dev')");
    for (const row of stored.rows) {
      if (row.name === 'latest_main' && !latestMain && isValidVersion(row.value)) latestMain = row.value;
      if (row.name === 'latest_dev' && !latestDev && isValidVersion(row.value)) latestDev = row.value;
    }
  }
  if (!isValidVersion(latestMain)) latestMain = DEFAULT_LATEST_MAIN;
  if (!isValidVersion(latestDev)) latestDev = DEFAULT_LATEST_DEV;

  async function setLatestVersions(nextMain, nextDev) {
    const updates = [];
    if (nextMain !== undefined) {
      if (!isValidVersion(nextMain)) return false;
      updates.push(['latest_main', nextMain]);
    }
    if (nextDev !== undefined) {
      if (!isValidVersion(nextDev)) return false;
      updates.push(['latest_dev', nextDev]);
    }
    for (const [name, value] of updates) {
      await db.execute({
        sql: `INSERT INTO server_secrets (name, value, created_at) VALUES (?, ?, ?)
              ON CONFLICT(name) DO UPDATE SET value = excluded.value`,
        args: [name, value, nowSeconds()],
      });
    }
    if (nextMain !== undefined) latestMain = nextMain;
    if (nextDev !== undefined) latestDev = nextDev;
    return true;
  }

  function latestForChannel(channel) {
    return channel === 'dev' ? latestDev : latestMain;
  }

  const privateKey = crypto.createPrivateKey(privateKeyPem);
  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeyB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  // --- Admin jelszó ----------------------------------------------------------
  const adminPasswordHash = overrides.adminPasswordHash || process.env.ADMIN_PASSWORD_HASH || null;
  let adminPassword = overrides.adminPassword || process.env.ADMIN_PASSWORD || null;
  let adminLoginEnabled = Boolean(adminPasswordHash || adminPassword);
  if (!adminLoginEnabled && !isProduction) {
    adminPassword = 'admin';
    adminLoginEnabled = true;
    console.warn(
      '[SZABY] FIGYELEM: nincs ADMIN_PASSWORD / ADMIN_PASSWORD_HASH beállítva, ' +
        'helyi fejlesztéshez az admin jelszó: "admin". Élesben (NODE_ENV=production) ez ki van kapcsolva.'
    );
  }
  if (!adminLoginEnabled) {
    console.error(
      '[SZABY] HIBA: NODE_ENV=production, de nincs ADMIN_PASSWORD vagy ADMIN_PASSWORD_HASH ' +
        'környezeti változó — az admin bejelentkezés le van tiltva!'
    );
  }

  // --- Token -----------------------------------------------------------------
  function issueToken(keyRow, installationId) {
    const now = nowSeconds();
    let exp = now + tokenDays * 86400;
    if (keyRow.expires_at != null) exp = Math.min(exp, Number(keyRow.expires_at));
    let graceUntil = exp + graceDays * 86400;
    if (keyRow.expires_at != null) graceUntil = Math.min(graceUntil, Number(keyRow.expires_at));
    const payload = {
      iss: TOKEN_ISSUER,
      aud: TOKEN_AUDIENCE,
      sub: keyRow.id,
      installationId,
      kind: keyRow.kind === 'dev' ? 'dev' : 'normal',
      features: keyRow.kind === 'dev' ? ['ads', 'dev'] : ['ads'],
      iat: now,
      exp,
      graceUntil,
      jti: crypto.randomUUID(),
    };
    const payloadB64 = b64url(JSON.stringify(payload));
    const signature = crypto.sign('sha256', Buffer.from(payloadB64), {
      key: privateKey,
      dsaEncoding: 'der',
    });
    return { token: `${payloadB64}.${b64url(signature)}`, exp, graceUntil };
  }

  function verifyToken(token) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [payloadB64, signatureB64] = parts;
    let valid = false;
    try {
      valid = crypto.verify(
        'sha256',
        Buffer.from(payloadB64),
        { key: publicKey, dsaEncoding: 'der' },
        Buffer.from(signatureB64, 'base64url')
      );
    } catch {
      return null;
    }
    if (!valid) return null;
    try {
      const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
      if (payload.iss !== TOKEN_ISSUER || payload.aud !== TOKEN_AUDIENCE) return null;
      if (!payload.sub || !payload.installationId) return null;
      return payload;
    } catch {
      return null;
    }
  }

  function successResponse(res, keyRow, installationId, context = {}) {
    const { token, exp, graceUntil } = issueToken(keyRow, installationId);
    const channel = context.channel === 'dev' ? 'dev' : 'main';
    return res.json({
      ok: true,
      token,
      latestMain,
      latestDev,
      updateStatus: updateStatusFor(context.appVersion, latestForChannel(channel)),
      publicKey: publicKeyB64,
      expiresAt: toIso(exp),
      graceUntil: toIso(graceUntil),
      key: {
        label: keyRow.label,
        kind: keyRow.kind === 'dev' ? 'dev' : 'normal',
        expiresAt: toIso(keyRow.expires_at == null ? null : Number(keyRow.expires_at)),
        maxDevices: Number(keyRow.max_devices),
      },
    });
  }

  function errorResponse(res, status, error, message) {
    return res.status(status).json({ ok: false, error, message });
  }

  async function audit(action, keyId, detail, ip) {
    try {
      await db.execute({
        sql: 'INSERT INTO audit_log (action, key_id, detail, ip, created_at) VALUES (?, ?, ?, ?, ?)',
        args: [action, keyId || null, detail || null, ip || null, nowSeconds()],
      });
    } catch (err) {
      console.error('[SZABY] Audit napló hiba:', err.message);
    }
  }

  async function findKeyByPlaintext(plaintextKey) {
    const normalized = normalizeKey(plaintextKey);
    if (!normalized.startsWith('SZABY') || normalized.length !== 21) return null;
    const result = await db.execute({
      sql: 'SELECT * FROM activation_keys WHERE key_hash = ?',
      args: [hashKey(normalized, keyPepper)],
    });
    return result.rows[0] || null;
  }

  async function findKeyById(id) {
    const result = await db.execute({
      sql: 'SELECT * FROM activation_keys WHERE id = ?',
      args: [id],
    });
    return result.rows[0] || null;
  }

  /** Visszaadja a hibaobjektumot, ha a kulcs nem használható, különben null-t. */
  function keyUsabilityError(keyRow) {
    if (keyRow.revoked_at != null) {
      return { status: 403, error: 'key_revoked', message: 'Ez az aktiváló kulcs vissza lett vonva.' };
    }
    if (keyRow.expires_at != null && Number(keyRow.expires_at) <= nowSeconds()) {
      return { status: 403, error: 'key_expired', message: 'Ez az aktiváló kulcs lejárt.' };
    }
    return null;
  }

  // Dev keys activate both builds: in the main build they work as a normal
  // activation plus dev access; in the dev build they unlock it. Normal keys
  // only activate the main build. Old main apps send no channel = 'main'.
  function channelError(keyRow, channel) {
    const isDevKey = keyRow.kind === 'dev';
    const isDevChannel = channel === 'dev';
    if (isDevKey || !isDevChannel) return null;
    return {
      status: 403,
      error: 'wrong_channel',
      message: 'Ez normál kulcs, a dev verzióhoz dev kulcs kell.',
    };
  }


  // Real client IP. Render sits behind Cloudflare: the X-Forwarded-For
  // chain is "client, cloudflare-edge, ..." so the RIGHTMOST public
  // address is the Cloudflare edge (showed up as Germany/Frankfurt in
  // admin), not the user. Cloudflare's own cf-connecting-ip (sent with
  // cf-ray) is the original client; without it, the LEFTMOST public
  // XFF entry is the original client.
  function isPrivateIp(ip) {
    return !ip || /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fe80:|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/i.test(ip);
  }
  function normalizeIp(ip) {
    if (typeof ip !== 'string') return null;
    let v = ip.trim().replace(/^::ffff:/i, '');
    if (v.startsWith('[') && v.includes(']')) v = v.slice(1, v.indexOf(']'));
    return v || null;
  }
  function clientIp(req) {
    // Behind Cloudflare (cf-ray present): cf-connecting-ip / true-client-ip
    // is the original client, set by Cloudflare itself.
    if (req.headers['cf-ray']) {
      for (const h of ['cf-connecting-ip', 'true-client-ip']) {
        const v = normalizeIp(req.headers[h]);
        if (v && !isPrivateIp(v)) return v;
      }
    }
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff) {
      const parts = xff.split(',').map(normalizeIp).filter(Boolean);
      // Leftmost public = original client; later hops are proxies
      // (Cloudflare edge in Germany, Render internal, ...).
      for (const part of parts) {
        if (!isPrivateIp(part)) return part;
      }
      if (parts.length) return parts[0];
    }
    for (const h of ['cf-connecting-ip', 'true-client-ip', 'x-real-ip']) {
      const v = normalizeIp(req.headers[h]);
      if (v && !isPrivateIp(v)) return v;
    }
    return normalizeIp(req.ip) || normalizeIp(req.socket && req.socket.remoteAddress);
  }
  // Stored rows may still hold an old private proxy IP; never show those.
  function publicIpOrNull(ip) {
    const v = normalizeIp(ip);
    return v && !isPrivateIp(v) ? v : null;
  }

  // Free geo-IP (ipwho.is), cached per IP in memory + stored on the device
  // row. Private/local IPs are skipped. Never blocks activation for long.
  const geoCache = new Map();
  async function lookupGeo(ip) {
    if (isPrivateIp(ip)) {
      return { city: null, country: null, countryCode: null, lat: null, lon: null };
    }
    if (geoCache.has(ip)) return geoCache.get(ip);
    let result = { city: null, country: null, countryCode: null, lat: null, lon: null };
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      const resp = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: controller.signal });
      clearTimeout(timer);
      if (resp.ok) {
        const data = await resp.json();
        if (data && data.success !== false) {
          const lat = Number(data.latitude);
          const lon = Number(data.longitude);
          result = {
            city: cleanOptionalString(data.city, 80),
            country: cleanOptionalString(data.country, 80),
            countryCode: typeof data.country_code === 'string' && /^[A-Za-z]{2}$/.test(data.country_code)
              ? data.country_code.toUpperCase() : null,
            lat: Number.isFinite(lat) && lat >= -90 && lat <= 90 ? lat : null,
            lon: Number.isFinite(lon) && lon >= -180 && lon <= 180 ? lon : null,
          };
        }
      }
    } catch { /* geo is best-effort */ }
    if (result.city || result.country || result.lat != null) geoCache.set(ip, result);
    return result;
  }

  function cleanHwid(value) {
    return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) ? value : null;
  }

  function validInstallationId(value) {
    return typeof value === 'string' && /^[A-Za-z0-9._-]{8,128}$/.test(value);
  }

  function cleanChannel(value) {
    return value === 'dev' ? 'dev' : 'main';
  }

  function cleanVideoId(value) {
    return typeof value === 'string' && /^[A-Za-z0-9_-]{6,20}$/.test(value) ? value : null;
  }

  function cleanOptionalString(value, maxLength) {
    if (typeof value !== 'string') return null;
    const trimmed = value.trim().slice(0, maxLength);
    return trimmed || null;
  }

  // --- Express ---------------------------------------------------------------
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; " +
        "img-src 'self' data: https://tile.openstreetmap.org https://*.basemaps.cartocdn.com; " +
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    if (isProduction || req.secure) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });
  app.use(express.json({ limit: '16kb' }));

  const activateLimiter = createRateLimiter({ limit: overrides.activateLimit || 10, windowMs: 60 * 1000 });
  const loginLimiter = createRateLimiter({ limit: 5, windowMs: 5 * 60 * 1000 });
  const errorReportLimiter = createRateLimiter({ limit: 20, windowMs: 60 * 60 * 1000 });
  const heartbeatLimiter = createRateLimiter({ limit: 600, windowMs: 60 * 1000 });
  const adStatsLimiter = createRateLimiter({ limit: 300, windowMs: 60 * 1000 });
  const messagesLimiter = createRateLimiter({ limit: 300, windowMs: 60 * 1000 });

  // --- Nyilvános API ---------------------------------------------------------

  app.get('/health', (req, res) => res.json({ ok: true }));

  app.get('/', (req, res) =>
    res.json({ ok: true, service: 'szaby-activation', admin: '/admin' })
  );

  app.get('/api/public-key', (req, res) =>
    res.json({ ok: true, publicKey: publicKeyB64, algorithm: 'ES256' })
  );

  app.post('/api/activate', async (req, res) => {
    try {
      if (!activateLimiter(clientIp(req))) {
        return errorResponse(res, 429, 'rate_limited', 'Túl sok próbálkozás. Várj egy kicsit, majd próbáld újra.');
      }
      const { key, installationId, appVersion, deviceModel, channel, hwid } = req.body || {};
      const cleanHwidValue = cleanHwid(hwid);
      if (!validInstallationId(installationId)) {
        return errorResponse(res, 400, 'invalid_key', 'Érvénytelen aktiválási kérés.');
      }
      const keyRow = await findKeyByPlaintext(key);
      if (!keyRow) {
        await audit('activation_failed', null, 'invalid_key', clientIp(req));
        return errorResponse(res, 401, 'invalid_key', 'Érvénytelen aktiváló kulcs.');
      }
      const usability = keyUsabilityError(keyRow);
      if (usability) {
        await audit('activation_failed', keyRow.id, usability.error, clientIp(req));
        return errorResponse(res, usability.status, usability.error, usability.message);
      }
      const wrongChannel = channelError(keyRow, channel);
      if (wrongChannel) {
        await audit('activation_failed', keyRow.id, wrongChannel.error, clientIp(req));
        return errorResponse(res, wrongChannel.status, wrongChannel.error, wrongChannel.message);
      }

      const now = nowSeconds();
      const geo = await lookupGeo(clientIp(req));
      let existing = await db.execute({
        sql: 'SELECT id, hwid FROM devices WHERE key_id = ? AND installation_id = ?',
        args: [keyRow.id, installationId],
      });
      // Same physical device (HWID) after reinstall: rebind instead of
      // counting a second device. 1 device = 1 key slot.
      if (existing.rows.length === 0 && cleanHwidValue) {
        const byHwid = await db.execute({
          sql: 'SELECT id, hwid FROM devices WHERE key_id = ? AND hwid = ?',
          args: [keyRow.id, cleanHwidValue],
        });
        if (byHwid.rows.length > 0) {
          await db.execute({
            sql: 'UPDATE devices SET installation_id = ? WHERE id = ?',
            args: [installationId, byHwid.rows[0].id],
          });
          existing = byHwid;
        }
      }
      if (existing.rows.length > 0 && existing.rows[0].hwid && cleanHwidValue
          && existing.rows[0].hwid !== cleanHwidValue) {
        await audit('activation_failed', keyRow.id, 'hwid_mismatch', clientIp(req));
        return errorResponse(res, 403, 'device_mismatch',
          'Ez a kulcs másik eszközhöz van kötve.');
      }
      if (existing.rows.length === 0) {
        const count = await db.execute({
          sql: 'SELECT COUNT(*) AS c FROM devices WHERE key_id = ?',
          args: [keyRow.id],
        });
        if (Number(count.rows[0].c) >= Number(keyRow.max_devices)) {
          await audit('activation_failed', keyRow.id, 'device_limit', clientIp(req));
          return errorResponse(
            res,
            409,
            'device_limit',
            'Ez a kulcs már eléri a maximális eszközszámot. Jelentkezz ki egy másik eszközön, vagy kérj új kulcsot.'
          );
        }
        await db.execute({
          sql: `INSERT INTO devices (id, key_id, installation_id, app_version, device_model, first_seen, last_seen, hwid, last_ip, geo_city, geo_country, geo_country_code, geo_lat, geo_lon, channel, last_heartbeat)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          args: [
            crypto.randomUUID(),
            keyRow.id,
            installationId,
            cleanOptionalString(appVersion, 64),
            cleanOptionalString(deviceModel, 128),
            now,
            now,
            cleanHwidValue,
            clientIp(req) || null,
            geo.city,
            geo.country,
            geo.countryCode,
            geo.lat,
            geo.lon,
            cleanChannel(channel),
            now,
          ],
        });
      } else {
        await db.execute({
          sql: 'UPDATE devices SET last_seen = ?, last_heartbeat = ?, app_version = COALESCE(?, app_version), device_model = COALESCE(?, device_model), channel = ?, hwid = COALESCE(hwid, ?), last_ip = ?, geo_city = COALESCE(?, geo_city), geo_country = COALESCE(?, geo_country), geo_country_code = COALESCE(?, geo_country_code), geo_lat = COALESCE(?, geo_lat), geo_lon = COALESCE(?, geo_lon) WHERE id = ?',
          args: [
            now,
            now,
            cleanOptionalString(appVersion, 64),
            cleanOptionalString(deviceModel, 128),
            cleanChannel(channel),
            cleanHwidValue,
            clientIp(req) || null,
            geo.city,
            geo.country,
            geo.countryCode,
            geo.lat,
            geo.lon,
            existing.rows[0].id,
          ],
        });
      }
      await db.execute({
        sql: 'UPDATE activation_keys SET last_used_at = ? WHERE id = ?',
        args: [now, keyRow.id],
      });
      await audit('activated', keyRow.id, installationId, clientIp(req));
      return successResponse(res, keyRow, installationId, { appVersion, channel });
    } catch (err) {
      console.error('[SZABY] /api/activate hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba. Próbáld újra később.');
    }
  });

  app.post('/api/validate', async (req, res) => {
    try {
      const { token, installationId, appVersion, deviceModel, channel, hwid } = req.body || {};
      const cleanHwidValue = cleanHwid(hwid);
      const payload = verifyToken(token);
      if (!payload || !validInstallationId(installationId) || payload.installationId !== installationId) {
        return errorResponse(res, 401, 'invalid_token', 'Érvénytelen aktiválás. Add meg újra az aktiváló kulcsot.');
      }
      if (typeof payload.graceUntil === 'number' && payload.graceUntil < nowSeconds()) {
        return errorResponse(res, 401, 'invalid_token', 'Az aktiválás lejárt. Add meg újra az aktiváló kulcsot.');
      }
      const keyRow = await findKeyById(payload.sub);
      if (!keyRow) {
        return errorResponse(res, 401, 'invalid_token', 'Érvénytelen aktiválás. Add meg újra az aktiváló kulcsot.');
      }
      const usability = keyUsabilityError(keyRow);
      if (usability) return errorResponse(res, usability.status, usability.error, usability.message);
      const wrongChannel = channelError(keyRow, channel);
      if (wrongChannel) return errorResponse(res, wrongChannel.status, wrongChannel.error, wrongChannel.message);

      const device = await db.execute({
        sql: 'SELECT id, hwid FROM devices WHERE key_id = ? AND installation_id = ?',
        args: [keyRow.id, installationId],
      });
      if (device.rows.length === 0) {
        return errorResponse(res, 403, 'device_not_found', 'Ez az eszköz már nincs aktiválva ezzel a kulccsal.');
      }
      if (device.rows[0].hwid && cleanHwidValue && device.rows[0].hwid !== cleanHwidValue) {
        return errorResponse(res, 403, 'device_mismatch', 'Ez a kulcs másik eszközhöz van kötve.');
      }
      const now = nowSeconds();
      const geo = await lookupGeo(clientIp(req));
      await db.execute({
        sql: 'UPDATE devices SET last_seen = ?, last_heartbeat = ?, app_version = COALESCE(?, app_version), device_model = COALESCE(?, device_model), channel = ?, hwid = COALESCE(hwid, ?), last_ip = ?, geo_city = COALESCE(?, geo_city), geo_country = COALESCE(?, geo_country), geo_country_code = COALESCE(?, geo_country_code), geo_lat = COALESCE(?, geo_lat), geo_lon = COALESCE(?, geo_lon) WHERE id = ?',
        args: [
          now,
          now,
          cleanOptionalString(appVersion, 64),
          cleanOptionalString(deviceModel, 128),
          cleanChannel(channel),
          cleanHwidValue,
          clientIp(req) || null,
          geo.city,
          geo.country,
          geo.countryCode,
          geo.lat,
          geo.lon,
          device.rows[0].id,
        ],
      });
      await db.execute({
        sql: 'UPDATE activation_keys SET last_used_at = ? WHERE id = ?',
        args: [now, keyRow.id],
      });
      return successResponse(res, keyRow, installationId, { appVersion, channel });
    } catch (err) {
      console.error('[SZABY] /api/validate hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba. Próbáld újra később.');
    }
  });

  app.post('/api/deactivate', async (req, res) => {
    try {
      const { token, installationId } = req.body || {};
      const payload = verifyToken(token);
      if (!payload || payload.installationId !== installationId) {
        return errorResponse(res, 401, 'invalid_token', 'Érvénytelen aktiválás.');
      }
      await db.execute({
        sql: 'DELETE FROM devices WHERE key_id = ? AND installation_id = ?',
        args: [payload.sub, installationId],
      });
      await audit('deactivated', payload.sub, installationId, clientIp(req));
      return res.json({ ok: true });
    } catch (err) {
      console.error('[SZABY] /api/deactivate hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba. Próbáld újra később.');
    }
  });

  // --- Admin -----------------------------------------------------------------

  function signSession(payload) {
    const payloadB64 = b64url(JSON.stringify(payload));
    const signature = crypto
      .createHmac('sha256', sessionSecret)
      .update(payloadB64)
      .digest('base64url');
    return `${payloadB64}.${signature}`;
  }

  function parseCookies(req) {
    const cookies = {};
    const header = req.headers.cookie;
    if (!header) return cookies;
    for (const part of header.split(';')) {
      const index = part.indexOf('=');
      if (index > 0) cookies[part.slice(0, index).trim()] = part.slice(index + 1).trim();
    }
    return cookies;
  }

  function isAdminAuthenticated(req) {
    const raw = parseCookies(req)[SESSION_COOKIE];
    if (!raw) return false;
    const [payloadB64, signature] = raw.split('.');
    if (!payloadB64 || !signature) return false;
    const expected = crypto
      .createHmac('sha256', sessionSecret)
      .update(payloadB64)
      .digest('base64url');
    if (!timingSafeStringEqual(signature, expected)) return false;
    try {
      const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
      return payload.role === 'admin' && payload.exp > nowSeconds();
    } catch {
      return false;
    }
  }

  function requireAdmin(req, res, next) {
    if (!isAdminAuthenticated(req)) {
      return errorResponse(res, 401, 'unauthorized', 'Bejelentkezés szükséges.');
    }
    return next();
  }

  function requireAdminHeader(req, res, next) {
    if (req.headers['x-admin-request'] !== '1') {
      return errorResponse(res, 403, 'csrf', 'Hiányzó biztonsági fejléc.');
    }
    return next();
  }

  const publicDir = path.join(__dirname, '..', 'public');

  // Dev-only error reports (crash/ad/update). Requires a valid dev token,
  // small payload, no personal data. Keeps only the newest 200 rows.
  app.post('/api/error-report', async (req, res) => {
    try {
      if (!errorReportLimiter(clientIp(req))) {
        return errorResponse(res, 429, 'rate_limited', 'Túl sok hibajelentés.');
      }
      const { token, appVersion, type, message, stack } = req.body || {};
      const payload = verifyToken(token);
      if (!payload || payload.kind !== 'dev') {
        return errorResponse(res, 403, 'dev_only', 'Csak dev kulccsal küldhető hibajelentés.');
      }
      const cleanType = cleanOptionalString(type, 40) || 'error';
      await db.execute({
        sql: 'INSERT INTO error_reports (key_id, app_version, type, message, stack, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        args: [payload.sub, cleanOptionalString(appVersion, 40), cleanType,
          cleanOptionalString(message, 500), cleanOptionalString(stack, 3000), nowSeconds()],
      });
      await db.execute('DELETE FROM error_reports WHERE id NOT IN (SELECT id FROM error_reports ORDER BY id DESC LIMIT 200)');
      return res.json({ ok: true });
    } catch (err) {
      console.error('[SZABY] /api/error-report hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });


  // Public supporters list for the PLAYORA About dialog: names only of
  // buyers whose normal key is active and activated on a device.
  // No key, device, IP or expiry data leaves the server here.
  app.get('/api/supporters', async (req, res) => {
    try {
      const rows = await db.execute({
        sql: `SELECT label FROM activation_keys
              WHERE kind = 'normal' AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at > ?)
                AND label IS NOT NULL AND TRIM(label) <> ''
                AND EXISTS (SELECT 1 FROM devices WHERE devices.key_id = activation_keys.id)
              ORDER BY created_at ASC`,
        args: [nowSeconds()],
      });
      const seen = new Set();
      const supporters = [];
      for (const r of rows.rows) {
        const name = String(r.label).trim();
        const folded = name.toLowerCase();
        if (!seen.has(folded)) {
          seen.add(folded);
          supporters.push(name);
        }
      }
      return res.json({ ok: true, supporters, total: supporters.length });
    } catch (err) {
      console.error('[SZABY] /api/supporters hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // --- Közös admin/dev lekérdezések (minden adat egy helyen) -----------------
  // A webes admin és az app dev panelje ugyanazt a teljes képet kapja:
  // kulcsok minden mezővel, eszközök, statisztika, hibajelentések, napló.

  // Élő jelenlét memóriában: minden heartbeat (aktivált és nem aktivált
  // eszköz is), hogy az élő nézőszám kulcs nélküli nézőket is számoljon.
  // Nem perzisztens; újraindulás után a DB-ben lévő eszközök maradnak.
  const presence = new Map();
  function prunePresence(now) {
    for (const [id, entry] of presence) {
      if (now - entry.lastHeartbeat > ONLINE_WINDOW_SECONDS) presence.delete(id);
    }
  }

  function emptyAdCounts() {
    return { impressions: 0, skipped: 0, completed: 0, clicks: 0, hilltop: 0, promo: 0 };
  }

  /** installation_id -> reklám számlálók (összes idő). */
  async function getAdCountsByInstallation() {
    const result = await db.execute(
      `SELECT installation_id, network, type, SUM(count) AS c
         FROM ad_stats_daily GROUP BY installation_id, network, type`);
    const map = new Map();
    for (const row of result.rows) {
      const counts = map.get(row.installation_id) || emptyAdCounts();
      const n = Number(row.c || 0);
      if (row.type === 'impression') {
        counts.impressions += n;
        if (row.network === 'hilltop') counts.hilltop += n;
        if (row.network === 'promo') counts.promo += n;
      } else if (row.type === 'skip') counts.skipped += n;
      else if (row.type === 'complete') counts.completed += n;
      else if (row.type === 'click') counts.clicks += n;
      map.set(row.installation_id, counts);
    }
    return map;
  }

  function serializeDevice(d, adCountsByInstallation) {
    const now = nowSeconds();
    const lastSeen = d.last_seen == null ? null : Number(d.last_seen);
    const lastHeartbeat = d.last_heartbeat == null ? null : Number(d.last_heartbeat);
    const channel = cleanChannel(d.channel);
    const latestVersion = latestForChannel(channel);
    const live = Boolean(d.now_playing) && lastHeartbeat != null
      && now - lastHeartbeat <= LIVE_WINDOW_SECONDS;
    const ads = (adCountsByInstallation && d.installation_id
      && adCountsByInstallation.get(d.installation_id)) || emptyAdCounts();
    return {
      deviceId: d.id || null,
      installationId: d.installation_id || null,
      appVersion: d.app_version || null,
      channel,
      deviceModel: d.device_model || null,
      firstSeen: d.first_seen == null ? null : toIso(Number(d.first_seen)),
      lastSeen: lastSeen == null ? null : toIso(lastSeen),
      lastHeartbeat: lastHeartbeat == null ? null : toIso(lastHeartbeat),
      online: lastSeen != null && now - lastSeen <= ONLINE_WINDOW_SECONDS,
      live,
      nowPlaying: live || d.now_playing_video_id
        ? {
            playing: live,
            videoId: d.now_playing_video_id || null,
            title: d.now_playing_title || null,
          }
        : null,
      latestVersion,
      updateStatus: updateStatusFor(d.app_version, latestVersion),
      adImpressions: ads.impressions,
      adStats: ads,
      lastIp: publicIpOrNull(d.last_ip),
      geoCity: d.geo_city || null,
      geoCountry: d.geo_country || null,
      geoCountryCode: d.geo_country_code || null,
      geoLat: d.geo_lat == null ? null : Number(d.geo_lat),
      geoLon: d.geo_lon == null ? null : Number(d.geo_lon),
      // hwid: rövidített (kompatibilitás), hwidFull: teljes (csak admin/dev).
      hwid: d.hwid ? String(d.hwid).slice(0, 12) : null,
      hwidFull: d.hwid || null,
    };
  }

  async function getUsersWithDevices() {
    const keys = await db.execute('SELECT * FROM activation_keys ORDER BY created_at DESC');
    const devices = await db.execute('SELECT * FROM devices ORDER BY last_seen DESC');
    const adCounts = await getAdCountsByInstallation();
    const byKey = new Map();
    for (const d of devices.rows) {
      const list = byKey.get(d.key_id) || [];
      list.push(serializeDevice(d, adCounts));
      byKey.set(d.key_id, list);
    }
    return keys.rows.map((r) => ({
      id: r.id,
      label: r.label,
      kind: r.kind === 'dev' ? 'dev' : 'normal',
      keyHint: r.key_hint,
      status: keyStatus(r),
      maxDevices: Number(r.max_devices),
      deviceCount: (byKey.get(r.id) || []).length,
      online: (byKey.get(r.id) || []).some((d) => d.online),
      liveViewers: (byKey.get(r.id) || []).filter((d) => d.live).length,
      adImpressions: (byKey.get(r.id) || []).reduce((sum, d) => sum + d.adImpressions, 0),
      devices: byKey.get(r.id) || [],
      expiresAt: toIso(r.expires_at == null ? null : Number(r.expires_at)),
      revokedAt: toIso(r.revoked_at == null ? null : Number(r.revoked_at)),
      createdAt: toIso(Number(r.created_at)),
      lastUsedAt: toIso(r.last_used_at == null ? null : Number(r.last_used_at)),
    }));
  }

  async function getAllDevices() {
    const adCounts = await getAdCountsByInstallation();
    const result = await db.execute(
      `SELECT d.*, k.label AS key_label, k.kind AS key_kind, k.key_hint AS key_hint,
              k.expires_at AS key_expires_at, k.revoked_at AS key_revoked_at
         FROM devices d
         LEFT JOIN activation_keys k ON k.id = d.key_id
        ORDER BY d.last_seen DESC`);
    return result.rows.map((d) => ({
      ...serializeDevice(d, adCounts),
      keyId: d.key_id,
      keyLabel: d.key_label || null,
      keyKind: d.key_kind === 'dev' ? 'dev' : 'normal',
      keyHint: d.key_hint || null,
      keyStatus: d.key_label == null && d.key_hint == null
        ? null
        : keyStatus({ revoked_at: d.key_revoked_at, expires_at: d.key_expires_at }),
    }));
  }

  async function getStats() {
    const now = nowSeconds();
    const dayAgo = now - 86400;
    const weekAgo = now - 7 * 86400;
    const keys = await db.execute({
      sql: `SELECT
              COUNT(*) AS total,
              SUM(CASE WHEN revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN 1 ELSE 0 END) AS active,
              SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END) AS revoked,
              SUM(CASE WHEN revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ? THEN 1 ELSE 0 END) AS expired,
              SUM(CASE WHEN kind = 'dev' THEN 1 ELSE 0 END) AS dev_keys,
              SUM(CASE WHEN kind = 'dev' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN 1 ELSE 0 END) AS dev_active,
              SUM(CASE WHEN expires_at IS NULL THEN 1 ELSE 0 END) AS unlimited,
              SUM(CASE WHEN revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ? THEN 1 ELSE 0 END) AS expiring_soon,
              SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS created_7d,
              SUM(CASE WHEN last_used_at IS NOT NULL AND last_used_at >= ? THEN 1 ELSE 0 END) AS used_24h,
              SUM(CASE WHEN last_used_at IS NOT NULL AND last_used_at >= ? THEN 1 ELSE 0 END) AS used_7d
            FROM activation_keys`,
      args: [now, now, now, now, now + 7 * 86400, weekAgo, dayAgo, weekAgo],
    });
    const devices = await db.execute({
      sql: `SELECT
              COUNT(*) AS total,
              SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS online,
              SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS active_24h,
              SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS active_7d,
              SUM(CASE WHEN first_seen >= ? THEN 1 ELSE 0 END) AS new_7d,
              MAX(last_seen) AS last_seen
            FROM devices`,
      args: [now - ONLINE_WINDOW_SECONDS, dayAgo, weekAgo, weekAgo],
    });
    const errors = await db.execute({
      sql: `SELECT COUNT(*) AS total,
                   SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS last_24h,
                   SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS last_7d
              FROM error_reports`,
      args: [dayAgo, weekAgo],
    });
    const auditCount = await db.execute('SELECT COUNT(*) AS c FROM audit_log');
    // Támogatók: ugyanaz a szabály, mint a nyilvános /api/supporters listán.
    const supporterRows = await db.execute({
      sql: `SELECT label FROM activation_keys
             WHERE kind = 'normal' AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?)
               AND label IS NOT NULL AND TRIM(label) <> ''
               AND EXISTS (SELECT 1 FROM devices WHERE devices.key_id = activation_keys.id)`,
      args: [now],
    });
    const supporterNames = new Set(supporterRows.rows.map((r) => String(r.label).trim().toLowerCase()));
    const [live, adStats] = await Promise.all([getLiveViewers(), getAdStats()]);
    const k = keys.rows[0];
    const d = devices.rows[0];
    const e = errors.rows[0];
    const num = (v) => Number(v || 0);
    return {
      totalKeys: num(k.total),
      activeKeys: num(k.active),
      revokedKeys: num(k.revoked),
      expiredKeys: num(k.expired),
      devKeys: num(k.dev_keys),
      activeDevKeys: num(k.dev_active),
      normalKeys: num(k.total) - num(k.dev_keys),
      unlimitedKeys: num(k.unlimited),
      keysExpiringSoon: num(k.expiring_soon), // 7 napon belül lejár
      keysCreated7d: num(k.created_7d),
      keysUsed24h: num(k.used_24h),
      keysUsed7d: num(k.used_7d),
      totalDevices: num(d.total),
      onlineDevices: num(d.online),
      liveViewers: live.count,
      latestMain,
      latestDev,
      expiringSoonCount: num(k.expiring_soon),
      adStats,
      // "Ma aktív" = az utolsó 24 órában látott eszköz (időzóna-független).
      activeDevicesToday: num(d.active_24h),
      devicesActive24h: num(d.active_24h),
      activeDevices7d: num(d.active_7d),
      devicesActive7d: num(d.active_7d),
      newDevices7d: num(d.new_7d),
      lastDeviceSeenAt: d.last_seen == null ? null : toIso(Number(d.last_seen)),
      errorReports: num(e.total),
      errorReportCount: num(e.total),
      errorReports24h: num(e.last_24h),
      errorReports7d: num(e.last_7d),
      supporters: supporterNames.size,
      supporterCount: supporterNames.size,
      auditEvents: num(auditCount.rows[0].c),
      serverTime: new Date().toISOString(),
      uptimeSeconds: Math.floor(process.uptime()),
    };
  }

  function serverInfo() {
    return {
      time: new Date().toISOString(),
      startedAt: new Date(serverStartedAt).toISOString(),
      uptimeSeconds: Math.floor(process.uptime()),
      nodeVersion: process.version,
    };
  }

  async function getAuditLog(limit) {
    const safeLimit = Math.min(Math.max(Number(limit) || 200, 1), 500);
    const result = await db.execute({
      sql: `SELECT a.id, a.action, a.key_id, a.detail, a.ip, a.created_at,
                   k.label AS key_label, k.kind AS key_kind, k.key_hint AS key_hint
              FROM audit_log a
              LEFT JOIN activation_keys k ON k.id = a.key_id
             ORDER BY a.id DESC
             LIMIT ?`,
      args: [safeLimit],
    });
    return result.rows.map((r) => ({
      id: Number(r.id),
      action: r.action,
      keyId: r.key_id || null,
      keyLabel: r.key_label || null,
      keyKind: r.key_id ? (r.key_kind === 'dev' ? 'dev' : 'normal') : null,
      keyHint: r.key_hint || null,
      detail: r.detail || null,
      ip: publicIpOrNull(r.ip),
      createdAt: toIso(Number(r.created_at)),
    }));
  }

  async function getErrorReports(limit) {
    const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 500);
    const result = await db.execute({
      sql: `SELECT e.id, e.key_id, e.app_version, e.type, e.message, e.stack, e.created_at,
                   k.label AS key_label, k.key_hint AS key_hint
              FROM error_reports e
              LEFT JOIN activation_keys k ON k.id = e.key_id
             ORDER BY e.id DESC
             LIMIT ?`,
      args: [safeLimit],
    });
    return result.rows.map((r) => ({
      id: Number(r.id),
      keyId: r.key_id || null,
      keyLabel: r.key_label || null,
      keyHint: r.key_hint || null,
      appVersion: r.app_version || null,
      type: r.type,
      message: r.message || null,
      stack: r.stack || null,
      createdAt: toIso(Number(r.created_at)),
    }));
  }

  // --- Reklám / üzenet / élő / ország összesítések -------------------------

  function adBucket() {
    return { impressions: 0, skipped: 0, completed: 0, clicks: 0 };
  }
  function addAdRow(bucket, type, n) {
    if (type === 'impression') bucket.impressions += n;
    else if (type === 'skip') bucket.skipped += n;
    else if (type === 'complete') bucket.completed += n;
    else if (type === 'click') bucket.clicks += n;
  }
  function withAdRates(bucket) {
    const base = bucket.impressions || 0;
    return {
      ...bucket,
      skipRate: base ? Math.round((bucket.skipped / base) * 10000) / 10000 : 0,
      completeRate: base ? Math.round((bucket.completed / base) * 10000) / 10000 : 0,
      clickRate: base ? Math.round((bucket.clicks / base) * 10000) / 10000 : 0,
    };
  }

  async function getAdStats() {
    const now = nowSeconds();
    const today = dayKey(now);
    const last7 = recentDayKeys(7, now);
    const result = await db.execute(
      `SELECT day, network, type, SUM(count) AS c FROM ad_stats_daily
        GROUP BY day, network, type`);
    const total = adBucket();
    const byNetwork = { hilltop: adBucket(), promo: adBucket(), all: adBucket() };
    const todayBucket = adBucket();
    const weekBucket = adBucket();
    const dailyMap = new Map(last7.map((day) => [day, {
      day, ...adBucket(), hilltopImpressions: 0, promoImpressions: 0,
    }]));
    for (const row of result.rows) {
      const n = Number(row.c || 0);
      addAdRow(total, row.type, n);
      if (byNetwork[row.network]) addAdRow(byNetwork[row.network], row.type, n);
      if (row.day === today) addAdRow(todayBucket, row.type, n);
      if (dailyMap.has(row.day)) {
        addAdRow(weekBucket, row.type, n);
        const daily = dailyMap.get(row.day);
        addAdRow(daily, row.type, n);
        if (row.type === 'impression' && row.network === 'hilltop') daily.hilltopImpressions += n;
        if (row.type === 'impression' && row.network === 'promo') daily.promoImpressions += n;
      }
    }
    return {
      total: withAdRates(total),
      byNetwork: {
        hilltop: withAdRates(byNetwork.hilltop),
        promo: withAdRates(byNetwork.promo),
        all: withAdRates(byNetwork.all),
      },
      today: { day: today, ...withAdRates(todayBucket) },
      last7Days: withAdRates(weekBucket),
      daily: [...dailyMap.values()],
    };
  }

  async function getExpiringSoon() {
    const now = nowSeconds();
    const result = await db.execute({
      sql: `SELECT k.id, k.label, k.kind, k.key_hint, k.expires_at,
                   (SELECT COUNT(*) FROM devices d WHERE d.key_id = k.id) AS device_count
              FROM activation_keys k
             WHERE k.revoked_at IS NULL AND k.expires_at IS NOT NULL
               AND k.expires_at > ? AND k.expires_at <= ?
             ORDER BY k.expires_at ASC`,
      args: [now, now + 7 * 86400],
    });
    return result.rows.map((r) => ({
      id: r.id,
      label: r.label,
      kind: r.kind === 'dev' ? 'dev' : 'normal',
      keyHint: r.key_hint,
      expiresAt: toIso(Number(r.expires_at)),
      daysLeft: Math.max(0, Math.ceil((Number(r.expires_at) - now) / 86400)),
      deviceCount: Number(r.device_count || 0),
    }));
  }

  function serializeMessage(r) {
    return {
      id: Number(r.id),
      targetType: r.target_type,
      targetId: r.target_id || null,
      targetLabel: r.target_type === 'all'
        ? 'Mindenki'
        : r.target_type === 'key'
          ? (r.key_label || 'Kulcs') + (r.key_hint ? ` (…${r.key_hint})` : '')
          : 'Egy eszköz',
      title: r.title,
      body: r.body,
      mode: ['dialog', 'notification', 'both'].includes(r.mode) ? r.mode : 'dialog',
      createdAt: toIso(Number(r.created_at)),
      expiresAt: r.expires_at == null ? null : toIso(Number(r.expires_at)),
      expired: r.expires_at != null && Number(r.expires_at) <= nowSeconds(),
    };
  }

  async function getMessages(limit = 100) {
    const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 500);
    const result = await db.execute({
      sql: `SELECT m.*, k.label AS key_label, k.key_hint AS key_hint
              FROM app_messages m
              LEFT JOIN activation_keys k
                ON m.target_type = 'key' AND k.id = m.target_id
             ORDER BY m.id DESC LIMIT ?`,
      args: [safeLimit],
    });
    return result.rows.map(serializeMessage);
  }

  /** Üzenet létrehozása adminból/devből. Vissza: {status, payload}. */
  async function createMessage(body, source, ip) {
    const input = body || {};
    let targetType = input.targetType;
    let targetId = input.targetId || null;
    // Rövidítések: {target:'all'}, {keyId}, {installationId}.
    if (!targetType && input.target === 'all') targetType = 'all';
    if (!targetType && input.keyId) { targetType = 'key'; targetId = input.keyId; }
    if (!targetType && input.installationId) { targetType = 'installation'; targetId = input.installationId; }
    if (!['all', 'key', 'installation'].includes(targetType)) {
      return { status: 400, payload: { ok: false, error: 'invalid_request', message: 'A címzett típusa all, key vagy installation lehet.' } };
    }
    // mode: dialog (régi appok alapja) | notification | both.
    // Hiányzó mode = dialog, hogy a release app viselkedése ne változzon.
    const mode = input.mode === undefined || input.mode === null || input.mode === ''
      ? 'dialog'
      : String(input.mode);
    if (!['dialog', 'notification', 'both'].includes(mode)) {
      return { status: 400, payload: { ok: false, error: 'invalid_request', message: 'A mód dialog, notification vagy both lehet.' } };
    }
    const title = cleanOptionalString(input.title, 120);
    const text = cleanOptionalString(input.body, 2000);
    if (!title || !text) {
      return { status: 400, payload: { ok: false, error: 'invalid_request', message: 'Cím és szöveg is kell.' } };
    }
    if (targetType === 'all') targetId = null;
    if (targetType === 'key') {
      if (!targetId || !(await findKeyById(targetId))) {
        return { status: 404, payload: { ok: false, error: 'not_found', message: 'Nincs ilyen kulcs.' } };
      }
    }
    if (targetType === 'installation' && !validInstallationId(targetId)) {
      return { status: 400, payload: { ok: false, error: 'invalid_request', message: 'Érvénytelen eszköz azonosító.' } };
    }
    const now = nowSeconds();
    let expiresAt = null;
    if (input.expiresAt) {
      const parsed = typeof input.expiresAt === 'number'
        ? input.expiresAt
        : Math.floor(new Date(input.expiresAt).getTime() / 1000);
      if (!Number.isFinite(parsed) || parsed <= now) {
        return { status: 400, payload: { ok: false, error: 'invalid_request', message: 'Érvénytelen lejárati idő.' } };
      }
      expiresAt = parsed;
    } else if (input.expiresInDays === null) {
      expiresAt = null; // korlátlan
    } else {
      const days = input.expiresInDays === undefined ? 30 : Number(input.expiresInDays);
      if (!Number.isInteger(days) || days < 1 || days > 365) {
        return { status: 400, payload: { ok: false, error: 'invalid_request', message: 'A lejárat 1 és 365 nap között lehet, vagy korlátlan (null).' } };
      }
      expiresAt = now + days * 86400;
    }
    const inserted = await db.execute({
      sql: `INSERT INTO app_messages (target_type, target_id, title, body, mode, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)`,
      args: [targetType, targetId, title, text, mode, now, expiresAt],
    });
    const id = Number(inserted.lastInsertRowid);
    await audit(source === 'dev' ? 'message_created_dev' : 'message_created',
      targetType === 'key' ? targetId : null, title, ip);
    const rows = await getMessages(1);
    return { status: 201, payload: { ok: true, message: rows.find((m) => m.id === id) || { id, title, body: text } } };
  }

  async function deleteMessage(id, source, ip) {
    const result = await db.execute({
      sql: 'DELETE FROM app_messages WHERE id = ?',
      args: [id],
    });
    if (!result.rowsAffected) return false;
    await audit(source === 'dev' ? 'message_deleted_dev' : 'message_deleted', null, String(id), ip);
    return true;
  }

  /** Élő nézők: DB eszközök + memóriában lévő (kulcs nélküli) jelenlét. */
  async function getLiveViewers() {
    const now = nowSeconds();
    prunePresence(now);
    const result = await db.execute({
      sql: `SELECT d.*, k.label AS key_label, k.key_hint AS key_hint, k.kind AS key_kind
              FROM devices d
              LEFT JOIN activation_keys k ON k.id = d.key_id
             WHERE d.now_playing = 1 AND d.last_heartbeat IS NOT NULL
               AND d.last_heartbeat >= ?
             ORDER BY d.last_heartbeat DESC`,
      args: [now - LIVE_WINDOW_SECONDS],
    });
    const viewers = [];
    const seen = new Set();
    for (const d of result.rows) {
      if (seen.has(d.installation_id)) continue;
      seen.add(d.installation_id);
      viewers.push({
        installationId: d.installation_id,
        known: true,
        deviceModel: d.device_model || null,
        keyId: d.key_id,
        keyLabel: d.key_label || null,
        keyHint: d.key_hint || null,
        keyKind: d.key_kind === 'dev' ? 'dev' : 'normal',
        appVersion: d.app_version || null,
        channel: cleanChannel(d.channel),
        city: d.geo_city || null,
        country: d.geo_country || null,
        countryCode: d.geo_country_code || null,
        geoLat: d.geo_lat == null ? null : Number(d.geo_lat),
        geoLon: d.geo_lon == null ? null : Number(d.geo_lon),
        videoId: d.now_playing_video_id || null,
        title: d.now_playing_title || null,
        lastHeartbeat: toIso(Number(d.last_heartbeat)),
      });
    }
    for (const entry of presence.values()) {
      if (!entry.playing || now - entry.lastHeartbeat > LIVE_WINDOW_SECONDS) continue;
      if (seen.has(entry.installationId)) continue;
      seen.add(entry.installationId);
      viewers.push({
        installationId: entry.installationId,
        known: entry.known,
        deviceModel: entry.deviceModel || null,
        keyId: null,
        keyLabel: null,
        keyHint: null,
        keyKind: null,
        appVersion: entry.appVersion || null,
        channel: entry.channel,
        city: entry.city || null,
        country: entry.country || null,
        countryCode: entry.countryCode || null,
        geoLat: entry.lat,
        geoLon: entry.lon,
        videoId: entry.videoId || null,
        title: entry.title || null,
        lastHeartbeat: toIso(entry.lastHeartbeat),
      });
    }
    return { count: viewers.length, viewers };
  }

  async function getTopVideos(limit = 20) {
    const safeLimit = Math.min(Math.max(Number(limit) || 20, 1), 100);
    const result = await db.execute({
      sql: `SELECT video_id,
                   COUNT(*) AS views,
                   COUNT(DISTINCT installation_id) AS viewers,
                   MAX(created_at) AS last_watched,
                   (SELECT title FROM watch_events w2
                     WHERE w2.video_id = watch_events.video_id AND w2.title IS NOT NULL
                     ORDER BY w2.id DESC LIMIT 1) AS title
              FROM watch_events
             GROUP BY video_id
             ORDER BY views DESC, last_watched DESC
             LIMIT ?`,
      args: [safeLimit],
    });
    return result.rows.map((r) => ({
      videoId: r.video_id,
      title: r.title || null,
      views: Number(r.views || 0),
      viewers: Number(r.viewers || 0),
      lastWatchedAt: toIso(Number(r.last_watched)),
    }));
  }

  async function getCountries() {
    const now = nowSeconds();
    const result = await db.execute('SELECT * FROM devices');
    const byCountry = new Map();
    for (const d of result.rows) {
      const country = d.geo_country || null;
      const key = country || '';
      const entry = byCountry.get(key) || {
        country, countryCode: d.geo_country_code || null,
        devices: 0, online: 0, liveViewers: 0, citiesMap: new Map(),
      };
      if (!entry.countryCode && d.geo_country_code) entry.countryCode = d.geo_country_code;
      const online = d.last_seen != null && now - Number(d.last_seen) <= ONLINE_WINDOW_SECONDS;
      const live = Boolean(d.now_playing) && d.last_heartbeat != null
        && now - Number(d.last_heartbeat) <= LIVE_WINDOW_SECONDS;
      entry.devices += 1;
      if (online) entry.online += 1;
      if (live) entry.liveViewers += 1;
      const city = d.geo_city || null;
      const cityEntry = entry.citiesMap.get(city || '') || { city, devices: 0, online: 0 };
      cityEntry.devices += 1;
      if (online) cityEntry.online += 1;
      entry.citiesMap.set(city || '', cityEntry);
      byCountry.set(key, entry);
    }
    return [...byCountry.values()]
      .map(({ citiesMap, ...entry }) => ({
        ...entry,
        cities: [...citiesMap.values()].sort((a, b) => b.devices - a.devices),
      }))
      .sort((a, b) => b.devices - a.devices || b.online - a.online);
  }

  /** Minden új összesítés egyben az admin/dev overview válaszhoz. */
  async function getOverviewExtras() {
    const [expiringSoon, adStats, live, topVideos, countries, messages] = await Promise.all([
      getExpiringSoon(),
      getAdStats(),
      getLiveViewers(),
      getTopVideos(20),
      getCountries(),
      getMessages(100),
    ]);
    return { expiringSoon, adStats, live, topVideos, countries, messages, latestMain, latestDev };
  }

  // --- App végpontok: heartbeat / reklám stat / üzenetek -------------------

  // POST /api/heartbeat {installationId, appVersion, channel, deviceModel?,
  //   nowPlaying: {videoId, title, playing} | null}
  // Kulcs nélkül is hívható. Ismeretlen eszközre nem hoz létre sort, csak
  // memóriában tartja a jelenlétet (élő nézőszámhoz). A nowPlaying mező
  // hiánya = nem játszik le semmit.
  app.post('/api/heartbeat', async (req, res) => {
    try {
      if (!heartbeatLimiter(clientIp(req))) {
        return errorResponse(res, 429, 'rate_limited', 'Túl sok heartbeat.');
      }
      const body = req.body || {};
      const { installationId } = body;
      if (!validInstallationId(installationId)) {
        return errorResponse(res, 400, 'invalid_request', 'Érvénytelen eszköz azonosító.');
      }
      const now = nowSeconds();
      const channel = cleanChannel(body.channel);
      const appVersion = cleanOptionalString(body.appVersion, 64);
      const deviceModel = cleanOptionalString(body.deviceModel, 128);
      const np = body.nowPlaying && typeof body.nowPlaying === 'object' ? body.nowPlaying : null;
      const playing = Boolean(np && np.playing);
      const videoId = playing ? cleanVideoId(np.videoId) : null;
      const videoTitle = playing ? cleanOptionalString(np.title, 200) : null;
      const ip = clientIp(req);

      const devices = await db.execute({
        sql: 'SELECT * FROM devices WHERE installation_id = ?',
        args: [installationId],
      });
      const known = devices.rows.length > 0;

      // Geo csak ha kell: új IP, hiányzó koordináta, vagy élő néző város nélkül.
      const previous = presence.get(installationId);
      const needGeo = devices.rows.some((d) => d.geo_lat == null || publicIpOrNull(d.last_ip) !== ip)
        || (playing && (!previous || previous.ip !== ip || !previous.city));
      const ipChanged = devices.rows.some((d) => publicIpOrNull(d.last_ip) !== ip);
      const geo = needGeo
        ? await lookupGeo(ip)
        : {
            city: (devices.rows[0] && devices.rows[0].geo_city) || (previous && previous.city) || null,
            country: (devices.rows[0] && devices.rows[0].geo_country) || (previous && previous.country) || null,
            countryCode: (devices.rows[0] && devices.rows[0].geo_country_code) || (previous && previous.countryCode) || null,
            lat: devices.rows[0] && devices.rows[0].geo_lat != null ? Number(devices.rows[0].geo_lat) : (previous && previous.lat) || null,
            lon: devices.rows[0] && devices.rows[0].geo_lon != null ? Number(devices.rows[0].geo_lon) : (previous && previous.lon) || null,
          };

      if (known) {
        await db.execute({
          sql: `UPDATE devices
                   SET last_seen = ?, last_heartbeat = ?,
                       app_version = COALESCE(?, app_version),
                       device_model = COALESCE(?, device_model),
                       channel = ?, last_ip = ?,
                       geo_city = CASE WHEN ? THEN ? ELSE COALESCE(?, geo_city) END,
                       geo_country = CASE WHEN ? THEN ? ELSE COALESCE(?, geo_country) END,
                       geo_country_code = CASE WHEN ? THEN ? ELSE COALESCE(?, geo_country_code) END,
                       geo_lat = CASE WHEN ? THEN ? ELSE COALESCE(?, geo_lat) END,
                       geo_lon = CASE WHEN ? THEN ? ELSE COALESCE(?, geo_lon) END,
                       now_playing = ?, now_playing_video_id = ?, now_playing_title = ?
                 WHERE installation_id = ?`,
          args: [now, now, appVersion, deviceModel, channel, ip || null,
            ipChanged ? 1 : 0, geo.city, geo.city,
            ipChanged ? 1 : 0, geo.country, geo.country,
            ipChanged ? 1 : 0, geo.countryCode, geo.countryCode,
            ipChanged ? 1 : 0, geo.lat, geo.lat,
            ipChanged ? 1 : 0, geo.lon, geo.lon,
            playing ? 1 : 0, videoId, videoTitle, installationId],
        });
      }

      prunePresence(now);
      presence.set(installationId, {
        installationId, known, lastHeartbeat: now, playing, videoId,
        title: videoTitle, channel, appVersion, deviceModel, ip,
        city: geo.city, country: geo.country, countryCode: geo.countryCode,
        lat: geo.lat, lon: geo.lon,
      });

      // Nézés rögzítése: eszköz+videó páronként 5 percen belül csak egyszer.
      if (playing && videoId) {
        const recent = await db.execute({
          sql: `SELECT id FROM watch_events
                 WHERE installation_id = ? AND video_id = ? AND created_at >= ?
                 ORDER BY id DESC LIMIT 1`,
          args: [installationId, videoId, now - 5 * 60],
        });
        if (recent.rows.length === 0) {
          await db.execute({
            sql: 'INSERT INTO watch_events (installation_id, video_id, title, created_at) VALUES (?, ?, ?, ?)',
            args: [installationId, videoId, videoTitle, now],
          });
        }
      }

      return res.json({
        ok: true,
        known,
        online: true,
        serverTime: new Date().toISOString(),
        latestMain,
        latestDev,
        latestVersion: latestForChannel(channel),
        updateStatus: updateStatusFor(appVersion, latestForChannel(channel)),
      });
    } catch (err) {
      console.error('[SZABY] /api/heartbeat hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // POST /api/ad-stats {installationId, events:[{type, network, count?}]}
  // vagy számlálókkal: {installationId, hilltopShown, promoShown,
  //   hilltopSkipped, promoSkipped, hilltopCompleted, promoCompleted,
  //   skipped, completed, clicks} (az utóbbi három network='all').
  // Kulcs nélkül is működik (a reklám épp a kulcs nélküli módhoz tartozik).
  app.post('/api/ad-stats', async (req, res) => {
    try {
      if (!adStatsLimiter(clientIp(req))) {
        return errorResponse(res, 429, 'rate_limited', 'Túl sok reklám statisztika.');
      }
      const body = req.body || {};
      const { installationId } = body;
      if (!validInstallationId(installationId)) {
        return errorResponse(res, 400, 'invalid_request', 'Érvénytelen eszköz azonosító.');
      }
      const normalizeNetwork = (value) => {
        const v = String(value || '').toLowerCase();
        if (v === 'szaby') return 'promo';
        if (v === 'hilltopads') return 'hilltop';
        return AD_NETWORKS.has(v) ? v : null;
      };
      const cleanCount = (value) => {
        const n = value === undefined ? 1 : Number(value);
        return Number.isInteger(n) && n >= 1 && n <= 1000 ? n : null;
      };
      const aggregated = new Map();
      const addEvent = (network, type, count) => {
        if (!network || !AD_TYPES.has(type) || count === null) return;
        const key = `${network}|${type}`;
        aggregated.set(key, (aggregated.get(key) || 0) + count);
      };
      if (Array.isArray(body.events)) {
        for (const event of body.events.slice(0, 100)) {
          if (!event || typeof event !== 'object') continue;
          addEvent(normalizeNetwork(event.network), String(event.type || '').toLowerCase(),
            cleanCount(event.count));
        }
      }
      const counterMap = {
        hilltopShown: ['hilltop', 'impression'],
        promoShown: ['promo', 'impression'],
        hilltopSkipped: ['hilltop', 'skip'],
        promoSkipped: ['promo', 'skip'],
        hilltopCompleted: ['hilltop', 'complete'],
        promoCompleted: ['promo', 'complete'],
        hilltopClicks: ['hilltop', 'click'],
        promoClicks: ['promo', 'click'],
        skipped: ['all', 'skip'],
        completed: ['all', 'complete'],
        clicks: ['all', 'click'],
      };
      for (const [field, [network, type]] of Object.entries(counterMap)) {
        if (body[field] !== undefined && Number(body[field]) !== 0) {
          addEvent(network, type, cleanCount(body[field]));
        }
      }
      if (aggregated.size === 0) {
        return errorResponse(res, 400, 'invalid_request', 'Nincs érvényes reklám esemény.');
      }
      const now = nowSeconds();
      const day = dayKey(now);
      let accepted = 0;
      for (const [key, count] of aggregated) {
        const [network, type] = key.split('|');
        accepted += count;
        await db.execute({
          sql: `INSERT INTO ad_stats_daily (day, installation_id, network, type, count, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(day, installation_id, network, type)
                DO UPDATE SET count = count + excluded.count, updated_at = excluded.updated_at`,
          args: [day, installationId, network, type, count, now],
        });
      }
      // Reklám esemény = aktivitás (csak ismert eszköznél frissít).
      await db.execute({
        sql: 'UPDATE devices SET last_seen = ? WHERE installation_id = ?',
        args: [now, installationId],
      });
      return res.json({ ok: true, accepted, day });
    } catch (err) {
      console.error('[SZABY] /api/ad-stats hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // POST /api/messages {installationId, token?, lastMessageId?}
  // A neki szóló (kulcs/eszköz) + mindenki üzenetei, lejártak nélkül.
  // lastMessageId nélkül a legutóbbi 20, azzal csak az annál újabbak.
  app.post('/api/messages', async (req, res) => {
    try {
      if (!messagesLimiter(clientIp(req))) {
        return errorResponse(res, 429, 'rate_limited', 'Túl sok üzenet lekérés.');
      }
      const body = req.body || {};
      const { installationId } = body;
      if (!validInstallationId(installationId)) {
        return errorResponse(res, 400, 'invalid_request', 'Érvénytelen eszköz azonosító.');
      }
      const keyIds = new Set();
      const payload = verifyToken(body.token);
      if (payload && payload.installationId === installationId) keyIds.add(payload.sub);
      const devices = await db.execute({
        sql: 'SELECT DISTINCT key_id FROM devices WHERE installation_id = ?',
        args: [installationId],
      });
      for (const row of devices.rows) keyIds.add(row.key_id);

      const now = nowSeconds();
      const keyPlaceholders = [...keyIds].map(() => '?').join(', ');
      const targetClause = keyIds.size
        ? `(target_type = 'all'
            OR (target_type = 'installation' AND target_id = ?)
            OR (target_type = 'key' AND target_id IN (${keyPlaceholders})))`
        : `(target_type = 'all' OR (target_type = 'installation' AND target_id = ?))`;
      const targetArgs = [installationId, ...keyIds];
      const lastMessageId = Number(body.lastMessageId);
      let rows;
      if (Number.isInteger(lastMessageId) && lastMessageId > 0) {
        const result = await db.execute({
          sql: `SELECT * FROM app_messages
                 WHERE (expires_at IS NULL OR expires_at > ?) AND id > ? AND ${targetClause}
                 ORDER BY id ASC LIMIT 50`,
          args: [now, lastMessageId, ...targetArgs],
        });
        rows = result.rows;
      } else {
        const result = await db.execute({
          sql: `SELECT * FROM app_messages
                 WHERE (expires_at IS NULL OR expires_at > ?) AND ${targetClause}
                 ORDER BY id DESC LIMIT 20`,
          args: [now, ...targetArgs],
        });
        rows = result.rows.reverse();
      }
      return res.json({
        ok: true,
        messages: rows.map((r) => ({
          id: Number(r.id),
          title: r.title,
          body: r.body,
          mode: ['dialog', 'notification', 'both'].includes(r.mode) ? r.mode : 'dialog',
          createdAt: toIso(Number(r.created_at)),
          expiresAt: r.expires_at == null ? null : toIso(Number(r.expires_at)),
        })),
      });
    } catch (err) {
      console.error('[SZABY] /api/messages hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // Dev-only user list for the app (dev mode): keys, devices/HWID, IP,
  // last activity. Requires a valid dev token.
  app.post('/api/dev/users', async (req, res) => {
    try {
      const payload = verifyToken((req.body || {}).token);
      if (!payload || payload.kind !== 'dev') {
        return errorResponse(res, 403, 'dev_only', 'Csak dev kulccsal érhető el.');
      }
      return res.json({ ok: true, users: await getUsersWithDevices() });
    } catch (err) {
      console.error('[SZABY] /api/dev/users hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });


  // Dev-only key management for the app (PLAYORA settings, top section):
  // create / revoke / reactivate / extend / reset devices / delete.
  // Every call requires a valid dev token in the body.
  function requireDevPayload(req, res) {
    const payload = verifyToken((req.body || {}).token);
    if (!payload || payload.kind !== 'dev') {
      errorResponse(res, 403, 'dev_only', 'Csak dev kulccsal érhető el.');
      return null;
    }
    return payload;
  }

  // Dev-only overview for the app admin panel: everything in one call —
  // users (same shape as /api/dev/users), stats, latest error reports
  // and the audit log. Requires a valid dev token.
  app.post('/api/dev/overview', async (req, res) => {
    try {
      if (!requireDevPayload(req, res)) return undefined;
      const [users, stats, errorReports, audit, extras] = await Promise.all([
        getUsersWithDevices(),
        getStats(),
        getErrorReports(50),
        getAuditLog(100),
        getOverviewExtras(),
      ]);
      return res.json({
        ok: true,
        users,
        stats,
        errorReports,
        audit,
        ...extras,
        server: serverInfo(),
        generatedAt: new Date().toISOString(),
      });
    } catch (err) {
      console.error('[SZABY] /api/dev/overview hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  app.post('/api/dev/keys', async (req, res) => {
    try {
      if (!requireDevPayload(req, res)) return undefined;
      const { label, days, maxDevices, kind } = req.body || {};
      const cleanKind = kind === 'dev' ? 'dev' : 'normal';
      const cleanLabel = cleanOptionalString(label, 80) || '';
      let parsedDays = null;
      if (days !== null && days !== undefined && days !== '') {
        parsedDays = Number(days);
        if (!Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > 3650) {
          return errorResponse(res, 400, 'invalid_request', 'Az érvényesség 1 és 3650 nap között lehet, vagy korlátlan.');
        }
      }
      let parsedMaxDevices = 1;
      if (maxDevices !== undefined && maxDevices !== null && maxDevices !== '') {
        parsedMaxDevices = Number(maxDevices);
        if (!Number.isInteger(parsedMaxDevices) || parsedMaxDevices < 1 || parsedMaxDevices > 100) {
          return errorResponse(res, 400, 'invalid_request', 'A maximális eszközszám 1 és 100 között lehet.');
        }
      }
      const now = nowSeconds();
      const id = crypto.randomUUID();
      for (let attempt = 0; attempt < 5; attempt++) {
        const plaintextKey = generateActivationKey();
        const normalized = normalizeKey(plaintextKey);
        try {
          await db.execute({
            sql: `INSERT INTO activation_keys
                    (id, key_hash, key_hint, label, kind, max_devices, expires_at, revoked_at, created_at, last_used_at)
                  VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL)`,
            args: [id, hashKey(normalized, keyPepper), normalized.slice(-4), cleanLabel,
              cleanKind, parsedMaxDevices, parsedDays ? now + parsedDays * 86400 : null, now],
          });
          await audit('key_created_dev', id, cleanLabel, clientIp(req));
          return res.status(201).json({
            ok: true, key: plaintextKey, id, label: cleanLabel, kind: cleanKind,
            maxDevices: parsedMaxDevices,
            expiresAt: toIso(parsedDays ? now + parsedDays * 86400 : null),
          });
        } catch (err) {
          if (!String(err.message).toLowerCase().includes('unique')) throw err;
        }
      }
      return errorResponse(res, 500, 'server_error', 'Nem sikerült kulcsot generálni. Próbáld újra.');
    } catch (err) {
      console.error('[SZABY] /api/dev/keys hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // Üzenet küldése az appba dev tokennel (ugyanaz, mint az adminban).
  app.post('/api/dev/messages', async (req, res) => {
    try {
      if (!requireDevPayload(req, res)) return undefined;
      const { status, payload } = await createMessage(req.body, 'dev', clientIp(req));
      return res.status(status).json(payload);
    } catch (err) {
      console.error('[SZABY] /api/dev/messages hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  app.post('/api/dev/messages/:id/delete', async (req, res) => {
    try {
      if (!requireDevPayload(req, res)) return undefined;
      const deleted = await deleteMessage(Number(req.params.id), 'dev', clientIp(req));
      if (!deleted) return errorResponse(res, 404, 'not_found', 'Nincs ilyen üzenet.');
      return res.json({ ok: true });
    } catch (err) {
      console.error('[SZABY] /api/dev/messages törlés hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // Legújabb verziók állítása dev tokennel: {token, latestMain?, latestDev?}
  app.post('/api/dev/latest-versions', async (req, res) => {
    try {
      if (!requireDevPayload(req, res)) return undefined;
      const { latestMain: nextMain, latestDev: nextDev } = req.body || {};
      if (nextMain === undefined && nextDev === undefined) {
        return errorResponse(res, 400, 'invalid_request', 'Adj meg latestMain és/vagy latestDev értéket.');
      }
      if (!(await setLatestVersions(nextMain, nextDev))) {
        return errorResponse(res, 400, 'invalid_request', 'Érvénytelen verziószám (pl. 2.1).');
      }
      await audit('latest_versions_dev', null, `main=${latestMain} dev=${latestDev}`, clientIp(req));
      return res.json({ ok: true, latestMain, latestDev });
    } catch (err) {
      console.error('[SZABY] /api/dev/latest-versions hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  async function devKeyAction(req, res, action, handler) {
    try {
      if (!requireDevPayload(req, res)) return undefined;
      const keyRow = await findKeyById(req.params.id);
      if (!keyRow) return errorResponse(res, 404, 'not_found', 'Nincs ilyen kulcs.');
      await handler(keyRow);
      await audit(action, keyRow.id, keyRow.label, clientIp(req));
      return res.json({ ok: true });
    } catch (err) {
      console.error('[SZABY] dev kulcsművelet hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  }

  app.post('/api/dev/keys/:id/revoke', (req, res) =>
    devKeyAction(req, res, 'key_revoked_dev', async (keyRow) => {
      await db.execute({ sql: 'UPDATE activation_keys SET revoked_at = ? WHERE id = ?', args: [nowSeconds(), keyRow.id] });
    }));
  app.post('/api/dev/keys/:id/reactivate', (req, res) =>
    devKeyAction(req, res, 'key_reactivated_dev', async (keyRow) => {
      await db.execute({ sql: 'UPDATE activation_keys SET revoked_at = NULL WHERE id = ?', args: [keyRow.id] });
    }));
  app.post('/api/dev/keys/:id/reset-devices', (req, res) =>
    devKeyAction(req, res, 'devices_reset_dev', async (keyRow) => {
      await db.execute({ sql: 'DELETE FROM devices WHERE key_id = ?', args: [keyRow.id] });
    }));
  app.post('/api/dev/keys/:id/extend', async (req, res) => {
    const days = Number(req.body && req.body.days);
    if (!Number.isInteger(days) || days < 1 || days > 3650) {
      return errorResponse(res, 400, 'invalid_request', 'A hosszabbítás 1 és 3650 nap között lehet.');
    }
    return devKeyAction(req, res, 'key_extended_dev', async (keyRow) => {
      const base = Math.max(nowSeconds(), keyRow.expires_at == null ? 0 : Number(keyRow.expires_at));
      await db.execute({ sql: 'UPDATE activation_keys SET expires_at = ? WHERE id = ?', args: [base + days * 86400, keyRow.id] });
    });
  });
  app.post('/api/dev/keys/:id/delete', (req, res) =>
    devKeyAction(req, res, 'key_deleted_dev', async (keyRow) => {
      await db.execute({ sql: 'DELETE FROM devices WHERE key_id = ?', args: [keyRow.id] });
      await db.execute({ sql: 'DELETE FROM activation_keys WHERE id = ?', args: [keyRow.id] });
    }));

  app.get('/admin', (req, res) => res.sendFile(path.join(publicDir, 'admin.html')));
  app.use('/admin', express.static(publicDir, { index: false, maxAge: '1h' }));

  app.post('/admin/api/login', requireAdminHeader, async (req, res) => {
    if (!loginLimiter(clientIp(req))) {
      return errorResponse(res, 429, 'rate_limited', 'Túl sok bejelentkezési próbálkozás. Várj 5 percet.');
    }
    if (!adminLoginEnabled) {
      return errorResponse(res, 503, 'admin_disabled', 'Az admin bejelentkezés nincs beállítva a szerveren (ADMIN_PASSWORD hiányzik).');
    }
    const password = req.body && req.body.password;
    if (typeof password !== 'string' || password.length === 0 || password.length > 256) {
      return errorResponse(res, 401, 'invalid_password', 'Hibás jelszó.');
    }
    const ok = adminPasswordHash
      ? verifyPasswordScrypt(password, adminPasswordHash)
      : timingSafeStringEqual(password, adminPassword);
    if (!ok) {
      await audit('admin_login_failed', null, null, clientIp(req));
      return errorResponse(res, 401, 'invalid_password', 'Hibás jelszó.');
    }
    const now = nowSeconds();
    const session = signSession({ role: 'admin', iat: now, exp: now + SESSION_TTL_SECONDS });
    const secure = isProduction || req.secure;
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE}=${session}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL_SECONDS}` +
        (secure ? '; Secure' : '')
    );
    await audit('admin_login', null, null, clientIp(req));
    return res.json({ ok: true });
  });

  app.post('/admin/api/logout', requireAdminHeader, (req, res) => {
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` +
        (isProduction || req.secure ? '; Secure' : '')
    );
    return res.json({ ok: true });
  });

  app.get('/admin/api/me', (req, res) =>
    res.json({ ok: true, authenticated: isAdminAuthenticated(req) })
  );

  app.get('/admin/api/stats', requireAdmin, async (req, res) => {
    try {
      return res.json({ ok: true, stats: await getStats(), server: serverInfo() });
    } catch (err) {
      console.error('[SZABY] /admin/api/stats hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // Teljes áttekintés a webes adminnak: bővített statisztika + szerverinfó.
  app.get('/admin/api/overview', requireAdmin, async (req, res) => {
    try {
      const [stats, extras] = await Promise.all([getStats(), getOverviewExtras()]);
      return res.json({
        ok: true,
        stats,
        ...extras,
        server: serverInfo(),
        generatedAt: new Date().toISOString(),
      });
    } catch (err) {
      console.error('[SZABY] /admin/api/overview hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // Audit napló: legutóbbi események, kulcs címkével összekötve.
  app.get('/admin/api/audit', requireAdmin, async (req, res) => {
    try {
      const audit = await getAuditLog(req.query.limit || 200);
      return res.json({ ok: true, audit, total: audit.length });
    } catch (err) {
      console.error('[SZABY] /admin/api/audit hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // Összes eszköz egy listában, kulcs címkével.
  app.get('/admin/api/devices', requireAdmin, async (req, res) => {
    try {
      const devices = await getAllDevices();
      return res.json({ ok: true, devices, total: devices.length });
    } catch (err) {
      console.error('[SZABY] /admin/api/devices hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  function keyStatus(row) {
    if (row.revoked_at != null) return 'revoked';
    if (row.expires_at != null && Number(row.expires_at) <= nowSeconds()) return 'expired';
    return 'active';
  }


  app.get('/admin/api/error-reports', requireAdmin, async (req, res) => {
    try {
      const reports = await getErrorReports(req.query.limit || 100);
      return res.json({ ok: true, reports, total: reports.length });
    } catch (err) {
      console.error('[SZABY] /admin/api/error-reports hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  app.get('/admin/api/messages', requireAdmin, async (req, res) => {
    try {
      const messages = await getMessages(req.query.limit || 100);
      return res.json({ ok: true, messages, total: messages.length });
    } catch (err) {
      console.error('[SZABY] /admin/api/messages hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  app.post('/admin/api/messages', requireAdmin, requireAdminHeader, async (req, res) => {
    try {
      const { status, payload } = await createMessage(req.body, 'admin', clientIp(req));
      return res.status(status).json(payload);
    } catch (err) {
      console.error('[SZABY] /admin/api/messages létrehozás hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  app.delete('/admin/api/messages/:id', requireAdmin, requireAdminHeader, async (req, res) => {
    try {
      const deleted = await deleteMessage(Number(req.params.id), 'admin', clientIp(req));
      if (!deleted) return errorResponse(res, 404, 'not_found', 'Nincs ilyen üzenet.');
      return res.json({ ok: true });
    } catch (err) {
      console.error('[SZABY] /admin/api/messages törlés hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  // Legújabb verziók állítása: {latestMain?, latestDev?} (DB-ben marad meg;
  // env változó esetén újraindulás után az env érték az erősebb).
  app.post('/admin/api/latest-versions', requireAdmin, requireAdminHeader, async (req, res) => {
    try {
      const { latestMain: nextMain, latestDev: nextDev } = req.body || {};
      if (nextMain === undefined && nextDev === undefined) {
        return errorResponse(res, 400, 'invalid_request', 'Adj meg latestMain és/vagy latestDev értéket.');
      }
      if (!(await setLatestVersions(nextMain, nextDev))) {
        return errorResponse(res, 400, 'invalid_request', 'Érvénytelen verziószám (pl. 2.1).');
      }
      await audit('latest_versions', null, `main=${latestMain} dev=${latestDev}`, clientIp(req));
      return res.json({ ok: true, latestMain, latestDev, fromEnv: latestFromEnv });
    } catch (err) {
      console.error('[SZABY] /admin/api/latest-versions hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  app.get('/admin/api/keys', requireAdmin, async (req, res) => {
    try {
      const keys = await getUsersWithDevices();
      return res.json({ ok: true, keys, total: keys.length });
    } catch (err) {
      console.error('[SZABY] /admin/api/keys hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba.');
    }
  });

  app.post('/admin/api/keys', requireAdmin, requireAdminHeader, async (req, res) => {
    const { label, days, maxDevices, kind } = req.body || {};
    const cleanKind = kind === 'dev' ? 'dev' : 'normal';
    const cleanLabel = cleanOptionalString(label, 80) || '';
    let parsedDays = null;
    if (days !== null && days !== undefined && days !== '') {
      parsedDays = Number(days);
      if (!Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > 3650) {
        return errorResponse(res, 400, 'invalid_request', 'Az érvényesség 1 és 3650 nap között lehet, vagy korlátlan.');
      }
    }
    let parsedMaxDevices = 1;
    if (maxDevices !== undefined && maxDevices !== null && maxDevices !== '') {
      parsedMaxDevices = Number(maxDevices);
      if (!Number.isInteger(parsedMaxDevices) || parsedMaxDevices < 1 || parsedMaxDevices > 100) {
        return errorResponse(res, 400, 'invalid_request', 'A maximális eszközszám 1 és 100 között lehet.');
      }
    }

    const now = nowSeconds();
    const id = crypto.randomUUID();
    // Ütközés esetén újrapróbáljuk (gyakorlatilag sosem fordul elő).
    for (let attempt = 0; attempt < 5; attempt++) {
      const plaintextKey = generateActivationKey();
      const normalized = normalizeKey(plaintextKey);
      try {
        await db.execute({
          sql: `INSERT INTO activation_keys
                  (id, key_hash, key_hint, label, kind, max_devices, expires_at, revoked_at, created_at, last_used_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL)`,
          args: [
            id,
            hashKey(normalized, keyPepper),
            normalized.slice(-4),
            cleanLabel,
            cleanKind,
            parsedMaxDevices,
            parsedDays ? now + parsedDays * 86400 : null,
            now,
          ],
        });
        await audit('key_created', id, cleanLabel, clientIp(req));
        return res.status(201).json({
          ok: true,
          key: plaintextKey, // Csak most, egyszer jelenik meg!
          id,
          label: cleanLabel,
          kind: cleanKind,
          maxDevices: parsedMaxDevices,
          expiresAt: toIso(parsedDays ? now + parsedDays * 86400 : null),
        });
      } catch (err) {
        if (!String(err.message).toLowerCase().includes('unique')) throw err;
      }
    }
    return errorResponse(res, 500, 'server_error', 'Nem sikerült kulcsot generálni. Próbáld újra.');
  });

  async function adminKeyAction(req, res, action, handler) {
    const keyRow = await findKeyById(req.params.id);
    if (!keyRow) return errorResponse(res, 404, 'not_found', 'Nincs ilyen kulcs.');
    await handler(keyRow);
    await audit(action, keyRow.id, keyRow.label, clientIp(req));
    return res.json({ ok: true });
  }

  app.post('/admin/api/keys/:id/revoke', requireAdmin, requireAdminHeader, (req, res) =>
    adminKeyAction(req, res, 'key_revoked', async (keyRow) => {
      await db.execute({
        sql: 'UPDATE activation_keys SET revoked_at = ? WHERE id = ?',
        args: [nowSeconds(), keyRow.id],
      });
    })
  );

  app.post('/admin/api/keys/:id/reactivate', requireAdmin, requireAdminHeader, (req, res) =>
    adminKeyAction(req, res, 'key_reactivated', async (keyRow) => {
      await db.execute({
        sql: 'UPDATE activation_keys SET revoked_at = NULL WHERE id = ?',
        args: [keyRow.id],
      });
    })
  );

  app.post('/admin/api/keys/:id/reset-devices', requireAdmin, requireAdminHeader, (req, res) =>
    adminKeyAction(req, res, 'devices_reset', async (keyRow) => {
      await db.execute({ sql: 'DELETE FROM devices WHERE key_id = ?', args: [keyRow.id] });
    })
  );

  app.post('/admin/api/keys/:id/extend', requireAdmin, requireAdminHeader, async (req, res) => {
    const days = Number(req.body && req.body.days);
    if (!Number.isInteger(days) || days < 1 || days > 3650) {
      return errorResponse(res, 400, 'invalid_request', 'A hosszabbítás 1 és 3650 nap között lehet.');
    }
    return adminKeyAction(req, res, 'key_extended', async (keyRow) => {
      const base = Math.max(nowSeconds(), keyRow.expires_at == null ? 0 : Number(keyRow.expires_at));
      await db.execute({
        sql: 'UPDATE activation_keys SET expires_at = ? WHERE id = ?',
        args: [base + days * 86400, keyRow.id],
      });
    });
  });

  app.delete('/admin/api/keys/:id', requireAdmin, requireAdminHeader, (req, res) =>
    adminKeyAction(req, res, 'key_deleted', async (keyRow) => {
      await db.execute({ sql: 'DELETE FROM devices WHERE key_id = ?', args: [keyRow.id] });
      await db.execute({ sql: 'DELETE FROM activation_keys WHERE id = ?', args: [keyRow.id] });
    })
  );


  app.use('/api', (req, res) => errorResponse(res, 404, 'not_found', 'Nincs ilyen végpont.'));
  app.use('/admin/api', (req, res) => errorResponse(res, 404, 'not_found', 'Nincs ilyen végpont.'));

  // JSON parse hiba és egyéb hibák egységes kezelése.
  app.use((err, req, res, next) => {
    if (err && err.type === 'entity.parse.failed') {
      return errorResponse(res, 400, 'invalid_json', 'Érvénytelen JSON kérés.');
    }
    if (err && err.type === 'entity.too.large') {
      return errorResponse(res, 413, 'too_large', 'Túl nagy kérés.');
    }
    console.error('[SZABY] Szerverhiba:', err);
    return errorResponse(res, 500, 'server_error', 'Szerverhiba. Próbáld újra később.');
  });

  return { app, db, publicKeyB64 };
}

module.exports = {
  createApp,
  generateActivationKey,
  normalizeKey,
  hashPasswordScrypt,
  verifyPasswordScrypt,
  compareVersions,
  updateStatusFor,
  dayKey,
};
