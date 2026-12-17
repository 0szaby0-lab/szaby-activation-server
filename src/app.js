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

  function successResponse(res, keyRow, installationId) {
    const { token, exp, graceUntil } = issueToken(keyRow, installationId);
    return res.json({
      ok: true,
      token,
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


  // Real client IP behind Render's proxy. req.ip with 'trust proxy: 1'
  // returns Render's internal hop (10.x), so parse X-Forwarded-For and
  // take the rightmost public address (the one Render appended; anything
  // a client spoofs sits further left). Falls back to req.ip.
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
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff) {
      const parts = xff.split(',').map(normalizeIp).filter(Boolean);
      for (let i = parts.length - 1; i >= 0; i--) {
        if (!isPrivateIp(parts[i])) return parts[i];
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
      return { city: null, country: null };
    }
    if (geoCache.has(ip)) return geoCache.get(ip);
    let result = { city: null, country: null };
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      const resp = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: controller.signal });
      clearTimeout(timer);
      if (resp.ok) {
        const data = await resp.json();
        if (data && data.success !== false) {
          result = {
            city: cleanOptionalString(data.city, 80),
            country: cleanOptionalString(data.country, 80),
          };
        }
      }
    } catch { /* geo is best-effort */ }
    if (result.city || result.country) geoCache.set(ip, result);
    return result;
  }

  function cleanHwid(value) {
    return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) ? value : null;
  }

  function validInstallationId(value) {
    return typeof value === 'string' && /^[A-Za-z0-9._-]{8,128}$/.test(value);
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
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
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
          sql: `INSERT INTO devices (id, key_id, installation_id, app_version, device_model, first_seen, last_seen, hwid, last_ip, geo_city, geo_country)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
          ],
        });
      } else {
        await db.execute({
          sql: 'UPDATE devices SET last_seen = ?, app_version = ?, device_model = ?, hwid = COALESCE(hwid, ?), last_ip = ?, geo_city = COALESCE(?, geo_city), geo_country = COALESCE(?, geo_country) WHERE id = ?',
          args: [
            now,
            cleanOptionalString(appVersion, 64),
            cleanOptionalString(deviceModel, 128),
            cleanHwidValue,
            clientIp(req) || null,
            geo.city,
            geo.country,
            existing.rows[0].id,
          ],
        });
      }
      await db.execute({
        sql: 'UPDATE activation_keys SET last_used_at = ? WHERE id = ?',
        args: [now, keyRow.id],
      });
      await audit('activated', keyRow.id, installationId, clientIp(req));
      return successResponse(res, keyRow, installationId);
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
        sql: 'UPDATE devices SET last_seen = ?, app_version = COALESCE(?, app_version), device_model = COALESCE(?, device_model), hwid = COALESCE(hwid, ?), last_ip = ?, geo_city = COALESCE(?, geo_city), geo_country = COALESCE(?, geo_country) WHERE id = ?',
        args: [
          now,
          cleanOptionalString(appVersion, 64),
          cleanOptionalString(deviceModel, 128),
          cleanHwidValue,
          clientIp(req) || null,
          geo.city,
          geo.country,
          device.rows[0].id,
        ],
      });
      await db.execute({
        sql: 'UPDATE activation_keys SET last_used_at = ? WHERE id = ?',
        args: [now, keyRow.id],
      });
      return successResponse(res, keyRow, installationId);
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

  // Dev-only user list for the app (dev mode): keys, devices/HWID, IP,
  // last activity. Requires a valid dev token.
  app.post('/api/dev/users', async (req, res) => {
    try {
      const payload = verifyToken((req.body || {}).token);
      if (!payload || payload.kind !== 'dev') {
        return errorResponse(res, 403, 'dev_only', 'Csak dev kulccsal érhető el.');
      }
      const keys = await db.execute(
        'SELECT id, label, kind, key_hint, max_devices, expires_at, revoked_at, last_used_at FROM activation_keys ORDER BY created_at DESC');
      const devices = await db.execute(
        'SELECT key_id, app_version, device_model, hwid, last_ip, geo_city, geo_country, last_seen FROM devices ORDER BY last_seen DESC');
      const byKey = new Map();
      for (const d of devices.rows) {
        const list = byKey.get(d.key_id) || [];
        list.push({
          deviceModel: d.device_model, appVersion: d.app_version,
          hwid: d.hwid ? String(d.hwid).slice(0, 12) : null,
          lastIp: publicIpOrNull(d.last_ip), geoCity: d.geo_city || null, geoCountry: d.geo_country || null, lastSeen: toIso(Number(d.last_seen)),
        });
        byKey.set(d.key_id, list);
      }
      return res.json({ ok: true, users: keys.rows.map((r) => ({
        id: r.id, label: r.label, kind: r.kind === 'dev' ? 'dev' : 'normal',
        keyHint: r.key_hint, maxDevices: Number(r.max_devices),
        status: keyStatus(r),
        expiresAt: toIso(r.expires_at == null ? null : Number(r.expires_at)),
        lastUsedAt: toIso(r.last_used_at == null ? null : Number(r.last_used_at)),
        devices: byKey.get(r.id) || [],
      })) });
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
    const now = nowSeconds();
    const result = await db.execute({
      sql: `SELECT
              COUNT(*) AS total,
              SUM(CASE WHEN revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN 1 ELSE 0 END) AS active,
              SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END) AS revoked,
              SUM(CASE WHEN revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ? THEN 1 ELSE 0 END) AS expired
            FROM activation_keys`,
      args: [now, now],
    });
    const devices = await db.execute('SELECT COUNT(*) AS c FROM devices');
    const row = result.rows[0];
    return res.json({
      ok: true,
      stats: {
        totalKeys: Number(row.total || 0),
        activeKeys: Number(row.active || 0),
        revokedKeys: Number(row.revoked || 0),
        expiredKeys: Number(row.expired || 0),
        totalDevices: Number(devices.rows[0].c || 0),
      },
    });
  });

  function keyStatus(row) {
    if (row.revoked_at != null) return 'revoked';
    if (row.expires_at != null && Number(row.expires_at) <= nowSeconds()) return 'expired';
    return 'active';
  }


  app.get('/admin/api/error-reports', requireAdmin, async (req, res) => {
    const result = await db.execute(
      'SELECT id, app_version, type, message, stack, created_at FROM error_reports ORDER BY id DESC LIMIT 100');
    return res.json({ ok: true, reports: result.rows.map((r) => ({
      id: Number(r.id), appVersion: r.app_version, type: r.type,
      message: r.message, stack: r.stack, createdAt: toIso(Number(r.created_at)),
    })) });
  });

  app.get('/admin/api/keys', requireAdmin, async (req, res) => {
    const keys = await db.execute('SELECT * FROM activation_keys ORDER BY created_at DESC');
    const devices = await db.execute('SELECT * FROM devices ORDER BY last_seen DESC');
    const devicesByKey = new Map();
    for (const device of devices.rows) {
      const list = devicesByKey.get(device.key_id) || [];
      list.push({
        installationId: device.installation_id,
        appVersion: device.app_version,
        deviceModel: device.device_model,
        firstSeen: toIso(Number(device.first_seen)),
        lastSeen: toIso(Number(device.last_seen)),
        lastIp: publicIpOrNull(device.last_ip),
        geoCity: device.geo_city || null,
        geoCountry: device.geo_country || null,
        hwid: device.hwid ? String(device.hwid).slice(0, 12) : null,
      });
      devicesByKey.set(device.key_id, list);
    }
    return res.json({
      ok: true,
      keys: keys.rows.map((row) => ({
        id: row.id,
        label: row.label,
        kind: row.kind === 'dev' ? 'dev' : 'normal',
        keyHint: row.key_hint,
        status: keyStatus(row),
        maxDevices: Number(row.max_devices),
        deviceCount: (devicesByKey.get(row.id) || []).length,
        devices: devicesByKey.get(row.id) || [],
        expiresAt: toIso(row.expires_at == null ? null : Number(row.expires_at)),
        revokedAt: toIso(row.revoked_at == null ? null : Number(row.revoked_at)),
        createdAt: toIso(Number(row.created_at)),
        lastUsedAt: toIso(row.last_used_at == null ? null : Number(row.last_used_at)),
      })),
    });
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
};
