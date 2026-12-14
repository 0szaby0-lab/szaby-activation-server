'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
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
      features: ['ads'],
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

  const activateLimiter = createRateLimiter({ limit: 10, windowMs: 60 * 1000 });
  const loginLimiter = createRateLimiter({ limit: 5, windowMs: 5 * 60 * 1000 });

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
      if (!activateLimiter(req.ip)) {
        return errorResponse(res, 429, 'rate_limited', 'Túl sok próbálkozás. Várj egy kicsit, majd próbáld újra.');
      }
      const { key, installationId, appVersion, deviceModel } = req.body || {};
      if (!validInstallationId(installationId)) {
        return errorResponse(res, 400, 'invalid_key', 'Érvénytelen aktiválási kérés.');
      }
      const keyRow = await findKeyByPlaintext(key);
      if (!keyRow) {
        await audit('activation_failed', null, 'invalid_key', req.ip);
        return errorResponse(res, 401, 'invalid_key', 'Érvénytelen aktiváló kulcs.');
      }
      const usability = keyUsabilityError(keyRow);
      if (usability) {
        await audit('activation_failed', keyRow.id, usability.error, req.ip);
        return errorResponse(res, usability.status, usability.error, usability.message);
      }

      const now = nowSeconds();
      const existing = await db.execute({
        sql: 'SELECT id FROM devices WHERE key_id = ? AND installation_id = ?',
        args: [keyRow.id, installationId],
      });
      if (existing.rows.length === 0) {
        const count = await db.execute({
          sql: 'SELECT COUNT(*) AS c FROM devices WHERE key_id = ?',
          args: [keyRow.id],
        });
        if (Number(count.rows[0].c) >= Number(keyRow.max_devices)) {
          await audit('activation_failed', keyRow.id, 'device_limit', req.ip);
          return errorResponse(
            res,
            409,
            'device_limit',
            'Ez a kulcs már eléri a maximális eszközszámot. Jelentkezz ki egy másik eszközön, vagy kérj új kulcsot.'
          );
        }
        await db.execute({
          sql: `INSERT INTO devices (id, key_id, installation_id, app_version, device_model, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)`,
          args: [
            crypto.randomUUID(),
            keyRow.id,
            installationId,
            cleanOptionalString(appVersion, 64),
            cleanOptionalString(deviceModel, 128),
            now,
            now,
          ],
        });
      } else {
        await db.execute({
          sql: 'UPDATE devices SET last_seen = ?, app_version = ?, device_model = ? WHERE id = ?',
          args: [
            now,
            cleanOptionalString(appVersion, 64),
            cleanOptionalString(deviceModel, 128),
            existing.rows[0].id,
          ],
        });
      }
      await db.execute({
        sql: 'UPDATE activation_keys SET last_used_at = ? WHERE id = ?',
        args: [now, keyRow.id],
      });
      await audit('activated', keyRow.id, installationId, req.ip);
      return successResponse(res, keyRow, installationId);
    } catch (err) {
      console.error('[SZABY] /api/activate hiba:', err);
      return errorResponse(res, 500, 'server_error', 'Szerverhiba. Próbáld újra később.');
    }
  });

  app.post('/api/validate', async (req, res) => {
    try {
      const { token, installationId, appVersion, deviceModel } = req.body || {};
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

      const device = await db.execute({
        sql: 'SELECT id FROM devices WHERE key_id = ? AND installation_id = ?',
        args: [keyRow.id, installationId],
      });
      if (device.rows.length === 0) {
        return errorResponse(res, 403, 'device_not_found', 'Ez az eszköz már nincs aktiválva ezzel a kulccsal.');
      }
      const now = nowSeconds();
      await db.execute({
        sql: 'UPDATE devices SET last_seen = ?, app_version = COALESCE(?, app_version), device_model = COALESCE(?, device_model) WHERE id = ?',
        args: [
          now,
          cleanOptionalString(appVersion, 64),
          cleanOptionalString(deviceModel, 128),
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
      await audit('deactivated', payload.sub, installationId, req.ip);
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
  app.get('/admin', (req, res) => res.sendFile(path.join(publicDir, 'admin.html')));
  app.use('/admin', express.static(publicDir, { index: false, maxAge: '1h' }));

  app.post('/admin/api/login', requireAdminHeader, async (req, res) => {
    if (!loginLimiter(req.ip)) {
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
      await audit('admin_login_failed', null, null, req.ip);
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
    await audit('admin_login', null, null, req.ip);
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
      });
      devicesByKey.set(device.key_id, list);
    }
    return res.json({
      ok: true,
      keys: keys.rows.map((row) => ({
        id: row.id,
        label: row.label,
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
    const { label, days, maxDevices } = req.body || {};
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
                  (id, key_hash, key_hint, label, max_devices, expires_at, revoked_at, created_at, last_used_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL)`,
          args: [
            id,
            hashKey(normalized, keyPepper),
            normalized.slice(-4),
            cleanLabel,
            parsedMaxDevices,
            parsedDays ? now + parsedDays * 86400 : null,
            now,
          ],
        });
        await audit('key_created', id, cleanLabel, req.ip);
        return res.status(201).json({
          ok: true,
          key: plaintextKey, // Csak most, egyszer jelenik meg!
          id,
          label: cleanLabel,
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
    await audit(action, keyRow.id, keyRow.label, req.ip);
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


  // --- APK feltolto: admin kod + darabolt feltoltes + GitHub release ---
  let uploadCode = null;
  let uploadCodeExpires = 0;
  const uploadDir = path.join(os.tmpdir(), 'szaby-upload');
  app.post('/admin/api/upload-code', requireAdmin, requireAdminHeader, (req, res) => {
    uploadCode = Array.from({length: 8}, () => KEY_ALPHABET[crypto.randomInt(KEY_ALPHABET.length)]).join('');
    uploadCodeExpires = Date.now() + 30 * 60 * 1000;
    res.json({ ok: true, code: uploadCode, githubTokenSet: Boolean(process.env.GITHUB_TOKEN) });
  });
  function checkUploadCode(req, res) {
    const code = String(req.headers['x-upload-code'] || '').toUpperCase();
    if (!uploadCode || Date.now() > uploadCodeExpires || code !== uploadCode) {
      errorResponse(res, 401, 'bad_code', 'Ervenytelen vagy lejart feltoltesi kod.');
      return false;
    }
    return true;
  }
  app.post('/api/upload-chunk', express.raw({ limit: '10mb', type: '*/*' }), (req, res) => {
    if (!checkUploadCode(req, res)) return;
    const name = String(req.query.name || '').replace(/[^A-Za-z0-9._-]/g, '');
    const index = Number(req.query.index);
    if (!name.endsWith('.apk') || !Number.isInteger(index) || index < 0 || index > 200) {
      return errorResponse(res, 400, 'bad_chunk', 'Hibas darab.');
    }
    fs.mkdirSync(uploadDir, { recursive: true });
    fs.writeFileSync(path.join(uploadDir, name + '.part' + index), req.body);
    res.json({ ok: true, index, bytes: req.body.length });
  });
  app.post('/api/upload-finish', async (req, res) => {
    if (!checkUploadCode(req, res)) return;
    try {
      const { name, total, tag, title, notes } = req.body || {};
      const safeName = String(name || '').replace(/[^A-Za-z0-9._-]/g, '');
      const count = Number(total);
      if (!safeName.endsWith('.apk') || !Number.isInteger(count) || count < 1 || !tag) {
        return errorResponse(res, 400, 'bad_finish', 'Hibas adatok.');
      }
      if (!process.env.GITHUB_TOKEN) {
        return errorResponse(res, 500, 'no_github_token', 'Nincs GITHUB_TOKEN beallitva a Renderen.');
      }
      const out = path.join(uploadDir, safeName);
      const ws = fs.createWriteStream(out);
      for (let i = 0; i < count; i++) {
        const part = path.join(uploadDir, safeName + '.part' + i);
        if (!fs.existsSync(part)) return errorResponse(res, 400, 'missing_part', 'Hianyzik a(z) ' + i + '. darab.');
        ws.write(fs.readFileSync(part));
        fs.unlinkSync(part);
      }
      await new Promise((resolve) => ws.end(resolve));
      const repo = process.env.GITHUB_REPO || '0szaby0-lab/szaby-activation-server';
      const gh = { Authorization: 'Bearer ' + process.env.GITHUB_TOKEN,
        Accept: 'application/vnd.github+json', 'User-Agent': 'szaby-activation' };
      let relRes = await fetch('https://api.github.com/repos/' + repo + '/releases/tags/' + tag, { headers: gh });
      let release;
      if (relRes.status === 404) {
        relRes = await fetch('https://api.github.com/repos/' + repo + '/releases', {
          method: 'POST', headers: { ...gh, 'Content-Type': 'application/json' },
          body: JSON.stringify({ tag_name: tag, name: title || tag, body: notes || '' }),
        });
      }
      release = await relRes.json();
      if (!relRes.ok) return errorResponse(res, 502, 'github_error', 'GitHub hiba: ' + (release.message || relRes.status));
      for (const asset of release.assets || []) {
        if (asset.name === safeName) {
          await fetch('https://api.github.com/repos/' + repo + '/releases/assets/' + asset.id,
            { method: 'DELETE', headers: gh });
        }
      }
      const size = fs.statSync(out).size;
      const upRes = await fetch('https://uploads.github.com/repos/' + repo + '/releases/'
        + release.id + '/assets?name=' + encodeURIComponent(safeName), {
        method: 'POST',
        headers: { ...gh, 'Content-Type': 'application/vnd.android.package-archive', 'Content-Length': size },
        body: fs.createReadStream(out), duplex: 'half',
      });
      const up = await upRes.json();
      fs.unlinkSync(out);
      if (!upRes.ok) return errorResponse(res, 502, 'github_upload_error', 'GitHub feltoltesi hiba: ' + (up.message || upRes.status));
      uploadCode = null;
      res.json({ ok: true, url: release.html_url, asset: up.name, size });
    } catch (err) {
      console.error('[SZABY] Feltoltesi hiba:', err);
      return errorResponse(res, 500, 'upload_error', 'Feltoltesi hiba: ' + err.message);
    }
  });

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
