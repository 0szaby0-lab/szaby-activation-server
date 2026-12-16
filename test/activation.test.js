'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createApp } = require('../src/app');

let server;
let baseUrl;
let adminCookie;
let createdKey;
let createdKeyId;
let activationToken;

const DEVICE_1 = 'installation-aaaa-1111';
const DEVICE_2 = 'installation-bbbb-2222';

async function request(pathname, { method = 'GET', body, cookie, adminHeader = true } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (adminHeader) headers['X-Admin-Request'] = '1';
  if (cookie) headers.Cookie = cookie;
  const response = await fetch(baseUrl + pathname, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  return { status: response.status, data, headers: response.headers };
}

test.before(async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'szaby-activation-test-'));
  const { app } = await createApp({
    databaseUrl: `file:${path.join(tmpDir, 'test.db')}`,
    adminPassword: 'teszt-jelszo',
    nodeEnv: 'test',
  });
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(() => server.close());

test('GET /health és /api/public-key működik', async () => {
  const health = await request('/health');
  assert.equal(health.status, 200);
  assert.equal(health.data.ok, true);

  const publicKey = await request('/api/public-key');
  assert.equal(publicKey.data.ok, true);
  assert.equal(publicKey.data.algorithm, 'ES256');
  const keyObject = crypto.createPublicKey({
    key: Buffer.from(publicKey.data.publicKey, 'base64'),
    format: 'der',
    type: 'spki',
  });
  assert.equal(keyObject.asymmetricKeyType, 'ec');
});

test('admin API bejelentkezés nélkül elutasít', async () => {
  const res = await request('/admin/api/keys');
  assert.equal(res.status, 401);
});

test('admin bejelentkezés + kulcs létrehozása', async () => {
  const badLogin = await request('/admin/api/login', {
    method: 'POST',
    body: { password: 'rossz' },
  });
  assert.equal(badLogin.status, 401);

  const login = await request('/admin/api/login', {
    method: 'POST',
    body: { password: 'teszt-jelszo' },
  });
  assert.equal(login.status, 200);
  assert.equal(login.data.ok, true);
  adminCookie = login.headers.get('set-cookie').split(';')[0];
  assert.match(adminCookie, /^szaby_admin_session=/);

  const created = await request('/admin/api/keys', {
    method: 'POST',
    cookie: adminCookie,
    body: { label: 'Teszt Pisti', days: 365, maxDevices: 1 },
  });
  assert.equal(created.status, 201);
  assert.match(created.data.key, /^SZABY-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  createdKey = created.data.key;
  createdKeyId = created.data.id;

  // A listában a nyers kulcs nem szerepelhet, csak a vége.
  const list = await request('/admin/api/keys', { cookie: adminCookie });
  assert.equal(list.data.keys.length, 1);
  assert.equal(list.data.keys[0].keyHint, createdKey.slice(-4));
  assert.ok(!JSON.stringify(list.data).includes(createdKey));
});

test('aktiválás érvényes kulccsal', async () => {
  const res = await request('/api/activate', {
    method: 'POST',
    body: { key: createdKey, installationId: DEVICE_1, appVersion: '1.0', deviceModel: 'Pixel 8' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.data.ok, true);
  assert.ok(res.data.token);
  assert.ok(res.data.publicKey);
  assert.ok(res.data.expiresAt);
  assert.ok(res.data.graceUntil);
  assert.equal(res.data.key.label, 'Teszt Pisti');
  assert.equal(res.data.key.maxDevices, 1);
  activationToken = res.data.token;
});

test('második eszköz elutasítva 1-es limitnél', async () => {
  const res = await request('/api/activate', {
    method: 'POST',
    body: { key: createdKey, installationId: DEVICE_2 },
  });
  assert.equal(res.status, 409);
  assert.equal(res.data.error, 'device_limit');
});

test('validate friss tokent ad, aláírás ellenőrizhető a nyilvános kulccsal', async () => {
  const res = await request('/api/validate', {
    method: 'POST',
    body: { token: activationToken, installationId: DEVICE_1 },
  });
  assert.equal(res.status, 200);
  assert.equal(res.data.ok, true);

  const [payloadB64, signatureB64] = res.data.token.split('.');
  const publicKey = crypto.createPublicKey({
    key: Buffer.from(res.data.publicKey, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const valid = crypto.verify(
    'sha256',
    Buffer.from(payloadB64),
    { key: publicKey, dsaEncoding: 'der' },
    Buffer.from(signatureB64, 'base64url')
  );
  assert.equal(valid, true);

  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  assert.equal(payload.iss, 'szaby-activation');
  assert.equal(payload.aud, 'morphe-youtube-ads');
  assert.equal(payload.sub, createdKeyId);
  assert.equal(payload.installationId, DEVICE_1);
  assert.deepEqual(payload.features, ['ads']);
  assert.ok(payload.exp > payload.iat);
  assert.ok(payload.graceUntil >= payload.exp);
  activationToken = res.data.token;
});

test('rossz kulcs elutasítva', async () => {
  const res = await request('/api/activate', {
    method: 'POST',
    body: { key: 'SZABY-0000-0000-0000-0000', installationId: 'installation-cccc-3333' },
  });
  assert.equal(res.status, 401);
  assert.equal(res.data.error, 'invalid_key');
});

test('deactivate felszabadítja az eszközhelyet', async () => {
  const res = await request('/api/deactivate', {
    method: 'POST',
    body: { token: activationToken, installationId: DEVICE_1 },
  });
  assert.equal(res.data.ok, true);

  // Most már a második eszköz is aktiválhat.
  const second = await request('/api/activate', {
    method: 'POST',
    body: { key: createdKey, installationId: DEVICE_2 },
  });
  assert.equal(second.status, 200);
  activationToken = second.data.token;
});

test('visszavonás után a validate elbukik', async () => {
  const revoke = await request(`/admin/api/keys/${createdKeyId}/revoke`, {
    method: 'POST',
    cookie: adminCookie,
    body: {},
  });
  assert.equal(revoke.data.ok, true);

  const res = await request('/api/validate', {
    method: 'POST',
    body: { token: activationToken, installationId: DEVICE_2 },
  });
  assert.equal(res.status, 403);
  assert.equal(res.data.error, 'key_revoked');

  const stats = await request('/admin/api/stats', { cookie: adminCookie });
  assert.equal(stats.data.stats.totalKeys, 1);
  assert.equal(stats.data.stats.revokedKeys, 1);
  assert.equal(stats.data.stats.totalDevices, 1);
});

test('dev kulcs fő és dev csatornán is, normál kulcs dev csatornán nem', async () => {
  const devKey = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'dev teszt', days: 30, maxDevices: 1, kind: 'dev' },
  });
  assert.equal(devKey.status, 201);
  assert.equal(devKey.data.kind, 'dev');
  const mainTry = await request('/api/activate', {
    method: 'POST',
    body: { key: devKey.data.key, installationId: 'installation-dev-3333' },
  });
  assert.equal(mainTry.status, 200);
  const mainPayload = JSON.parse(Buffer.from(mainTry.data.token.split('.')[0], 'base64url').toString());
  assert.equal(mainPayload.kind, 'dev');
  assert.ok(mainPayload.features.includes('dev'));
  const devTry = await request('/api/activate', {
    method: 'POST',
    body: { key: devKey.data.key, installationId: 'installation-dev-3333', channel: 'dev' },
  });
  assert.equal(devTry.status, 200);
  const payload = JSON.parse(Buffer.from(devTry.data.token.split('.')[0], 'base64url').toString());
  assert.equal(payload.kind, 'dev');
  assert.ok(payload.features.includes('dev'));
  const normalKey = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'normal teszt', days: 30, maxDevices: 1 },
  });
  const normalInDev = await request('/api/activate', {
    method: 'POST',
    body: { key: normalKey.data.key, installationId: 'installation-dev-4444', channel: 'dev' },
  });
  assert.equal(normalInDev.status, 403);
  assert.equal(normalInDev.data.error, 'wrong_channel');
});
