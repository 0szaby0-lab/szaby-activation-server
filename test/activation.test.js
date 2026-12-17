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

async function request(pathname, { method = 'GET', body, cookie, adminHeader = true, extraHeaders } = {}) {
  const headers = { 'Content-Type': 'application/json', ...(extraHeaders || {}) };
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
    activateLimit: 100,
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

test('hibajelentés csak dev tokennel, adminban látszik', async () => {
  const devKey = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'dev hiba', days: 30, maxDevices: 1, kind: 'dev' },
  });
  const act = await request('/api/activate', {
    method: 'POST',
    body: { key: devKey.data.key, installationId: 'installation-dev-5555' },
  });
  assert.equal(act.status, 200);
  const ok = await request('/api/error-report', {
    method: 'POST',
    body: { token: act.data.token, appVersion: '1.3', type: 'crash', message: 'teszt hiba', stack: 'sor1' },
  });
  assert.equal(ok.status, 200);
  const bad = await request('/api/error-report', {
    method: 'POST',
    body: { token: 'rossz.token', type: 'crash', message: 'x' },
  });
  assert.equal(bad.status, 403);
  const list = await request('/admin/api/error-reports', { cookie: adminCookie });
  assert.equal(list.status, 200);
  assert.ok(list.data.reports.some((r) => r.message === 'teszt hiba' && r.type === 'crash'));
});

test('HWID kötés: másik eszköz elutasítva, újratelepítés ugyanazon HWID-vel ok', async () => {
  const k = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'hwid teszt', days: 30, maxDevices: 1 },
  });
  const hwidA = 'a'.repeat(64);
  const hwidB = 'b'.repeat(64);
  const first = await request('/api/activate', {
    method: 'POST',
    body: { key: k.data.key, installationId: 'installation-hwid-1111', hwid: hwidA },
  });
  assert.equal(first.status, 200);
  const other = await request('/api/activate', {
    method: 'POST',
    body: { key: k.data.key, installationId: 'installation-hwid-2222', hwid: hwidB },
  });
  assert.equal(other.status, 409); // device_limit: 1 eszköz = 1 kulcs
  const mismatch = await request('/api/validate', {
    method: 'POST',
    body: { token: first.data.token, installationId: 'installation-hwid-1111', hwid: hwidB },
  });
  assert.equal(mismatch.status, 403);
  assert.equal(mismatch.data.error, 'device_mismatch');
  const reinstall = await request('/api/activate', {
    method: 'POST',
    body: { key: k.data.key, installationId: 'installation-hwid-3333', hwid: hwidA },
  });
  assert.equal(reinstall.status, 200);
  const keys = await request('/admin/api/keys', { cookie: adminCookie });
  const row = keys.data.keys.find((x) => x.label === 'hwid teszt');
  assert.equal(row.deviceCount, 1);
  assert.equal(row.devices[0].lastIp, null); // helyi/belső IP nem látszik
  assert.ok(row.devices[0].lastSeen);
  assert.equal(row.devices[0].hwid, 'aaaaaaaaaaaa');
});

test('felhasználólista csak dev tokennel', async () => {
  const devKey = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'dev lista', days: 30, maxDevices: 1, kind: 'dev' },
  });
  const act = await request('/api/activate', {
    method: 'POST',
    body: { key: devKey.data.key, installationId: 'installation-dev-6666', hwid: 'c'.repeat(64) },
  });
  const list = await request('/api/dev/users', {
    method: 'POST', body: { token: act.data.token },
  });
  assert.equal(list.status, 200);
  const me = list.data.users.find((u) => u.label === 'dev lista');
  assert.ok(me);
  assert.equal(me.devices[0].hwid, 'cccccccccccc');
  assert.equal(me.devices[0].lastIp, null); // helyi/belső IP nem látszik
  const bad = await request('/api/dev/users', {
    method: 'POST', body: { token: 'rossz.token' },
  });
  assert.equal(bad.status, 403);
});

test('dev kulcskezelés: létrehozás, hosszabbítás, visszavonás, eszköz törlés, törlés', async () => {
  const devKey = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'dev kezelo', days: 30, maxDevices: 1, kind: 'dev' },
  });
  const act = await request('/api/activate', {
    method: 'POST',
    body: { key: devKey.data.key, installationId: 'installation-dev-7777' },
  });
  const token = act.data.token;

  // Rossz tokennel minden elutasítva.
  const bad = await request('/api/dev/keys', {
    method: 'POST', body: { token: 'rossz.token', label: 'x' },
  });
  assert.equal(bad.status, 403);

  // Kulcs létrehozása dev tokennel (meghívó).
  const created = await request('/api/dev/keys', {
    method: 'POST', body: { token, label: 'meghivott', days: 30, maxDevices: 1, kind: 'normal' },
  });
  assert.equal(created.status, 201);
  assert.match(created.data.key, /^SZABY-/);
  const id = created.data.id;

  // Lista tartalmazza id-val.
  const list = await request('/api/dev/users', { method: 'POST', body: { token } });
  const row = list.data.users.find((u) => u.id === id);
  assert.ok(row);
  assert.equal(row.label, 'meghivott');

  // Aktiválás + eszköz törlés.
  const userAct = await request('/api/activate', {
    method: 'POST', body: { key: created.data.key, installationId: 'installation-user-8888' },
  });
  assert.equal(userAct.status, 200);
  const reset = await request(`/api/dev/keys/${id}/reset-devices`, {
    method: 'POST', body: { token },
  });
  assert.equal(reset.status, 200);

  // Hosszabbítás + visszavonás + újraaktiválás.
  const extend = await request(`/api/dev/keys/${id}/extend`, {
    method: 'POST', body: { token, days: 30 },
  });
  assert.equal(extend.status, 200);
  const revoke = await request(`/api/dev/keys/${id}/revoke`, {
    method: 'POST', body: { token },
  });
  assert.equal(revoke.status, 200);
  const reactivate = await request(`/api/dev/keys/${id}/reactivate`, {
    method: 'POST', body: { token },
  });
  assert.equal(reactivate.status, 200);

  // Törlés.
  const del = await request(`/api/dev/keys/${id}/delete`, {
    method: 'POST', body: { token },
  });
  assert.equal(del.status, 200);
  const list2 = await request('/api/dev/users', { method: 'POST', body: { token } });
  assert.ok(!list2.data.users.some((u) => u.id === id));
});

test('valódi kliens IP X-Forwarded-Forból, belső proxy cím nélkül', async () => {
  const devKey = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'ip teszt', days: 30, maxDevices: 1, kind: 'dev' },
  });
  const act = await request('/api/activate', {
    method: 'POST',
    body: { key: devKey.data.key, installationId: 'installation-ip-9999' },
    extraHeaders: { 'X-Forwarded-For': '203.0.113.7, 10.30.255.37' },
  });
  assert.equal(act.status, 200);
  const list = await request('/api/dev/users', {
    method: 'POST', body: { token: act.data.token },
  });
  const me = list.data.users.find((u) => u.label === 'ip teszt');
  assert.equal(me.devices[0].lastIp, '203.0.113.7');
});

test('támogatók lista: csak aktív, aktivált normál kulcs neve, adat nélkül', async () => {
  const buyer = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'Tamogato Teszt', days: 30, maxDevices: 1, kind: 'normal' },
  });
  // Not activated yet: must not appear.
  let list = await request('/api/supporters');
  assert.equal(list.status, 200);
  assert.ok(!list.data.supporters.includes('Tamogato Teszt'));
  const act = await request('/api/activate', {
    method: 'POST',
    body: { key: buyer.data.key, installationId: 'installation-supporter-1' },
  });
  assert.equal(act.status, 200);
  list = await request('/api/supporters');
  assert.ok(list.data.supporters.includes('Tamogato Teszt'));
  assert.equal(list.data.total, list.data.supporters.length);
  // Names only: no key/device/IP fields anywhere in the payload.
  assert.ok(!JSON.stringify(list.data).includes('SZABY-'));
  assert.ok(!JSON.stringify(list.data).includes('installation-supporter'));
  // Dev keys never appear as supporters.
  assert.ok(!list.data.supporters.includes('dev lista'));
});
