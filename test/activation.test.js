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

test('admin audit/overview/devices: auth nélkül 401, bejelentkezve teljes adat', async () => {
  for (const path of ['/admin/api/audit', '/admin/api/overview', '/admin/api/devices']) {
    const denied = await request(path);
    assert.equal(denied.status, 401, `${path} auth nélkül 401`);
  }

  const overview = await request('/admin/api/overview', { cookie: adminCookie });
  assert.equal(overview.status, 200);
  const s = overview.data.stats;
  for (const field of ['totalKeys', 'activeKeys', 'revokedKeys', 'expiredKeys', 'devKeys',
    'totalDevices', 'activeDevicesToday', 'activeDevices7d', 'errorReports',
    'supporters', 'serverTime', 'uptimeSeconds']) {
    assert.ok(field in s, `stats.${field} létezik`);
  }
  assert.ok(s.totalKeys >= 1);
  assert.ok(s.devKeys >= 1);
  assert.ok(s.totalDevices >= 1);
  assert.ok(s.activeDevicesToday >= 1);
  assert.ok(s.errorReports >= 1);
  assert.ok(s.supporters >= 1);
  assert.ok(overview.data.server.uptimeSeconds >= 0);
  assert.ok(overview.data.server.time);

  // A régi stats végpont is a bővített mezőket adja (kompatibilitás).
  const stats = await request('/admin/api/stats', { cookie: adminCookie });
  assert.equal(stats.data.stats.totalKeys, s.totalKeys);
  assert.ok('devKeys' in stats.data.stats);

  const audit = await request('/admin/api/audit', { cookie: adminCookie });
  assert.equal(audit.status, 200);
  assert.ok(Array.isArray(audit.data.audit));
  assert.ok(audit.data.audit.length >= 1);
  const created = audit.data.audit.find((a) => a.action === 'key_created' && a.keyLabel);
  assert.ok(created, 'audit kulcs címkével joinolva');
  assert.ok(created.keyHint);
  assert.ok(created.createdAt);

  const devices = await request('/admin/api/devices', { cookie: adminCookie });
  assert.equal(devices.status, 200);
  assert.ok(devices.data.devices.length >= 1);
  const dev = devices.data.devices[0];
  assert.ok('keyLabel' in dev && 'firstSeen' in dev && 'lastSeen' in dev);
  assert.ok('installationId' in dev && 'hwidFull' in dev && 'lastIp' in dev);

  // Kulcslista bővített mezői.
  const keys = await request('/admin/api/keys', { cookie: adminCookie });
  const withDevice = keys.data.keys.find((k) => k.deviceCount > 0);
  assert.ok(withDevice.createdAt);
  assert.ok('lastUsedAt' in withDevice && 'maxDevices' in withDevice);
  assert.ok(withDevice.devices[0].firstSeen);
  assert.ok(withDevice.devices[0].installationId);
  assert.ok('hwidFull' in withDevice.devices[0]);
});

test('dev overview: dev token nélkül 403, dev tokennel minden egyben', async () => {
  const bad = await request('/api/dev/overview', {
    method: 'POST', body: { token: 'rossz.token' },
  });
  assert.equal(bad.status, 403);
  assert.equal(bad.data.error, 'dev_only');

  const noToken = await request('/api/dev/overview', { method: 'POST', body: {} });
  assert.equal(noToken.status, 403);

  const devKey = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'dev overview', days: 30, maxDevices: 1, kind: 'dev' },
  });
  const act = await request('/api/activate', {
    method: 'POST',
    body: { key: devKey.data.key, installationId: 'installation-dev-overview', hwid: 'd'.repeat(64) },
  });
  assert.equal(act.status, 200);

  const overview = await request('/api/dev/overview', {
    method: 'POST', body: { token: act.data.token },
  });
  assert.equal(overview.status, 200);
  assert.ok(Array.isArray(overview.data.users));
  assert.ok(Array.isArray(overview.data.errorReports));
  assert.ok(Array.isArray(overview.data.audit));
  assert.ok(overview.data.stats.totalKeys >= 1);
  assert.ok('devKeys' in overview.data.stats);
  assert.ok(overview.data.server.time);
  const me = overview.data.users.find((u) => u.label === 'dev overview');
  assert.ok(me);
  assert.ok(me.createdAt);
  assert.equal(me.deviceCount, 1);
  assert.equal(me.devices[0].hwid, 'dddddddddddd');
  assert.equal(me.devices[0].hwidFull, 'd'.repeat(64));
  assert.ok(me.devices[0].firstSeen);
  assert.equal(me.devices[0].installationId, 'installation-dev-overview');
  // A régi dev users végpont is működik tovább, bővített mezőkkel.
  const users = await request('/api/dev/users', {
    method: 'POST', body: { token: act.data.token },
  });
  assert.equal(users.status, 200);
  assert.ok(users.data.users.find((u) => u.label === 'dev overview').createdAt);
});

test('heartbeat: ismeretlen eszköz nem hoz létre sort, ismert online + frissítés állapot', async () => {
  const unknown = await request('/api/heartbeat', {
    method: 'POST',
    body: { installationId: 'installation-unknown-1', appVersion: '2.0', channel: 'main' },
  });
  assert.equal(unknown.status, 200);
  assert.equal(unknown.data.ok, true);
  assert.equal(unknown.data.known, false);
  assert.equal(unknown.data.latestMain, '2.2');
  assert.equal(unknown.data.latestDev, '2.7');
  assert.equal(unknown.data.updateStatus, 'update_available');

  const bad = await request('/api/heartbeat', {
    method: 'POST', body: { installationId: 'x' },
  });
  assert.equal(bad.status, 400);

  const key = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'heartbeat teszt', days: 30, maxDevices: 1 },
  });
  const act = await request('/api/activate', {
    method: 'POST',
    body: { key: key.data.key, installationId: 'installation-heartbeat-1', appVersion: '2.0', channel: 'main', deviceModel: 'Pixel 9' },
  });
  assert.equal(act.status, 200);
  assert.equal(act.data.latestMain, '2.2');
  assert.equal(act.data.updateStatus, 'update_available');

  const hb = await request('/api/heartbeat', {
    method: 'POST',
    body: { installationId: 'installation-heartbeat-1', appVersion: '2.2', channel: 'main' },
  });
  assert.equal(hb.data.known, true);
  assert.equal(hb.data.updateStatus, 'up_to_date');

  const devices = await request('/admin/api/devices', { cookie: adminCookie });
  const dev = devices.data.devices.find((d) => d.installationId === 'installation-heartbeat-1');
  assert.ok(dev);
  assert.equal(dev.online, true);
  assert.equal(dev.channel, 'main');
  assert.equal(dev.appVersion, '2.2');
  assert.equal(dev.updateStatus, 'up_to_date');
  assert.equal(dev.latestVersion, '2.2');
  assert.ok(dev.lastHeartbeat);
  assert.ok('geoLat' in dev && 'geoLon' in dev && 'geoCountryCode' in dev);
  // Ismeretlen heartbeat nem lett eszköz sor.
  assert.ok(!devices.data.devices.some((d) => d.installationId === 'installation-unknown-1'));

  const overview = await request('/admin/api/overview', { cookie: adminCookie });
  assert.ok(overview.data.stats.onlineDevices >= 1);
  assert.equal(overview.data.latestMain, '2.2');
  assert.equal(overview.data.latestDev, '2.7');
});

test('élő néző + legnézettebb videó dedupe + ország lista', async () => {
  const hb1 = await request('/api/heartbeat', {
    method: 'POST',
    body: {
      installationId: 'installation-heartbeat-1', appVersion: '2.1', channel: 'main',
      nowPlaying: { videoId: 'dQw4w9WgXcQ', title: 'Teszt videó', playing: true },
    },
  });
  assert.equal(hb1.status, 200);
  // Ugyanaz a videó 5 percen belül újra: nem duplázódik a nézés.
  await request('/api/heartbeat', {
    method: 'POST',
    body: {
      installationId: 'installation-heartbeat-1', appVersion: '2.1', channel: 'main',
      nowPlaying: { videoId: 'dQw4w9WgXcQ', title: 'Teszt videó', playing: true },
    },
  });
  // Kulcs nélküli élő néző is számol.
  await request('/api/heartbeat', {
    method: 'POST',
    body: {
      installationId: 'installation-unknown-live', appVersion: '2.1', channel: 'main',
      nowPlaying: { videoId: 'abcDEF12345', title: 'Másik videó', playing: true },
    },
  });

  const overview = await request('/admin/api/overview', { cookie: adminCookie });
  assert.ok(overview.data.stats.liveViewers >= 2);
  assert.equal(overview.data.live.count, overview.data.stats.liveViewers);
  const mine = overview.data.live.viewers.find((v) => v.installationId === 'installation-heartbeat-1');
  assert.ok(mine);
  assert.equal(mine.known, true);
  assert.equal(mine.videoId, 'dQw4w9WgXcQ');
  assert.equal(mine.title, 'Teszt videó');
  assert.equal(mine.keyLabel, 'heartbeat teszt');
  const guest = overview.data.live.viewers.find((v) => v.installationId === 'installation-unknown-live');
  assert.ok(guest);
  assert.equal(guest.known, false);

  const top = overview.data.topVideos.find((v) => v.videoId === 'dQw4w9WgXcQ');
  assert.ok(top);
  assert.equal(top.views, 1); // dedupe
  assert.equal(top.viewers, 1);
  assert.equal(top.title, 'Teszt videó');
  assert.ok(top.lastWatchedAt);

  assert.ok(Array.isArray(overview.data.countries));
  const totalDevices = overview.data.countries.reduce((sum, c) => sum + c.devices, 0);
  assert.equal(totalDevices, overview.data.stats.totalDevices);
  for (const c of overview.data.countries) {
    assert.ok('country' in c && 'online' in c && 'liveViewers' in c && Array.isArray(c.cities));
  }

  // Leállítás: playing=false -> kikerül az élő listából.
  await request('/api/heartbeat', {
    method: 'POST',
    body: { installationId: 'installation-heartbeat-1', appVersion: '2.1', channel: 'main', nowPlaying: null },
  });
  const after = await request('/admin/api/overview', { cookie: adminCookie });
  assert.ok(!after.data.live.viewers.some((v) => v.installationId === 'installation-heartbeat-1'));
});

test('reklám statisztika: events + számlálók, aggregálás, eszközönként', async () => {
  const events = await request('/api/ad-stats', {
    method: 'POST',
    body: {
      installationId: 'installation-heartbeat-1',
      events: [
        { type: 'impression', network: 'hilltop' },
        { type: 'impression', network: 'hilltop', count: 2 },
        { type: 'skip', network: 'hilltop' },
        { type: 'impression', network: 'promo' },
        { type: 'complete', network: 'promo' },
        { type: 'rossz', network: 'hilltop' },
      ],
    },
  });
  assert.equal(events.status, 200);
  assert.equal(events.data.accepted, 6);

  const counters = await request('/api/ad-stats', {
    method: 'POST',
    body: { installationId: 'installation-unknown-ads', hilltopShown: 4, promoShown: 1, skipped: 2 },
  });
  assert.equal(counters.status, 200);
  assert.equal(counters.data.accepted, 7);

  const bad = await request('/api/ad-stats', {
    method: 'POST', body: { installationId: 'installation-heartbeat-1', events: [] },
  });
  assert.equal(bad.status, 400);

  const overview = await request('/admin/api/overview', { cookie: adminCookie });
  const ads = overview.data.adStats;
  assert.equal(ads.byNetwork.hilltop.impressions, 7);
  assert.equal(ads.byNetwork.promo.impressions, 2);
  assert.equal(ads.total.impressions, 9);
  assert.equal(ads.total.skipped, 3);
  assert.equal(ads.total.completed, 1);
  assert.equal(ads.today.impressions, 9);
  assert.equal(ads.last7Days.impressions, 9);
  assert.equal(ads.daily.length, 7);
  assert.ok(ads.byNetwork.hilltop.skipRate > 0);
  assert.equal(overview.data.stats.adStats.total.impressions, 9);

  const devices = await request('/admin/api/devices', { cookie: adminCookie });
  const dev = devices.data.devices.find((d) => d.installationId === 'installation-heartbeat-1');
  assert.equal(dev.adImpressions, 4);
  assert.equal(dev.adStats.hilltop, 3);
  assert.equal(dev.adStats.promo, 1);
  assert.equal(dev.adStats.skipped, 1);
});

test('üzenetek: admin küldés, app lekérés célzás + lastMessageId, törlés, dev küldés', async () => {
  const denied = await request('/admin/api/messages', {
    method: 'POST', body: { targetType: 'all', title: 'x', body: 'y' },
  });
  assert.equal(denied.status, 401);

  const keys = await request('/admin/api/keys', { cookie: adminCookie });
  const targetKey = keys.data.keys.find((k) => k.label === 'heartbeat teszt');
  assert.ok(targetKey);

  const all = await request('/admin/api/messages', {
    method: 'POST', cookie: adminCookie,
    body: { targetType: 'all', title: 'Mindenkinek', body: 'Szia mindenkinek!', expiresInDays: 7 },
  });
  assert.equal(all.status, 201);
  // Mode nélkül régi viselkedés: dialog.
  assert.equal(all.data.message.mode, 'dialog');

  const both = await request('/admin/api/messages', {
    method: 'POST', cookie: adminCookie,
    body: { targetType: 'all', title: 'Mindketto', body: 'Ablak es ertesites', mode: 'both', expiresInDays: 7 },
  });
  assert.equal(both.status, 201);
  assert.equal(both.data.message.mode, 'both');

  const notifOnly = await request('/admin/api/messages', {
    method: 'POST', cookie: adminCookie,
    body: { targetType: 'installation', targetId: 'installation-heartbeat-1', title: 'Csak ertesites', body: 'Notif', mode: 'notification' },
  });
  assert.equal(notifOnly.status, 201);
  assert.equal(notifOnly.data.message.mode, 'notification');

  const badMode = await request('/admin/api/messages', {
    method: 'POST', cookie: adminCookie,
    body: { targetType: 'all', title: 'x', body: 'y', mode: 'popup' },
  });
  assert.equal(badMode.status, 400);
  const forKey = await request('/admin/api/messages', {
    method: 'POST', cookie: adminCookie,
    body: { targetType: 'key', targetId: targetKey.id, title: 'Csak neked', body: 'Titkos üzenet' },
  });
  assert.equal(forKey.status, 201);
  assert.equal(forKey.data.message.targetLabel.includes('heartbeat teszt'), true);

  const badKey = await request('/admin/api/messages', {
    method: 'POST', cookie: adminCookie,
    body: { targetType: 'key', targetId: 'nincs-ilyen', title: 'x', body: 'y' },
  });
  assert.equal(badKey.status, 404);

  // A célzott eszköz mindkettőt megkapja.
  const mine = await request('/api/messages', {
    method: 'POST', body: { installationId: 'installation-heartbeat-1' },
  });
  assert.equal(mine.status, 200);
  const titles = mine.data.messages.map((m) => m.title);
  assert.ok(titles.includes('Mindenkinek'));
  assert.ok(titles.includes('Csak neked'));
  assert.ok(mine.data.messages[0].createdAt);

  // Idegen eszköz csak a mindenki-üzenetet kapja.
  const other = await request('/api/messages', {
    method: 'POST', body: { installationId: 'installation-unknown-1' },
  });
  assert.deepEqual(other.data.messages.map((m) => m.title), ['Mindenkinek', 'Mindketto']);
  assert.equal(other.data.messages.find((m) => m.title === 'Mindketto').mode, 'both');
  assert.equal(other.data.messages.find((m) => m.title === 'Mindenkinek').mode, 'dialog');

  // lastMessageId: csak az újabbak.
  const newer = await request('/api/messages', {
    method: 'POST',
    body: { installationId: 'installation-heartbeat-1', lastMessageId: all.data.message.id },
  });
  assert.deepEqual(newer.data.messages.map((m) => m.title), ['Mindketto', 'Csak ertesites', 'Csak neked']);
  assert.equal(newer.data.messages[1].mode, 'notification');

  // Dev tokennel küldés + overview lista.
  const devKey = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'dev uzenet', days: 30, maxDevices: 1, kind: 'dev' },
  });
  const devAct = await request('/api/activate', {
    method: 'POST',
    body: { key: devKey.data.key, installationId: 'installation-dev-msg-1', channel: 'dev', appVersion: '2.6' },
  });
  const devBad = await request('/api/dev/messages', {
    method: 'POST', body: { token: 'rossz.token', targetType: 'all', title: 'x', body: 'y' },
  });
  assert.equal(devBad.status, 403);
  const devSent = await request('/api/dev/messages', {
    method: 'POST',
    body: { token: devAct.data.token, targetType: 'installation', targetId: 'installation-heartbeat-1', title: 'Dev üzenet', body: 'Eszközre', mode: 'both' },
  });
  assert.equal(devSent.status, 201);
  assert.equal(devSent.data.message.mode, 'both');

  const devOverview = await request('/api/dev/overview', {
    method: 'POST', body: { token: devAct.data.token },
  });
  assert.ok(devOverview.data.messages.some((m) => m.title === 'Dev üzenet'));
  assert.ok(Array.isArray(devOverview.data.expiringSoon));
  assert.ok(devOverview.data.adStats.total.impressions >= 9);
  assert.ok(Array.isArray(devOverview.data.topVideos));
  assert.ok(Array.isArray(devOverview.data.countries));
  assert.equal(devOverview.data.latestDev, '2.7');

  // Törlés adminból: utána az app nem kapja meg.
  const del = await request(`/admin/api/messages/${forKey.data.message.id}`, {
    method: 'DELETE', cookie: adminCookie,
  });
  assert.equal(del.status, 200);
  const afterDelete = await request('/api/messages', {
    method: 'POST', body: { installationId: 'installation-heartbeat-1' },
  });
  assert.ok(!afterDelete.data.messages.some((m) => m.title === 'Csak neked'));
  const delAgain = await request(`/admin/api/messages/${forKey.data.message.id}`, {
    method: 'DELETE', cookie: adminCookie,
  });
  assert.equal(delAgain.status, 404);
});

test('lejáró kulcs figyelmeztetés + legújabb verzió állítás', async () => {
  const soon = await request('/admin/api/keys', {
    method: 'POST', cookie: adminCookie,
    body: { label: 'hamar lejar', days: 3, maxDevices: 1 },
  });
  assert.equal(soon.status, 201);
  const overview = await request('/admin/api/overview', { cookie: adminCookie });
  const entry = overview.data.expiringSoon.find((k) => k.id === soon.data.id);
  assert.ok(entry);
  assert.equal(entry.label, 'hamar lejar');
  assert.ok(entry.daysLeft >= 1 && entry.daysLeft <= 3);
  assert.ok(overview.data.stats.keysExpiringSoon >= 1);
  assert.equal(overview.data.stats.expiringSoonCount, overview.data.stats.keysExpiringSoon);

  const badVersion = await request('/admin/api/latest-versions', {
    method: 'POST', cookie: adminCookie, body: { latestMain: 'abc' },
  });
  assert.equal(badVersion.status, 400);

  const set = await request('/admin/api/latest-versions', {
    method: 'POST', cookie: adminCookie, body: { latestMain: '2.2' },
  });
  assert.equal(set.status, 200);
  assert.equal(set.data.latestMain, '2.2');
  const hb = await request('/api/heartbeat', {
    method: 'POST',
    body: { installationId: 'installation-heartbeat-1', appVersion: '2.1', channel: 'main' },
  });
  assert.equal(hb.data.updateStatus, 'update_available');
  assert.equal(hb.data.latestVersion, '2.2');

  // Visszaállítás az alap értékre.
  const reset = await request('/admin/api/latest-versions', {
    method: 'POST', cookie: adminCookie, body: { latestMain: '2.2', latestDev: '2.7' },
  });
  assert.equal(reset.data.latestMain, '2.2');
  assert.equal(reset.data.latestDev, '2.7');
});

test('valódi kliens IP Cloudflare mögött: cf-connecting-ip, nem a német edge', async () => {
  // Render Cloudflare mögött: XFF = "kliens, cloudflare-edge(DE)".
  const hb = await request('/api/heartbeat', {
    method: 'POST',
    extraHeaders: {
      'cf-ray': 'test123-FRA',
      'cf-connecting-ip': '86.120.10.20',
      'x-forwarded-for': '86.120.10.20, 172.68.10.5',
    },
    body: { installationId: 'installation-heartbeat-1', appVersion: '2.2', channel: 'main' },
  });
  assert.equal(hb.status, 200);
  let devices = await request('/admin/api/devices', { cookie: adminCookie });
  let dev = devices.data.devices.find((d) => d.installationId === 'installation-heartbeat-1');
  assert.equal(dev.lastIp, '86.120.10.20');

  // cf-connecting-ip nélkül is a bal szélső (eredeti) XFF cím kell.
  const hb2 = await request('/api/heartbeat', {
    method: 'POST',
    extraHeaders: { 'x-forwarded-for': '86.120.10.21, 172.68.10.5, 10.0.0.5' },
    body: { installationId: 'installation-heartbeat-1', appVersion: '2.2', channel: 'main' },
  });
  assert.equal(hb2.status, 200);
  devices = await request('/admin/api/devices', { cookie: adminCookie });
  dev = devices.data.devices.find((d) => d.installationId === 'installation-heartbeat-1');
  assert.equal(dev.lastIp, '86.120.10.21');
});
