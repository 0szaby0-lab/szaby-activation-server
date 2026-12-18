'use strict';

const $ = (id) => document.getElementById(id);

const state = {
  keys: [],
  devices: [],
  errors: [],
  audit: [],
  stats: null,
  expiringSoon: [],
  adStats: null,
  live: { count: 0, viewers: [] },
  topVideos: [],
  countries: [],
  messages: [],
  latestMain: null,
  latestDev: null,
  mapPoints: [],
  server: null,
  serverFetchedAt: 0,
  keyFilter: 'all',
  errorFilter: 'all',
  refreshing: false,
};

const STATUS_LABELS = { active: 'Aktív', revoked: 'Visszavont', expired: 'Lejárt' };

const ACTION_LABELS = {
  activated: 'Aktiválás',
  activation_failed: 'Sikertelen aktiválás',
  deactivated: 'Eszköz kijelentkezés',
  key_created: 'Kulcs létrehozva',
  key_created_dev: 'Kulcs létrehozva (dev)',
  key_revoked: 'Kulcs visszavonva',
  key_revoked_dev: 'Kulcs visszavonva (dev)',
  key_reactivated: 'Kulcs újraaktiválva',
  key_reactivated_dev: 'Kulcs újraaktiválva (dev)',
  key_extended: 'Kulcs hosszabbítva',
  key_extended_dev: 'Kulcs hosszabbítva (dev)',
  key_deleted: 'Kulcs törölve',
  key_deleted_dev: 'Kulcs törölve (dev)',
  devices_reset: 'Eszközök törölve',
  devices_reset_dev: 'Eszközök törölve (dev)',
  admin_login: 'Admin bejelentkezés',
  admin_login_failed: 'Sikertelen admin bejelentkezés',
  message_created: 'Üzenet küldve',
  message_created_dev: 'Üzenet küldve (dev)',
  message_deleted: 'Üzenet törölve',
  message_deleted_dev: 'Üzenet törölve (dev)',
  latest_versions: 'Legújabb verzió állítva',
  latest_versions_dev: 'Legújabb verzió állítva (dev)',
};
const BAD_ACTIONS = new Set(['activation_failed', 'admin_login_failed', 'key_revoked', 'key_revoked_dev', 'key_deleted', 'key_deleted_dev']);

// --- Alap segédek ----------------------------------------------------------

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Admin-Request': '1' },
    ...options,
  });
  let data = {};
  try { data = await response.json(); } catch { /* üres válasz */ }
  if (response.status === 401 && path !== '/admin/api/login') {
    showLogin();
    throw new Error('A bejelentkezés lejárt. Jelentkezz be újra.');
  }
  if (!response.ok || data.ok === false) {
    throw new Error(data.message || 'Hiba történt. Próbáld újra.');
  }
  return data;
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString('hu-HU', {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  });
}

function relativeTime(iso) {
  if (!iso) return 'soha';
  const diffMs = Date.now() - new Date(iso).getTime();
  const abs = Math.abs(diffMs);
  const minutes = Math.floor(abs / 60000);
  const hours = Math.floor(abs / 3600000);
  const days = Math.floor(abs / 86400000);
  let text;
  if (abs < 60000) text = 'épp most';
  else if (minutes < 60) text = `${minutes} perce`;
  else if (hours < 24) text = `${hours} órája`;
  else if (days < 30) text = `${days} napja`;
  else if (days < 365) text = `${Math.floor(days / 30)} hónapja`;
  else text = `${Math.floor(days / 365)} éve`;
  return diffMs < 0 && abs >= 60000 ? `${text.replace(/ (perce|órája|napja|hónapja|éve)$/, '')} múlva` : text;
}

function countdownText(key) {
  if (key.status === 'revoked') return { text: 'Visszavonva', cls: 'over' };
  if (!key.expiresAt) return { text: 'Korlátlan', cls: 'free' };
  const diffMs = new Date(key.expiresAt).getTime() - Date.now();
  if (diffMs <= 0) {
    const days = Math.floor(-diffMs / 86400000);
    return { text: days > 0 ? `Lejárt ${days} napja` : 'Lejárt', cls: 'over' };
  }
  const days = Math.floor(diffMs / 86400000);
  const hours = Math.floor((diffMs % 86400000) / 3600000);
  const minutes = Math.floor((diffMs % 3600000) / 60000);
  let text;
  if (days > 0) text = `Még ${days} nap ${hours} óra`;
  else if (hours > 0) text = `Még ${hours} óra ${minutes} perc`;
  else text = `Még ${minutes} perc`;
  return { text, cls: days < 7 ? 'soon' : '' };
}

function hueClass(label) {
  let hash = 0;
  for (const ch of String(label || '?')) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
  return `hue-${hash % 8}`;
}

function initialOf(label) {
  const trimmed = String(label || '').trim();
  return trimmed ? trimmed[0].toUpperCase() : '?';
}

function freshnessDot(lastSeenIso) {
  if (!lastSeenIso) return '<span class="dot" title="Még nem volt aktív"></span>';
  const ageMs = Date.now() - new Date(lastSeenIso).getTime();
  if (ageMs < 15 * 60000) return '<span class="dot fresh" title="Az elmúlt 15 percben aktív volt"></span>';
  if (ageMs < 86400000) return '<span class="dot today" title="Az elmúlt 24 órában aktív volt"></span>';
  return '<span class="dot" title="Régóta nem aktív"></span>';
}

function onlineDot(device) {
  if (device && device.online) {
    return '<span class="dot fresh pulsing" title="Online (az utolsó 10 percben aktív)"></span>';
  }
  return freshnessDot(device && device.lastSeen);
}

function onlineBadge(device) {
  return device && device.online
    ? '<span class="badge badge-online">Online</span>'
    : '<span class="badge badge-offline">Offline</span>';
}

function updateBadge(device) {
  if (!device || !device.appVersion) return '';
  if (device.updateStatus === 'up_to_date') {
    return `<span class="badge badge-uptodate" title="Legújabb: ${escapeHtml(device.latestVersion || '')}">Naprakész</span>`;
  }
  if (device.updateStatus === 'update_available') {
    return `<span class="badge badge-update" title="App ${escapeHtml(device.appVersion)} → ${escapeHtml(device.latestVersion || '')}">Frissítés elérhető</span>`;
  }
  return '<span class="badge badge-offline" title="A verzió alapján nem dönthető el">Frissítés: ?</span>';
}

function channelBadge(device) {
  if (!device || !device.channel) return '';
  return device.channel === 'dev'
    ? '<span class="badge badge-dev">DEV app</span>'
    : '<span class="badge">Fő app</span>';
}

function flagEmoji(countryCode, country) {
  const byName = {
    Romania: 'RO', Hungary: 'HU', Moldova: 'MD', Ukraine: 'UA', Germany: 'DE',
    Austria: 'AT', France: 'FR', Italy: 'IT', Spain: 'ES', 'United Kingdom': 'GB',
    'United States': 'US', Netherlands: 'NL', Belgium: 'BE', Switzerland: 'CH',
    Poland: 'PL', Czechia: 'CZ', Slovakia: 'SK', Serbia: 'RS', Bulgaria: 'BG',
    Croatia: 'HR', Slovenia: 'SI', Greece: 'GR', Turkey: 'TR', 'Türkiye': 'TR',
  };
  const code = (countryCode && /^[A-Za-z]{2}$/.test(countryCode))
    ? countryCode.toUpperCase()
    : byName[country];
  if (!code) return '🌍';
  return String.fromCodePoint(...[...code].map((ch) => 127397 + ch.charCodeAt(0)));
}

function copyable(value, display) {
  if (!value) return '—';
  return `<span class="copyable mono" data-copy="${escapeHtml(value)}" title="Kattints a másoláshoz">${escapeHtml(display || value)}</span>`;
}

function toast(message, type = 'ok') {
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  $('toast-wrap').appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

async function copyText(text, successMessage) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    document.body.appendChild(textarea);
    textarea.select();
    document.execCommand('copy');
    textarea.remove();
  }
  if (successMessage) toast(successMessage);
}

// --- Téma (sötét alap, világos választható) --------------------------------

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem('szaby-admin-theme', theme); } catch { /* privát mód */ }
  const icon = theme === 'light' ? '☀️' : '🌙';
  $('theme-toggle').textContent = icon;
  $('theme-toggle-login').textContent = theme === 'light' ? '☀️ Világos mód' : '🌙 Sötét mód';
}

function toggleTheme() {
  applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
}

$('theme-toggle').addEventListener('click', toggleTheme);
$('theme-toggle-login').addEventListener('click', toggleTheme);
applyTheme(document.documentElement.dataset.theme === 'light' ? 'light' : 'dark');

// --- Nézetek ---------------------------------------------------------------

function showLogin() {
  $('login-view').hidden = false;
  $('panel-view').hidden = true;
  $('login-password').focus();
}

async function showPanel() {
  $('login-view').hidden = true;
  $('panel-view').hidden = false;
  await refresh();
}

async function refresh() {
  if (state.refreshing) return;
  state.refreshing = true;
  $('refresh-button').classList.add('spinning');
  try {
    const [overview, keysData, devicesData, errorsData, auditData] = await Promise.all([
      api('/admin/api/overview'),
      api('/admin/api/keys'),
      api('/admin/api/devices').catch(() => ({ devices: null })),
      api('/admin/api/error-reports?limit=100').catch(() => ({ reports: [] })),
      api('/admin/api/audit?limit=200').catch(() => ({ audit: [] })),
    ]);
    state.stats = overview.stats;
    state.expiringSoon = overview.expiringSoon || [];
    state.adStats = overview.adStats || (overview.stats && overview.stats.adStats) || null;
    state.live = overview.live || { count: (overview.stats && overview.stats.liveViewers) || 0, viewers: [] };
    state.topVideos = overview.topVideos || [];
    state.countries = overview.countries || [];
    state.messages = overview.messages || [];
    state.latestMain = overview.latestMain || (overview.stats && overview.stats.latestMain) || null;
    state.latestDev = overview.latestDev || (overview.stats && overview.stats.latestDev) || null;
    state.server = overview.server || null;
    state.serverFetchedAt = Date.now();
    state.keys = keysData.keys || [];
    state.devices = devicesData.devices || deriveDevices(state.keys);
    state.errors = errorsData.reports || [];
    state.audit = auditData.audit || [];
    $('global-error').hidden = true;
    $('last-updated').textContent = `Frissítve: ${new Date().toLocaleTimeString('hu-HU')}`;
    renderAll();
  } catch (err) {
    if (!$('panel-view').hidden) {
      $('global-error').textContent = err.message;
      $('global-error').hidden = false;
    }
    throw err;
  } finally {
    state.refreshing = false;
    $('refresh-button').classList.remove('spinning');
  }
}

function deriveDevices(keys) {
  const devices = [];
  for (const key of keys) {
    for (const d of key.devices || []) {
      devices.push({
        ...d, keyId: key.id, keyLabel: key.label, keyKind: key.kind,
        keyHint: key.keyHint, keyStatus: key.status,
      });
    }
  }
  return devices.sort((a, b) => new Date(b.lastSeen || 0) - new Date(a.lastSeen || 0));
}

function renderAll() {
  renderStats();
  renderExpiringBanner();
  renderCounts();
  renderKeyChips();
  renderKeys();
  renderDevices();
  renderLive();
  renderAds();
  renderMap();
  renderMessages();
  renderMessageTargets();
  renderErrorChips();
  renderErrors();
  renderAuditFilter();
  renderAudit();
  updateServerChip();
}

function renderCounts() {
  $('count-keys').textContent = state.keys.length || '';
  $('count-devices').textContent = state.devices.length || '';
  $('count-errors').textContent = state.errors.length || '';
  $('count-audit').textContent = state.audit.length || '';
  $('count-live').textContent = state.live.count || '';
  $('count-messages').textContent = state.messages.length || '';
  const adsToday = state.adStats && state.adStats.today ? state.adStats.today.impressions : 0;
  $('count-ads').textContent = adsToday || '';
}

// --- Statisztika -----------------------------------------------------------

function formatUptime(seconds) {
  if (seconds == null) return '—';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days} nap ${hours} óra`;
  if (hours > 0) return `${hours} óra ${minutes} perc`;
  return `${minutes} perc`;
}

function renderStats() {
  const s = state.stats;
  if (!s) return;
  const adsTotal = state.adStats ? state.adStats.total.impressions : 0;
  const adsToday = state.adStats ? state.adStats.today.impressions : 0;
  const cards = [
    [s.onlineDevices ?? 0, 'Online eszköz', 'az utolsó 10 percben aktív', 'accent-green'],
    [s.liveViewers ?? 0, 'Élő néző', 'épp videót néz', 'accent-red'],
    [adsTotal, 'Reklám megjelenés', `${adsToday} ma`, 'accent-amber'],
    [s.totalKeys, 'Összes kulcs', `${s.normalKeys ?? 0} normál · ${s.unlimitedKeys ?? 0} korlátlan`, 'accent-white'],
    [s.activeKeys, 'Aktív kulcs', s.keysExpiringSoon ? `${s.keysExpiringSoon} lejár 7 napon belül` : 'nincs közeli lejárat', 'accent-green'],
    [s.revokedKeys, 'Visszavont', `${s.expiredKeys} lejárt`, 'accent-red'],
    [s.devKeys, 'DEV kulcs', `${s.activeDevKeys ?? 0} aktív`, 'accent-violet'],
    [s.totalDevices, 'Eszköz', s.newDevices7d ? `${s.newDevices7d} új az elmúlt 7 napban` : 'nincs új eszköz 7 napja', 'accent-cyan'],
    [s.activeDevicesToday, 'Aktív 24 órában', `${s.activeDevices7d} aktív 7 napon belül`, 'accent-green'],
    [s.errorReports, 'Hibajelentés', `${s.errorReports24h ?? 0} az elmúlt 24 órában`, 'accent-amber'],
    [s.supporters, 'Támogató', 'aktív, aktivált normál kulcs', 'accent-pink'],
  ];
  $('stats').innerHTML = cards.map(([value, label, sub, accent]) => `
    <div class="stat-card ${accent}">
      <div class="stat-value">${escapeHtml(value ?? 0)}</div>
      <div class="stat-label">${escapeHtml(label)}</div>
      <div class="stat-sub">${escapeHtml(sub)}</div>
    </div>`).join('');
}

function updateServerChip() {
  if (!state.server) { $('server-chip').textContent = ''; return; }
  const elapsed = Math.floor((Date.now() - state.serverFetchedAt) / 1000);
  const serverNow = new Date(new Date(state.server.time).getTime() + elapsed * 1000);
  $('server-chip').textContent =
    `Szerver ${serverNow.toLocaleTimeString('hu-HU')} · fut ${formatUptime((state.server.uptimeSeconds || 0) + elapsed)}`;
}

// --- Kulcsok ---------------------------------------------------------------

const KEY_FILTERS = [
  ['all', 'Mind'],
  ['active', 'Aktív'],
  ['revoked', 'Visszavont'],
  ['expired', 'Lejárt'],
  ['dev', 'DEV'],
];

function keyMatchesFilter(key, filter) {
  if (filter === 'all') return true;
  if (filter === 'dev') return key.kind === 'dev';
  return key.status === filter;
}

function renderKeyChips() {
  $('keys-chips').innerHTML = KEY_FILTERS.map(([value, label]) => {
    const count = state.keys.filter((k) => keyMatchesFilter(k, value)).length;
    return `<button class="chip ${state.keyFilter === value ? 'active' : ''}" data-key-filter="${value}">${label}<span class="chip-count">${count}</span></button>`;
  }).join('');
}

function keySearchText(key) {
  const parts = [key.label, key.keyHint, STATUS_LABELS[key.status], key.kind];
  for (const d of key.devices || []) {
    parts.push(d.deviceModel, d.appVersion, d.lastIp, d.geoCity, d.geoCountry, d.hwidFull, d.installationId);
  }
  return parts.filter(Boolean).join(' ').toLowerCase();
}

function deviceDetailsHtml(d) {
  const geo = [d.geoCity, d.geoCountry].filter(Boolean).join(', ');
  return `
    <div class="sub-device">
      <div class="sub-device-head">
        ${onlineDot(d)}
        <span>${escapeHtml(d.deviceModel || 'Ismeretlen eszköz')}</span>
        ${onlineBadge(d)}
        ${d.live ? '<span class="badge badge-live">Élő</span>' : ''}
        ${d.appVersion ? `<span class="badge">app ${escapeHtml(d.appVersion)}</span>` : ''}
        ${updateBadge(d)}
        ${channelBadge(d)}
        ${d.adImpressions ? `<span class="badge badge-ads" title="Reklám megjelenések">Reklám: ${d.adImpressions}</span>` : ''}
        <span class="muted small">utoljára aktív: ${escapeHtml(relativeTime(d.lastSeen))}</span>
      </div>
      ${d.live && d.nowPlaying && d.nowPlaying.title ? `<div class="now-playing">▶ ${escapeHtml(d.nowPlaying.title)}</div>` : ''}
      <div class="detail-grid">
        <div><div class="meta-label">IP cím</div>${d.lastIp ? copyable(d.lastIp) : '—'}</div>
        <div><div class="meta-label">Hely</div>${escapeHtml(geo || '—')}</div>
        <div><div class="meta-label">Első aktivitás</div>${formatDate(d.firstSeen)}</div>
        <div><div class="meta-label">Utolsó aktivitás</div>${formatDate(d.lastSeen)}</div>
        <div><div class="meta-label">HWID</div>${d.hwidFull ? copyable(d.hwidFull, `${d.hwidFull.slice(0, 16)}…`) : '—'}</div>
        <div><div class="meta-label">Telepítés azonosító</div>${d.installationId ? copyable(d.installationId, `${d.installationId.slice(0, 18)}…`) : '—'}</div>
      </div>
    </div>`;
}

function progressHtml(key) {
  if (!key.expiresAt || !key.createdAt) return '';
  const start = new Date(key.createdAt).getTime();
  const end = new Date(key.expiresAt).getTime();
  if (end <= start) return '';
  const pct = Math.min(100, Math.max(0, ((Date.now() - start) / (end - start)) * 100));
  const cls = pct >= 100 ? 'over' : pct >= 85 ? 'warn' : '';
  return `<svg class="progress" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="progress-bg" width="100" height="6" rx="3"></rect><rect class="progress-fill ${cls}" width="${pct.toFixed(1)}" height="6" rx="3"></rect></svg>`;
}

function renderKeys() {
  const query = $('keys-search').value.trim().toLowerCase();
  const sort = $('keys-sort').value;
  let filtered = state.keys.filter((key) =>
    keyMatchesFilter(key, state.keyFilter) && (!query || keySearchText(key).includes(query)));

  filtered = [...filtered].sort((a, b) => {
    if (sort === 'label') return String(a.label || '').localeCompare(String(b.label || ''), 'hu');
    if (sort === 'expiry') {
      const ea = a.expiresAt ? new Date(a.expiresAt).getTime() : Infinity;
      const eb = b.expiresAt ? new Date(b.expiresAt).getTime() : Infinity;
      return ea - eb;
    }
    if (sort === 'last-used') return new Date(b.lastUsedAt || 0) - new Date(a.lastUsedAt || 0);
    return new Date(b.createdAt || 0) - new Date(a.createdAt || 0);
  });

  $('keys-empty').hidden = filtered.length > 0;
  $('keys-empty').textContent = state.keys.length === 0
    ? 'Még nincs egyetlen kulcs sem. Hozz létre egyet az „Új kulcs” fülön.'
    : 'Nincs találat a keresésre / szűrőre.';

  $('key-list').innerHTML = filtered.map((key) => {
    const cd = countdownText(key);
    return `
    <article class="item-card">
      <div class="item-top">
        <div class="avatar ${hueClass(key.label || key.keyHint)}">${escapeHtml(initialOf(key.label))}</div>
        <div class="item-head-main">
          <div class="item-title">${key.online ? '<span class="dot fresh pulsing" title="Online eszköz"></span> ' : ''}${escapeHtml(key.label || '(nincs címke)')}</div>
          <div class="item-subtitle mono">SZABY-••••-••••-••••-${escapeHtml(key.keyHint)}</div>
        </div>
        <div class="badges">
          ${key.kind === 'dev' ? '<span class="badge badge-dev">DEV</span>' : ''}
          <span class="badge badge-${key.status}">${STATUS_LABELS[key.status]}</span>
        </div>
      </div>
      ${progressHtml(key)}
      <div class="meta-grid">
        <div><div class="meta-label">Hátralévő idő</div><span class="countdown ${cd.cls}" data-countdown="${escapeHtml(key.id)}">${escapeHtml(cd.text)}</span></div>
        <div><div class="meta-label">Lejárat</div>${key.expiresAt ? formatDate(key.expiresAt) : 'Korlátlan'}</div>
        <div><div class="meta-label">Eszközök</div>${key.deviceCount} / ${key.maxDevices}${key.online ? ' · <span class="online-text">online</span>' : ''}</div>
        <div><div class="meta-label">Reklám megjelenés</div>${key.adImpressions || 0}</div>
        <div><div class="meta-label">Létrehozva</div>${formatDate(key.createdAt)}<div class="meta-sub">${escapeHtml(relativeTime(key.createdAt))}</div></div>
        <div><div class="meta-label">Utoljára használva</div>${key.lastUsedAt ? `${formatDate(key.lastUsedAt)}<div class="meta-sub">${escapeHtml(relativeTime(key.lastUsedAt))}</div>` : 'Még soha'}</div>
        ${key.revokedAt ? `<div><div class="meta-label">Visszavonva</div>${formatDate(key.revokedAt)}</div>` : ''}
      </div>
      ${key.devices && key.devices.length ? `<div class="sub-devices">${key.devices.map(deviceDetailsHtml).join('')}</div>` : ''}
      <div class="item-actions">
        <button class="btn btn-small" data-action="extend30" data-id="${escapeHtml(key.id)}">+30 nap</button>
        <button class="btn btn-small" data-action="extend365" data-id="${escapeHtml(key.id)}">+365 nap</button>
        <button class="btn btn-small" data-action="extend" data-id="${escapeHtml(key.id)}">Hosszabbítás…</button>
        ${key.status === 'revoked'
          ? `<button class="btn btn-small" data-action="reactivate" data-id="${escapeHtml(key.id)}">Újraaktiválás</button>`
          : `<button class="btn btn-small" data-action="revoke" data-id="${escapeHtml(key.id)}">Visszavonás</button>`}
        <button class="btn btn-small" data-action="reset-devices" data-id="${escapeHtml(key.id)}" ${key.deviceCount === 0 ? 'disabled' : ''}>Eszközök törlése</button>
        <span class="spacer"></span>
        <button class="btn btn-small btn-danger" data-action="delete" data-id="${escapeHtml(key.id)}">Törlés</button>
      </div>
    </article>`;
  }).join('');
}

// --- Eszközök --------------------------------------------------------------

function renderDevices() {
  const query = $('devices-search').value.trim().toLowerCase();
  const sort = $('devices-sort').value;
  let filtered = state.devices.filter((d) => {
    if (!query) return true;
    const text = [d.deviceModel, d.appVersion, d.keyLabel, d.keyHint, d.keyKind, d.lastIp,
      d.geoCity, d.geoCountry, d.hwidFull, d.installationId]
      .filter(Boolean).join(' ').toLowerCase();
    return text.includes(query);
  });
  filtered = [...filtered].sort((a, b) => {
    if (sort === 'model') return String(a.deviceModel || '').localeCompare(String(b.deviceModel || ''), 'hu');
    if (sort === 'first-seen') return new Date(b.firstSeen || 0) - new Date(a.firstSeen || 0);
    return new Date(b.lastSeen || 0) - new Date(a.lastSeen || 0);
  });

  $('devices-empty').hidden = filtered.length > 0;
  $('devices-empty').textContent = state.devices.length === 0
    ? 'Még nincs aktivált eszköz.'
    : 'Nincs találat a keresésre.';

  $('device-list').innerHTML = filtered.map((d) => {
    const geo = [d.geoCity, d.geoCountry].filter(Boolean).join(', ');
    return `
    <article class="item-card">
      <div class="item-top">
        <div class="avatar ${hueClass(d.keyLabel || d.deviceModel)}">${escapeHtml(initialOf(d.keyLabel || d.deviceModel))}</div>
        <div class="item-head-main">
          <div class="item-title">${escapeHtml(d.deviceModel || 'Ismeretlen eszköz')}</div>
          <div class="item-subtitle">${escapeHtml(d.keyLabel || '(nincs címke)')} · <span class="mono">…${escapeHtml(d.keyHint || '')}</span></div>
        </div>
        <div class="badges">
          ${onlineDot(d)}
          ${onlineBadge(d)}
          ${d.live ? '<span class="badge badge-live">Élő</span>' : ''}
          ${d.appVersion ? `<span class="badge">app ${escapeHtml(d.appVersion)}</span>` : ''}
          ${updateBadge(d)}
          ${channelBadge(d)}
          ${d.adImpressions ? `<span class="badge badge-ads" title="Reklám megjelenések">Reklám: ${d.adImpressions}</span>` : ''}
          ${d.keyKind === 'dev' ? '<span class="badge badge-dev">DEV kulcs</span>' : ''}
          ${d.keyStatus ? `<span class="badge badge-${d.keyStatus}">${STATUS_LABELS[d.keyStatus]}</span>` : ''}
        </div>
      </div>
      ${d.live && d.nowPlaying && d.nowPlaying.title ? `<div class="now-playing">▶ Most nézi: ${escapeHtml(d.nowPlaying.title)}</div>` : ''}
      <div class="detail-grid">
        <div><div class="meta-label">Utolsó aktivitás</div>${formatDate(d.lastSeen)}<div class="meta-sub">${escapeHtml(relativeTime(d.lastSeen))}</div></div>
        <div><div class="meta-label">Első aktivitás</div>${formatDate(d.firstSeen)}<div class="meta-sub">${escapeHtml(relativeTime(d.firstSeen))}</div></div>
        <div><div class="meta-label">IP cím</div>${d.lastIp ? copyable(d.lastIp) : '—'}</div>
        <div><div class="meta-label">Hely</div>${escapeHtml(geo || '—')}</div>
        <div><div class="meta-label">HWID</div>${d.hwidFull ? copyable(d.hwidFull, `${d.hwidFull.slice(0, 16)}…`) : '—'}</div>
        <div><div class="meta-label">Telepítés azonosító</div>${d.installationId ? copyable(d.installationId, `${d.installationId.slice(0, 18)}…`) : '—'}</div>
      </div>
    </article>`;
  }).join('');
}

// --- Hibajelentések --------------------------------------------------------

function renderErrorChips() {
  const types = [...new Set(state.errors.map((r) => r.type).filter(Boolean))];
  if (state.errorFilter !== 'all' && !types.includes(state.errorFilter)) state.errorFilter = 'all';
  const chips = [['all', 'Mind', state.errors.length],
    ...types.map((t) => [t, t, state.errors.filter((r) => r.type === t).length])];
  $('errors-chips').innerHTML = chips.map(([value, label, count]) =>
    `<button class="chip ${state.errorFilter === value ? 'active' : ''}" data-error-filter="${escapeHtml(value)}">${escapeHtml(label)}<span class="chip-count">${count}</span></button>`
  ).join('');
}

function renderErrors() {
  const query = $('errors-search').value.trim().toLowerCase();
  const filtered = state.errors.filter((r) => {
    if (state.errorFilter !== 'all' && r.type !== state.errorFilter) return false;
    if (!query) return true;
    return [r.type, r.message, r.appVersion, r.keyLabel, r.stack]
      .filter(Boolean).join(' ').toLowerCase().includes(query);
  });

  $('errors-empty').hidden = filtered.length > 0;
  $('errors-empty').textContent = state.errors.length === 0
    ? 'Még nincs hibajelentés. (Csak dev kulccsal küldhető az appból.)'
    : 'Nincs találat a keresésre / szűrőre.';

  $('error-list').innerHTML = filtered.map((r) => `
    <article class="item-card">
      <div class="item-top">
        <div class="badges">
          <span class="badge badge-type">${escapeHtml(r.type || 'error')}</span>
          ${r.appVersion ? `<span class="badge">app ${escapeHtml(r.appVersion)}</span>` : ''}
          ${r.keyLabel ? `<span class="badge">${escapeHtml(r.keyLabel)}</span>` : ''}
        </div>
        <span class="spacer"></span>
        <span class="muted small">${formatDate(r.createdAt)} · ${escapeHtml(relativeTime(r.createdAt))}</span>
      </div>
      ${r.message ? `<div class="report-message">${escapeHtml(r.message)}</div>` : ''}
      ${r.stack ? `<details class="stack"><summary>Részletek (stack)</summary><pre>${escapeHtml(r.stack)}</pre></details>` : ''}
    </article>`).join('');
}

// --- Napló -----------------------------------------------------------------

function renderAuditFilter() {
  const select = $('audit-filter');
  const current = select.value || 'all';
  const actions = [...new Set(state.audit.map((a) => a.action).filter(Boolean))];
  select.innerHTML = '<option value="all">Minden művelet</option>' + actions.map((action) =>
    `<option value="${escapeHtml(action)}">${escapeHtml(ACTION_LABELS[action] || action)}</option>`).join('');
  select.value = actions.includes(current) ? current : 'all';
}

function renderAudit() {
  const query = $('audit-search').value.trim().toLowerCase();
  const filter = $('audit-filter').value;
  const filtered = state.audit.filter((a) => {
    if (filter !== 'all' && a.action !== filter) return false;
    if (!query) return true;
    return [a.action, ACTION_LABELS[a.action], a.keyLabel, a.keyHint, a.detail, a.ip]
      .filter(Boolean).join(' ').toLowerCase().includes(query);
  });

  $('audit-empty').hidden = filtered.length > 0;
  $('audit-empty').textContent = state.audit.length === 0
    ? 'Még nincs naplóbejegyzés.'
    : 'Nincs találat a keresésre / szűrőre.';

  $('audit-list').innerHTML = filtered.map((a) => `
    <article class="item-card">
      <div class="audit-row">
        <div class="audit-main">
          <div class="badges">
            <span class="badge badge-action ${BAD_ACTIONS.has(a.action) ? 'bad' : ''}">${escapeHtml(ACTION_LABELS[a.action] || a.action)}</span>
            ${a.keyKind === 'dev' ? '<span class="badge badge-dev">DEV</span>' : ''}
          </div>
          <div class="item-subtitle">
            ${a.keyLabel ? `<strong>${escapeHtml(a.keyLabel)}</strong>` : (a.keyId ? 'Kulcs' : '—')}
            ${a.keyHint ? ` · <span class="mono">SZABY-••••-••••-••••-${escapeHtml(a.keyHint)}</span>` : ''}
            ${a.ip ? ` · IP: ${copyable(a.ip)}` : ''}
          </div>
          ${a.detail ? `<div class="muted small mono">${escapeHtml(a.detail)}</div>` : ''}
        </div>
        <div class="audit-time">${formatDate(a.createdAt)}<div class="meta-sub">${escapeHtml(relativeTime(a.createdAt))}</div></div>
      </div>
    </article>`).join('');
}

// --- Lejáró kulcsok figyelmeztetés ------------------------------------------

function renderExpiringBanner() {
  const banner = $('expiring-banner');
  const list = state.expiringSoon || [];
  banner.hidden = list.length === 0;
  if (!list.length) { banner.innerHTML = ''; return; }
  banner.innerHTML = `
    <div class="expiring-head">⚠️ ${list.length} kulcs lejár 7 napon belül</div>
    <div class="expiring-list">
      ${list.map((k) => `
        <button class="expiring-item" data-expiring-key="${escapeHtml(k.id)}" title="Ugrás a kulcsokhoz">
          <strong>${escapeHtml(k.label || '(nincs címke)')}</strong>
          <span class="mono">…${escapeHtml(k.keyHint)}</span>
          <span>${k.daysLeft <= 1 ? 'holnap / ma jár le' : `${k.daysLeft} nap múlva jár le`} (${formatDate(k.expiresAt)})</span>
        </button>`).join('')}
    </div>`;
}

$('expiring-banner').addEventListener('click', () => switchTab('keys'));

// --- Élő nézők / legnézettebb / országok -------------------------------------

function countryRowHtml(c, withCities) {
  const cities = withCities && c.cities && c.cities.length
    ? `<div class="country-cities muted small">${c.cities.map((city) =>
        `${escapeHtml(city.city || 'Ismeretlen város')}: ${city.devices}${city.online ? ` (${city.online} online)` : ''}`
      ).join(' · ')}</div>`
    : '';
  return `
    <article class="item-card country-row">
      <div class="country-main">
        <span class="country-flag">${flagEmoji(c.countryCode, c.country)}</span>
        <div>
          <div class="item-title">${escapeHtml(c.country || 'Ismeretlen ország')}</div>
          ${cities}
        </div>
      </div>
      <div class="badges">
        <span class="badge">${c.devices} eszköz</span>
        ${c.online ? `<span class="badge badge-online">${c.online} online</span>` : '<span class="badge badge-offline">0 online</span>'}
        ${c.liveViewers ? `<span class="badge badge-live">${c.liveViewers} élő néző</span>` : ''}
      </div>
    </article>`;
}

function renderLive() {
  const live = state.live || { count: 0, viewers: [] };
  $('live-hero-value').textContent = live.count || 0;
  const online = state.stats ? state.stats.onlineDevices : null;
  $('live-hero-side').innerHTML =
    `${online != null ? `Online eszköz: <strong>${online}</strong><br>` : ''}` +
    `Legújabb fő verzió: <strong>${escapeHtml(state.latestMain || '—')}</strong> · dev: <strong>${escapeHtml(state.latestDev || '—')}</strong>`;

  $('live-empty').hidden = live.viewers.length > 0;
  $('live-list').innerHTML = live.viewers.map((v) => {
    const place = [v.city, v.country].filter(Boolean).join(', ');
    const who = v.keyLabel || (v.known ? 'Aktivált eszköz' : 'Kulcs nélküli néző');
    return `
    <article class="item-card">
      <div class="item-top">
        <span class="dot fresh pulsing" title="Élő"></span>
        <div class="item-head-main">
          <div class="item-title">▶ ${escapeHtml(v.title || v.videoId || 'Ismeretlen videó')}</div>
          <div class="item-subtitle">${escapeHtml(who)}${v.deviceModel ? ` · ${escapeHtml(v.deviceModel)}` : ''}${place ? ` · ${flagEmoji(v.countryCode, v.country)} ${escapeHtml(place)}` : ''}${v.appVersion ? ` · app ${escapeHtml(v.appVersion)}` : ''}</div>
        </div>
        <div class="badges">
          <span class="badge badge-live">Élő</span>
          ${v.channel === 'dev' ? '<span class="badge badge-dev">DEV app</span>' : ''}
        </div>
      </div>
    </article>`;
  }).join('');

  $('top-videos-empty').hidden = state.topVideos.length > 0;
  $('top-videos').innerHTML = state.topVideos.map((v, index) => `
    <article class="item-card top-video-row">
      <div class="top-rank">${index + 1}</div>
      <div class="item-head-main">
        <div class="item-title">${escapeHtml(v.title || v.videoId)}</div>
        <div class="item-subtitle">Utoljára nézve: ${formatDate(v.lastWatchedAt)} · ${escapeHtml(relativeTime(v.lastWatchedAt))}</div>
      </div>
      <div class="badges">
        <span class="badge badge-ads">${v.views} nézés</span>
        <span class="badge">${v.viewers} néző</span>
      </div>
    </article>`).join('');

  $('countries-empty').hidden = state.countries.length > 0;
  $('countries-list').innerHTML = state.countries.map((c) => countryRowHtml(c, false)).join('');
}

// --- Reklám statisztika -------------------------------------------------------

function percent(rate) {
  return `${Math.round((rate || 0) * 100)}%`;
}

function adNetworkCard(title, bucket, accent) {
  return `
    <div class="stat-card ${accent} ad-card">
      <div class="stat-value">${bucket.impressions}</div>
      <div class="stat-label">${title} megjelenés</div>
      <div class="ad-rows">
        <div><span>Kihagyva (skip)</span><strong>${bucket.skipped} · ${percent(bucket.skipRate)}</strong></div>
        <div><span>Végignézve</span><strong>${bucket.completed} · ${percent(bucket.completeRate)}</strong></div>
        <div><span>Kattintás</span><strong>${bucket.clicks} · ${percent(bucket.clickRate)}</strong></div>
      </div>
    </div>`;
}

function renderAds() {
  const wrap = $('ads-content');
  const ads = state.adStats;
  if (!ads) {
    wrap.innerHTML = '<p class="muted center empty-state">Még nincs reklám statisztika.</p>';
    return;
  }
  const maxDaily = Math.max(1, ...ads.daily.map((d) => d.impressions));
  const topDevices = [...state.devices]
    .filter((d) => d.adImpressions > 0)
    .sort((a, b) => b.adImpressions - a.adImpressions)
    .slice(0, 10);
  wrap.innerHTML = `
    <div class="stats ad-stats">
      ${adNetworkCard('HilltopAds', ads.byNetwork.hilltop, 'accent-cyan')}
      ${adNetworkCard('SZABY promo', ads.byNetwork.promo, 'accent-violet')}
      <div class="stat-card accent-amber ad-card">
        <div class="stat-value">${ads.total.impressions}</div>
        <div class="stat-label">Összes megjelenés</div>
        <div class="ad-rows">
          <div><span>Ma</span><strong>${ads.today.impressions}</strong></div>
          <div><span>Utolsó 7 nap</span><strong>${ads.last7Days.impressions}</strong></div>
          <div><span>Skip arány</span><strong>${percent(ads.total.skipRate)}</strong></div>
          <div><span>Végignézés arány</span><strong>${percent(ads.total.completeRate)}</strong></div>
        </div>
      </div>
    </div>
    <h2 class="section-title">Napi megjelenések (utolsó 7 nap)</h2>
    <div class="card glass daily-chart">
      ${ads.daily.map((d) => `
        <div class="daily-row">
          <span class="daily-day">${escapeHtml(d.day.slice(5))}</span>
          <div class="daily-bar-wrap">
            <div class="daily-bar hilltop" style="width:${(d.hilltopImpressions / maxDaily) * 100}%" title="Hilltop: ${d.hilltopImpressions}"></div>
            <div class="daily-bar promo" style="width:${(d.promoImpressions / maxDaily) * 100}%" title="Promo: ${d.promoImpressions}"></div>
          </div>
          <strong class="daily-count">${d.impressions}</strong>
          <span class="muted small">skip ${d.skipped} · végig ${d.completed}</span>
        </div>`).join('')}
      <div class="map-legend muted small">
        <span><span class="legend-swatch hilltop"></span> HilltopAds</span>
        <span><span class="legend-swatch promo"></span> SZABY promo</span>
      </div>
    </div>
    <h2 class="section-title">Eszközök reklámszám szerint</h2>
    ${topDevices.length ? `<div class="card-list">${topDevices.map((d) => `
      <article class="item-card country-row">
        <div class="country-main">
          ${onlineDot(d)}
          <div>
            <div class="item-title">${escapeHtml(d.deviceModel || 'Ismeretlen eszköz')}</div>
            <div class="item-subtitle">${escapeHtml(d.keyLabel || '')} · Hilltop ${d.adStats.hilltop} · Promo ${d.adStats.promo}</div>
          </div>
        </div>
        <div class="badges"><span class="badge badge-ads">${d.adImpressions} reklám</span></div>
      </article>`).join('')}</div>`
      : '<p class="muted center empty-state">Még egyetlen eszközről sem jött reklám statisztika.</p>'}`;
}

// --- Térkép (külső szolgáltatás nélkül, egyszerűsített világtérkép) -----------
// Equirectangular vetítés: x = (lon + 180) / 360, y = (90 - lat) / 180.
// A kontinensek egyszerűsített [lon, lat] poligonokból állnak.

const WORLD_POLYGONS = [
  // Észak-Amerika + Grönland
  [[-168,66],[-140,70],[-125,71],[-110,68],[-95,69],[-85,66],[-80,62],[-78,58],[-70,58],[-65,50],[-60,46],[-70,42],[-74,39],[-76,35],[-80,31],[-81,25],[-84,30],[-89,30],[-94,29],[-97,26],[-97,22],[-94,18],[-90,21],[-87,21],[-86,16],[-83,9],[-79,9],[-83,15],[-90,14],[-95,16],[-97,16],[-102,18],[-105,20],[-110,24],[-114,29],[-117,33],[-122,37],[-124,42],[-124,48],[-130,54],[-140,60],[-152,60],[-162,58]],
  [[-58,64],[-52,60],[-44,60],[-40,63],[-32,68],[-22,70],[-20,76],[-30,82],[-45,80],[-55,76],[-58,68]],
  // Dél-Amerika
  [[-79,9],[-72,12],[-64,10],[-52,5],[-44,-3],[-35,-8],[-39,-15],[-40,-22],[-48,-26],[-52,-33],[-58,-39],[-65,-41],[-65,-45],[-68,-50],[-69,-54],[-71,-54],[-74,-50],[-73,-44],[-73,-37],[-71,-30],[-70,-20],[-70,-18],[-75,-15],[-77,-12],[-80,-5],[-80,1],[-77,4]],
  // Afrika
  [[-6,35],[10,37],[11,34],[20,32],[30,31],[35,28],[38,22],[40,15],[43,12],[48,11],[51,12],[48,5],[42,-2],[40,-10],[40,-18],[36,-22],[33,-26],[28,-33],[20,-35],[17,-32],[15,-27],[12,-18],[13,-10],[9,-1],[9,4],[4,6],[-2,5],[-8,5],[-13,8],[-17,15],[-17,21],[-16,24],[-13,28],[-9,31]],
  // Európa (átfedő részek, egy kitöltéssel)
  [[-9,37],[-9,44],[-2,44],[3,42],[3,39],[0,38],[-2,37]],
  [[-5,48],[0,50],[5,53],[10,54],[14,54],[18,56],[21,55],[24,58],[28,59],[30,55],[28,50],[24,48],[20,46],[14,46],[8,44],[3,43],[0,46],[-2,48]],
  [[5,58],[5,61],[10,65],[14,67],[20,70],[28,71],[30,66],[28,61],[24,60],[21,60],[18,57],[12,56],[8,57]],
  [[-5,50],[-3,53],[-5,56],[-3,58],[-1,55],[1,52],[0,50]],
  [[8,44],[12,46],[14,45],[16,42],[18,40],[16,38],[16,40],[14,41],[12,42],[10,44]],
  [[14,46],[20,46],[24,48],[28,46],[28,42],[23,40],[23,37],[21,38],[19,42],[15,44]],
  // Ázsia
  [[30,60],[32,66],[45,68],[60,69],[75,71],[95,72],[115,72],[135,72],[155,70],[170,67],[178,65],[165,60],[160,54],[156,51],[142,50],[141,45],[135,44],[130,42],[127,40],[122,38],[121,31],[118,25],[110,20],[108,12],[106,9],[103,2],[100,7],[98,13],[95,16],[92,21],[88,22],[85,19],[80,13],[77,8],[74,14],[72,20],[67,24],[61,25],[57,26],[59,22],[55,17],[52,15],[45,12],[43,12],[40,16],[38,21],[35,28],[36,33],[33,36],[30,36],[27,37],[23,37],[19,42],[23,46],[28,46],[32,47],[36,47],[40,48],[38,52],[34,55],[30,58]],
  [[130,31],[133,34],[137,35],[140,36],[141,40],[142,44],[140,42],[139,38],[136,35],[132,33]],
  [[95,5],[100,0],[104,-3],[106,-6],[102,-4],[97,2]],
  [[109,1],[113,4],[117,6],[119,1],[117,-3],[110,-3]],
  [[131,-1],[138,-2],[146,-6],[150,-9],[145,-8],[137,-7],[132,-4]],
  // Ausztrália + Új-Zéland
  [[113,-22],[114,-28],[115,-34],[118,-35],[124,-33],[130,-32],[134,-33],[136,-35],[139,-37],[142,-39],[145,-38],[147,-38],[150,-37],[153,-30],[153,-25],[151,-20],[149,-15],[146,-11],[143,-11],[142,-14],[141,-18],[140,-18],[136,-15],[136,-12],[132,-11],[130,-13],[126,-14],[122,-17],[118,-20],[114,-22]],
  [[167,-45],[170,-43],[173,-41],[175,-38],[178,-37],[176,-40],[174,-42],[171,-44],[168,-47]],
];

function projectPoint(lat, lon) {
  return { x: ((lon + 180) / 360) * 1000, y: ((90 - lat) / 180) * 500 };
}

function renderMap() {
  const located = state.devices.filter((d) => d.geoLat != null && d.geoLon != null);
  const onlineCount = located.filter((d) => d.online).length;
  $('map-count').textContent = located.length
    ? `${located.length} eszköz a térképen · ${onlineCount} online`
    : '';
  $('map-empty').hidden = state.countries.length > 0;
  $('map-summary').innerHTML = state.countries.map((c) => countryRowHtml(c, true)).join('');

  const graticule = [];
  for (let lon = -150; lon <= 180; lon += 30) {
    const x = ((lon + 180) / 360) * 1000;
    graticule.push(`<line x1="${x}" y1="0" x2="${x}" y2="500" class="map-graticule" />`);
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    const y = ((90 - lat) / 180) * 500;
    graticule.push(`<line x1="0" y1="${y}" x2="1000" y2="${y}" class="map-graticule" />`);
  }
  const land = WORLD_POLYGONS.map((polygon) => {
    const points = polygon.map(([lon, lat]) => {
      const p = projectPoint(lat, lon);
      return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
    }).join(' ');
    return `<polygon points="${points}" class="map-land" />`;
  }).join('');

  // Azonos koordinátájú pontok enyhe szétcsúsztatása.
  const seenAt = new Map();
  state.mapPoints = located.map((d) => {
    const key = `${d.geoLat.toFixed(2)},${d.geoLon.toFixed(2)}`;
    const index = seenAt.get(key) || 0;
    seenAt.set(key, index + 1);
    const p = projectPoint(d.geoLat, d.geoLon);
    const angle = index * 2.4;
    const radius = index === 0 ? 0 : 7 + index * 2;
    return { device: d, x: p.x + Math.cos(angle) * radius, y: p.y + Math.sin(angle) * radius };
  });

  const points = state.mapPoints.map((point, index) => {
    const d = point.device;
    return `<g class="map-point ${d.online ? 'online' : 'offline'}" data-map-index="${index}" tabindex="0" role="button" aria-label="${escapeHtml(d.geoCity || d.geoCountry || 'Eszköz')}">
      ${d.online ? `<circle cx="${point.x}" cy="${point.y}" r="6" class="map-pulse" />` : ''}
      <circle cx="${point.x}" cy="${point.y}" r="5" class="map-dot" />
    </g>`;
  }).join('');

  $('map-svg').innerHTML =
    `<svg class="world-map" viewBox="0 0 1000 500" role="img" aria-label="Világtérkép az eszközök helyével">${graticule.join('')}${land}${points}</svg>`;
}

function mapPointInfo(point) {
  const d = point.device;
  const place = [d.geoCity, d.geoCountry].filter(Boolean).join(', ') || 'Ismeretlen hely';
  return `${flagEmoji(d.geoCountryCode, d.geoCountry)} ${place} · ${d.deviceModel || 'Ismeretlen eszköz'}` +
    `${d.keyLabel ? ` · ${d.keyLabel}` : ''} · ${d.online ? 'Online' : `Offline (utoljára: ${relativeTime(d.lastSeen)})`}` +
    `${d.live ? ' · épp videót néz' : ''}`;
}

function showMapTooltip(point) {
  const tooltip = $('map-tooltip');
  tooltip.textContent = mapPointInfo(point);
  tooltip.hidden = false;
  tooltip.style.left = `${(point.x / 1000) * 100}%`;
  tooltip.style.top = `${(point.y / 500) * 100}%`;
}

$('map-svg').addEventListener('pointerover', (event) => {
  const el = event.target.closest('[data-map-index]');
  if (!el) return;
  showMapTooltip(state.mapPoints[Number(el.dataset.mapIndex)]);
});
$('map-svg').addEventListener('pointerleave', () => { $('map-tooltip').hidden = true; });
$('map-svg').addEventListener('click', (event) => {
  const el = event.target.closest('[data-map-index]');
  if (!el) return;
  const point = state.mapPoints[Number(el.dataset.mapIndex)];
  showMapTooltip(point);
  $('map-info').textContent = mapPointInfo(point);
});

// --- Üzenetek ------------------------------------------------------------------

function renderMessages() {
  $('messages-empty').hidden = state.messages.length > 0;
  $('message-list').innerHTML = state.messages.map((m) => `
    <article class="item-card">
      <div class="item-top">
        <div class="item-head-main">
          <div class="item-title">${escapeHtml(m.title)}</div>
          <div class="item-subtitle">${escapeHtml(m.targetLabel || 'Mindenki')} · ${formatDate(m.createdAt)} · ${escapeHtml(relativeTime(m.createdAt))}${m.expiresAt ? ` · lejár: ${formatDate(m.expiresAt)}` : ' · korlátlan'}</div>
        </div>
        <div class="badges">
          <span class="badge">${m.mode === 'notification' ? 'Csak értesítés' : m.mode === 'both' ? 'Ablak + értesítés' : 'Csak ablak'}</span>
          ${m.expired ? '<span class="badge badge-expired">Lejárt</span>' : '<span class="badge badge-active">Aktív</span>'}
          <button class="btn btn-small btn-danger" data-message-delete="${m.id}">Törlés</button>
        </div>
      </div>
      <div class="report-message">${escapeHtml(m.body)}</div>
    </article>`).join('');
}

function renderMessageTargets() {
  const keySelect = $('message-key');
  const deviceSelect = $('message-device');
  const keyValue = keySelect.value;
  const deviceValue = deviceSelect.value;
  keySelect.innerHTML = state.keys.map((k) =>
    `<option value="${escapeHtml(k.id)}">${escapeHtml(k.label || '(nincs címke)')} · …${escapeHtml(k.keyHint)}${k.kind === 'dev' ? ' · DEV' : ''}</option>`
  ).join('') || '<option value="">Nincs kulcs</option>';
  deviceSelect.innerHTML = state.devices.map((d) =>
    `<option value="${escapeHtml(d.installationId)}">${escapeHtml(d.deviceModel || 'Eszköz')} · ${escapeHtml(d.keyLabel || '')}${d.online ? ' · online' : ''}</option>`
  ).join('') || '<option value="">Nincs eszköz</option>';
  if ([...keySelect.options].some((o) => o.value === keyValue)) keySelect.value = keyValue;
  if ([...deviceSelect.options].some((o) => o.value === deviceValue)) deviceSelect.value = deviceValue;
}

$('message-target-type').addEventListener('change', (event) => {
  $('message-key-wrap').hidden = event.target.value !== 'key';
  $('message-device-wrap').hidden = event.target.value !== 'installation';
});

$('message-send').addEventListener('click', async () => {
  $('message-error').hidden = true;
  const targetType = $('message-target-type').value;
  const expires = $('message-expires').value;
  const body = {
    targetType,
    mode: $('message-mode').value,
    title: $('message-title').value.trim(),
    body: $('message-body').value.trim(),
    expiresInDays: expires === 'unlimited' ? null : Number(expires),
  };
  if (targetType === 'key') body.targetId = $('message-key').value;
  if (targetType === 'installation') body.targetId = $('message-device').value;
  $('message-send').disabled = true;
  try {
    await api('/admin/api/messages', { method: 'POST', body: JSON.stringify(body) });
    $('message-title').value = '';
    $('message-body').value = '';
    toast('Üzenet elküldve.');
    await refresh();
  } catch (err) {
    $('message-error').textContent = err.message;
    $('message-error').hidden = false;
  } finally {
    $('message-send').disabled = false;
  }
});

$('message-list').addEventListener('click', async (event) => {
  const button = event.target.closest('button[data-message-delete]');
  if (!button) return;
  if (!confirm('Törlöd ezt az üzenetet? Az appok ezután nem kapják meg.')) return;
  try {
    await api(`/admin/api/messages/${button.dataset.messageDelete}`, { method: 'DELETE' });
    toast('Üzenet törölve.');
    await refresh();
  } catch (err) {
    toast(err.message, 'err');
  }
});

// --- Fülek -----------------------------------------------------------------

function switchTab(name) {
  document.querySelectorAll('#tabs .tab').forEach((tab) => {
    tab.classList.toggle('active', tab.dataset.tab === name);
  });
  for (const panel of ['keys', 'devices', 'live', 'ads', 'map', 'messages', 'errors', 'audit', 'create']) {
    $(`tab-${panel}`).hidden = panel !== name;
  }
  if (name === 'create') $('create-label').focus();
}

$('tabs').addEventListener('click', (event) => {
  const tab = event.target.closest('button[data-tab]');
  if (tab) switchTab(tab.dataset.tab);
});

// --- Bejelentkezés ---------------------------------------------------------

async function login() {
  $('login-error').hidden = true;
  $('login-button').disabled = true;
  try {
    await api('/admin/api/login', {
      method: 'POST',
      body: JSON.stringify({ password: $('login-password').value }),
    });
    $('login-password').value = '';
    await showPanel();
  } catch (err) {
    $('login-error').textContent = err.message;
    $('login-error').hidden = false;
  } finally {
    $('login-button').disabled = false;
  }
}

$('login-button').addEventListener('click', login);
$('login-password').addEventListener('keydown', (event) => {
  if (event.key === 'Enter') login();
});

$('logout-button').addEventListener('click', async () => {
  await api('/admin/api/logout', { method: 'POST', body: '{}' }).catch(() => {});
  showLogin();
});

$('refresh-button').addEventListener('click', async () => {
  try { await refresh(); toast('Frissítve.'); } catch { /* hiba már kiírva */ }
});

// Auto-frissítés 30 másodpercenként (kapcsoló állása megmarad).
const autoToggle = $('auto-refresh');
try { autoToggle.checked = localStorage.getItem('szaby-admin-auto') === '1'; } catch { /* privát mód */ }
autoToggle.addEventListener('change', () => {
  try { localStorage.setItem('szaby-admin-auto', autoToggle.checked ? '1' : '0'); } catch { /* ignore */ }
  toast(autoToggle.checked ? 'Auto-frissítés bekapcsolva (30 mp).' : 'Auto-frissítés kikapcsolva.');
});
setInterval(() => {
  if (!autoToggle.checked || $('panel-view').hidden || document.hidden) return;
  if (!$('key-modal').hidden) return;
  refresh().catch(() => {});
}, 30000);

// Szerveróra + visszaszámlálók frissítése másodpercenként.
setInterval(() => {
  if ($('panel-view').hidden) return;
  updateServerChip();
  document.querySelectorAll('[data-countdown]').forEach((el) => {
    const key = state.keys.find((k) => k.id === el.dataset.countdown);
    if (!key) return;
    const cd = countdownText(key);
    el.textContent = cd.text;
    el.className = `countdown ${cd.cls}`;
  });
}, 1000);

// --- Kulcs létrehozása -----------------------------------------------------

$('create-days-preset').addEventListener('change', (event) => {
  $('create-days-custom').hidden = event.target.value !== 'custom';
  if (event.target.value === 'custom') $('create-days-custom').focus();
});

$('create-button').addEventListener('click', async () => {
  $('create-error').hidden = true;
  const preset = $('create-days-preset').value;
  let days = null;
  if (preset === 'custom') days = Number($('create-days-custom').value);
  else if (preset !== 'unlimited') days = Number(preset);

  $('create-button').disabled = true;
  try {
    const data = await api('/admin/api/keys', {
      method: 'POST',
      body: JSON.stringify({
        label: $('create-label').value.trim(),
        days,
        maxDevices: Number($('create-max-devices').value) || 1,
        kind: $('create-kind').value,
      }),
    });
    $('created-key').textContent = data.key;
    $('created-key-meta').textContent =
      `${data.label ? data.label + ' · ' : ''}${data.kind === 'dev' ? 'DEV kulcs · ' : ''}max. ${data.maxDevices} eszköz · ` +
      (data.expiresAt ? `lejár: ${formatDate(data.expiresAt)}` : 'korlátlan érvényesség');
    $('copy-feedback').hidden = true;
    $('share-key-button').hidden = !navigator.share;
    $('key-modal').hidden = false;
    $('create-label').value = '';
    await refresh().catch(() => {});
  } catch (err) {
    $('create-error').textContent = err.message;
    $('create-error').hidden = false;
  } finally {
    $('create-button').disabled = false;
  }
});

$('copy-key-button').addEventListener('click', async () => {
  await copyText($('created-key').textContent);
  $('copy-feedback').hidden = false;
});

$('share-key-button').addEventListener('click', async () => {
  try {
    await navigator.share({ title: 'SZABY aktiváló kulcs', text: $('created-key').textContent });
  } catch { /* felhasználó megszakította */ }
});

function closeModal() {
  $('key-modal').hidden = true;
  $('created-key').textContent = '';
  switchTab('keys');
}
$('close-modal-button').addEventListener('click', closeModal);
$('key-modal').addEventListener('click', (event) => {
  if (event.target === $('key-modal')) closeModal();
});

// --- Keresés / szűrés / rendezés -------------------------------------------

$('keys-search').addEventListener('input', renderKeys);
$('keys-sort').addEventListener('change', renderKeys);
$('keys-chips').addEventListener('click', (event) => {
  const chip = event.target.closest('button[data-key-filter]');
  if (!chip) return;
  state.keyFilter = chip.dataset.keyFilter;
  renderKeyChips();
  renderKeys();
});
$('devices-search').addEventListener('input', renderDevices);
$('devices-sort').addEventListener('change', renderDevices);
$('errors-search').addEventListener('input', renderErrors);
$('errors-chips').addEventListener('click', (event) => {
  const chip = event.target.closest('button[data-error-filter]');
  if (!chip) return;
  state.errorFilter = chip.dataset.errorFilter;
  renderErrorChips();
  renderErrors();
});
$('audit-search').addEventListener('input', renderAudit);
$('audit-filter').addEventListener('change', renderAudit);

// Másolható értékek (HWID, IP, telepítés azonosító) — minden listában.
document.addEventListener('click', (event) => {
  const el = event.target.closest('[data-copy]');
  if (el) copyText(el.dataset.copy, 'Másolva a vágólapra.');
});

// --- Kulcs műveletek -------------------------------------------------------

$('key-list').addEventListener('click', async (event) => {
  const button = event.target.closest('button[data-action]');
  if (!button || button.disabled) return;
  const { action, id } = button.dataset;
  const key = state.keys.find((k) => k.id === id);
  const name = key && key.label ? `„${key.label}”` : 'ezt a kulcsot';

  try {
    if (action === 'revoke') {
      if (!confirm(`Biztosan visszavonod ${name}? A reklámblokkolás a következő ellenőrzéskor kikapcsol nála.`)) return;
      await api(`/admin/api/keys/${id}/revoke`, { method: 'POST', body: '{}' });
      toast('Kulcs visszavonva.');
    } else if (action === 'reactivate') {
      await api(`/admin/api/keys/${id}/reactivate`, { method: 'POST', body: '{}' });
      toast('Kulcs újraaktiválva.');
    } else if (action === 'reset-devices') {
      if (!confirm(`Törlöd ${name} összes eszközét? Újra aktiválnia kell majd a kulccsal.`)) return;
      await api(`/admin/api/keys/${id}/reset-devices`, { method: 'POST', body: '{}' });
      toast('Eszközök törölve.');
    } else if (action === 'extend30' || action === 'extend365' || action === 'extend') {
      let days = action === 'extend30' ? 30 : action === 'extend365' ? 365 : null;
      if (days === null) {
        const answer = prompt('Hány nappal hosszabbítsam meg?', '365');
        if (answer === null) return;
        days = Number(answer);
        if (!Number.isInteger(days) || days < 1 || days > 3650) {
          toast('Adj meg egy 1 és 3650 közötti egész számot.', 'err');
          return;
        }
      }
      await api(`/admin/api/keys/${id}/extend`, { method: 'POST', body: JSON.stringify({ days }) });
      toast(`Kulcs meghosszabbítva ${days} nappal.`);
    } else if (action === 'delete') {
      if (!confirm(`Végleg törlöd ${name}? Ez nem vonható vissza.`)) return;
      await api(`/admin/api/keys/${id}`, { method: 'DELETE' });
      toast('Kulcs törölve.');
    }
    await refresh();
  } catch (err) {
    toast(err.message, 'err');
  }
});

// --- Indulás ---------------------------------------------------------------

(async () => {
  try {
    const me = await api('/admin/api/me');
    if (me.authenticated) await showPanel();
    else showLogin();
  } catch {
    showLogin();
  }
})();
