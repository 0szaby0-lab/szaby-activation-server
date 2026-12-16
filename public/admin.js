'use strict';

const $ = (id) => document.getElementById(id);
let allKeys = [];

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Admin-Request': '1' },
    ...options,
  });
  let data = {};
  try { data = await response.json(); } catch { /* üres válasz */ }
  if (!response.ok || data.ok === false) {
    throw new Error(data.message || 'Hiba történt. Próbáld újra.');
  }
  return data;
}

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString('hu-HU', {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  });
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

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
  const [statsData, keysData, errorsData] = await Promise.all([
    api('/admin/api/stats'),
    api('/admin/api/keys'),
    api('/admin/api/error-reports').catch(() => ({ reports: [] })),
  ]);
  renderStats(statsData.stats);
  allKeys = keysData.keys;
  renderKeys();
  renderErrors(errorsData.reports || []);
}

function renderStats(stats) {
  const cards = [
    [stats.totalKeys, 'Összes kulcs'],
    [stats.activeKeys, 'Aktív kulcs'],
    [stats.revokedKeys, 'Visszavont'],
    [stats.totalDevices, 'Eszköz'],
  ];
  $('stats').innerHTML = cards
    .map(([value, label]) => `<div class="stat-card"><div class="stat-value">${value}</div><div class="stat-label">${label}</div></div>`)
    .join('');
}

function escapeHtml(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function renderErrors(reports) {
  $('error-empty').hidden = reports.length > 0;
  $('error-list').innerHTML = reports.map((r) => `
    <div class="key-card">
      <div><strong>${escapeHtml(r.type)}</strong> · v${escapeHtml(r.appVersion || '?')} · ${escapeHtml(r.createdAt || '')}</div>
      <div>${escapeHtml(r.message || '')}</div>
      ${r.stack ? `<details><summary>Részletek</summary><pre style="white-space:pre-wrap;word-break:break-word">${escapeHtml(r.stack)}</pre></details>` : ''}
    </div>`).join('');
}

const STATUS_LABELS = { active: 'Aktív', revoked: 'Visszavont', expired: 'Lejárt' };

function renderKeys() {
  const query = $('search').value.trim().toLowerCase();
  const filtered = allKeys.filter((key) =>
    !query ||
    key.label.toLowerCase().includes(query) ||
    key.keyHint.toLowerCase().includes(query) ||
    STATUS_LABELS[key.status].toLowerCase().includes(query)
  );
  $('empty-state').hidden = filtered.length > 0;
  $('empty-state').textContent = allKeys.length === 0
    ? 'Még nincs egyetlen kulcs sem. Hozz létre egyet fent.'
    : 'Nincs találat a keresésre.';

  $('key-list').innerHTML = filtered.map((key) => `
    <article class="key-item">
      <div class="key-top">
        <div>
          <span class="key-title">${escapeHtml(key.label || '(nincs címke)')}</span>
          <span class="key-hint">SZABY-••••-••••-••••-${escapeHtml(key.keyHint)}</span>
        </div>
        <span class="badge badge-${key.status}">${STATUS_LABELS[key.status]}</span>${key.kind === 'dev' ? ' <span class="badge badge-dev">DEV</span>' : ''}
      </div>
      <div class="key-meta">
        <div><div class="meta-label">Lejárat</div>${key.expiresAt ? formatDate(key.expiresAt) : 'Korlátlan'}</div>
        <div><div class="meta-label">Eszközök</div>${key.deviceCount} / ${key.maxDevices}</div>
        <div><div class="meta-label">Létrehozva</div>${formatDate(key.createdAt)}</div>
        <div><div class="meta-label">Utoljára használva</div>${formatDate(key.lastUsedAt)}</div>
      </div>
      ${key.devices.length ? `<div class="devices">${key.devices.map((d) => `
        <div>📱 ${escapeHtml(d.deviceModel || 'Ismeretlen eszköz')}${d.appVersion ? ` · app ${escapeHtml(d.appVersion)}` : ''} · utoljára aktív: ${formatDate(d.lastSeen)}${d.lastIp ? ` · IP: ${escapeHtml(d.lastIp)}` : ''}${d.geoCity || d.geoCountry ? ` · ${escapeHtml([d.geoCity, d.geoCountry].filter(Boolean).join(', '))}` : ''}${d.hwid ? ` · HWID: ${escapeHtml(d.hwid)}…` : ''}</div>
      `).join('')}</div>` : ''}
      <div class="key-actions">
        ${key.status === 'revoked'
          ? `<button class="btn btn-small" data-action="reactivate" data-id="${key.id}">Újraaktiválás</button>`
          : `<button class="btn btn-small" data-action="revoke" data-id="${key.id}">Visszavonás</button>`}
        ${key.expiresAt ? `<button class="btn btn-small" data-action="extend" data-id="${key.id}">Hosszabbítás</button>` : ''}
        <button class="btn btn-small" data-action="reset-devices" data-id="${key.id}" ${key.deviceCount === 0 ? 'disabled' : ''}>Eszközök törlése</button>
        <button class="btn btn-small btn-danger" data-action="delete" data-id="${key.id}">Törlés</button>
      </div>
    </article>
  `).join('');
}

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

// --- Kulcs létrehozása -----------------------------------------------------
$('create-days-preset').addEventListener('change', (event) => {
  $('create-days-custom').hidden = event.target.value !== 'custom';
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
    $('key-modal').hidden = false;
    $('create-label').value = '';
    await refresh();
  } catch (err) {
    $('create-error').textContent = err.message;
    $('create-error').hidden = false;
  } finally {
    $('create-button').disabled = false;
  }
});

$('copy-key-button').addEventListener('click', async () => {
  const key = $('created-key').textContent;
  try {
    await navigator.clipboard.writeText(key);
  } catch {
    const range = document.createRange();
    range.selectNodeContents($('created-key'));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    document.execCommand('copy');
  }
  $('copy-feedback').hidden = false;
});

$('close-modal-button').addEventListener('click', () => {
  $('key-modal').hidden = true;
  $('created-key').textContent = '';
});

// --- Kulcs műveletek -------------------------------------------------------
$('search').addEventListener('input', renderKeys);

$('key-list').addEventListener('click', async (event) => {
  const button = event.target.closest('button[data-action]');
  if (!button || button.disabled) return;
  const { action, id } = button.dataset;
  const key = allKeys.find((k) => k.id === id);
  const name = key && key.label ? `„${key.label}”` : 'ezt a kulcsot';

  try {
    if (action === 'revoke') {
      if (!confirm(`Biztosan visszavonod ${name}? A reklámblokkolás a következő ellenőrzéskor kikapcsol nála.`)) return;
      await api(`/admin/api/keys/${id}/revoke`, { method: 'POST', body: '{}' });
    } else if (action === 'reactivate') {
      await api(`/admin/api/keys/${id}/reactivate`, { method: 'POST', body: '{}' });
    } else if (action === 'reset-devices') {
      if (!confirm(`Törlöd ${name} összes eszközét? Újra aktiválnia kell majd a kulccsal.`)) return;
      await api(`/admin/api/keys/${id}/reset-devices`, { method: 'POST', body: '{}' });
    } else if (action === 'extend') {
      const answer = prompt('Hány nappal hosszabbítsam meg?', '365');
      if (answer === null) return;
      const days = Number(answer);
      if (!Number.isInteger(days) || days < 1) { alert('Adj meg egy pozitív egész számot.'); return; }
      await api(`/admin/api/keys/${id}/extend`, { method: 'POST', body: JSON.stringify({ days }) });
    } else if (action === 'delete') {
      if (!confirm(`Végleg törlöd ${name}? Ez nem vonható vissza.`)) return;
      await api(`/admin/api/keys/${id}`, { method: 'DELETE' });
    }
    await refresh();
  } catch (err) {
    $('list-error').textContent = err.message;
    $('list-error').hidden = false;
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

