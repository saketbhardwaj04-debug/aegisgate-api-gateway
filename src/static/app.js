const API = {
  getStats: () => fetch('/aegis/api/stats').then(r => r.json()),
  getThreats: () => fetch('/aegis/api/threats').then(r => r.json()),
  getKeys: () => fetch('/aegis/api/keys').then(r => r.json()),
  createKey: (name, tier) => fetch('/aegis/api/keys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, tier })
  }).then(r => r.json()),
  deleteKey: (key) => fetch(`/aegis/api/keys/${key}`, { method: 'DELETE' }).then(r => r.json()),
  getRoutes: () => fetch('/aegis/api/routes').then(r => r.json()),
  unquarantine: (ip) => fetch('/aegis/api/unquarantine', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip })
  }).then(r => r.json())
};

async function init() {
  setupEventListeners();
  await refreshAll();
  setInterval(refreshAll, 2000); // 2s live update
}

function setupEventListeners() {
  document.getElementById('keyForm').addEventListener('submit', handleCreateKey);
  document.getElementById('testTypeSelect').addEventListener('change', handleTestTypeChange);
  document.getElementById('sendTestBtn').addEventListener('click', executeGatewayTest);
}

async function refreshAll() {
  await Promise.all([
    loadStats(),
    loadThreats(),
    loadKeys(),
    loadRoutes()
  ]);
}

async function loadStats() {
  try {
    const data = await API.getStats();
    document.getElementById('statTotal').innerText = data.total_requests || 0;
    document.getElementById('statBlocked').innerText = data.threats_blocked || 0;
    document.getElementById('statRateLimited').innerText = data.rate_limited || 0;
    document.getElementById('statLatency').innerText = (data.avg_latency_ms || 0) + ' ms';

    // Quarantined IPs display
    const qList = document.getElementById('quarantineContainer');
    const ips = Object.entries(data.quarantined_ips || {});
    if (ips.length === 0) {
      qList.innerHTML = `<span style="color: var(--accent-green); font-size: 0.8rem;">● Zero IPs Quarantined</span>`;
    } else {
      qList.innerHTML = ips.map(([ip, remaining]) => `
        <div style="display: flex; justify-content: space-between; align-items: center; background: rgba(239, 68, 68, 0.15); border: 1px solid var(--accent-red); padding: 0.4rem 0.6rem; border-radius: 6px; font-size: 0.8rem; margin-top: 0.3rem;">
          <span style="font-family: var(--font-mono);">${ip} (${remaining}s remaining)</span>
          <button class="btn-sm btn-secondary" onclick="handleUnquarantine('${ip}')">Lift Ban</button>
        </div>
      `).join('');
    }
  } catch (e) {
    console.error(e);
  }
}

async function loadThreats() {
  try {
    const data = await API.getThreats();
    const tbody = document.getElementById('threatsTableBody');
    if (!data.threats || data.threats.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--text-muted);">No security threats intercepted yet. Fire an attack in the sandbox!</td></tr>`;
      return;
    }
    tbody.innerHTML = data.threats.map(t => {
      const badgeClass = t.attack_type === 'SQLI' ? 'badge-sqli' :
                         t.attack_type === 'XSS' ? 'badge-xss' :
                         t.attack_type === 'MALICIOUS_BOT' ? 'badge-bot' : 'badge-burst';
      return `
        <tr>
          <td style="font-family: var(--font-mono); font-size: 0.75rem;">${t.client_ip}</td>
          <td><span class="${badgeClass}">${t.attack_type}</span></td>
          <td style="font-size: 0.8rem; color: var(--text-muted); font-family: var(--font-mono);">${escapeHtml(t.endpoint)}</td>
          <td style="font-size: 0.8rem;">${escapeHtml(t.details)}</td>
          <td style="color: var(--text-muted); font-size: 0.75rem;">${new Date(t.timestamp * 1000).toLocaleTimeString()}</td>
        </tr>
      `;
    }).join('');
  } catch (e) {
    console.error(e);
  }
}

async function loadKeys() {
  try {
    const data = await API.getKeys();
    const listEl = document.getElementById('keysList');
    const selectKeyEl = document.getElementById('testApiKeySelect');

    // Keep selected value
    const curVal = selectKeyEl.value;

    listEl.innerHTML = (data.api_keys || []).map(k => `
      <div style="background: #0d121d; padding: 0.6rem 0.8rem; border-radius: 6px; border: 1px solid var(--border-color); display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.4rem;">
        <div>
          <div style="font-size: 0.85rem; font-weight: 600;">${escapeHtml(k.name)} <span class="tier-${k.tier.toLowerCase()}">[${k.tier}]</span></div>
          <div style="font-family: var(--font-mono); font-size: 0.75rem; color: var(--text-muted);">${k.key}</div>
        </div>
        <button class="btn-danger btn-sm" onclick="handleDeleteKey('${k.key}')">Revoke</button>
      </div>
    `).join('');

    selectKeyEl.innerHTML = `
      <option value="">(None - Anonymous IP Limit: 5 req/s)</option>
      ${(data.api_keys || []).map(k => `<option value="${k.key}">${escapeHtml(k.name)} (${k.tier})</option>`).join('')}
    `;
    selectKeyEl.value = curVal;
  } catch (e) {
    console.error(e);
  }
}

async function loadRoutes() {
  try {
    const data = await API.getRoutes();
    const listEl = document.getElementById('routesList');
    listEl.innerHTML = (data.routes || []).map(r => `
      <div style="background: #0d121d; padding: 0.6rem 0.8rem; border-radius: 6px; border: 1px solid var(--border-color); margin-bottom: 0.4rem;">
        <div style="font-weight: 600; font-size: 0.85rem; color: var(--accent-cyan); font-family: var(--font-mono);">${r.prefix}</div>
        <div style="font-size: 0.75rem; color: var(--text-muted);">➜ Upstream: ${r.targets.join(', ')}</div>
      </div>
    `).join('');
  } catch (e) {
    console.error(e);
  }
}

function handleTestTypeChange() {
  const type = document.getElementById('testTypeSelect').value;
  const pathInput = document.getElementById('testPathInput');
  const payloadInput = document.getElementById('testPayloadInput');

  if (type === 'normal') {
    pathInput.value = '/api/v1/users';
    payloadInput.value = '';
  } else if (type === 'sqli') {
    pathInput.value = "/api/v1/users?id=1' UNION SELECT username, password FROM users --";
    payloadInput.value = '';
  } else if (type === 'xss') {
    pathInput.value = "/api/v1/catalog?search=<script>alert('pwned')</script>";
    payloadInput.value = '';
  } else if (type === 'burst') {
    pathInput.value = '/api/v1/catalog';
    payloadInput.value = '';
  } else if (type === 'bot') {
    pathInput.value = '/api/v1/users';
    payloadInput.value = '';
  }
}

async function executeGatewayTest() {
  const type = document.getElementById('testTypeSelect').value;
  const path = document.getElementById('testPathInput').value;
  const apiKey = document.getElementById('testApiKeySelect').value;
  const logEl = document.getElementById('testConsoleLog');

  logEl.innerText = `Executing test: [${type.toUpperCase()}] against ${path} ...\n`;

  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (type === 'bot') headers['User-Agent'] = 'sqlmap/1.7.2#stable';

  if (type === 'burst') {
    logEl.innerText += `Firing 15 concurrent requests to trigger Token-Bucket Rate Limiter (429)...\n`;
    const promises = [];
    for (let i = 1; i <= 15; i++) {
      promises.push(
        fetch(path, { headers })
          .then(async r => `Req #${i}: HTTP ${r.status} (${r.status === 429 ? 'RATE LIMITED 429 ⛔' : '200 OK ✅'}) - Remaining: ${r.headers.get('X-RateLimit-Remaining') || 'N/A'}`)
          .catch(e => `Req #${i}: Network Error`)
      );
    }
    const results = await Promise.all(promises);
    logEl.innerText = results.join('\n');
    await refreshAll();
    return;
  }

  try {
    const res = await fetch(path, { headers });
    const text = await res.text();
    let parsed;
    try { parsed = JSON.stringify(JSON.parse(text), null, 2); } catch { parsed = text; }

    const statusBadge = res.status === 200 ? '✅ 200 OK (Allowed by Gateway)' :
                        res.status === 403 ? '🛡️ 403 FORBIDDEN (Blocked by Threat Shield!)' :
                        res.status === 429 ? '⛔ 429 TOO MANY REQUESTS (Rate Limited)' : `HTTP ${res.status}`;

    logEl.innerText = `Status: ${statusBadge}\nLatency: ${res.headers.get('X-Aegis-Latency-Ms') || '<1'} ms\nRate Tier: ${res.headers.get('X-RateLimit-Tier') || 'N/A'}\nTokens Remaining: ${res.headers.get('X-RateLimit-Remaining') || 'N/A'}\n\nResponse Body:\n${parsed}`;
  } catch (err) {
    logEl.innerText = `Network Error: ${err.message}`;
  }

  await refreshAll();
}

async function handleCreateKey(e) {
  e.preventDefault();
  const name = document.getElementById('keyNameInput').value;
  const tier = document.getElementById('keyTierSelect').value;
  await API.createKey(name, tier);
  document.getElementById('keyNameInput').value = '';
  await loadKeys();
}

async function handleDeleteKey(key) {
  if (confirm("Revoke this API Key?")) {
    await API.deleteKey(key);
    await loadKeys();
  }
}

async function handleUnquarantine(ip) {
  await API.unquarantine(ip);
  await loadStats();
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str).replace(/[&<>"']/g, m => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
  })[m]);
}

window.onload = init;
