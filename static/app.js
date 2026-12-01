const state = {
  dashboard: null,
  module: 'overview',
  trendRange: '24h',
  alertSeverity: 'all',
  transactionSort: { key: 'time', direction: 'asc' },
};

const DEMO_TRANSACTIONS = [
  { hash: '0x7f3a...9d2e', from: '0xA1B2', to: '0xF4E5', amount: '2.50 ETH', amountValue: 2.5, status: 'Confirmed', time: '2m ago', minutesAgo: 2 },
  { hash: '0x9c4e...7b1f', from: '0xD3C2', to: '0xA1B2', amount: '1.20 ETH', amountValue: 1.2, status: 'Confirmed', time: '4m ago', minutesAgo: 4 },
  { hash: '0xa7e1...6c9d', from: '0xF4E5', to: '0xB8D7', amount: '0.75 ETH', amountValue: 0.75, status: 'Confirmed', time: '6m ago', minutesAgo: 6 },
  { hash: '0xf5d2...3a8f', from: '0xC9D1', to: '0xE6F3', amount: '3.00 ETH', amountValue: 3, status: 'Confirmed', time: '8m ago', minutesAgo: 8 },
];

const moduleLabels = {
  overview: 'Overview',
  'threat-intelligence': 'Threat intelligence',
  'attack-investigation': 'Attack investigation',
  'blockchain-explorer': 'Blockchain explorer',
  'node-management': 'Node management',
  'wallet-intelligence': 'Wallet intelligence',
  'incident-response': 'Incident response',
  'attack-dna': 'Attack DNA',
  'ai-copilot': 'AI copilot',
  'vulnerability-management': 'Vulnerability management',
  settings: 'Settings',
};

const actionLabels = {
  'run-scan': 'Review sample snapshot',
  'isolate-wallet': 'Isolate wallet group',
  'freeze-node': 'Prepare node freeze',
  'escalate-incident': 'Escalate priority incident',
  'generate-report': 'Export security report',
};

const ANALYSIS_ENDPOINTS = {
  url: '/api/analyze/url',
  email: '/api/analyze/email',
  password: '/api/analyze/password',
};

const $ = (selector) => document.querySelector(selector);
const localHosts = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const isLocalFrontend = window.location.protocol === 'file:'
  || (localHosts.has(window.location.hostname) && window.location.port !== '8000');
const API_BASE = isLocalFrontend ? 'http://127.0.0.1:8000' : '';
const apiUrl = (path) => `${API_BASE}${path}`;

function describeFetchError(error) {
  if (error instanceof TypeError && error.message === 'Failed to fetch') {
    return 'Backend is not running. Please start the CyberSathi backend with "start.bat" or "uvicorn app.main:app --reload".';
  }
  return error.message;
}

async function readJsonResponse(response) {
  const body = await response.text();
  if (!body.trim()) throw new Error(`Server returned an empty response (HTTP ${response.status})`);
  try {
    return JSON.parse(body);
  } catch {
    throw new Error(`Server returned invalid JSON (HTTP ${response.status})`);
  }
}

function setStatus(message, tone = 'info') {
  $('#statusText').textContent = message;
  $('#statusBanner').className = `status-banner ${tone}`;
}

function showToast(message, tone = 'success') {
  const toast = $('#toast');
  toast.textContent = message;
  toast.className = `toast ${tone}`;
  window.setTimeout(() => toast.classList.add('hidden'), 4200);
}

function setLoading(isLoading) {
  document.body.classList.toggle('is-loading', isLoading);
}

function renderSparklines(values, maxValue) {
  const svgNamespace = 'http://www.w3.org/2000/svg';
  document.querySelectorAll('[data-sparkline]').forEach((sparkline) => {
    const miniChart = document.createElementNS(svgNamespace, 'svg');
    const miniLine = document.createElementNS(svgNamespace, 'polyline');
    const miniPoints = values.map((value, index) => {
      const x = values.length < 2 ? 40 : (index * 80) / (values.length - 1);
      const y = 28 - (Math.max(0, value) / maxValue) * 24;
      return `${x},${y}`;
    });
    miniChart.setAttribute('viewBox', '0 0 80 30');
    miniChart.setAttribute('aria-hidden', 'true');
    miniLine.setAttribute('points', miniPoints.join(' '));
    miniChart.appendChild(miniLine);
    sparkline.replaceChildren(miniChart);
  });
}

function renderTrend(trend, range = state.trendRange) {
  const chart = $('#trendChart');
  const svgNamespace = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNamespace, 'svg');
  const width = 620;
  const height = 180;
  const left = 42;
  const right = 12;
  const top = 18;
  const bottom = 16;
  const values = trend.values.map((value) => Number(value));
  const maxValue = Math.max(100, ...values);
  renderSparklines(values, maxValue);
  if (range !== '24h') {
    chart.replaceChildren();
    const emptyState = document.createElement('div');
    emptyState.className = 'chart-empty';
    emptyState.textContent = `No ${range} sample dataset is available. Showing the available 24h sample only.`;
    chart.appendChild(emptyState);
    $('#trendLabels').replaceChildren();
    $('#trendSelection').textContent = 'Range unavailable · no data has been generated';
    return;
  }
  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;
  const points = values.map((value, index) => {
    const x = values.length < 2 ? left + plotWidth / 2 : left + (index * plotWidth) / (values.length - 1);
    const y = height - bottom - (Math.max(0, value) / maxValue) * plotHeight;
    return { x, y, value };
  });
  svg.setAttribute('class', 'trend-svg');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Illustrative sample risk pressure over 24 hours');
  [0, 25, 50, 75, 100].forEach((value) => {
    const y = height - bottom - (value / maxValue) * plotHeight;
    const gridLine = document.createElementNS(svgNamespace, 'line');
    gridLine.setAttribute('x1', String(left));
    gridLine.setAttribute('x2', String(width - right));
    gridLine.setAttribute('y1', String(y));
    gridLine.setAttribute('y2', String(y));
    gridLine.setAttribute('class', 'chart-grid-line');
    svg.appendChild(gridLine);
    const axisLabel = document.createElementNS(svgNamespace, 'text');
    axisLabel.setAttribute('x', String(left - 8));
    axisLabel.setAttribute('y', String(y + 3));
    axisLabel.setAttribute('class', 'chart-y-label');
    axisLabel.textContent = String(value);
    svg.appendChild(axisLabel);
  });
  const line = document.createElementNS(svgNamespace, 'polyline');
  line.setAttribute('points', points.map(({ x, y }) => `${x},${y}`).join(' '));
  svg.appendChild(line);
  points.forEach(({ x, y, value }, index) => {
    const dot = document.createElementNS(svgNamespace, 'circle');
    dot.setAttribute('cx', String(x));
    dot.setAttribute('cy', String(y));
    dot.setAttribute('r', '4');
    dot.setAttribute('tabindex', '0');
    dot.setAttribute('role', 'button');
    dot.setAttribute('aria-label', `Sample pressure ${value} at ${trend.labels[index]}`);
    const pointTitle = document.createElementNS(svgNamespace, 'title');
    pointTitle.textContent = `Sample pressure ${value} at ${trend.labels[index]}`;
    dot.appendChild(pointTitle);
    const selectPoint = () => {
      $('#trendSelection').textContent = `Sample pressure ${value} · ${trend.labels[index]} · illustrative`;
    };
    dot.addEventListener('click', selectPoint);
    dot.addEventListener('focus', selectPoint);
    svg.appendChild(dot);
    const label = document.createElementNS(svgNamespace, 'text');
    label.setAttribute('x', String(x));
    label.setAttribute('y', String(Math.max(12, y - 10)));
    label.textContent = String(value);
    svg.appendChild(label);
  });
  chart.replaceChildren(svg);
  $('#trendLabels').innerHTML = trend.labels.map((label) => `<span>${label}</span>`).join('');
  $('#trendSelection').textContent = 'Select a point · illustrative values';
}

function renderSignals(signals, selector = '#signalList') {
  $(selector).innerHTML = signals.map((signal) => `<div class="signal-item"><div class="signal-row"><strong>${signal.name}</strong><span>${signal.score}%</span></div><div class="progress"><span style="width:${signal.score}%"></span></div><small>${signal.detail}</small></div>`).join('');
}

function renderNodes(nodes) {
  $('#nodeList').innerHTML = nodes.map((node) => `<div class="node-row"><div class="node-name"><span class="node-status ${node.status.toLowerCase()}"></span><div><strong>${node.name}</strong><small>${node.role}</small></div></div><div class="node-health"><strong>${node.health}%</strong><small>${node.latency}</small></div></div>`).join('');
}

function renderIncidents(incidents) {
  const visibleIncidents = incidents.filter((incident) => (
    state.alertSeverity === 'all' || incident.severity.toLowerCase() === state.alertSeverity
  ));
  $('#incidentList').innerHTML = visibleIncidents.length
    ? visibleIncidents.map((incident) => `<button class="incident-row" data-action="escalate-incident" data-target="${incident.id}"><div><span class="incident-id">${incident.id}</span><strong>${incident.title}</strong><small>${incident.owner} · ${incident.age}</small></div><span class="severity ${incident.severity.toLowerCase()}">${incident.severity}</span></button>`).join('')
    : '<p class="incident-empty">No sample alerts match this severity.</p>';
  $('#alertResultCount').textContent = `${visibleIncidents.length} shown`;
  bindActionButtons();
  renderIncidentBreakdown(incidents);
}

function renderTransactions() {
  const { key, direction } = state.transactionSort;
  const rows = [...DEMO_TRANSACTIONS].sort((first, second) => {
    let comparison;
    if (key === 'amount') comparison = first.amountValue - second.amountValue;
    else if (key === 'time') comparison = first.minutesAgo - second.minutesAgo;
    else if (key === 'route') comparison = `${first.from} ${first.to}`.localeCompare(`${second.from} ${second.to}`);
    else comparison = first[key].localeCompare(second[key]);
    return direction === 'asc' ? comparison : -comparison;
  });
  $('#transactionRows').innerHTML = rows.map((transaction) => (
    `<tr><td class="hash-cell">${transaction.hash}</td><td>${transaction.from} → ${transaction.to}</td><td>${transaction.amount}</td><td><span class="transaction-status">${transaction.status}</span></td><td>${transaction.time}</td></tr>`
  )).join('');
  document.querySelectorAll('[data-sort]').forEach((button) => {
    const active = button.dataset.sort === key;
    button.closest('th').setAttribute('aria-sort', active ? (direction === 'asc' ? 'ascending' : 'descending') : 'none');
    const indicator = button.querySelector('.sort-indicator');
    indicator.textContent = active ? (direction === 'asc' ? '↑' : '↓') : '↕';
  });
}

function renderNotifications(incidents) {
  $('#notificationCount').textContent = incidents.length > 9 ? '9+' : String(incidents.length);
  const list = $('#notificationList');
  list.replaceChildren();
  if (!incidents.length) {
    const empty = document.createElement('p');
    empty.className = 'dropdown-empty';
    empty.textContent = 'No sample incidents in this snapshot.';
    list.appendChild(empty);
    return;
  }
  incidents.forEach((incident) => {
    const button = document.createElement('button');
    button.className = 'notification-item';
    button.type = 'button';
    button.dataset.module = 'incident-response';
    const title = document.createElement('strong');
    title.textContent = incident.title;
    const detail = document.createElement('small');
    detail.textContent = `${incident.id} · ${incident.severity} · ${incident.age}`;
    button.append(title, detail);
    button.addEventListener('click', () => {
      closeHeaderMenus();
      openModule('incident-response');
    });
    list.appendChild(button);
  });
}

function closeHeaderMenus() {
  ['notificationPanel', 'profilePanel', 'searchResults'].forEach((id) => $(`#${id}`).classList.add('hidden'));
  $('#notificationToggle').setAttribute('aria-expanded', 'false');
  $('#profileToggle').setAttribute('aria-expanded', 'false');
  $('#globalSearch').setAttribute('aria-expanded', 'false');
}

function renderSearchResults(query) {
  const panel = $('#searchResults');
  const normalizedQuery = query.trim().toLowerCase();
  if (!normalizedQuery || !state.dashboard) {
    panel.classList.add('hidden');
    $('#globalSearch').setAttribute('aria-expanded', 'false');
    return;
  }
  const dashboard = state.dashboard;
  const entries = [
    ...dashboard.signals.map((signal) => ({
      type: 'Sample signal',
      title: signal.name,
      detail: `${signal.score}% · ${signal.detail}`,
      module: 'threat-intelligence',
    })),
    ...dashboard.incidents.map((incident) => ({
      type: 'Sample incident',
      title: incident.title,
      detail: `${incident.id} · ${incident.severity} · ${incident.age}`,
      module: 'incident-response',
    })),
    ...dashboard.nodes.map((node) => ({
      type: 'Sample node',
      title: node.name,
      detail: `${node.role} · ${node.status} · ${node.health}%`,
      module: 'node-management',
    })),
    ...DEMO_TRANSACTIONS.map((transaction) => ({
      type: 'Demo transaction',
      title: transaction.hash,
      detail: `${transaction.from} → ${transaction.to} · ${transaction.amount}`,
      module: 'blockchain-explorer',
    })),
  ];
  const matches = entries.filter((entry) => (
    `${entry.type} ${entry.title} ${entry.detail}`.toLowerCase().includes(normalizedQuery)
  )).slice(0, 7);
  panel.replaceChildren();
  if (!matches.length) {
    const empty = document.createElement('p');
    empty.className = 'dropdown-empty';
    empty.textContent = 'No matching sample records. Search does not query live chain data.';
    panel.appendChild(empty);
  } else {
    matches.forEach((entry) => {
      const button = document.createElement('button');
      button.className = 'search-result';
      button.type = 'button';
      button.setAttribute('role', 'option');
      button.setAttribute('aria-selected', 'false');
      const label = document.createElement('span');
      label.textContent = entry.type;
      const title = document.createElement('strong');
      title.textContent = entry.title;
      const detail = document.createElement('small');
      detail.textContent = entry.detail;
      button.append(label, title, detail);
      button.addEventListener('click', () => {
        closeHeaderMenus();
        $('#globalSearch').value = '';
        openModule(entry.module);
      });
      panel.appendChild(button);
    });
  }
  panel.classList.remove('hidden');
  $('#globalSearch').setAttribute('aria-expanded', 'true');
}

function renderIncidentBreakdown(incidents) {
  const categories = [
    { name: 'Critical', className: 'critical', color: 'var(--red)' },
    { name: 'High', className: 'high', color: 'var(--amber)' },
    { name: 'Medium', className: 'medium', color: 'var(--mint)' },
    { name: 'Low', className: 'low', color: 'var(--teal)' },
  ];
  const counts = categories.map((category) => ({
    ...category,
    count: incidents.filter((incident) => incident.severity.toLowerCase() === category.className).length,
  }));
  const total = incidents.length;
  let position = 0;
  const stops = counts.map((category) => {
    const start = position;
    position += total ? (category.count / total) * 100 : 0;
    return `${category.color} ${start}% ${position}%`;
  });
  const donut = $('#incidentDonut');
  donut.style.background = total ? `conic-gradient(${stops.join(', ')})` : 'var(--surface-2)';
  $('#incidentTotal').textContent = total;
  $('#incidentBreakdown').innerHTML = counts.map((category) => (
    `<div class="severity-legend-row"><span class="severity-key ${category.className}"></span><span>${category.name}</span><strong>${total ? Math.round((category.count / total) * 100) : 0}%</strong></div>`
  )).join('');
}

function renderDashboard(data) {
  const score = Number(data.summary.security_score);
  if (!Number.isFinite(score) || score < 0 || score > 100) {
    throw new Error('Dashboard returned an invalid security score');
  }
  state.dashboard = data;
  const summary = data.summary;
  const topSignal = data.signals[0];
  $('#threatLevel').textContent = summary.threat_level;
  $('#securityScore').textContent = score;
  $('#scoreGaugeValue').textContent = `${score}%`;
  $('#scoreRing').style.setProperty('--score', `${score}%`);
  $('#scoreRing').setAttribute('aria-label', `Sample security score: ${score} out of 100`);
  $('#blockchainHealth').textContent = `${summary.blockchain_health}%`;
  $('#blockchainHealthSummary').textContent = `${summary.blockchain_health}%`;
  $('#predictionConfidence').textContent = `${summary.prediction_confidence}%`;
  $('#liveNodes').textContent = summary.live_nodes;
  $('#networkNodeCount').textContent = summary.live_nodes;
  $('#activeIncidents').textContent = summary.active_incidents;
  $('#flaggedWallets').textContent = summary.flagged_wallets;
  $('#monitoredWallets').textContent = summary.monitored_wallets;
  $('#sampledNodeCount').textContent = data.nodes.length;
  $('#networkHealth').textContent = `${summary.blockchain_health}%`;
  $('#briefCopy').textContent = data.executive_brief;
  $('#insightTitle').textContent = topSignal ? topSignal.name : 'No sample signals available';
  $('#insightScore').textContent = topSignal ? `Sample signal score · ${topSignal.score}%` : 'No score available';
  $('#attributionStatus').textContent = data.attribution.status;
  $('#lastSync').textContent = `Snapshot updated ${new Date(data.generated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
  $('#statusText').textContent = `Illustrative snapshot loaded · ${summary.active_incidents} sample incidents`;
  $('#signalConfidence').textContent = topSignal ? `Top sample signal · ${topSignal.score}%` : 'No sample signals';
  renderTrend(data.risk_trend);
  renderSignals(data.signals);
  renderNodes(data.nodes);
  renderIncidents(data.incidents);
  renderNotifications(data.incidents);
  renderTransactions();
}

async function loadDashboard() {
  setLoading(true);
  try {
    let response = await fetch(apiUrl('/api/dashboard'), { cache: 'no-store' });
    if (!response.ok) {
      const dashboardError = await readJsonResponse(response).catch((error) => ({ detail: error.message }));
      response = await fetch(apiUrl('/api/telemetry'), { cache: 'no-store' });
      if (!response.ok) {
        const telemetryError = await readJsonResponse(response).catch((error) => ({ detail: error.message }));
        throw new Error(`Dashboard HTTP ${response.status}: ${telemetryError.detail || dashboardError.detail}`);
      }
      const legacyData = await readJsonResponse(response);
      renderDashboard(legacyData);
      setStatus(`Compatibility telemetry loaded · dashboard endpoint unavailable (${dashboardError.detail})`, 'warning');
      return;
    }
    renderDashboard(await readJsonResponse(response));
  } catch (error) {
    setStatus(`Unable to load telemetry · ${describeFetchError(error)}`, 'error');
  } finally {
    setLoading(false);
  }
}

async function loadServiceHealth() {
  const statusIcon = document.querySelector('.insight-foot .status-check');
  try {
    const response = await fetch(apiUrl('/api/health'), { cache: 'no-store' });
    const health = await readJsonResponse(response);
    if (!response.ok || health.status !== 'ok') throw new Error(health.detail || `Health check HTTP ${response.status}`);
    const ready = health.analysis_engine === 'ready';
    $('#analysisEngineStatus').textContent = ready ? 'Local analysis service ready' : 'Local analysis service unavailable';
    $('#analysisEngineNote').textContent = 'Backend health check · no live chain connection';
    statusIcon.textContent = ready ? '✓' : '!';
    statusIcon.classList.toggle('unavailable', !ready);
  } catch (error) {
    $('#analysisEngineStatus').textContent = 'Local analysis service unavailable';
    $('#analysisEngineNote').textContent = error.message;
    statusIcon.textContent = '!';
    statusIcon.classList.add('unavailable');
  }
}

function formatModuleMetric(key, value) {
  if (key === 'security_score') return `${value}/100`;
  if (['confidence', 'health', 'integrity', 'trust_score'].some((unit) => key.includes(unit))) {
    return `${value}%`;
  }
  return value;
}

async function openModule(moduleId) {
  state.module = moduleId;
  document.querySelectorAll('[data-module]').forEach((item) => item.classList.toggle('active', item.dataset.module === moduleId));
  $('#breadcrumb').textContent = moduleLabels[moduleId] || 'Overview';
  $('#pageTitle').textContent = moduleLabels[moduleId] || 'Command center';
  $('#sidebar').classList.remove('open');
  $('#settingsView').classList.add('hidden');
  if (moduleId === 'overview') {
    $('#overviewView').classList.remove('hidden');
    $('#moduleView').classList.add('hidden');
    return;
  }
  if (moduleId === 'settings') {
    $('#overviewView').classList.add('hidden');
    $('#moduleView').classList.add('hidden');
    $('#settingsView').classList.remove('hidden');
    $('#settingsDarkTheme').checked = !document.body.classList.contains('light-theme');
    return;
  }
  try {
    const response = await fetch(apiUrl(`/api/modules/${moduleId}`));
    if (!response.ok) throw new Error('Module data unavailable');
    const result = await readJsonResponse(response);
    $('#overviewView').classList.add('hidden');
    $('#moduleView').classList.remove('hidden');
    $('#moduleEyebrow').textContent = result.module.eyebrow;
    $('#moduleTitle').textContent = result.module.label;
    $('#moduleDescription').textContent = result.module.description;
    $('#moduleMetrics').innerHTML = Object.entries(result.metrics).map(([key, value]) => `<div class="module-metric"><span>${key.replaceAll('_', ' ')}</span><strong>${formatModuleMetric(key, value)}</strong></div>`).join('');
    renderSignals(result.signals, '#moduleSignals');
    $('#moduleActions').innerHTML = result.module.actions.map((action) => `<button class="action-card" data-action="${action}"><span>${action === 'generate-report' ? '↗' : '◎'}</span><div><strong>${actionLabels[action]}</strong><small>Demo action · no live system changes</small></div><b>→</b></button>`).join('');
    bindActionButtons();
  } catch (error) {
    setStatus(error.message, 'error');
  }
}

async function executeAction(action, target = null) {
  if (action === 'generate-report') return downloadReport();
  try {
    const response = await fetch(apiUrl('/api/actions'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, target }) });
    const result = await readJsonResponse(response);
    if (!response.ok) throw new Error(result.detail || 'Action rejected');
    const scanMessage = result.scan ? ` Score ${result.scan.security_score}/100 · ${result.scan.findings} finding(s). ${result.scan.finding_summary}` : result.detail;
    showToast(`${result.title}: ${scanMessage}`);
    setStatus(`${result.title} · demo response only`, 'success');
  } catch (error) {
    showToast(error.message, 'error');
    setStatus(`Action failed · ${error.message}`, 'error');
  }
}

function bindActionButtons() {
  document.querySelectorAll('[data-action]').forEach((button) => {
    if (button.dataset.bound) return;
    button.dataset.bound = 'true';
    button.addEventListener('click', () => executeAction(button.dataset.action, button.dataset.target || null));
  });
}

async function downloadReport() {
  try {
    const response = await fetch(apiUrl('/api/report'));
    if (!response.ok) throw new Error('Report service unavailable');
    const report = await readJsonResponse(response);
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    link.download = 'cybersathi-blockchain-security-report.json';
    link.click();
    URL.revokeObjectURL(link.href);
    showToast('Security report exported successfully');
  } catch (error) {
    showToast(error.message, 'error');
  }
}

async function downloadPdfReport() {
  try {
    const response = await fetch(apiUrl('/api/report.pdf'));
    if (!response.ok) throw new Error(`PDF service returned HTTP ${response.status}`);
    const link = document.createElement('a');
    link.href = URL.createObjectURL(await response.blob());
    link.download = 'cybersathi-security-report.pdf';
    link.click();
    URL.revokeObjectURL(link.href);
    showToast('Graphical PDF report exported successfully');
  } catch (error) {
    showToast(error.message, 'error');
  }
}

function addShraviMessage(text, role) {
  const message = document.createElement('div');
  message.className = `shravi-message ${role}`;
  message.textContent = text;
  $('#shraviMessages').appendChild(message);
  $('#shraviMessages').scrollTop = $('#shraviMessages').scrollHeight;
}

function addShraviResult(result) {
  const card = document.createElement('div');
  card.className = 'shravi-result assistant';
  const evidence = result.evidence.map((item) => `<li>${item}</li>`).join('');
  const nextSteps = result.next_steps.map((item) => `<li>${item}</li>`).join('');
  card.innerHTML = `<div class="shravi-result-top"><span>${result.intent}</span><b>${result.confidence} confidence</b></div><p>${result.answer}</p><div class="shravi-result-grid"><div><small>Evidence</small><ul>${evidence}</ul></div><div><small>Next steps</small><ul>${nextSteps}</ul></div></div>`;
  if (result.suggested_action) {
    const action = document.createElement('button');
    action.className = 'shravi-action';
    action.textContent = `Run ${actionLabels[result.suggested_action]}`;
    action.addEventListener('click', () => executeAction(result.suggested_action));
    card.appendChild(action);
  }
  $('#shraviMessages').appendChild(card);
  $('#shraviMessages').scrollTop = $('#shraviMessages').scrollHeight;
}

async function askShravi(message) {
  addShraviMessage(message, 'user');
  try {
    const response = await fetch(apiUrl('/api/chat'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ message }) });
    const result = await readJsonResponse(response);
    if (!response.ok) throw new Error(result.detail || 'Assistant unavailable');
    addShraviResult(result);
  } catch (error) {
    addShraviMessage(`I could not reach the security service: ${error.message}`, 'assistant');
  }
}

function renderAnalysisResult(container, result) {
  container.replaceChildren();
  container.classList.remove('hidden');
  const heading = document.createElement('div');
  heading.className = 'analysis-result-heading';
  heading.textContent = `${result.risk_level.toUpperCase()} risk · score ${result.score}/100`;
  container.appendChild(heading);
  const summary = document.createElement('p');
  summary.textContent = result.summary;
  container.appendChild(summary);
  const findings = document.createElement('ul');
  result.findings.forEach((finding) => {
    const item = document.createElement('li');
    item.textContent = finding;
    findings.appendChild(item);
  });
  container.appendChild(findings);
  if (result.recommendations.length) {
    const recommendations = document.createElement('p');
    recommendations.textContent = `Next step: ${result.recommendations[0]}`;
    container.appendChild(recommendations);
  }
}

async function submitAnalysis(form) {
  const type = form.dataset.analysisType;
  const input = form.elements[type];
  const button = form.querySelector('.analysis-submit');
  const status = form.querySelector('.analysis-status');
  const resultContainer = form.querySelector('.analysis-result');
  button.disabled = true;
  status.className = 'analysis-status loading';
  status.textContent = 'Checking locally...';
  resultContainer.classList.add('hidden');
  try {
    const response = await fetch(apiUrl(ANALYSIS_ENDPOINTS[type]), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ [type]: input.value }),
    });
    const result = await readJsonResponse(response);
    if (!response.ok) {
      const detail = Array.isArray(result.detail)
        ? result.detail.map((item) => item.msg || 'Invalid input').join('; ')
        : result.detail;
      throw new Error(detail || 'Analysis request was rejected');
    }
    renderAnalysisResult(resultContainer, result);
    status.className = 'analysis-status success';
    status.textContent = 'Analysis complete.';
  } catch (error) {
    status.className = 'analysis-status error';
    status.textContent = `Analysis unavailable · ${describeFetchError(error)}`;
  } finally {
    button.disabled = false;
  }
}

function toggleCommandPalette(force) {
  const modal = $('#commandModal');
  modal.classList.toggle('hidden', force === undefined ? !modal.classList.contains('hidden') : !force);
  if (!modal.classList.contains('hidden')) $('#commandInput').focus();
}

function applyTheme(theme) {
  document.body.classList.toggle('light-theme', theme === 'light');
  localStorage.setItem('cybersathi-theme', theme);
  const settingsTheme = $('#settingsDarkTheme');
  if (settingsTheme) settingsTheme.checked = theme === 'dark';
}

document.addEventListener('DOMContentLoaded', async () => {
  applyTheme(localStorage.getItem('cybersathi-theme') || 'dark');
  document.querySelectorAll('[data-module]').forEach((button) => button.addEventListener('click', () => openModule(button.dataset.module)));
  $('#themeToggle').addEventListener('click', () => applyTheme(document.body.classList.contains('light-theme') ? 'dark' : 'light'));
  $('#settingsDarkTheme').addEventListener('change', (event) => applyTheme(event.target.checked ? 'dark' : 'light'));
  $('#reportButton').addEventListener('click', downloadReport);
  $('#pdfButton').addEventListener('click', downloadPdfReport);
  $('#commandToggle').addEventListener('click', () => toggleCommandPalette(true));
  $('#closeCommand').addEventListener('click', () => toggleCommandPalette(false));
  $('#commandModal').addEventListener('click', (event) => { if (event.target.id === 'commandModal') toggleCommandPalette(false); });
  $('#menuToggle').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
  $('#globalSearch').addEventListener('focus', (event) => renderSearchResults(event.target.value));
  $('#globalSearch').addEventListener('input', (event) => renderSearchResults(event.target.value));
  $('#globalSearch').addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      $('#searchResults').querySelector('.search-result')?.focus();
    }
    if (event.key === 'Enter') $('#searchResults').querySelector('.search-result')?.click();
  });
  $('#notificationToggle').addEventListener('click', () => {
    const opening = $('#notificationPanel').classList.contains('hidden');
    closeHeaderMenus();
    $('#notificationPanel').classList.toggle('hidden', !opening);
    $('#notificationToggle').setAttribute('aria-expanded', String(opening));
  });
  $('#profileToggle').addEventListener('click', () => {
    const opening = $('#profilePanel').classList.contains('hidden');
    closeHeaderMenus();
    $('#profilePanel').classList.toggle('hidden', !opening);
    $('#profileToggle').setAttribute('aria-expanded', String(opening));
  });
  document.addEventListener('click', (event) => {
    if (!event.target.closest('.header-menu-wrap')) {
      $('#notificationPanel').classList.add('hidden');
      $('#profilePanel').classList.add('hidden');
      $('#notificationToggle').setAttribute('aria-expanded', 'false');
      $('#profileToggle').setAttribute('aria-expanded', 'false');
    }
    if (!event.target.closest('.global-search-wrap')) {
      $('#searchResults').classList.add('hidden');
      $('#globalSearch').setAttribute('aria-expanded', 'false');
    }
  });
  $('#severityFilter').addEventListener('change', (event) => {
    state.alertSeverity = event.target.value;
    if (state.dashboard) renderIncidents(state.dashboard.incidents);
  });
  document.querySelectorAll('[data-sort]').forEach((button) => button.addEventListener('click', () => {
    const { key, direction } = state.transactionSort;
    state.transactionSort = { key: button.dataset.sort, direction: key === button.dataset.sort && direction === 'asc' ? 'desc' : 'asc' };
    renderTransactions();
  }));
  document.querySelectorAll('[data-range]').forEach((button) => button.addEventListener('click', () => {
    state.trendRange = button.dataset.range;
    document.querySelectorAll('[data-range]').forEach((rangeButton) => {
      const active = rangeButton === button;
      rangeButton.classList.toggle('active', active);
      rangeButton.setAttribute('aria-pressed', String(active));
    });
    if (state.dashboard) renderTrend(state.dashboard.risk_trend, state.trendRange);
  }));
  $('#shraviLauncher').addEventListener('click', () => { $('#shraviPanel').classList.remove('hidden'); $('#shraviInput').focus(); });
  $('#closeShravi').addEventListener('click', () => $('#shraviPanel').classList.add('hidden'));
  $('#shraviForm').addEventListener('submit', (event) => { event.preventDefault(); const input = $('#shraviInput'); const message = input.value.trim(); if (!message) return; input.value = ''; askShravi(message); });
  document.querySelectorAll('[data-shravi-prompt]').forEach((button) => button.addEventListener('click', () => askShravi(button.dataset.shraviPrompt)));
  document.querySelectorAll('.analysis-card').forEach((form) => form.addEventListener('submit', (event) => { event.preventDefault(); submitAnalysis(form); }));
  document.addEventListener('keydown', (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); toggleCommandPalette(true); }
    if (event.key === 'Escape') {
      toggleCommandPalette(false);
      closeHeaderMenus();
      $('#sidebar').classList.remove('open');
    }
  });
  bindActionButtons();
  await loadDashboard();
  await loadServiceHealth();
  window.setInterval(loadDashboard, 30000);
});
