// Entry point: routing, live stream (SSE), banners, theme, login.
import { api, clear, h, toast } from './lib.js';
import { destroyAll } from './charts.js';
import { updateCommand } from './pages/common.js';
import * as shortcuts from './shortcuts.js';
import * as overview from './pages/overview.js';
import * as dashboard from './pages/dashboard.js';
import * as timeline from './pages/timeline.js';
import * as incidents from './pages/incidents.js';
import * as devices from './pages/devices.js';
import * as dns from './pages/dns.js';
import * as line from './pages/line.js';
import * as pi from './pages/pi.js';
import * as gaming from './pages/gaming.js';
import * as settings from './pages/settings.js';

export const store = {
  status: null,
  listeners: new Set(),
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); },
  emit(kind, data) { for (const fn of this.listeners) { try { fn(kind, data); } catch (e) { console.error(e); } } },
};

const routes = { overview, dashboard, timeline, incidents, incident: incidents, devices, dns, line, gaming, pi, settings };
let current = null;

function parseHash() {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  const name = parts[0] || 'overview';
  return { name: routes[name] ? name : 'overview', args: parts.slice(1) };
}

let renderCount = 0;
async function render() {
  const { name, args } = parseHash();
  const own = ++renderCount;
  if (current && current.unmount) current.unmount();
  destroyAll();
  // A fresh box per render: a mount still waiting for its data when the next render starts
  // would otherwise append into the new page, and the Live page showed up twice.
  const main = h('div', { class: 'page' });
  clear(document.getElementById('main')).append(main);
  document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('active',
    a.dataset.route === name || (name === 'incident' && a.dataset.route === 'incidents')));
  const mod = routes[name];
  current = mod;
  try {
    await mod.mount(main, { args, route: name, store, refreshStatus });
  } catch (e) {
    console.error(e);
    if (e.status !== 401) main.append(h('div', { class: 'card' }, h('h3', null, 'Error while loading'), h('p', { class: 'muted' }, String(e.message || e))));
  }
  // Left while it was still loading: its timers and listeners started after the unmount above
  if (own !== renderCount && current !== mod && mod.unmount) mod.unmount();
  window.scrollTo(0, 0);
}

// ------------------------------------------------------------------ Live-Stream
let es = null;
function connect() {
  const pill = document.getElementById('live-pill');
  es = new EventSource('api/stream');
  es.addEventListener('hello', () => { pill.textContent = '● Live'; pill.className = 'pill pill-good'; });
  for (const kind of ['tick', 'tick_patch', 'event', 'incident', 'gaming']) {
    es.addEventListener(kind, ev => store.emit(kind, JSON.parse(ev.data)));
  }
  es.onerror = () => { pill.textContent = '● Disconnected - reconnecting…'; pill.className = 'pill pill-bad'; };
}

// ------------------------------------------------------------------ Banner
/** Version at the bottom of every page, like Pi-hole - and a hint when a newer one is out. */
function footVersion(s) {
  const el = document.getElementById('foot-version');
  if (!el) return;
  const newer = s.update && s.update.newer;
  el.replaceChildren(`v${s.version}`, newer ? h('span', { class: 'badge warning' }, `update to ${s.update.latest}`) : '');
  el.title = newer ? 'A newer version is available - details on the Pi page' : 'Installed version - update check on the Pi page';
}

export async function refreshStatus() {
  try {
    store.status = await api('api/status');
  } catch (e) { return; }
  const s = store.status;
  const b = clear(document.getElementById('banners'));
  if (s.dev_mode) {
    b.append(h('div', { class: 'banner demo' }, h('b', null, 'DEMO MODE'),
      h('span', null, 'All values shown are simulated (dev_mode). For real measurements disable dev_mode in config.yaml.')));
  }
  if (!s.setup_done && !s.dev_mode) {
    b.append(h('div', { class: 'banner info' }, h('b', null, 'First-time setup'),
      h('span', null, 'The setup wizard checks which data can actually be measured in your network. '),
      h('a', { href: '#/settings' }, 'Open setup →')));
  }
  footVersion(s);
  if (s.update && s.update.newer) {
    b.append(h('div', { class: 'banner info update' }, h('b', null, `Version ${s.update.latest} is available`),
      h('div', { class: 'stack-sm' },
        h('div', null, `You run ${s.version}. Run this on the Pi - settings and data are kept: `,
          s.update.url ? h('a', { href: s.update.url, target: '_blank', rel: 'noopener noreferrer' }, 'what is new →') : null),
        updateCommand(s))));
  }
  if (s.icmp && s.icmp.error) {
    b.append(h('div', { class: 'banner warn' }, h('b', null, 'Ping measurement not possible'), h('span', null, s.icmp.error)));
  }
  const cap = s.capture || {};
  if (!s.dev_mode && cap.state !== 'running') {
    b.append(h('div', { class: 'banner info' }, h('b', null, 'Traffic per device: Not available'),
      h('span', null, cap.error || (cap.state === 'paused' ? 'Capture paused because of high CPU load.' : `Status: ${cap.state || 'off'}`)),
      h('a', { href: '#/settings' }, 'Details')));
  }
  const tot = (s.targets || []).filter(t => t.unreachable);
  if (tot.length) {
    b.append(h('div', { class: 'banner warn' }, h('b', null, tot.length > 1 ? 'Targets not answering' : 'Target not answering'),
      h('span', null, `${tot.map(t => t.name ? `${t.name} (${t.address})` : t.address).join(', ')} `
        + 'no longer answers pings. The target is excluded from packet loss and latency '
        + 'so that it does not fake a permanent loss. '),
      h('a', { href: '#/settings' }, 'Replace target →')));
  }
  if (s.system && s.system.level > 0) {
    b.append(h('div', { class: 'banner warn' }, h('b', null, `Load Guard level ${s.system.level}`),
      h('span', null, s.system.level === 1 ? 'Flow analysis reduced to spare Pi-hole.'
        : s.system.level === 2 ? 'Traffic values are estimated by sampling (CPU load).' : 'Capture paused (overload).')));
  }
}

// ------------------------------------------------------------------ theme
function initTheme() {
  let t = null;
  try { t = localStorage.getItem('nla-theme'); } catch { /* */ }
  if (t) document.documentElement.dataset.theme = t;
  document.getElementById('theme-toggle').addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme
      || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('nla-theme', next); } catch { /* */ }
    render();   // rebuild charts with the new colors
  });
}

// ------------------------------------------------------------------ login
function authMark() {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 32 32');
  svg.setAttribute('class', 'auth-mark');
  svg.setAttribute('aria-hidden', 'true');
  const rect = document.createElementNS(ns, 'rect');
  for (const [k, v] of [['width', '32'], ['height', '32'], ['rx', '7']]) rect.setAttribute(k, v);
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', 'M5 20h5l3-9 4 14 3-9h7');
  svg.append(rect, path);
  return svg;
}
function authScreen(card) {
  document.body.classList.add('signed-out');
  clear(document.getElementById('main')).append(h('div', { class: 'auth' }, card));
}

function showLogin() {
  const user = h('input', { id: 'login-user', type: 'text', autocomplete: 'username', required: true });
  const pw = h('input', { id: 'login-pw', type: 'password', autocomplete: 'current-password', required: true });
  const err = h('div', { class: 'small err', role: 'alert', style: { color: 'var(--critical-ink)' } });
  const form = h('form', { class: 'card auth-card' }, authMark(),
    h('h3', null, 'Sign in'), h('p', { class: 'muted' }, 'Network Lag Analyzer on this Raspberry Pi'),
    h('div', { class: 'stack' },
      h('div', null, h('label', { for: 'login-user' }, 'Username'), user),
      h('div', null, h('label', { for: 'login-pw' }, 'Password'), pw),
      err, h('button', { class: 'btn primary', type: 'submit' }, 'Sign in')));
  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    err.textContent = '';
    try { await api('api/auth/login', { method: 'POST', body: { username: user.value.trim(), password: pw.value } }); location.reload(); }
    catch (e) { err.textContent = e.message; pw.value = ''; pw.focus(); }
  });
  authScreen(form);
  user.focus();
}
window.addEventListener('nla-login', showLogin);

function showSetupRequired() {
  authScreen(h('div', { class: 'card auth-card wide stack' }, authMark(),
    h('h3', null, 'No account set up yet'),
    h('p', null, 'For safety the account can only be created on the Raspberry Pi itself - otherwise anybody on the network could claim it first. Run there:'),
    h('pre', { class: 'mono', style: { whiteSpace: 'pre-wrap' } },
      'sudo -u nla /opt/network-lag-analyzer/venv/bin/python -m backend.account set --username admin'),
    h('p', { class: 'small muted' }, 'Then reload this page.')));
}
window.addEventListener('nla-setup', showSetupRequired);

function addLogout(username) {
  const btn = h('button', { class: 'icon-btn', type: 'button', title: 'Sign out (' + username + ')', 'aria-label': 'Sign out',
    style: { width: 'auto', padding: '0 10px' } }, 'Sign out');
  btn.addEventListener('click', async () => {
    await api('api/auth/logout', { method: 'POST', body: {} }).catch(() => null);
    location.reload();
  });
  document.querySelector('.topbar-right').append(btn);
}

async function boot() {
  initTheme();
  try {
    const st = await api('api/auth/state');
    if (st.login_required && !st.account_exists) { showSetupRequired(); return; }
    if (st.login_required && !st.logged_in) { showLogin(); return; }
    if (st.logged_in) addLogout(st.username);
  } catch { /* */ }
  const keys = shortcuts.install();
  document.getElementById('kbd-hint').addEventListener('click', () => keys.help());
  document.getElementById('back-btn').addEventListener('click', () => history.back());
  await refreshStatus();
  connect();
  setInterval(refreshStatus, 15000);
  window.addEventListener('hashchange', render);
  render();
}
boot();
