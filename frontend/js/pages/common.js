// Shared building blocks of the pages.
import { api, copyText, cssVar, EVENT_LABEL, fmtDateTime, fmtMs, h, toast } from '../lib.js';

export const BLOAT_RANGES = [['1h', '1 H'], ['24h', '24 H'], ['7d', '7 D'], ['30d', '30 D']];

export const RANGES = [['live', 'LIVE'], ['5m', '5 MIN'], ['15m', '15 MIN'], ['1h', '1 H'], ['6h', '6 H'], ['24h', '24 H'], ['7d', '7 D']];

/** Cards most visits do not need, behind one line; whether it is open is remembered per browser. */
const MORE_KEY = 'nla-more-open';
export function moreSection(title, sub, ...children) {
  let open = [];
  try { open = JSON.parse(localStorage.getItem(MORE_KEY) || '[]'); } catch { /* private mode */ }
  const el = h('details', { class: 'more', open: open.includes(title) || null },
    h('summary', null, h('span', { class: 'more-title' }, title), sub ? h('span', { class: 'small muted' }, sub) : null),
    h('div', { class: 'stack' }, ...children));
  el.addEventListener('toggle', () => {
    open = el.open ? [...new Set([...open, title])] : open.filter(t => t !== title);
    try { localStorage.setItem(MORE_KEY, JSON.stringify(open)); } catch { /* private mode */ }
  });
  return el;
}

export function segmented(options, value, onChange) {
  const wrap = h('div', { class: 'seg', role: 'group' });
  const btns = options.map(([v, label]) => {
    const b = h('button', { type: 'button', class: v === value ? 'on' : '', 'aria-pressed': v === value ? 'true' : 'false' }, label);
    b.addEventListener('click', () => {
      btns.forEach(x => { x.classList.remove('on'); x.setAttribute('aria-pressed', 'false'); });
      b.classList.add('on'); b.setAttribute('aria-pressed', 'true');
      onChange(v);
    });
    return b;
  });
  wrap.append(...btns);
  return wrap;
}

const LAG_TYPES = new Set(['PING_SPIKE', 'PACKET_LOSS', 'HIGH_JITTER', 'CONNECTION_DROP', 'GATEWAY_LATENCY',
  'INTERNET_LATENCY', 'TCP_RETRANSMISSION_SPIKE', 'GAME_FLOW_GAP', 'DNS_FAILURE', 'PC_LINK', 'GAME_LATENCY']);

/** Incidents as bands, events as ticks (critical/warning/context), each with a label for the tooltip. */
export function buildMarkers(events = [], incidents = [], now = Date.now() / 1000) {
  const crit = cssVar('--critical'), warn = cssVar('--warning'), ctx = cssVar('--text-muted');   // grey: context is not a lag
  return {
    // An open incident reaches "now" only while it can really still be running.
    bands: incidents.map(i => ({ t0: i.ts_start, t1: i.ts_end || Math.min(now, i.ts_start + 900), color: i.source === 'user' ? warn : crit,
      alpha: i.source === 'user' ? 0.18 : 0.12,
      label: `${i.source === 'user' ? 'Lag report' : 'Incident'}${i.cause ? `: ${i.cause}` : i.title ? `: ${i.title}` : ''}` })),
    ticks: events.map(e => ({ t: e.ts_start, color: LAG_TYPES.has(e.type) ? (e.severity === 'critical' ? crit : warn) : ctx,
      label: EVENT_LABEL[e.type] || e.type })),
  };
}

export function naBox(text) { return h('div', { class: 'empty' }, text); }

// ---------------------------------------------------------------- latency under load (bufferbloat)
export const BLOAT_DIRS = [['down', 'Under download load'], ['up', 'Under upload load']];
const badge = lvl => `badge ${lvl === 'good' ? 'good' : lvl === 'warning' ? 'warning' : 'critical'}`;

/** Compact rendering of /api/bufferbloat or metrics.latency_under_load. */
export function latencyUnderLoad(bb, { showAdvice = false } = {}) {
  if (!bb) return naBox('Not available');
  const rows = [];
  for (const [key, title] of BLOAT_DIRS) {
    const v = bb[key];
    if (!v) continue;
    rows.push(h('li', { class: 'row' },
      h('div', null, h('b', null, title),
        h('div', { class: 'small muted' }, `${v.seconds} s measured · peak ${fmtMs(v.worst_ms)} ms`),
        showAdvice ? h('div', { class: 'bloat-advice' }, v.advice) : null),
      h('span', { class: 'spacer' }),
      h('div', { style: { textAlign: 'right' } },
        h('div', { class: 'num big' }, `+${fmtMs(v.delta_ms)} ms`),
        h('span', { class: badge(v.level) }, v.grade || ''))));
  }
  if (!rows.length) return naBox(bb.note || 'Not available - no comparable measurement phases yet.');
  return h('div', { class: 'stack' },
    h('div', { class: 'bloat-idle' },
      `Quiet line: ${fmtMs(bb.idle_ms)} ms (baseline from ${bb.samples?.idle ?? 0} seconds)`),
    h('ul', { class: 'list' }, ...rows),
    rows.length < 2
      ? h('div', { class: 'small muted' }, 'The other direction was never heavily utilized in this time span.')
      : null);
}

// ------------------------------------------------------------------ path measurement (traceroute)
const PATH_BADGE = { clean: ['good', 'path clean'], loss: ['critical', 'loss on the path'], delay: ['warning', 'delay on the path'],
  unreached: ['warning', 'target not reached'], error: ['', 'not available'] };
const REASON = { incident: 'at the start of an incident', report: 'after a lag report', manual: 'started by hand' };

export function pathView(t) {
  const [cls, label] = PATH_BADGE[t.verdict] || ['', t.verdict];
  const head = h('div', { class: 'row' }, h('b', null, t.name || t.address), t.name ? h('span', { class: 'mono muted small' }, t.address) : null,
    h('span', { class: 'spacer' }), h('span', { class: `badge ${cls}` }, label));
  const sub = h('div', { class: 'small muted' }, `${fmtDateTime(t.ts)} · ${REASON[t.reason] || t.reason || ''}`,
    t.duration != null || t.duration_s != null ? ` · ${Math.round(t.duration ?? t.duration_s)} s` : '');
  const findings = h('ul', { class: 'evidence' }, (t.findings || []).map(f => h('li', null, f)));
  if (!(t.hops || []).length) return h('div', { class: 'stack' }, head, sub, findings);
  const ms = v => (v === null || v === undefined ? '–' : fmtMs(v, 1));
  const table = h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, h('th', { class: 'num' }, 'Hop'), h('th', null, 'Address'), h('th', null, 'Segment'),
      h('th', { class: 'num' }, 'Loss'), h('th', { class: 'num' }, 'Avg ms'), h('th', { class: 'num' }, 'Best'), h('th', { class: 'num' }, 'Worst'))),
    h('tbody', null, t.hops.map(x => h('tr', null,
      h('td', { class: 'num' }, x.ttl),
      h('td', { class: 'mono' }, x.ip || h('span', { class: 'muted' }, 'no answer')),
      h('td', { class: 'small secondary' }, x.segment_label || ''),
      h('td', { class: 'num' }, x.received ? `${x.loss_pct} %` : '–'),
      h('td', { class: 'num' }, ms(x.rtt_avg)), h('td', { class: 'num' }, ms(x.rtt_min)), h('td', { class: 'num' }, ms(x.rtt_max)))))));
  return h('div', { class: 'stack' }, head, sub, findings, table);
}

// ------------------------------------------------------------------ upstream DNS servers
export function upstreamTable(servers) {
  const ms = v => (v === null || v === undefined ? '–' : fmtMs(v, 1));
  return h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, h('th', null, 'Server'), h('th', { class: 'num' }, 'Forwarded'), h('th', { class: 'num' }, 'Median ms'),
      h('th', { class: 'num' }, '95 % within'), h('th', { class: 'num' }, 'Slowest'), h('th', { class: 'num' }, 'No reply recorded'))),
    h('tbody', null, servers.map(s => h('tr', null,
      h('td', null, h('span', { class: 'mono' }, s.upstream), s.name ? h('div', { class: 'small muted' }, s.name) : null),
      h('td', { class: 'num' }, s.forwarded.toLocaleString()),
      h('td', { class: 'num' }, ms(s.median_ms)), h('td', { class: 'num' }, ms(s.p95_ms)), h('td', { class: 'num' }, ms(s.max_ms)),
      h('td', { class: 'num' }, s.no_reply_pct === null ? '–' : `${s.no_reply_pct} %`))))));
}

// ------------------------------------------------------------------ Pi-hole actions
async function piholeAction(path, body, question) {
  if (!window.confirm(question)) return null;
  try { const r = await api(`api/pihole/${path}`, { method: 'POST', body: { ...body, confirm: true } }); toast('Done'); return r; }
  catch (e) { toast(`Pi-hole: ${e.message}`, 6000); return null; }
}

/** Pause or resume blocking, restart DNS, update lists. `compact`: blocking only (overview page). */
export function piholeCard({ compact = false } = {}) {
  const card = h('div', { class: 'card', style: { display: 'none' } });
  const act = async (path, body, question) => { if (await piholeAction(path, body, question)) load(); };
  function render(s) {
    while (card.firstChild) card.removeChild(card.firstChild);
    // Switched off it stays hidden: a card that only says what it could do is noise on every visit
    if (!s.enabled) { card.style.display = 'none'; return; }
    card.style.display = '';
    const paused = s.blocking === 'disabled';
    const st = h('span', { class: `badge ${s.error ? 'warning' : paused ? 'warning' : 'good'}` },
      s.error ? 'not reachable' : paused ? `blocking paused${s.timer ? ` (${Math.ceil(s.timer / 60)} min left)` : ''}` : 'blocking on');
    const btns = paused
      ? [h('button', { class: 'btn primary', type: 'button', onclick: () => act('blocking', { enabled: true }, 'Switch blocking on again?') }, 'Switch blocking on')]
      : [5, 15, 60].map(m => h('button', { class: 'btn', type: 'button',
        onclick: () => act('blocking', { enabled: false, minutes: m }, `Pause blocking for ALL devices for ${m} minutes?`) }, `Pause ${m} min`));
    if (compact) {
      // DOM append() would print a null as the text "null"
      card.append(...[h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Pi-hole blocking'),
        h('div', { class: 'sub' }, 'Pause it when a site or app breaks because of a blocklist')), st),
      h('div', { class: 'row', style: { flexWrap: 'wrap' } }, ...btns, h('span', { class: 'spacer' }),
        h('a', { class: 'small', href: '#/dns' }, 'more Pi-hole actions →')),
      s.error ? h('div', { class: 'small muted' }, s.error) : null].filter(Boolean));
      return;
    }
    card.append(...[h('div', { class: 'card-head' }, h('h2', null, 'Pi-hole'), st),
      h('div', { class: 'row' }, ...btns, h('span', { class: 'spacer' }),
        h('button', { class: 'btn', type: 'button', onclick: () => act('restartdns', {}, "Restart Pi-hole's DNS service? Lookups fail for a few seconds.") }, 'Restart DNS'),
        h('button', { class: 'btn', type: 'button', onclick: () => act('gravity', {}, 'Download the blocklists again now? Takes a minute or two.') }, 'Update blocklists')),
      s.error ? h('div', { class: 'small muted' }, s.error) : null,
      s.actions.length ? h('details', null, h('summary', { class: 'small', style: { cursor: 'pointer' } }, 'Last actions'),
        h('ul', { class: 'list small' }, s.actions.map(a => h('li', null, `${fmtDateTime(a.ts)} · ${a.user} · ${a.action}${a.domain ? ` ${a.domain}` : ''} · ${a.ok ? 'ok' : a.error}`)))) : null].filter(Boolean));
  }
  const load = () => api('api/pihole/state').then(render).catch(() => null);
  load();
  return card;
}

// ------------------------------------------------------------------ software update
/** The update command for this Pi, with a copy button. */
export function updateCommand(status) {
  const dir = status.source_dir || '~/network-lag-analyzer';
  const cmd = `cd ${dir} && git pull && sudo ./install.sh`;
  const btn = h('button', { class: 'btn small', type: 'button' }, 'Copy');
  btn.addEventListener('click', async () => toast(await copyText(cmd) ? 'Copied' : 'Copying is blocked here - select the command by hand'));
  return h('div', { class: 'cmd' }, h('code', { class: 'mono' }, cmd), btn);
}

// ---------------------------------------------------------------- upload by priority (FRITZ!Box online monitor)
export const prioSpecs = () => [
  { label: 'Upload total', color: cssVar('--text-secondary'), width: 1.5, fmt: v => `${(v / 1e6).toFixed(2)} Mbit/s` },
  { label: 'Real-time', color: cssVar('--series-3'), fmt: v => `${(v / 1e6).toFixed(2)} Mbit/s`, fill: 0.12 },
  { label: 'High', color: cssVar('--series-7'), fmt: v => `${(v / 1e6).toFixed(2)} Mbit/s` },
  { label: 'Default', color: cssVar('--series-1'), fmt: v => `${(v / 1e6).toFixed(2)} Mbit/s`, fill: 0.12 },
  { label: 'Low (background)', color: cssVar('--series-2'), fmt: v => `${(v / 1e6).toFixed(2)} Mbit/s` },
];

/** Online monitor rows → chart columns. A pause longer than two steps gets a null, so the chart
 *  shows a gap instead of a line across time nobody measured; start/end pad the time axis. */
export function prioColumns(series, step = 5, start = null, end = null) {
  const keys = ['up_bps', 'rt_bps', 'high_bps', 'def_bps', 'low_bps'];
  const ts = [], cols = keys.map(() => []);
  const pushNull = t => { ts.push(t); cols.forEach(c => c.push(null)); };
  if (start !== null && (!series.ts.length || series.ts[0] - start > 2 * step)) pushNull(start);
  series.ts.forEach((t, i) => {
    // a gap only after a measured step - after the padding at the start it already is one
    if (i && t - series.ts[i - 1] > 2 * step) pushNull(series.ts[i - 1] + step);
    ts.push(t);
    keys.forEach((k, j) => cols[j].push(series[k][i]));
  });
  if (end !== null && (!ts.length || end - ts[ts.length - 1] > 2 * step)) pushNull(end);
  return [ts, ...cols];
}

/** Share of each class in the upload of a time span, as a sentence. */
export function prioShares(totals) {
  const names = [['rt_bps', 'real-time'], ['high_bps', 'high'], ['def_bps', 'default'], ['low_bps', 'low']];
  const sum = names.reduce((a, [k]) => a + (totals[k] || 0), 0);
  if (!sum) return null;
  return names.filter(([k]) => totals[k]).map(([k, n]) => `${n} ${Math.round(100 * totals[k] / sum)} %`).join(' · ');
}
