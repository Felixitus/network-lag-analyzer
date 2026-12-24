// Overview: one light per area, the last 24 h / 7 d as a timeline, incidents and restarts in it.
import { api, clear, fmtDate, fmtDuration, fmtTime, h } from '../lib.js';
import { piholeCard, segmented } from './common.js';

let timer = null;
export function unmount() { clearInterval(timer); }

const LEVEL_TEXT = { good: 'OK', warning: 'Warning', critical: 'Problem', unknown: 'Not available' };

// The four lights that measure something get a tile; the others (sources and the Pi) a chip.
export const BIG_LIGHTS = ['internet', 'router', 'line', 'devices'];
const SVG = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  return el;
}

/** Index runs [first, last] of minutes without a value: drawn hatched, as everywhere else. */
export function gapRuns(values) {
  const runs = [];
  values.forEach((v, i) => {
    if (v !== null && v !== undefined) return;
    const last = runs[runs.length - 1];
    if (last && last[1] === i - 1) last[1] = i; else runs.push([i, i]);
  });
  return runs;
}

let hatchId = 0;

/** Polyline segments of a series with gaps: a minute without a value breaks the line. */
export function sparkSegments(values, lo, hi, w = 120, ht = 28) {
  const n = values.length;
  const span = hi - lo || 1;
  const segs = [];
  let cur = [];
  values.forEach((v, i) => {
    if (v === null || v === undefined) { if (cur.length) segs.push(cur); cur = []; return; }
    const x = n > 1 ? (w * i) / (n - 1) : w / 2;
    const y = ht - 2 - ((Math.min(hi, Math.max(lo, v)) - lo) / span) * (ht - 4);
    cur.push([+x.toFixed(1), +y.toFixed(1)]);
  });
  if (cur.length) segs.push(cur);
  return segs;
}

function sparkline(values, band, label) {
  const w = 120, ht = 28;
  const measured = values.filter(v => v !== null && v !== undefined);
  const svg = svgEl('svg', { viewBox: `0 0 ${w} ${ht}`, class: 'light-spark', preserveAspectRatio: 'none', role: 'img',
    'aria-label': measured.length ? `${label}, last hour` : `${label}, last hour: not measured` });
  const id = `spark-hatch-${++hatchId}`;
  const pat = svgEl('pattern', { id, width: 4, height: 4, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' });
  pat.append(svgEl('rect', { width: 1.5, height: 4, class: 'spark-hatch' }));
  const defs = svgEl('defs', {});
  defs.append(pat);
  svg.append(defs);
  const n = values.length;
  const slot = w / Math.max(1, n - 1);
  for (const [a, b] of gapRuns(values)) {
    const x0 = Math.max(0, (a - 0.5) * slot), x1 = Math.min(w, (b + 0.5) * slot);
    svg.append(svgEl('rect', { x: x0, y: 0, width: Math.max(1, x1 - x0), height: ht, fill: `url(#${id})` }));
  }
  if (!measured.length) return svg;
  const lo = Math.min(...measured, band ? band.low : Infinity) * 0.9;
  const hi = Math.max(...measured, band ? band.high : -Infinity) * 1.1;
  if (band) {
    const y = v => ht - 2 - ((v - lo) / (hi - lo || 1)) * (ht - 4);
    svg.append(svgEl('rect', { x: 0, y: y(band.high), width: w, height: Math.max(1, y(band.low) - y(band.high)), class: 'spark-band' }));
  }
  for (const seg of sparkSegments(values, lo, hi, w, ht)) {
    svg.append(seg.length === 1
      ? svgEl('circle', { cx: seg[0][0], cy: seg[0][1], r: 1.5, class: 'spark-dot' })
      : svgEl('polyline', { points: seg.map(p => p.join(',')).join(' '), class: 'spark-line' }));
  }
  return svg;
}

function shareBar(pct, label) {
  const lvl = pct >= 95 ? 'good' : pct >= 75 ? 'warning' : 'critical';
  return h('div', { class: 'light-meter', title: label },
    h('div', { class: 'meter' }, h('div', { class: `meter-fill ${lvl === 'good' ? '' : lvl}`, style: { width: `${Math.min(100, pct)}%` } })));
}

const msText = v => `${v < 10 ? v.toFixed(1) : Math.round(v)}`;
const bandText = x => (x ? `normal ${msText(x.low)}–${msText(x.high)} ms` : 'normal range after 6 h of data');

function tileExtra(l, d) {
  const b = d.bands || {};
  if (l.key === 'internet' && d.sparks) {
    return [sparkline(d.sparks.internet, b.ping, 'Ping'), h('div', { class: 'light-foot' }, `last hour · ${bandText(b.ping)}`)];
  }
  if (l.key === 'router' && d.sparks) {
    return [sparkline(d.sparks.router, b.router, 'Router ping'), h('div', { class: 'light-foot' }, `last hour · ${bandText(b.router)}`)];
  }
  if (l.key === 'line' && d.paid && d.paid.down !== null && d.paid.down !== undefined) {
    const t = `${Math.round(d.paid.down)} % of ${d.paid.days} days at the paid download`;
    return [shareBar(d.paid.down, t), h('div', { class: 'light-foot' }, t)];
  }
  return [];
}

function lightCard(l, d = {}) {
  const lvl = l.level === 'unknown' ? 'muted' : l.level;
  const body = [
    h('div', { class: 'light-head' }, h('span', { class: `dot ${lvl} light-dot`, 'aria-hidden': 'true' }),
      h('span', { class: 'label' }, l.label)),
    h('div', { class: 'light-value' }, l.value),
    h('div', { class: 'small muted light-detail' }, l.detail || '\u00a0'),
    ...tileExtra(l, d),
  ];
  const attrs = { class: `light lvl-${l.level}`, role: 'listitem', 'aria-label': `${l.label}: ${LEVEL_TEXT[l.level] || l.level}, ${l.value}` };
  return l.href ? h('a', { ...attrs, href: l.href }, ...body) : h('div', attrs, ...body);
}

function lightChip(l) {
  const lvl = l.level === 'unknown' ? 'muted' : l.level;
  const attrs = { class: `light-chip lvl-${l.level}`, role: 'listitem', title: l.detail || '',
    'aria-label': `${l.label}: ${LEVEL_TEXT[l.level] || l.level}, ${l.value}` };
  const body = [h('span', { class: `dot ${lvl}`, 'aria-hidden': 'true' }), h('span', null, l.label),
    h('span', { class: 'muted' }, l.value)];
  return l.href ? h('a', { ...attrs, href: l.href }, ...body) : h('div', attrs, ...body);
}

const VERDICT_ICON = { fine: '✓', watch: '!', problem: '!', unknown: '?' };

/** The sentence at the top: fine for how long, or what is wrong right now. */
export function verdictText(v, now) {
  if (v.kind !== 'fine') return { title: v.kind === 'unknown' ? 'Not available' : v.text, sub: v.detail || '' };
  const title = v.since ? `All fine for ${fmtDuration(Math.max(0, now - v.since))}` : 'All fine - no incident recorded yet';
  const last = v.last_incident;
  const what = last ? (last.source === 'user' ? 'lag reported' : (last.cause || last.title || 'incident')) : null;
  const sub = [`${v.recent} incident${v.recent === 1 ? '' : 's'} in the last 24 h`,
    last ? `last: ${fmtDate(last.ts_start)} ${fmtTime(last.ts_start, false)}, ${what}` : null].filter(Boolean).join(' · ');
  return { title, sub };
}

function verdictBanner(d) {
  const v = d.verdict;
  if (!v) return h('div');
  const { title, sub } = verdictText(v, d.now);
  const lvl = v.level === 'unknown' ? 'muted' : v.level;
  const href = v.kind === 'fine' ? (v.last_incident ? `#/incident/${v.last_incident.id}` : null)
    : v.light === 'line' ? '#/line' : '#/dashboard';
  const body = [h('span', { class: `verdict-icon ${lvl}`, 'aria-hidden': 'true' }, VERDICT_ICON[v.kind]),
    h('div', { class: 'verdict-body' }, h('div', { class: 'verdict-title' }, title), sub ? h('div', { class: 'verdict-sub' }, sub) : null)];
  const attrs = { class: `verdict lvl-${v.level}`, role: 'status' };
  return href ? h('a', { ...attrs, href }, ...body) : h('div', attrs, ...body);
}

function cellTitle(t0, bucket, cell) {
  const span = `${fmtDate(t0)} ${fmtTime(t0, false)}–${fmtTime(t0 + bucket, false)}`;
  return cell ? `${span}: ${cell.text}` : `${span}: not measured`;
}

/** One lane per kind of event: in a single row they sat on top of each other. */
function eventLanes(data) {
  const lanes = [
    { label: 'Incidents', many: '#/incidents', items: data.incidents.map(i => ({ ts: i.ts_start, href: `#/incident/${i.id}`,
      cls: i.source === 'user' ? 'user' : 'inc', sym: '!',
      text: `${i.source === 'user' ? 'Lag reported' : (i.title || 'Incident')}${i.cause ? ' - ' + i.cause : ''}` })) },
    { label: 'FRITZ!Box', many: '#/line', items: (data.line_events || []).map(e => ({ ts: e.ts, href: '#/line', cls: 'line', sym: '◆',
      text: `FRITZ!Box - ${e.label}` })) },
    { label: 'New devices', many: '#/devices/presence', items: (data.new_devices || []).map(d => ({ ts: d.ts, href: '#/devices/presence', cls: 'newdev',
      sym: '+', text: `new device ${d.name}` })) },
    { label: 'Restarts', many: null, items: data.restarts.map(r => ({ ts: r.ts, href: null, cls: 'restart',
      sym: r.kind === 'boot' ? '⏻' : '↻', text: r.label })) },
  ];
  return lanes.filter(l => l.items.length);
}

/** Events closer than `gap` seconds become one marker with their count. */
export function clusters(items, gap) {
  const out = [];
  for (const e of [...items].sort((a, b) => a.ts - b.ts)) {
    const last = out[out.length - 1];
    if (last && e.ts - last[0].ts < gap) last.push(e);
    else out.push([e]);
  }
  return out;
}

function timelineView(data) {
  const tl = data.timeline;
  const total = tl.end - tl.start;
  const pos = ts => `${Math.min(100, Math.max(0, 100 * (ts - tl.start) / total))}%`;
  const wrap = h('div', { class: 'otl' });
  for (const row of tl.rows) {
    const strip = h('div', { class: 'otl-strip', role: 'img', 'aria-label': `${row.label}, ${tl.starts.length} periods` });
    row.cells.forEach((c, i) => strip.append(h('span', {
      class: `otl-cell ${c ? `lvl-${c.level || 'unknown'}` : 'na'}`, title: cellTitle(tl.starts[i], tl.bucket, c) })));
    wrap.append(h('div', { class: 'otl-row' }, h('div', { class: 'otl-label' }, row.label), strip));
  }
  // Markers are 20 px wide whatever the screen: on a phone the strip is a fifth as wide, so
  // "close together" is measured in pixels of the strip, not in a share of the time span.
  const stripPx = Math.max(200, Math.min(window.innerWidth, 1440) - 230);
  const gap = total * 24 / stripPx;
  for (const lane of eventLanes(data)) {
    const strip = h('div', { class: 'otl-strip otl-lane' });
    for (const c of clusters(lane.items, gap)) {
      const first = c[0];
      const when = e => `${fmtDate(e.ts)} ${fmtTime(e.ts, false)}`;
      const title = c.slice(0, 8).map(e => `${when(e)}: ${e.text}`).join('\n') + (c.length > 8 ? `\n… and ${c.length - 8} more` : '');
      const attrs = { class: `otl-mark ${first.cls}${c.length > 1 ? ' many' : ''}`, title,
        style: { left: `clamp(10px, ${pos(first.ts)}, calc(100% - 10px))` }, 'aria-label': title };
      const href = c.length > 1 ? lane.many : first.href;
      strip.append(href ? h('a', { ...attrs, href }, c.length > 1 ? String(c.length) : first.sym)
        : h('span', attrs, c.length > 1 ? String(c.length) : first.sym));
    }
    wrap.append(h('div', { class: 'otl-row' }, h('div', { class: 'otl-label' }, lane.label), strip));
  }
  // axis: 6 labels
  const axis = h('div', { class: 'otl-strip otl-axis' });
  for (let k = 0; k <= 6; k++) {
    const ts = tl.start + total * k / 6;
    axis.append(h('span', { style: { left: `${100 * k / 6}%` } }, total > 2 * 86400 ? fmtDate(ts).slice(5) : fmtTime(ts, false)));
  }
  wrap.append(h('div', { class: 'otl-row' }, h('div', { class: 'otl-label' }), axis));
  return wrap;
}

function legend() {
  const item = (cls, text) => h('span', { class: 'row small' }, h('span', { class: `otl-cell legend ${cls}` }), text);
  const mark = (cls, sym, text) => h('span', { class: 'row small' }, h('span', { class: `otl-mark legend ${cls}` }, sym), text);
  return h('div', { class: 'row small muted', style: { flexWrap: 'wrap', gap: '14px' } },
    item('lvl-good', 'OK'), item('lvl-warning', 'Warning'), item('lvl-critical', 'Problem'), item('na', 'Not measured'),
    mark('inc', '!', 'Incident'), mark('user', '!', 'Lag reported'), mark('line', '◆', 'FRITZ!Box event'),
    mark('newdev', '+', 'New device'), mark('restart', '↻', 'Restart'));
}

function happenings(data) {
  const items = [
    ...data.incidents.map(i => ({ ts: i.ts_start, el: h('a', { href: `#/incident/${i.id}` },
      i.source === 'user' ? 'Lag reported' : (i.title || `Incident #${i.id}`)), sub: i.cause })),
    ...data.restarts.map(r => ({ ts: r.ts, el: h('span', null, r.label), sub: null })),
    ...(data.new_devices || []).map(d => ({ ts: d.ts, el: h('a', { href: '#/devices/presence' }, `New device: ${d.name}`), sub: d.mac })),
  ].sort((a, b) => b.ts - a.ts).slice(0, 5);
  if (!items.length) return h('div', { class: 'empty' }, 'No incidents and no restarts in this time span.');
  return h('ul', { class: 'list' }, ...items.map(it => h('li', null,
    h('div', { class: 'row' }, it.el, h('span', { class: 'spacer' }), h('span', { class: 'small muted' }, `${fmtDate(it.ts)} ${fmtTime(it.ts, false)}`)),
    it.sub ? h('div', { class: 'small secondary' }, it.sub) : null)));
}

export async function mount(main) {
  let range = '24h';
  const verdictBox = h('div');
  const lightsBox = h('div', { class: 'lights', role: 'list' });
  const chipsBox = h('div', { class: 'light-chips', role: 'list' });
  const tlBox = h('div', null, h('div', { class: 'empty' }, 'loading…'));
  const listBox = h('div');
  main.append(
    h('div', { class: 'page-head' }, h('h1', null, 'Overview')),
    verdictBox,
    lightsBox,
    chipsBox,
    h('div', { style: { marginTop: '16px' } }, piholeCard({ compact: true })),
    h('div', { class: 'card stack', style: { marginTop: '16px' } },
      h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Timeline'),
        h('div', { class: 'sub' }, 'Hover a cell or a marker for the measured values; hatched: nothing was measured')),
      segmented([['24h', '24 H'], ['7d', '7 D']], range, v => { range = v; load(); })),
      tlBox, legend()),
    h('div', { class: 'card', style: { marginTop: '16px' } },
      h('div', { class: 'card-head' }, h('h2', null, 'What happened'), h('a', { href: '#/incidents', class: 'small' }, 'all incidents →')), listBox));

  async function load() {
    const d = await api(`api/overview?range=${range}`);
    clear(verdictBox).append(verdictBanner(d));
    clear(lightsBox).append(...BIG_LIGHTS.map(k => d.lights.find(l => l.key === k)).filter(Boolean).map(l => lightCard(l, d)));
    clear(chipsBox).append(...d.lights.filter(l => !BIG_LIGHTS.includes(l.key)).map(lightChip));
    clear(tlBox).append(timelineView(d));
    clear(listBox).append(happenings(d));
  }
  await load();
  clearInterval(timer);
  timer = setInterval(() => load().catch(() => null), 30000);
}
