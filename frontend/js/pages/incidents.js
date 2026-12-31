// Incident list and detail view.
import { api, clear, copyText, NA, toast, CONF_LABEL, confBadge, deviceColor, EVENT_LABEL, fmtBytes, fmtDate, fmtDateTime, fmtDay, fmtDuration, fmtMbit, fmtMs, fmtRate, fmtTime, h, SERIES, ago } from '../lib.js';
import { chartCard, fmt, timeChart } from '../charts.js';
import { buildMarkers, latencyUnderLoad, moreSection, pathView, prioColumns, prioShares, prioSpecs, segmented, upstreamTable } from './common.js';

export async function mount(main, ctx) {
  if (ctx.route === 'incident' || ctx.args[0]) return detail(main, parseInt(ctx.args[0] || ctx.args[1], 10));
  return list(main);
}

const IMPACT_BADGE = { severe: ['Severe', 'critical'], noticeable: ['Noticeable', 'warning'], minor: ['Minor', ''] };
const impactBadge = v => (IMPACT_BADGE[v] ? h('span', { class: `badge ${IMPACT_BADGE[v][1]}` }, IMPACT_BADGE[v][0])
  : h('span', { class: 'small muted', title: 'The numbers needed to rate this incident were not measured' }, 'not rated'));

/** What the list shows for a filter. An incident nobody could rate is never hidden: not measured is not harmless. */
export function visibleIncidents(incidents, mode) {
  if (mode === 'all') return incidents;
  const keep = mode === 'severe' ? ['severe'] : ['severe', 'noticeable'];
  return incidents.filter(i => !i.impact || keep.includes(i.impact));
}

const IMPACT_ORDER = ['minor', 'noticeable', 'severe'];
export const EPISODE_GAP = 300;   // s; on a bad evening one problem came back as a new incident every few minutes

/** Detected incidents less than five minutes apart belong together. Newest first, as the list is.
 *  A report of the user always stands alone - it is the line they are looking for. */
export function episodes(incidents, gap = EPISODE_GAP) {
  const out = [];
  for (const i of incidents) {
    const ep = out[out.length - 1];
    const next = ep && ep[ep.length - 1];          // the incident that started after this one
    if (next && i.source !== 'user' && next.source !== 'user' && next.ts_start - (i.ts_end ?? i.ts_start) <= gap) ep.push(i);
    else out.push([i]);
  }
  return out;
}

/** One line for an episode: its span, the worst that was measured, the causes named. Nothing measured stays null. */
export function episodeSummary(ep) {
  const max = k => { const v = ep.map(i => (i.metrics || {})[k]).filter(x => x != null); return v.length ? Math.max(...v) : null; };
  const dur = ep.map(i => (i.metrics || {}).duration).filter(x => x != null);
  const rated = ep.map(i => IMPACT_ORDER.indexOf(i.impact)).filter(x => x >= 0);
  const last = ep[0], first = ep[ep.length - 1];
  return { start: first.ts_start, end: last.ts_end ?? last.ts_start, impact: rated.length ? IMPACT_ORDER[Math.max(...rated)] : null,
    causes: [...new Set(ep.map(i => i.cause).filter(Boolean))], ping_peak: max('ping_peak'), loss_pct: max('loss_pct'),
    duration: dur.length ? dur.reduce((x, y) => x + y, 0) : null };
}

async function list(main) {
  let source = null, mode = 'felt', all = [];
  const body = h('div', { class: 'card' });
  const st = await api('api/status').catch(() => ({}));
  const dis = st.incidents_dismissed || {};
  const nDis = Object.values(dis).reduce((a, b) => a + b, 0);
  const modeSeg = h('div');
  const setMode = v => { mode = v; clear(modeSeg).append(segmented([['felt', 'Noticeable'], ['severe', 'Severe only'], ['all', 'All']], mode, setMode)); show(); };
  main.append(h('div', { class: 'page-head' },
    h('div', null, h('h1', null, 'Incidents'), h('p', null, 'Detected lag and your own reports - problems less than 2 minutes apart form one.'),
    h('p', { class: 'small muted', style: { margin: '4px 0 0' } }, `Kept as events only, not as incidents: problems of a single external target `
      + `while the line was fine, and blips under 5 s without a cause${nDis ? ` - ${nDis} since the last start` : ''}.`)),
    h('div', { class: 'row' }, modeSeg,
      segmented([[null, 'All sources'], ['auto', 'Automatic'], ['user', 'Reported']], null, v => { source = v; load(); }))), momentCard(), body);
  function row(i, child) {
    const m = i.metrics || {};
    const recent = Date.now() / 1000 - i.ts_start < 86400;
    const tr = h('tr', { class: `click${child ? ' child' : ''}`, tabindex: '0' },
      h('td', { class: 'num' }, `#${i.id}`),
      h('td', { class: 'nowrap' }, h('div', null, fmtTime(i.ts_start)), recent ? h('div', { class: 'small muted' }, ago(i.ts_start)) : null),
      h('td', null, impactBadge(i.impact), i.source === 'user' ? h('div', { class: 'small secondary' }, 'reported by you') : null),
      h('td', null, h('div', null, i.title || '–'), h('div', { class: 'small secondary' }, i.cause || (i.ts_end ? 'not analyzed' : 'running…')),
        i.note ? h('div', { class: 'small inc-note' }, `✎ ${i.note}`) : null),
      h('td', null, confBadge(i.confidence)),
      h('td', { class: 'num nowrap' }, m.ping_peak != null ? `${fmtMs(m.ping_before)} → ${fmtMs(m.ping_peak)} ms` : '–'),
      h('td', { class: 'num nowrap' }, m.loss_pct != null ? `${m.loss_pct} %` : '–'),
      h('td', { class: 'num nowrap' }, m.duration != null ? fmtDuration(m.duration) : '–'));
    const go = () => { location.hash = `#/incident/${i.id}`; };
    tr.addEventListener('click', go);
    tr.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
    return tr;
  }
  /** Several incidents in a row: one line that opens into them. */
  function episodeRows(ep) {
    const s = episodeSummary(ep);
    const kids = ep.map(i => row(i, true));
    kids.forEach(k => { k.hidden = true; });
    const arrow = h('span', { class: 'ep-arrow' }, '▸');
    const tr = h('tr', { class: 'click episode', tabindex: '0', 'aria-expanded': 'false' },
      h('td', { class: 'num nowrap' }, arrow, ` ${ep.length}`),
      h('td', { class: 'nowrap' }, `${fmtDay(s.start) === fmtDay(s.end) ? '' : `${fmtDate(s.start).slice(5)} `}${fmtTime(s.start, false)} – ${fmtTime(s.end, false)}`),
      h('td', null, impactBadge(s.impact)),
      h('td', null, h('div', null, h('b', null, `${ep.length} incidents in a row`)), h('div', { class: 'small secondary' }, s.causes.join(' · ') || 'not analyzed')),
      h('td', null, ''),
      h('td', { class: 'num nowrap' }, s.ping_peak != null ? `up to ${fmtMs(s.ping_peak)} ms` : '–'),
      h('td', { class: 'num nowrap' }, s.loss_pct != null ? `up to ${s.loss_pct} %` : '–'),
      h('td', { class: 'num nowrap' }, s.duration != null ? fmtDuration(s.duration) : '–'));
    const toggle = () => {
      const open = tr.getAttribute('aria-expanded') !== 'true';
      tr.setAttribute('aria-expanded', String(open));
      arrow.textContent = open ? '▾' : '▸';
      kids.forEach(k => { k.hidden = !open; });
    };
    tr.addEventListener('click', toggle);
    tr.addEventListener('keydown', e => { if (e.key === 'Enter') toggle(); });
    return [tr, ...kids];
  }
  function show() {
    clear(body);
    if (!all.length) { body.append(h('div', { class: 'empty' }, 'No incidents yet.')); return; }
    const rows = visibleIncidents(all, mode);
    const hidden = all.length - rows.length;
    const count = n => all.filter(i => i.impact === n).length;
    body.append(h('div', { class: 'card-head' }, h('h2', null, `${rows.length} of the last ${all.length} incidents`),
      h('span', { class: 'sub' }, `${count('severe')} severe · ${count('noticeable')} noticeable · ${count('minor')} minor`)));
    const tbody = h('tbody');
    let day = null;
    for (const ep of episodes(rows)) {
      const d = fmtDay(ep[0].ts_start);
      if (d !== day) {
        day = d;
        const n = rows.filter(i => fmtDay(i.ts_start) === d).length;
        tbody.append(h('tr', { class: 'day' }, h('td', { colspan: '8' }, h('b', null, d), h('span', { class: 'muted' }, ` · ${n} incident${n === 1 ? '' : 's'}`))));
      }
      if (ep.length === 1) tbody.append(row(ep[0], false)); else tbody.append(...episodeRows(ep));
    }
    if (rows.length) {
      body.append(h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
        h('thead', null, h('tr', null, ...['ID', 'Time', 'Impact', 'Event / cause', 'Confidence'].map(t => h('th', null, t)),
          h('th', { class: 'num' }, 'Ping'), h('th', { class: 'num' }, 'Loss'), h('th', { class: 'num' }, 'Duration'))), tbody)));
    } else body.append(h('div', { class: 'empty' }, 'No incident of this kind among them.'));
    if (hidden) {
      const more = h('button', { class: 'btn', type: 'button' }, 'Show all');
      more.addEventListener('click', () => setMode('all'));
      body.append(h('div', { class: 'row small muted', style: { marginTop: '10px' } },
        `${hidden} ${mode === 'severe' ? 'less severe' : 'minor'} incident${hidden === 1 ? '' : 's'} hidden - `
        + 'rated by packet loss, the rise of the ping and gaps in the game\'s packets.', h('span', { class: 'spacer' }), more));
    }
  }
  async function load() {
    all = (await api(`api/incidents?limit=200${source ? `&source=${source}` : ''}`)).incidents;
    show();
  }
  await load();
  setMode(mode);
}

function fact(k, before, after, unit) {
  const v = h('div', { class: 'v' });
  if (after === null || after === undefined) v.append(h('span', { class: 'muted', style: { fontSize: '14px' } }, 'Not available'));
  else if (before !== null && before !== undefined) v.append(before, h('span', { class: 'arrow' }, '→'), after, unit ? ` ${unit}` : '');
  else v.append(after, unit ? ` ${unit}` : '');
  return h('div', { class: 'fact' }, h('div', { class: 'k' }, k), v);
}

const KIND_ICON = { ping: '⏱', loss: '✕', jitter: '≈', gateway: '⌂', game_gap: '◆', dns: '◌', traffic_start: '↑', traffic_range: '⇅' };

// Who can fix this at all? Say it honestly instead of suggesting actions that do not help.
const SCOPE_LABEL = {
  self: ['Fixable by you', 'good'],
  provider: ['Lies with the provider', 'warning'],
  remote: ['Lies with the target/routing', 'warning'],
  none: ['No action derivable', ''],
};

function recommendation(r) {
  if (!r || !(r.steps || []).length) return null;
  const [label, cls] = SCOPE_LABEL[r.scope] || SCOPE_LABEL.none;
  return h('div', { class: 'reco' },
    h('div', { class: 'row' }, h('h3', null, 'What helps now'), h('span', { class: `badge ${cls}` }, label)),
    h('div', { class: 'reco-head' }, r.headline || ''),
    h('ol', { class: 'reco-steps' }, r.steps.map(s => h('li', null, s))));
}

async function detail(main, id) {
  const d = await api(`api/incidents/${id}`);
  const a = d.analysis || {};
  const m = a.metrics || {};
  const when = d.reported_at || d.ts_start;

  main.append(h('p', null, h('a', { href: '#/incidents' }, '← all incidents')));
  const head = h('div', { class: 'card stack' },
    h('div', { class: 'inc-head' },
      h('div', null, h('div', { class: 'inc-id row' }, `INCIDENT #${d.id}`, d.impact ? impactBadge(d.impact) : null),
        h('h1', null, d.source === 'user' ? `Lag reported: ${fmtDateTime(d.reported_at)}` : fmtDateTime(d.ts_start)),
        h('div', { class: 'secondary' }, d.title || '',
          a.analysis_window ? ` · analysis ${fmtTime(a.analysis_window.start)}–${fmtTime(a.analysis_window.end)}` : '')),
      h('div', { class: 'row' },
        d.session_id ? h('a', { class: 'btn', href: `#/gaming/${d.session_id}` }, 'Gaming session') : null,
        h('a', { class: 'btn', href: `#/timeline/${pickRange(when)}` }, 'Show in timeline'),
        summaryButton(d), pcapButton(d))),
    h('div', { class: 'facts' },
      fact('Duration', null, m.duration != null ? fmtDuration(m.duration) : null),
      fact('Ping', fmtMs(m.ping_before), fmtMs(m.ping_peak), 'ms'),
      fact('Jitter', fmtMs(m.jitter_before), fmtMs(m.jitter_peak), 'ms'),
      fact('Packet Loss', null, m.loss_pct != null ? `${m.loss_pct} %` : null),
      fact('Gateway', fmtMs(m.gw_before), fmtMs(m.gw_peak), 'ms'),
      fact('Upload (peak)', null, m.up_peak != null ? fmtMbit(m.up_peak) : null, 'Mbit/s'),
      fact('Download (peak)', null, m.down_peak != null ? fmtMbit(m.down_peak) : null, 'Mbit/s')));
  main.append(head, noteCard(d));

  // ---------------------------------------------------------------- cause
  const cause = h('div', { class: 'card stack' },
    h('h2', null, 'Possible Cause'),
    h('div', { class: 'cause' },
      h('div', { class: 'c' }, a.cause || d.cause || '–'),
      h('div', { class: 'row' }, confBadge(a.confidence || d.confidence),
        h('span', { class: 'secondary' }, CONF_LABEL[a.confidence || d.confidence] || ''),
        a.category_label ? h('span', { class: 'badge' }, a.category_label) : null),
      a.device ? h('div', { class: 'row', style: { marginTop: '8px' } },
        h('span', { class: 'dot', style: { background: deviceColor(a.device.mac) } }), h('b', null, a.device.name),
        h('span', { class: 'mono muted' }, a.device.ip || a.device.mac)) : null),
    h('div', null, h('h3', null, 'Evidence'), h('ul', { class: 'evidence' }, (a.evidence || []).map(e => h('li', null, e)))),
    recommendation(a.recommendation),
    (a.notes || []).length ? h('div', { class: 'small muted' }, h('b', null, 'Notes: '), h('ul', { class: 'evidence' }, a.notes.map(n => h('li', null, n)))) : null);

  // ---------------------------------------------------------------- top traffic
  const tt = h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Top Traffic'), h('span', { class: 'sub' }, 'avg / peak during the incident')));
  if (!(a.top_talkers || []).length) {
    tt.append(h('div', { class: 'empty' }, m.traffic_source ? 'No significant traffic per device.' : 'Not available - no traffic per device measured.'));
  } else {
    const ul = h('ul', { class: 'list' });
    for (const t of a.top_talkers) {
      const up = t.up_peak_bps >= t.down_peak_bps;
      ul.append(h('li', { class: 'row' }, h('span', { class: 'dot', style: { background: deviceColor(t.mac) } }),
        h('div', null, h('b', null, t.name), h('div', { class: 'small mono muted' }, t.ip || t.mac)), h('span', { class: 'spacer' }),
        h('div', { class: 'num', style: { textAlign: 'right' } },
          h('div', null, `${up ? 'Upload' : 'Download'} ${fmtMbit(up ? t.up_peak_bps : t.down_peak_bps)} Mbit/s`),
          h('div', { class: 'small muted' }, `avg ↑ ${fmtMbit(t.up_bps)} · ↓ ${fmtMbit(t.down_bps)}`))));
    }
    tt.append(ul);
  }
  if ((a.correlated_devices || []).length) {
    tt.append(h('div', { class: 'small muted', style: { marginTop: '8px' } },
      'Temporally correlated (no cause proven): ', a.correlated_devices.map(c => c.name).join(', ')));
  }
  main.append(h('div', { class: 'grid grid-2', style: { marginTop: '16px' } }, cause, tt));

  if (m.latency_under_load) {
    main.append(h('div', { class: 'card stack', style: { marginTop: '16px' } },
      h('div', { class: 'card-head' }, h('h2', null, 'Latency under load'),
        h('span', { class: 'sub' }, 'Extra ping compared to a quiet line, within the analysis window')),
      latencyUnderLoad(m.latency_under_load, { showAdvice: true })));
  }

  if ((d.traceroutes || []).length) {
    main.append(h('div', { class: 'card stack', style: { marginTop: '16px' } },
      h('div', { class: 'card-head' }, h('h2', null, 'Path to the target'),
        h('span', { class: 'sub' }, 'traceroute measured while the incident was on')),
      ...d.traceroutes.map(pathView)));
  }
  if (d.dns_upstreams && d.dns_upstreams.available && d.dns_upstreams.servers.length) {
    main.append(h('div', { class: 'card stack', style: { marginTop: '16px' } },
      h('div', { class: 'card-head' }, h('h2', null, 'Upstream DNS servers'),
        h('span', { class: 'sub' }, "reply times from Pi-hole's log, one minute around the incident")),
      upstreamTable(d.dns_upstreams.servers)));
  }

  // ---------------------------------------------------------------- chart of the time window
  const t0 = Math.floor(d.ts_start) - 30, t1 = Math.ceil(d.ts_end || d.ts_start) + 10;
  const chartWrap = h('div', { class: 'stack', style: { marginTop: '16px' } });
  main.append(chartWrap);
  try {
    const span = t1 - t0;
    const rng = span <= 300 ? '5m' : span <= 900 ? '15m' : '1h';
    const end = t1 + Math.max(0, (rng === '5m' ? 300 : rng === '15m' ? 900 : 3600) - span) / 2;
    const [hist, dev] = await Promise.all([api(`api/history?range=${rng}&end=${Math.round(end)}`), api(`api/history/devices?range=${rng}&end=${Math.round(end)}&top=4`)]);
    const mk = () => buildMarkers(hist.events.filter(e => e.incident_id === d.id || (e.ts_start >= t0 && e.ts_start <= t1)), [d]);
    const c1 = chartCard('Ping & router around the incident', [
      { label: 'Internet (median)', color: SERIES(1), fmt: fmt.ms }, { label: 'Internet (max)', color: SERIES(1), dash: [4, 4], width: 1, fmt: fmt.ms },
      { label: 'Router', color: SERIES(3), fmt: fmt.ms }], { sync: 'inc', height: 170, yFmt: fmt.msAxis, yLabel: 'ms', markers: mk, yMinMax: 30 });
    const devSpecs = dev.devices.map(x => ({ label: `${x.name} ↑`, color: deviceColor(x.mac), fmt: fmt.mbit }));
    const c2 = chartCard('Upload per device', devSpecs.length ? devSpecs : [{ label: 'Upload', color: SERIES(2), fmt: fmt.mbit }],
      { sync: 'inc', height: 140, yFmt: fmt.mbitAxis, yLabel: 'Mbit/s', markers: mk, naText: 'Not available - no traffic per device', forceLegend: true });
    const c3 = chartCard('Download per device', dev.devices.map(x => ({ label: `${x.name} ↓`, color: deviceColor(x.mac), fmt: fmt.mbit })).concat(devSpecs.length ? [] : [{ label: 'Download', color: SERIES(1), fmt: fmt.mbit }]),
      { sync: 'inc', height: 140, yFmt: fmt.mbitAxis, yLabel: 'Mbit/s', markers: mk, naText: 'Not available - no traffic per device', forceLegend: true });
    chartWrap.append(c1.card, h('div', { class: 'grid grid-2' }, c2.card, c3.card));
    const s = hist.series;
    c1.mount().setData([s.ts, s.rtt_avg, s.rtt_max, s.gw_rtt]);
    const x2 = c2.mount(), x3 = c3.mount();
    if (dev.devices.length) {
      x2.setData([dev.ts, ...dev.devices.map(x => x.up)]);
      x3.setData([dev.ts, ...dev.devices.map(x => x.down)]);
    } else { x2.setData([s.ts, s.up_bps]); x3.setData([s.ts, s.down_bps]); }
    // What the FRITZ!Box itself saw: was the upload in its real-time class or in the background?
    const pr = await api(`api/line/priority?start=${hist.start}&end=${hist.end}`).catch(() => null);
    if (pr && pr.series.ts.length) {
      const sh = prioShares(pr.totals);
      const c4 = chartCard('Upload by priority at the FRITZ!Box', prioSpecs(),
        { sync: 'inc', height: 140, yFmt: fmt.mbitAxis, yLabel: 'Mbit/s', markers: mk, sub: sh ? `in this window: ${sh}` : '' });
      chartWrap.append(c4.card);
      c4.mount().setData(prioColumns(pr.series, pr.step, hist.start, hist.end));
    }
  } catch (e) { chartWrap.append(h('div', { class: 'card muted' }, `History not available: ${e.message}`)); }

  // ---------------------------------------------------------------- findings timeline (lag report)
  const lower = h('div', { class: 'grid grid-2', style: { marginTop: '16px' } });
  const analysis = [];
  if (a.timeline) {
    const ul = h('ul', { class: 'timeline-list' });
    if (!a.timeline.length) ul.append(h('li', { class: 'empty' }, 'No anomalies in this time span.'));
    for (const x of a.timeline) {
      ul.append(h('li', null, h('span', { class: 'tl-t' }, x.ts_end && x.ts_end !== x.ts ? `${fmtTime(x.ts)}–${fmtTime(x.ts_end)}` : fmtTime(x.ts)),
        h('span', { class: 'muted' }, KIND_ICON[x.kind] || '•'), h('span', null, x.text)));
    }
    const win = a.windows || {};
    const wt = h('table', { class: 'tbl small' }, h('thead', null, h('tr', null, ...['Window', 'Ping max', 'Loss', 'Jitter max', 'Upload max'].map(t => h('th', null, t)))),
      h('tbody', null, Object.entries(win).map(([k, v]) => h('tr', null, h('td', null, k), h('td', { class: 'num' }, v.ping_max != null ? `${fmtMs(v.ping_max)} ms` : '–'),
        h('td', { class: 'num' }, v.loss_pct != null ? `${v.loss_pct} %` : '–'), h('td', { class: 'num' }, v.jitter_max != null ? `${fmtMs(v.jitter_max)} ms` : '–'),
        h('td', { class: 'num' }, v.up_max != null ? fmtRate(v.up_max) : '–')))));
    lower.append(h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Found'),
      h('span', { class: 'sub' }, a.analysis_window ? `Analysis ${fmtTime(a.analysis_window.start)}–${fmtTime(a.analysis_window.end)}` : '')), ul));
    analysis.push(h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Analysis windows')), h('div', { class: 'table-wrap' }, wt)));
  }
  // Events
  const evs = d.events.length ? d.events : (a.events || []);
  const evList = h('ul', { class: 'list' });
  if (!evs.length) evList.append(h('li', { class: 'empty' }, 'No linked events.'));
  for (const e of evs) {
    evList.append(h('li', { class: 'row' }, h('span', { class: `badge ${e.severity === 'critical' ? 'critical' : 'warning'}` }, EVENT_LABEL[e.type] || e.type),
      h('span', { class: 'small muted num' }, `${fmtTime(e.ts_start)}–${e.ts_end ? fmtTime(e.ts_end) : 'open'}`), h('span', { class: 'spacer' }),
      h('span', { class: 'small num' }, e.peak != null ? (e.type.includes('UPLOAD') || e.type.includes('DOWNLOAD') ? fmtRate(e.peak) : `${(+e.peak).toFixed(1)}`) : '')));
  }
  // All rules
  const rules = h('table', { class: 'tbl small' }, h('thead', null, h('tr', null, h('th', null, 'Rule'), h('th', null, 'Explanation'), h('th', { class: 'num' }, 'Points'))),
    h('tbody', null, (a.rules || []).map(r => h('tr', null, h('td', { class: 'mono' }, r.rule.replace('rule_', '')), h('td', null, r.cause), h('td', { class: 'num' }, r.score)))));
  lower.append(h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Events')), evList));
  analysis.push(h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Explanations checked'), h('span', { class: 'sub' }, '≥80 High · ≥55 Medium')),
      (a.rules || []).length ? h('div', { class: 'table-wrap' }, rules) : h('div', { class: 'empty' }, 'No rule applied.')));
  main.append(lower);

  // ---------------------------------------------------------------- flows
  const flows = (d.active_flows || []).length ? d.active_flows : d.flows;
  const fc = h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', null, 'Connections in this time span'),
    h('span', { class: 'sub' }, 'metadata only, no content')));
  if (!flows.length) fc.append(h('div', { class: 'empty' }, 'No flow data (needs the traffic capture).'));
  else {
    fc.append(h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' },
      h('thead', null, h('tr', null, ...['Device', 'Protocol', 'Peer', '↑', '↓', 'Retrans.'].map(t => h('th', null, t)))),
      h('tbody', null, flows.map(f => h('tr', null, h('td', null, f.device || f.local_ip), h('td', { class: 'mono' }, `${f.proto.toUpperCase()} :${f.local_port}`),
        h('td', { class: 'mono' }, `${f.dns_name ? f.dns_name + ' ' : ''}${f.remote_ip}:${f.remote_port}`),
        h('td', { class: 'num' }, fmtBytes(f.bytes_up)), h('td', { class: 'num' }, fmtBytes(f.bytes_down)), h('td', { class: 'num' }, f.retrans)))))));
  }
  main.append(moreSection('How this was analyzed', 'time windows, rules checked and the connections', ...analysis, fc));
}

/** The user's own note: what they knew and the measurement could not. Never changes the analysis. */
function noteCard(d) {
  const ta = h('textarea', { rows: 2, maxlength: 1000, placeholder: 'e.g. "updates were running", "router moved" - only for you, it does not change the analysis' });
  ta.value = d.note || '';
  const save = h('button', { class: 'btn', type: 'button', disabled: true }, 'Save note');
  ta.addEventListener('input', () => { save.disabled = ta.value.trim() === (d.note || ''); });
  save.addEventListener('click', async () => {
    save.disabled = true;
    try {
      d.note = (await api(`api/incidents/${d.id}/note`, { method: 'PUT', body: { note: ta.value } })).note;
      ta.value = d.note || '';
      toast(d.note ? 'Note saved' : 'Note removed');
    } catch (e) { toast(e.message); save.disabled = false; }
  });
  return h('div', { class: 'card stack-sm', style: { marginTop: '16px' } },
    h('div', { class: 'card-head' }, h('h2', null, 'Your note'), save), ta);
}

/** Plain text of an incident, for a ticket with the provider or a message to someone. */
export function incidentText(d) {
  const a = d.analysis || {};
  const lines = [`${d.source === 'user' ? 'Lag reported' : 'Incident'} on ${fmtDateTime(d.ts_start)}`];
  if (d.ts_end) lines.push(`Duration: ${fmtDuration(d.ts_end - d.ts_start)}`);
  if (d.title) lines.push(d.title);
  if (d.note) lines.push(`Note: ${d.note}`);
  if (d.cause) lines.push(`Possible cause: ${d.cause} (confidence: ${CONF_LABEL[d.confidence] || d.confidence || 'not rated'})`);
  const evidence = a.evidence || [];
  if (evidence.length) lines.push('', 'Evidence:', ...evidence.map(e => `- ${e}`));
  return lines.join('\n');
}

function summaryButton(d) {
  return h('button', { class: 'btn', type: 'button', onclick: async () => {
    toast(await copyText(incidentText(d)) ? 'Summary copied' : 'Copying failed');
  } }, 'Copy summary');
}

const fmtPeak = (v, f) => (v === null || v === undefined ? NA : f(v));

/** "What happened at …": any moment, also one nobody reported at the time. */
function momentCard() {
  const input = h('input', { type: 'datetime-local', 'aria-label': 'Date and time' });
  const out = h('div', { class: 'stack-sm' });
  async function look() {
    const ms = Date.parse(input.value);
    if (Number.isNaN(ms)) { toast('Choose a date and time'); return; }
    clear(out).append(h('div', { class: 'skeleton' }, 'Looking…'));
    let r;
    try { r = await api(`api/moment?ts=${Math.floor(ms / 1000)}`); }
    catch (e) { clear(out).append(h('div', { class: 'empty' }, e.message)); return; }
    clear(out);
    if (!r.seconds_measured) {
      out.append(h('div', { class: 'empty' }, 'Not available - nothing was measured around this moment, or the data is past its retention.'));
      return;
    }
    const p = r.peaks;
    const unit = r.res === 1 ? 'seconds' : `${r.res} s values`;
    out.append(h('div', { class: 'small muted' }, `Worst values ${fmtTime(r.start)}–${fmtTime(r.end)}, from ${r.seconds_measured} ${unit}`),
      h('dl', { class: 'facts' }, ...[
        ['Ping', fmtPeak(p.rtt_max ?? p.rtt_avg, v => `${fmtMs(v)} ms`)], ['Router', fmtPeak(p.gw_rtt, v => `${fmtMs(v)} ms`)],
        ['Jitter', fmtPeak(p.jitter, v => `${fmtMs(v)} ms`)], ['Packet loss', fmtPeak(p.loss_pct, v => `${v} %`)],
        ['DNS', fmtPeak(p.dns_ms, v => `${fmtMs(v)} ms`)], ['Download', fmtPeak(p.down_bps, fmtRate)], ['Upload', fmtPeak(p.up_bps, fmtRate)],
      ].map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))));
    for (const i of r.incidents) {
      out.append(h('div', null, h('a', { href: `#/incident/${i.id}` }, i.source === 'user' ? 'Lag reported' : (i.title || `Incident #${i.id}`)),
        i.cause ? h('div', { class: 'small secondary' }, i.cause) : null));
    }
    if (r.events.length) {
      out.append(h('div', { class: 'row' }, ...r.events.slice(0, 8).map(e => h('span', { class: `badge ${e.severity === 'critical' ? 'critical' : 'warning'}` }, e.label))));
    } else if (!r.incidents.length) out.append(h('div', { class: 'small muted' }, 'No event was detected in this time span.'));
    if (r.devices.length) {
      out.append(h('div', { class: 'small secondary' }, `Connections at that time: ${r.devices.map(d => `${d.device} (${fmtBytes(d.up + d.down)})`).join(', ')}`));
    }
  }
  input.addEventListener('keydown', e => { if (e.key === 'Enter') look(); });
  return h('div', { class: 'card stack-sm', style: { marginBottom: '12px' } }, h('div', { class: 'row' }, h('h2', null, 'Look up a moment'),
    input, h('button', { class: 'btn', type: 'button', onclick: look }, 'Show')), out);
}

function pcapButton(d) {
  if (!d.deep_capture_enabled) return h('span', { class: 'small muted', title: 'Deep Capture is disabled in the settings' }, 'PCAP: Deep Capture off');
  if (!(d.pcap_files || []).length) return h('span', { class: 'small muted' }, 'PCAP: no file for this time span');
  return h('a', { class: 'btn primary', href: `api/incidents/${d.id}/pcap` }, 'Download PCAP');
}

function pickRange(ts) {
  const age = Date.now() / 1000 - ts;
  return age < 800 ? '15m' : age < 3000 ? '1h' : age < 20000 ? '6h' : age < 80000 ? '24h' : '7d';
}
