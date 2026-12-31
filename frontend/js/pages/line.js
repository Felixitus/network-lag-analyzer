// Internet line: DSL values and errors from the FRITZ!Box, its event log, and outages measured by the Pi.
import { api, clear, cssVar, fmtDate, fmtDuration, fmtTime, h, SERIES, toast } from '../lib.js';
import { chartCard, fmt } from '../charts.js';
import { naBox, pathView, prioColumns, prioShares, prioSpecs, segmented } from './common.js';

let timer = null;
export function unmount() { clearInterval(timer); }

const kbit = v => (v === null || v === undefined ? null : v * 1000);
const dt = ts => `${fmtDate(ts)} ${fmtTime(ts, false)}`;
const dbFmt = v => `${v.toFixed(1)} dB`;

function valueRow(label, value, sub) {
  return h('li', { class: 'row' }, h('span', { class: 'secondary' }, label), h('span', { class: 'spacer' }),
    h('b', null, value ?? 'Not available'), sub ? h('span', { class: 'small muted', style: { marginLeft: '6px' } }, sub) : null);
}

function currentCard(st) {
  const box = h('div', { class: 'card stack' }, h('div', { class: 'card-head' }, h('h2', null, 'Line right now'),
    st.ts ? h('span', { class: 'sub' }, `As of ${fmtTime(st.ts)}`) : null));
  if (!st.enabled) {
    box.append(h('div', { class: 'empty' }, 'Not available - no FRITZ!Box access configured (Setup).'));
    return box;
  }
  if (st.ok === null || st.ok === undefined) { box.append(h('div', { class: 'empty' }, 'Waiting for the first values…')); return box; }
  const d = st.dsl, w = st.wan;
  const ul = h('ul', { class: 'list' });
  if (w) {
    ul.append(valueRow('Internet connection', w.status || null, w.uptime_s !== null && w.uptime_s !== undefined
      ? `since ${fmtDuration(w.uptime_s)}` : null));
  }
  if (d) {
    const rate = (cur, max) => (cur === null ? null : `${(cur / 1000).toFixed(1)} Mbit/s`) + (max ? ` of ${(max / 1000).toFixed(1)} possible` : '');
    ul.append(valueRow('DSL', d.status),
      valueRow('Sync download', rate(d.down_kbit, d.down_max_kbit)),
      valueRow('Sync upload', rate(d.up_kbit, d.up_max_kbit)),
      valueRow('Noise margin ↓ / ↑', d.down_snr_db === null ? null : `${d.down_snr_db.toFixed(1)} / ${d.up_snr_db?.toFixed(1) ?? '–'} dB`),
      valueRow('Attenuation ↓ / ↑', d.down_atten_db === null ? null : `${d.down_atten_db.toFixed(1)} / ${d.up_atten_db?.toFixed(1) ?? '–'} dB`),
      valueRow('Errors since sync', d.crc === null ? null : `${d.crc} CRC · ${d.errored_secs ?? '–'} errored s · ${d.severe_secs ?? '–'} severely errored s`),
      valueRow('Resyncs (counter)', d.retrains));
  } else if (st.has_dsl === false) {
    ul.append(h('li', { class: 'small muted' }, 'This FRITZ!Box reports no DSL values (cable, fibre or mobile access).'));
  }
  box.append(ul);
  for (const n of st.notes || []) box.append(h('div', { class: `badge ${st.level === 'critical' ? 'critical' : 'warning'}` }, n));
  if (st.error) box.append(h('div', { class: 'small muted' }, `Partly not available: ${st.error}`));
  return box;
}

/** The last twelve months as 'YYYY-MM', newest first. */
export function lastMonths(now = new Date(), n = 12) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
    out.push(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`);
  }
  return out;
}

/** Per day of a month: outages, FRITZ!Box events, incidents, the rate against the paid speed - for the provider. */
function monthReport() {
  const sel = h('select', { 'aria-label': 'Month of the report' }, ...lastMonths().map(m => h('option', { value: m }, m)));
  const link = h('a', { class: 'btn', download: '' }, 'Monthly report (CSV)');
  const upd = () => {
    const m = /^\d{4}-\d{2}$/.test(sel.value) ? sel.value : lastMonths()[0];
    link.href = `api/line/report.csv?month=${encodeURIComponent(m)}`;
  };
  sel.addEventListener('change', upd); upd();
  return h('span', { class: 'row', style: { gap: '4px' } }, sel, link);
}

function outagesCard(d, range) {
  const card = h('div', { class: 'card stack' },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Outages'),
      h('div', { class: 'sub' }, `${d.outages.length} outages, ${d.outage_minutes} min in total`)),
    h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
      h('a', { class: 'btn', href: `api/line/outages.csv?days=${range === '24h' ? 1 : range === '7d' ? 7 : 30}`, download: '' }, 'Outage report (CSV)'),
      monthReport())));
  if (!d.outages.length) { card.append(h('div', { class: 'empty' }, 'No outage in this time span.')); return card; }
  card.append(h('ul', { class: 'list' }, ...d.outages.slice().reverse().map(o => h('li', null,
    h('div', { class: 'row' }, h('b', null, `${dt(o.start)} – ${fmtTime(o.end, false)}`), h('span', { class: 'spacer' }),
      h('span', { class: 'badge critical' }, `${o.minutes} min`)),
    o.events.length ? h('div', { class: 'small secondary' }, 'FRITZ!Box: ', o.events.map(e => `${fmtTime(e.ts, false)} ${e.label}`).join(' · '))
      : h('div', { class: 'small muted' }, 'No matching FRITZ!Box event - the line itself stayed up, the cause lies elsewhere.')))));
  return card;
}

function eventsCard(d, showAll, onToggle) {
  const toggle = h('label', { class: 'row small' }, h('input', { type: 'checkbox', checked: showAll || null, onchange: e => onToggle(e.target.checked) }),
    'all entries');
  const card = h('div', { class: 'card stack' }, h('div', { class: 'card-head' }, h('h2', null, 'FRITZ!Box events'), toggle));
  if (!d.events.length) { card.append(h('div', { class: 'empty' }, 'No events in this time span.')); return card; }
  card.append(h('ul', { class: 'list' }, ...d.events.slice(0, 60).map(e => h('li', null,
    h('div', { class: 'row' }, h('b', null, e.label), h('span', { class: 'spacer' }), h('span', { class: 'small muted' }, dt(e.ts))),
    h('div', { class: 'small secondary' }, e.msg)))));
  return card;
}

function pathCard() {
  const list = h('div', { class: 'stack' }, h('div', { class: 'skeleton' }, 'Loading…'));
  const select = h('select', { 'aria-label': 'Target' });
  const btn = h('button', { class: 'btn', type: 'button' }, 'Measure path now');
  const card = h('div', { class: 'card stack', style: { marginTop: '16px' } },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Path to the targets'),
      h('div', { class: 'sub' }, 'Traceroute: from which hop on are packets lost? Measured automatically when an incident starts.')),
    h('div', { class: 'row' }, select, btn)), list);
  const show = r => {
    clear(list);
    if (!r.traceroutes.length) list.append(naBox(r.enabled ? 'No path measured yet - it runs with the next incident, or start one here.'
      : 'Automatic path measurement is switched off in the settings.'));
    r.traceroutes.slice(0, 3).forEach(t => list.append(pathView(t)));
  };
  const load = () => api('api/traceroutes?limit=3').then(r => {
    if (!select.options.length) r.targets.forEach(t => select.append(h('option', { value: t.target_id }, t.name)));
    btn.disabled = !r.targets.length;
    show(r);
  }).catch(e => { clear(list).append(naBox(`Not available - ${e.message}`)); });
  btn.onclick = async () => {
    btn.disabled = true; btn.textContent = 'Measuring… (about 15 s)';
    try { await api('api/traceroutes', { method: 'POST', body: { target_id: Number(select.value) } }); await load(); }
    catch (e) { toast(e.message, 5000); }
    finally { btn.disabled = false; btn.textContent = 'Measure path now'; }
  };
  load();
  return card;
}

// ---------------------------------------------------------------- paid speed
const mbit = k => (k === null || k === undefined ? '–' : `${(k / 1000).toFixed(1)} Mbit/s`);
const pct = v => (v === null || v === undefined ? '–' : `${v.toFixed(v >= 99.95 || v < 10 ? 0 : 1)} %`);
const dayTs = d => new Date(`${d}T00:00:00`).getTime() / 1000;

function directionSummary(name, x) {
  const box = h('div', { class: 'stack-sm' }, h('h3', null, name));
  if (!x.paid_kbit) { box.append(h('div', { class: 'muted small' }, 'No paid speed entered for this direction.')); return box; }
  if (!x.measured_s) { box.append(h('div', { class: 'muted small' }, 'No line values in this time span.')); return box; }
  const share = x.share['100'];
  const lvl = share >= 95 ? 'good' : share >= 75 ? 'warning' : 'critical';
  box.append(
    h('div', { class: 'row' }, h('span', { class: `contract-big ${lvl}` }, pct(share)),
      h('span', { class: 'secondary' }, `of the time at the paid ${mbit(x.paid_kbit)} or more`)),
    h('div', { class: 'meter' }, h('div', { class: `meter-fill ${lvl === 'good' ? '' : lvl}`, style: { width: `${Math.min(100, share || 0)}%` } })),
    h('dl', { class: 'facts' },
      h('div', null, h('dt', null, 'At least 90 %'), h('dd', null, pct(x.share['90']))),
      h('div', null, h('dt', null, 'At least 50 %'), h('dd', null, pct(x.share['50']))),
      h('div', null, h('dt', null, 'Lowest'), h('dd', null, `${mbit(x.min_kbit)} (${pct(x.min_pct)})`)),
      h('div', null, h('dt', null, 'Median'), h('dd', null, mbit(x.median_kbit))),
      h('div', null, h('dt', null, 'Without line'), h('dd', null, x.no_line_s ? fmtDuration(x.no_line_s) : 'never'))),
    h('div', { class: 'small muted' }, x.basis === 'l2' ? 'Basis: net rate on layer 2 (after the DSL framing)'
      : x.basis === 'sync' ? 'Basis: sync rate (the box reported no net rate yet)' : 'Basis: net rate where reported, sync rate before'));
  return box;
}

function contractCard() {
  let range = '30d';
  const downIn = h('input', { type: 'number', min: '0.1', step: '0.1', placeholder: 'e.g. 50', style: { width: '110px' } });
  const upIn = h('input', { type: 'number', min: '0.1', step: '0.1', placeholder: 'e.g. 10', style: { width: '110px' } });
  const save = h('button', { class: 'btn primary', type: 'button' }, 'Save');
  const summary = h('div', { class: 'grid grid-2' });
  const charts = h('div', { class: 'grid grid-2' });
  const foot = h('p', { class: 'small muted' }, 'The line\'s rate is the ceiling of every download - the box negotiated it with the '
    + 'provider. Whether the provider also delivers it end to end needs a speed test under load, e.g. the '
    + 'official measurement of the Bundesnetzagentur (breitbandmessung.de). "Highest use" is the highest '
    + 'one-minute average the Pi measured on that day: traffic, not a speed test.');
  const card = h('div', { class: 'card stack', style: { marginTop: '16px' } },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Paid speed'),
      h('div', { class: 'sub' }, 'Does the line deliver what the contract promises?')),
    segmented([['7d', '7 D'], ['30d', '30 D'], ['90d', '90 D'], ['365d', '1 Y']], range, v => { range = v; load(); })),
    h('div', { class: 'row' }, h('label', { class: 'secondary' }, 'Download'), downIn, h('span', { class: 'muted' }, 'Mbit/s'),
      h('span', { style: { width: '12px' } }), h('label', { class: 'secondary' }, 'Upload'), upIn, h('span', { class: 'muted' }, 'Mbit/s'), save),
    summary, charts, foot);
  const specs = dir => [
    { label: 'Median', color: SERIES(dir === 'down' ? 1 : 2), fmt: fmt.mbit },
    { label: 'Lowest', color: SERIES(dir === 'down' ? 1 : 2), width: 1, dash: [4, 4], fmt: fmt.mbit },
    { label: 'Paid', color: cssVar('--critical'), width: 1.5, dash: [8, 4], fmt: fmt.mbit },
    { label: 'Highest use', color: SERIES(4), fmt: fmt.mbit, bars: true, fill: 0.35 },
  ];
  const cD = chartCard('Download per day', specs('down'), { yFmt: fmt.mbitAxis, yLabel: 'Mbit/s', height: 170, days: true, naText: 'Not available - no line values' });
  const cU = chartCard('Upload per day', specs('up'), { yFmt: fmt.mbitAxis, yLabel: 'Mbit/s', height: 170, days: true, naText: 'Not available - no line values' });
  charts.append(cD.card, cU.card);
  let ch = null;
  save.addEventListener('click', async () => {
    const num = el => (el.value === '' ? null : Number(el.value));
    save.disabled = true;
    try {
      await api('api/settings', { method: 'PUT', body: { contract: { down_mbit: num(downIn), up_mbit: num(upIn) } } });
      toast('Paid speed saved');
      await load();
    } catch (e) { toast(`Not saved: ${e.message}`, 5000); } finally { save.disabled = false; }
  });
  async function load() {
    const r = await api(`api/line/contract?range=${range}`);
    if (document.activeElement !== downIn) downIn.value = r.paid.down_mbit ?? '';
    if (document.activeElement !== upIn) upIn.value = r.paid.up_mbit ?? '';
    clear(summary);
    if (!r.paid.down_mbit && !r.paid.up_mbit) {
      summary.append(h('div', { class: 'empty', style: { gridColumn: '1 / -1' } },
        'Enter the speed from your contract above - then this shows how much of the time the line reached it.'));
    } else {
      summary.append(directionSummary('Download', r.directions.down), directionSummary('Upload', r.directions.up));
    }
    if (!ch) ch = [cD.mount(), cU.mount()];
    const ts = r.days.map(d => dayTs(d.day));
    ['down', 'up'].forEach((d, i) => {
      const paid = r.directions[d].paid_kbit;
      ch[i].setData([ts, r.days.map(x => kbit(x[`${d}_median_kbit`])), r.days.map(x => kbit(x[`${d}_min_kbit`])),
        r.days.map(() => kbit(paid)), r.days.map(x => kbit(x[`${d}_peak_kbit`]))]);
    });
  }
  load().catch(e => summary.append(h('div', { class: 'empty' }, `Not available - ${e.message}`)));
  return card;
}

// ---------------------------------------------------------------- DSL details (read live)
function detailCard() {
  const body = h('div', { class: 'stack' }, h('div', { class: 'empty' }, 'Reading from the FRITZ!Box…'));
  const btn = h('button', { class: 'btn small', type: 'button' }, 'Read again');
  const card = h('div', { class: 'card stack' },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'DSL details'),
      h('div', { class: 'sub' }, 'Read live from the FRITZ!Box, not stored')), btn), body);
  let chart = null;
  async function load() {
    btn.disabled = true;
    try {
      const r = await api('api/line/detail');
      clear(body);
      if (!r.available) { body.append(h('div', { class: 'empty' }, `Not available - ${r.reason}`)); return; }
      const d = r.dsl, a = r.addon;
      const ul = h('ul', { class: 'list' });
      if (d) {
        ul.append(valueRow('Line type', [d.modulation, d.profile && `profile ${d.profile}`].filter(Boolean).join(' · ') || null));
      }
      if (a) {
        ul.append(valueRow('Net rate ↓ / ↑ (layer 2)', a.l2_down_kbit ? `${mbit(a.l2_down_kbit)} / ${mbit(a.l2_up_kbit)}` : null),
          valueRow('Booked tariff', a.tariff_down_kbit ? `${mbit(a.tariff_down_kbit)} / ${mbit(a.tariff_up_kbit)}` : 'not reported by the provider'));
      }
      if (d) {
        ul.append(valueRow('Signal loss', d.signal_loss ? `reported (box value ${d.signal_loss})` : 'none reported'),
          valueRow('Cable fault', d.cable_fault_m ? `about ${d.cable_fault_m} m away` : 'none found'));
      }
      body.append(ul);
      const hasTones = d && (d.snr_down.some(v => v !== null) || d.snr_up.some(v => v !== null));
      if (hasTones) {
        const n = Math.max(d.snr_down.length, d.snr_up.length);
        const mhz = [...Array(n).keys()].map(i => +(i * d.group_down * d.tone_khz / 1000).toFixed(3));
        const c = chartCard('Signal quality per frequency', [
          { label: 'Download tones', color: SERIES(1), fmt: v => `${v}`, fill: 0.10 },
          { label: 'Upload tones', color: SERIES(2), fmt: v => `${v}`, fill: 0.10 },
        ], { xTime: false, xFmt: v => `${(+v).toFixed(1)} MHz`, xLabel: 'MHz', yLabel: 'box scale', yFmt: v => `${v}`, height: 180 });
        body.append(c.card, h('p', { class: 'small muted' }, 'SNR per group of tones as the box reports it (AVM names no '
          + 'unit), higher is better. A narrow dip points to interference at that frequency, e.g. a radio transmitter '
          + 'or a faulty power supply nearby; gaps are bands the other direction uses.'));
        if (chart) chart.destroy();
        chart = c.mount();
        chart.setData([mhz, d.snr_down, d.snr_up]);
      }
      const errs = [r.dsl_error, r.addon_error].filter(Boolean);
      if (errs.length) body.append(h('div', { class: 'small muted' }, `Partly not available: ${errs.join('; ')}`));
    } catch (e) {
      clear(body).append(h('div', { class: 'empty' }, `Not available - ${e.message}`));
    } finally { btn.disabled = false; }
  }
  btn.addEventListener('click', load);
  load();
  return card;
}

// ---------------------------------------------------------------- upload by priority
function priorityCard() {
  let range = '6h';
  const shares = h('span', { class: 'sub' });
  const c = chartCard('Upload by priority class', prioSpecs(), { yFmt: fmt.mbitAxis, yLabel: 'Mbit/s', height: 190,
    naText: 'Not available - the FRITZ!Box online monitor has not been read yet' });
  const card = h('div', { class: 'card stack' },
    h('div', { class: 'card-head' }, h('div', null, h('h2', null, 'Upload by priority'),
      h('div', { class: 'sub' }, 'FRITZ!Box online monitor, 5-second steps'), shares),
    segmented([['1h', '1 H'], ['6h', '6 H'], ['24h', '24 H']], range, v => { range = v; load(); })),
    c.card,
    h('p', { class: 'small muted' }, 'Real-time and high: what the FRITZ!Box prioritizes (Internet → Filters → '
      + 'Prioritization), default: everything else, low: applications marked as background. A full line '
      + 'with little real-time traffic but a lot of default or low traffic is a background upload pushing '
      + 'the game aside.'));
  let chart = null;
  async function load() {
    const r = await api(`api/line/priority?range=${range}`);
    if (!chart) chart = c.mount();
    chart.setData(prioColumns(r.series, r.step, r.start, r.end));
    const sh = prioShares(r.totals);
    shares.textContent = r.status && r.status.ok === false ? `Not available - ${r.status.error}` : sh ? `In this span: ${sh}` : '';
  }
  load().catch(() => null);
  return { card, load };
}

export async function mount(main) {
  let range = '24h', showAll = false;
  const top = h('div', { class: 'grid grid-2' });
  const rate = chartCard('Sync rate', [
    { label: 'Download', color: SERIES(1), fmt: fmt.mbit }, { label: 'Download possible', color: SERIES(1), width: 1, dash: [4, 4], fmt: fmt.mbit },
    { label: 'Upload', color: SERIES(2), fmt: fmt.mbit }, { label: 'Upload possible', color: SERIES(2), width: 1, dash: [4, 4], fmt: fmt.mbit },
    { label: 'Download net', color: SERIES(3), width: 1.5, fmt: fmt.mbit }, { label: 'Upload net', color: SERIES(5), width: 1.5, fmt: fmt.mbit },
  ], { yFmt: fmt.mbitAxis, yLabel: 'Mbit/s', height: 170, naText: 'Not available - no DSL values',
    sub: 'net = layer 2, what is left for data' });
  const snr = chartCard('Noise margin', [
    { label: 'Download', color: SERIES(1), fmt: dbFmt }, { label: 'Upload', color: SERIES(2), fmt: dbFmt },
  ], { yFmt: v => `${v}`, yLabel: 'dB', height: 170, naText: 'Not available - no DSL values' });
  const errs = chartCard('Line errors per 5 minutes', [
    { label: 'CRC errors', color: SERIES(8), fmt: v => `${v}`, bars: true, fill: 0.85 },
    { label: 'Errored seconds', color: SERIES(4), fmt: v => `${v} s` },
  ], { yFmt: v => `${v}`, height: 150, naText: 'Not available - no error counters' });
  const bottom = h('div', { class: 'grid grid-2', style: { marginTop: '16px' } });
  const note = h('p', { class: 'small muted' });
  const prio = priorityCard();
  main.append(
    h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Internet line'),
      h('p', null, 'Line values from the FRITZ!Box, outages from the Pi\'s own pings.')),
    segmented([['24h', '24 H'], ['7d', '7 D'], ['30d', '30 D']], range, v => { range = v; load(); })),
    top,
    h('div', { class: 'grid grid-2', style: { marginTop: '16px' } }, rate.card, snr.card),
    h('div', { style: { marginTop: '16px' } }, errs.card),
    contractCard(),
    h('div', { class: 'grid grid-2', style: { marginTop: '16px' } }, detailCard(), prio.card),
    bottom, pathCard(), note);
  const ch = [rate.mount(), snr.mount(), errs.mount()];

  async function load() {
    const d = await api(`api/line?range=${range}${showAll ? '&all_events=true' : ''}`);
    clear(top).append(currentCard(d.status), outagesCard(d, range));
    clear(bottom).append(eventsCard(d, showAll, v => { showAll = v; load(); }));
    const s = d.series;
    ch[0].setData([s.ts, s.down_kbit.map(kbit), s.down_max_kbit.map(kbit), s.up_kbit.map(kbit), s.up_max_kbit.map(kbit),
      (s.l2_down_kbit || []).map(kbit), (s.l2_up_kbit || []).map(kbit)]);
    ch[1].setData([s.ts, s.down_snr_db, s.up_snr_db]);
    ch[2].setData([s.ts, s.crc, s.errored_secs]);
    note.textContent = d.note;
    prio.load().catch(() => null);
  }
  await load();
  clearInterval(timer);
  timer = setInterval(() => load().catch(() => null), 60000);
}
