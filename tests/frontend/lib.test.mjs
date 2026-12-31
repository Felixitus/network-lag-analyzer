// Helpers of the web UI. Run: node --test tests/frontend/*.test.mjs (the CI writes frontend/package.json first)
import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';

import { install } from './fake_dom.mjs';

install();
const lib = await import('../../frontend/js/lib.js');
const { buildMarkers } = await import('../../frontend/js/pages/common.js');

beforeEach(() => { install(); });

test('what was not measured stays not available instead of becoming zero', () => {
  assert.equal(lib.fmtMs(null), null);
  assert.equal(lib.fmtMbit(undefined), null);
  assert.equal(lib.fmtPct(null), null);
  assert.equal(lib.fmtRate(null), lib.NA);
  assert.equal(lib.fmtBytes(null), lib.NA);
  assert.equal(lib.levelFor(null, 50, 100), null);
  assert.equal(lib.fmtMs(0), '0.0');
  assert.equal(lib.fmtRate(0), '0.00 Mbit/s');
});

test('numbers are rounded to the digits that still mean something', () => {
  assert.equal(lib.fmtMs(4.26), '4.3');
  assert.equal(lib.fmtMs(18.4), '18');
  assert.equal(lib.fmtMs(184.4), '184');
  assert.equal(lib.fmtMbit(38.8e6), '38.8');
  assert.equal(lib.fmtBytes(1_500_000), '1.5 MB');
  assert.equal(lib.fmtDuration(4.2), '4.2 s');
  assert.equal(lib.fmtDuration(125), '2 min 5 s');
  assert.equal(lib.levelFor(60, 50, 100), 'warning');
  assert.equal(lib.levelFor(100, 50, 100), 'critical');
});

test('text from the network is inserted as text, never as markup', () => {
  const el = lib.h('div', { class: 'x', title: 'a"b' }, '<img src=x onerror=alert(1)>', null, ['b', false]);
  assert.equal(el.children.length, 2);
  assert.ok(el.children.every(c => c.tagName === '#text'));
  assert.equal(el.textContent, '<img src=x onerror=alert(1)>b');
  assert.equal(el.className, 'x');
});

test('an open incident band ends after 15 minutes instead of reaching now', () => {
  const now = 100_000;
  const m = buildMarkers([], [
    { ts_start: 1000, ts_end: null, source: 'auto' },
    { ts_start: now - 60, ts_end: null, source: 'auto' },
    { ts_start: 2000, ts_end: 2010, source: 'user' },
  ], now);
  assert.deepEqual(m.bands.map(b => b.t1), [1900, now, 2010]);
  assert.equal(m.bands[0].color, '#d00');
  assert.equal(m.bands[2].color, '#d90');
});

test('lag events are ticked by severity, context events in their own color', () => {
  const m = buildMarkers([
    { ts_start: 1, type: 'PACKET_LOSS', severity: 'critical' },
    { ts_start: 2, type: 'PING_SPIKE', severity: 'warning' },
    { ts_start: 3, type: 'HIGH_UPLOAD', severity: 'critical' },
  ], []);
  assert.deepEqual(m.ticks.map(t => t.color), ['#d00', '#d90', '#999']);
});

test('copying works on plain HTTP in the LAN without the clipboard API', async () => {
  assert.equal(await lib.copyText('sudo ./install.sh'), true);
  assert.equal(document.copied, 'sudo ./install.sh');
  assert.equal(document.body.children.length, 0, 'the helper textarea is removed again');
  document.copyWorks = false;
  assert.equal(await lib.copyText('x'), false);
  assert.equal(document.body.children.length, 0);
});

test('a secure context uses the clipboard API and falls back when it refuses', async () => {
  const written = [];
  window.isSecureContext = true;
  navigator.clipboard = { writeText: async t => { written.push(t); } };
  assert.equal(await lib.copyText('a'), true);
  assert.deepEqual(written, ['a']);
  assert.equal(document.copied, null);
  navigator.clipboard = { writeText: async () => { throw new Error('denied'); } };
  assert.equal(await lib.copyText('b'), true);
  assert.equal(document.copied, 'b');
});

test('events close together on the overview become one marker with their count', async () => {
  const { clusters } = await import('../../frontend/js/pages/overview.js');
  const c = clusters([{ ts: 500 }, { ts: 100 }, { ts: 130 }, { ts: 1000 }, { ts: 160 }], 50);
  assert.deepEqual(c.map(g => g.map(e => e.ts)), [[100, 130], [160], [500], [1000]]);
  assert.deepEqual(clusters([], 50), []);
});

test('a field under a switch shows only while the switch and its own condition hold', async () => {
  const { under } = await import('../../frontend/js/pages/settings.js');
  const [plain, own] = under('a.on', [{ path: 'a.x' }, { path: 'a.y', when: v => v('a.mode') === 'disk' }]);
  const values = cfg => path => cfg[path];
  assert.equal(plain.when(values({ 'a.on': false })), false);
  assert.equal(plain.when(values({ 'a.on': true })), true);
  assert.equal(own.when(values({ 'a.on': true, 'a.mode': 'memory' })), false);
  assert.equal(own.when(values({ 'a.on': true, 'a.mode': 'disk' })), true);
});

test('an incident summary is plain text with the cause and its evidence', async () => {
  const { incidentText } = await import('../../frontend/js/pages/incidents.js');
  const text = incidentText({ source: 'auto', ts_start: 1000, ts_end: 1060, title: 'Packet loss', cause: 'Line problem',
    confidence: 'low', analysis: { evidence: ['Router fine', 'Targets lost packets'] } });
  assert.match(text, /Possible cause: Line problem/);
  assert.match(text, /- Targets lost packets/);
  assert.equal(incidentText({ source: 'user', ts_start: 1000 }).split('\n').length, 1);
});

test('a network check nobody could measure stays grey, not green', async () => {
  const { HEALTH_DOT, HEALTH_TEXT } = await import('../../frontend/js/pages/devices.js');
  assert.equal(HEALTH_DOT.na, 'muted');
  assert.equal(HEALTH_DOT.problem, 'critical');
  assert.equal(HEALTH_TEXT.na, 'Not measurable');
});

test('the incident list hides minor incidents but never one that could not be rated', async () => {
  const { visibleIncidents } = await import('../../frontend/js/pages/incidents.js');
  const all = [{ id: 1, impact: 'severe' }, { id: 2, impact: 'noticeable' }, { id: 3, impact: 'minor' }, { id: 4, impact: null }];
  assert.deepEqual(visibleIncidents(all, 'felt').map(i => i.id), [1, 2, 4]);
  assert.deepEqual(visibleIncidents(all, 'severe').map(i => i.id), [1, 4]);
  assert.equal(visibleIncidents(all, 'all').length, 4);
});

test('a link to a devices tab opens it, anything else the device list', async () => {
  const { tabOf } = await import('../../frontend/js/pages/devices.js');
  assert.equal(tabOf(['health']), 'health');
  assert.equal(tabOf(['presence']), 'presence');
  assert.equal(tabOf(['nonsense']), 'list');
  assert.equal(tabOf(undefined), 'list');
});

test('a memory limit only on paper is not shown as a limit', async () => {
  const { memoryLimitText } = await import('../../frontend/js/pages/pi.js');
  assert.deepEqual(memoryLimitText(null), [null, null]);
  assert.equal(memoryLimitText({ controller: false, limit_mb: null, used_mb: null })[0], 'Not in effect');
  assert.equal(memoryLimitText({ controller: true, limit_mb: null, used_mb: null })[0], 'None set');
  assert.deepEqual(memoryLimitText({ controller: true, limit_mb: 350, used_mb: 210 }), ['350 MB', '210 MB in use']);
});

test('a duration never shows 60 seconds or 60 minutes', () => {
  assert.equal(lib.fmtDuration(59.6), '1 min 0 s');
  assert.equal(lib.fmtDuration(179.6), '3 min 0 s');
  assert.equal(lib.fmtDuration(3599.7), '1 h 0 min');
  assert.equal(lib.fmtDuration(7170), '2 h 0 min');
  assert.equal(lib.fmtDuration(1801), '30 min 1 s');
});

test('a day in a list is named today, yesterday or by its date', () => {
  const now = new Date(2026, 10, 13, 15, 0, 0).getTime() / 1000;
  assert.equal(lib.fmtDay(new Date(2026, 10, 13, 0, 0, 1).getTime() / 1000, now), 'Today');
  assert.equal(lib.fmtDay(new Date(2026, 10, 12, 23, 59, 59).getTime() / 1000, now), 'Yesterday');
  assert.equal(lib.fmtDay(new Date(2026, 10, 6, 12, 0, 0).getTime() / 1000, now), '2026-11-06');
});

test('incidents a few minutes apart form one episode, a report of the user stands alone', async () => {
  const { episodes, episodeSummary } = await import('../../frontend/js/pages/incidents.js');
  const inc = (id, start, end, extra = {}) => ({ id, source: 'auto', ts_start: start, ts_end: end, ...extra });
  const list = [                                   // newest first, as the API returns them
    inc(5, 5000, 5100),
    inc(4, 3000, 3600, { impact: 'noticeable', cause: 'B', metrics: { ping_peak: 90, loss_pct: 1, duration: 600 } }),
    inc(3, 2000, 2900, { impact: 'severe', cause: 'A', metrics: { ping_peak: 300, loss_pct: 6, duration: 900 } }),
    { ...inc(2, 1900, 1950), source: 'user' },
    inc(1, 1000, 1800, { impact: 'minor', cause: 'A', metrics: { duration: 800 } }),
  ];
  const eps = episodes(list);
  assert.deepEqual(eps.map(e => e.map(i => i.id)), [[5], [4, 3], [2], [1]]);
  assert.deepEqual(episodeSummary(eps[1]), { start: 2000, end: 3600, impact: 'severe', causes: ['B', 'A'],
    ping_peak: 300, loss_pct: 6, duration: 1500 });
  const bare = episodeSummary([inc(9, 10, null), inc(8, 1, 5)]);
  assert.equal(bare.impact, null);
  assert.equal(bare.ping_peak, null);
  assert.equal(bare.duration, null);
  assert.equal(bare.end, 10);
});

test('the tooltip names the incident and the events under the cursor', async () => {
  const { marksAt } = await import('../../frontend/js/charts.js');
  const m = {
    bands: [{ t0: 100, t1: 160, label: 'Incident: Line', color: 'red' }],
    ticks: [{ t: 120, label: 'Ping spike', color: 'red' }, { t: 121, label: 'Ping spike', color: 'red' },
      { t: 300, label: 'Packet loss', color: 'orange' }],
  };
  assert.deepEqual(marksAt(m, 120, 2).map(x => x.label), ['Incident: Line', 'Ping spike']);
  assert.deepEqual(marksAt(m, 299, 2).map(x => x.label), ['Packet loss']);
  assert.deepEqual(marksAt(m, 200, 2), []);
  assert.deepEqual(marksAt(null, 120, 2), []);
});

test('markers carry readable labels for incidents, lag reports and events', () => {
  const m = buildMarkers(
    [{ type: 'PC_LINK', severity: 'warning', ts_start: 10 }, { type: 'SOMETHING_NEW', severity: 'info', ts_start: 20 }],
    [{ source: 'auto', ts_start: 5, ts_end: 30, cause: 'Wi-Fi to the gaming PC' }, { source: 'user', ts_start: 40, ts_end: 50 }]);
  assert.deepEqual(m.ticks.map(t => t.label), ['Gaming PC connection', 'SOMETHING_NEW']);
  assert.deepEqual(m.bands.map(b => b.label), ['Incident: Wi-Fi to the gaming PC', 'Lag report']);
});

test('the priority chart shows a pause of the online monitor as a gap, not as a line', async () => {
  const { prioColumns, prioShares } = await import('../../frontend/js/pages/common.js');
  const s = { ts: [100, 105, 200], up_bps: [8, 9, 10], rt_bps: [4, 5, 6], high_bps: [0, 0, 0], def_bps: [4, 4, 4], low_bps: [0, 0, 0] };
  const [ts, up] = prioColumns(s, 5, 50, 300);
  assert.deepEqual(ts, [50, 100, 105, 110, 200, 300]);
  assert.deepEqual(up, [null, 8, 9, null, 10, null]);
  assert.equal(prioShares({ rt_bps: 75, high_bps: 0, def_bps: 25, low_bps: 0 }), 'real-time 75 % · default 25 %');
  assert.equal(prioShares({ rt_bps: 0, high_bps: 0, def_bps: 0, low_bps: 0 }), null);
});

test('the sparkline breaks at unmeasured minutes and hatches them', async () => {
  const { sparkSegments, gapRuns } = await import('../../frontend/js/pages/overview.js');
  const v = [10, 20, null, null, 30, null, 40];
  const segs = sparkSegments(v, 0, 40, 60, 28);
  assert.equal(segs.length, 3);
  assert.deepEqual(segs.map(s => s.length), [2, 1, 1]);
  assert.deepEqual(gapRuns(v), [[2, 3], [5, 5]]);
  assert.deepEqual(gapRuns([1, 2]), []);
});

test('the overview verdict says since when all is fine and what the last incident was', async () => {
  const { verdictText } = await import('../../frontend/js/pages/overview.js');
  const v = { kind: 'fine', since: 1000, recent: 1, last_incident: { id: 1, source: 'auto', ts_start: 900, cause: 'Wi-Fi' } };
  const t = verdictText(v, 1000 + 3 * 3600 + 12 * 60);
  assert.equal(t.title, 'All fine for 3 h 12 min');
  assert.match(t.sub, /^1 incident in the last 24 h · last: .*, Wi-Fi$/);
  assert.equal(verdictText({ kind: 'fine', since: null, recent: 0, last_incident: null }, 5).title, 'All fine - no incident recorded yet');
  assert.deepEqual(verdictText({ kind: 'problem', text: 'Router: No answer', detail: 'd' }, 0), { title: 'Router: No answer', sub: 'd' });
});

test('shortcuts: "g" then a letter opens a page, typing into a field is left alone', async () => {
  const { resolveKey, PAGES } = await import('../../frontend/js/shortcuts.js');
  const key = (k, extra = {}) => ({ key: k, target: { tagName: 'BODY' }, ...extra });
  let r = resolveKey(key('g'), { g: 0 }, 1000);
  assert.equal(r.action, null);
  assert.equal(r.state.g, 1000);
  r = resolveKey(key('i'), r.state, 1500);
  assert.deepEqual([r.action, r.arg], ['go', '#/incidents']);
  // too late: the second key is an ordinary key again
  r = resolveKey(key('i'), { g: 1000 }, 3000);
  assert.equal(r.action, null);
  // "g g" is the gaming page, not a new "g"
  assert.equal(resolveKey(key('g'), { g: 1000 }, 1200).arg, '#/gaming');
  assert.equal(resolveKey(key('L'), { g: 0 }, 0).action, 'lag');
  assert.equal(resolveKey(key('l'), { g: 0 }, 0).action, null);          // only capital L reports lag
  assert.equal(resolveKey(key('?'), { g: 0 }, 0).action, 'help');
  assert.equal(resolveKey(key('L', { target: { tagName: 'INPUT' } }), { g: 0 }, 0).action, null);
  assert.equal(resolveKey(key('L', { target: { tagName: 'DIV', isContentEditable: true } }), { g: 0 }, 0).action, null);
  assert.equal(resolveKey(key('L', { ctrlKey: true }), { g: 0 }, 0).action, null);
  assert.equal(new Set(PAGES.map(p => p[0])).size, PAGES.length);         // every letter once
});

test('the widget setup carries the address and the key the script reads from the clipboard', async () => {
  const { widgetSetup } = await import('../../frontend/js/pages/settings.js');
  const t = widgetSetup('https://192.0.2.55:8088', 'nlaw_abc');
  assert.ok(t.startsWith('nla-widget:'));
  assert.deepEqual(JSON.parse(t.slice('nla-widget:'.length)), { url: 'https://192.0.2.55:8088', key: 'nlaw_abc' });
});

test('a pause "until 7:00" ends today if 7:00 is still ahead, otherwise tomorrow', () => {
  assert.equal(lib.minutesUntilHour(7, new Date(2026, 11, 31, 6, 30)), 30);
  assert.equal(lib.minutesUntilHour(7, new Date(2026, 11, 31, 23, 0)), 480);
  assert.equal(lib.minutesUntilHour(7, new Date(2026, 11, 31, 7, 0)), 1440);
});

test('the monthly report offers the last twelve months, across the new year', async () => {
  const { lastMonths } = await import('../../frontend/js/pages/line.js');
  const m = lastMonths(new Date(2027, 0, 15));
  assert.equal(m.length, 12);
  assert.deepEqual(m.slice(0, 3), ['2027-01', '2026-12', '2026-11']);
  assert.equal(m[11], '2026-02');
});

test('the copied summary of an incident carries the note', async () => {
  const { incidentText } = await import('../../frontend/js/pages/incidents.js');
  assert.match(incidentText({ source: 'auto', ts_start: 1798000000, title: 'Ping spike', note: 'updates ran' }), /Note: updates ran/);
});
