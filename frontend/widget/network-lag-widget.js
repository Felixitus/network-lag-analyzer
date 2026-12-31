// Network Lag Analyzer - widget for the iPhone (Scriptable app).
//
// Setup (once):
//  1. In the web UI: Setup → Phone & widget → "New widget key", then "Copy setup".
//  2. In Scriptable: new script, paste this text, run it once - it takes the setup from the
//     clipboard and keeps it in the iOS keychain.
//  3. Home screen (or lock screen): add a Scriptable widget, choose this script.
//
// The widget reads only GET /api/widget/status with its own key: lights and the last incident.
// Over the FRITZ!Box VPN it works away from home; without a connection it says so instead of
// showing old values as current. Not measured stays a dash, never 0.

const STORE = 'network-lag-analyzer';
const PREFIX = 'nla-widget:';

function loadSetup() {
  return Keychain.contains(STORE) ? JSON.parse(Keychain.get(STORE)) : null;
}

function setupFromClipboard() {
  const t = (Pasteboard.paste() || '').trim();
  if (!t.startsWith(PREFIX)) return null;
  try {
    const s = JSON.parse(t.slice(PREFIX.length));
    if (!s.url || !s.key) return null;
    Keychain.set(STORE, JSON.stringify(s));
    Pasteboard.copy('');      // the key does not stay in the clipboard (nor in Universal Clipboard)
    return s;
  } catch (e) { return null; }
}

async function fetchStatus(s) {
  const req = new Request(`${s.url.replace(/\/$/, '')}/api/widget/status`);
  req.headers = { Authorization: `Bearer ${s.key}` };
  req.timeoutInterval = 10;
  try {
    const body = await req.loadJSON();
    const code = req.response && req.response.statusCode;
    if (code === 401) return { error: 'Widget key no longer valid' };
    if (code && code !== 200) return { error: `Pi answered ${code}` };
    return body;
  } catch (e) {
    // Most often: no VPN, or the Pi's root certificate is not trusted (Setup → Phone & widget)
    return { error: 'Pi not reachable' };
  }
}

const COLORS = {
  good: new Color('#2e9e5b'), warning: new Color('#d99a1e'), critical: new Color('#d64545'), unknown: new Color('#8a8a85'),
};
const BG = Color.dynamic(new Color('#f4f4f1'), new Color('#1c1c1e'));
const FG = Color.dynamic(new Color('#1d1d1b'), new Color('#ffffff'));
const MUTED = Color.dynamic(new Color('#6b6a66'), new Color('#9a988f'));

const num = (v, d = 0) => (v === null || v === undefined ? '–' : v.toFixed(d));
const hhmm = ts => { const f = new DateFormatter(); f.dateFormat = 'HH:mm'; return f.string(new Date(ts * 1000)); };
const ago = ts => {
  const m = Math.round((Date.now() / 1000 - ts) / 60);
  return m < 60 ? `${m} min ago` : m < 1440 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} d ago`;
};
// the five that answer "is my connection fine"; the rest is on the overview
const SHORT = { internet: 'Internet', router: 'Router', line: 'Line', dns: 'DNS', pi: 'Pi' };

function text(stack, t, size, color = FG, weight = 'regular') {
  const el = stack.addText(t);
  el.font = weight === 'bold' ? Font.boldSystemFont(size) : weight === 'semibold' ? Font.semiboldSystemFont(size) : Font.systemFont(size);
  el.textColor = color;
  el.lineLimit = 1;
  el.minimumScaleFactor = 0.6;
  return el;
}

function dot(stack, level, size = 9) {
  const d = stack.addStack();
  d.size = new Size(size, size);
  d.cornerRadius = size / 2;
  d.backgroundColor = COLORS[level] || COLORS.unknown;
  return d;
}

function build(s, st, family) {
  const w = new ListWidget();
  w.backgroundColor = BG;
  w.refreshAfterDate = new Date(Date.now() + 10 * 60 * 1000);
  if (s) w.url = s.url;
  const lock = family.startsWith('accessory');

  if (!s || st.error) {
    const msg = !s ? 'Run the script once in Scriptable' : st.error;
    if (lock) { text(w, family === 'accessoryInline' ? `Lag: ${msg}` : msg, 12, Color.white()); return w; }
    text(w, 'Lag Analyzer', 12, MUTED, 'semibold');
    w.addSpacer(6);
    text(w, msg, 15, FG, 'semibold').lineLimit = 3;
    return w;
  }
  const v = st.verdict || {};
  if (family === 'accessoryInline') {
    text(w, `${v.level === 'good' ? '●' : '▲'} ${v.text} · ${num(st.ping_ms)} ms`, 12, Color.white());
    return w;
  }
  if (family === 'accessoryCircular') {
    w.addAccessoryWidgetBackground = true;
    const c = w.addStack(); c.layoutVertically(); c.centerAlignContent();
    text(c, num(st.ping_ms), 18, Color.white(), 'bold').centerAlignText();
    text(c, v.level === 'good' ? 'ms ok' : 'ms !', 10, Color.white()).centerAlignText();
    return w;
  }
  if (family === 'accessoryRectangular') {
    text(w, v.text || '–', 13, Color.white(), 'semibold');
    text(w, `Ping ${num(st.ping_ms)} ms · loss ${num(st.loss_pct, 1)} %`, 11, Color.white());
    if (st.last_incident) text(w, `Last: ${ago(st.last_incident.ts)}`, 11, Color.white());
    return w;
  }

  // small / medium / large
  const head = w.addStack(); head.centerAlignContent();
  dot(head, v.level, 10); head.addSpacer(6);
  text(head, v.text || '–', 14, FG, 'semibold');
  if (st.demo) { head.addSpacer(4); text(head, 'DEMO', 9, COLORS.warning, 'bold'); }
  w.addSpacer(6);
  const big = w.addStack(); big.bottomAlignContent();
  text(big, num(st.ping_ms), 34, FG, 'bold'); big.addSpacer(3); text(big, 'ms', 13, MUTED);
  text(w, `loss ${num(st.loss_pct, 1)} % · router ${num(st.gateway_ms, 1)} ms`, 11, MUTED);
  w.addSpacer();
  if (family !== 'small') {
    const row = w.addStack(); row.centerAlignContent();
    for (const l of (st.lights || []).filter(x => SHORT[x.key])) {
      dot(row, l.level, 8); row.addSpacer(3); text(row, SHORT[l.key], 10, MUTED); row.addSpacer(8);
    }
    w.addSpacer(4);
  }
  const li = st.last_incident;
  text(w, li ? `Last incident ${ago(li.ts)}${family === 'small' ? '' : ` · ${li.title || ''}`}` : 'No incident stored', 10, MUTED);
  text(w, `as of ${hhmm(st.ts)}`, 9, MUTED);
  return w;
}

let setup = loadSetup();
if (!config.runsInWidget) {
  const fresh = setupFromClipboard();
  if (fresh) setup = fresh;
  if (!setup) {
    const a = new Alert();
    a.title = 'Network Lag Analyzer';
    a.message = 'Copy the setup in the web UI first: Setup → Phone & widget → "Copy setup", then run this script again.';
    a.addAction('OK');
    await a.present();
  }
}
const family = config.widgetFamily || 'medium';
const status = setup ? await fetchStatus(setup) : {};
const widget = build(setup, status, family);
if (config.runsInWidget) Script.setWidget(widget);
else await widget.presentMedium();
Script.complete();
