// Keyboard shortcuts: "g" then a letter opens a page, "L" reports lag from anywhere, "?" lists them all.
import { api, h, toast } from './lib.js';

/** [key after "g", page, label]. Shown in this order in the help. */
export const PAGES = [
  ['o', '#/', 'Overview'], ['l', '#/dashboard', 'Live'], ['t', '#/timeline', 'Timeline'],
  ['i', '#/incidents', 'Incidents'], ['d', '#/devices', 'Devices'], ['w', '#/line', 'Line (WAN)'],
  ['n', '#/dns', 'DNS usage'], ['g', '#/gaming', 'Gaming'], ['p', '#/pi', 'Pi'], ['s', '#/settings', 'Setup'],
];
const G_WAIT_MS = 1500;     // how long "g" waits for its second key
export const LAG_WINDOW_S = 30;

function typing(t) {
  if (!t) return false;
  const tag = String(t.tagName || '').toUpperCase();
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || Boolean(t.isContentEditable);
}

/**
 * One key press → what to do. `state.g` is the time of a pending "g" (0: none).
 * Keys typed into a field, and anything with Ctrl/Cmd/Alt, belong to the browser and the field.
 * → { action: 'go' | 'lag' | 'help' | 'close' | null, arg, state }
 */
export function resolveKey(ev, state, now) {
  const idle = { g: 0 };
  if (ev.ctrlKey || ev.metaKey || ev.altKey || typing(ev.target)) return { action: null, state: idle };
  const k = ev.key;
  if (state && state.g && now - state.g <= G_WAIT_MS) {
    const p = PAGES.find(x => x[0] === k);
    return { action: p ? 'go' : null, arg: p ? p[1] : undefined, state: idle };
  }
  if (k === 'g') return { action: null, state: { g: now } };
  if (k === 'L') return { action: 'lag', state: idle };
  if (k === '?') return { action: 'help', state: idle };
  if (k === 'Escape') return { action: 'close', state: idle };
  return { action: null, state: idle };
}

const kbd = (...keys) => h('span', { class: 'kbd-keys' }, ...keys.map(k => h('kbd', null, k)));

function helpOverlay(close) {
  const rows = [
    h('li', null, kbd('L'), h('span', null, `I just had lag - analyzes the last ${LAG_WINDOW_S} s`)),
    ...PAGES.map(([k, , label]) => h('li', null, kbd('g', k), h('span', null, label))),
    h('li', null, kbd('?'), h('span', null, 'This list')),
    h('li', null, kbd('Esc'), h('span', null, 'Close')),
  ];
  const box = h('div', { class: 'card kbd-help', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'kbd-help-title' },
    h('div', { class: 'card-head' }, h('h2', { id: 'kbd-help-title' }, 'Keyboard shortcuts'),
      h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close' }, '×')),
    h('ul', { class: 'kbd-list' }, ...rows));
  const back = h('div', { class: 'kbd-backdrop' }, box);
  back.addEventListener('click', ev => { if (ev.target === back || ev.target.closest('.icon-btn')) close(); });
  return back;
}

/** Wires the shortcuts to the page. Call once, after sign-in. */
export function install(doc = document) {
  let state = { g: 0 };
  let overlay = null;
  let busy = false;
  const close = () => { if (overlay) { overlay.remove(); overlay = null; } };
  const help = () => {
    if (overlay) { close(); return; }
    overlay = helpOverlay(close);
    doc.body.append(overlay);
    overlay.querySelector('.icon-btn').focus();
  };
  const lag = async () => {
    if (busy) return;
    busy = true;
    toast(`Analyzing the last ${LAG_WINDOW_S} s…`);
    try {
      const inc = await api('api/lag-report', { method: 'POST', body: { window: LAG_WINDOW_S } });
      location.hash = `#/incident/${inc.id}`;
    } catch (e) { toast(`Analysis failed: ${e.message}`); }
    busy = false;
  };
  doc.addEventListener('keydown', ev => {
    const r = resolveKey(ev, state, Date.now());
    state = r.state;
    if (!r.action) return;
    if (r.action === 'close') { if (overlay) { close(); ev.preventDefault(); } return; }
    ev.preventDefault();
    if (r.action === 'help') help();
    else if (overlay) close();
    if (r.action === 'go') location.hash = r.arg;
    else if (r.action === 'lag') lag();
  });
  return { help };
}
