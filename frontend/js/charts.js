// uPlot helpers: time series charts with a shared cursor, tooltip, event markers, zoom and
// series that can be switched off in the legend.
/* global uPlot */
import { cssVar, fmtDate, fmtTime, h } from './lib.js';

const fmtDay = ts => fmtDate(ts);

const charts = new Set();

function theme() {
  return {
    grid: cssVar('--grid'), axis: cssVar('--axis'), text: cssVar('--text-muted'), ink: cssVar('--text-secondary'),
    critical: cssVar('--critical'), warning: cssVar('--warning'), surface: cssVar('--surface-1'),
  };
}

function withAlpha(color, a) {
  if (color.startsWith('#') && color.length === 7) {
    const n = parseInt(color.slice(1), 16);
    return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`;
  }
  return color;
}

const p2 = n => String(n).padStart(2, '0');
/** 24 h time axis; date only when the range spans more than a day. */
function xValues(u, splits, axisIdx, space, incr) {
  const span = u.scales.x.max - u.scales.x.min;
  // Ticks only at midnight (charts with one value per day): "12-14 00:00" says nothing the date does not
  const midnight = splits.every(ts => { const d = new Date(ts * 1000); return !d.getHours() && !d.getMinutes(); });
  return splits.map(ts => {
    const d = new Date(ts * 1000);
    const hm = `${p2(d.getHours())}:${p2(d.getMinutes())}`;
    if (incr >= 86400 || (midnight && span > 86400)) return `${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
    if (span > 86400) return `${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${hm}`;
    return incr < 60 ? `${hm}:${p2(d.getSeconds())}` : hm;
  });
}

/**
 * Incidents and events at time t, for the tooltip. tol is in seconds (a few pixels at the current
 * zoom): an event tick is 1 px wide and the cursor would otherwise never land on it exactly.
 * Bands first, then ticks; the same label is named once.
 */
export function marksAt(m, t, tol = 0) {
  if (!m || t === null || t === undefined) return [];
  const out = [], seen = new Set();
  const add = (label, color) => { if (label && !seen.has(label)) { seen.add(label); out.push({ label, color }); } };
  for (const b of m.bands || []) if (t >= b.t0 - tol && t <= Math.max(b.t1, b.t0) + tol) add(b.label, b.color);
  for (const k of m.ticks || []) if (Math.abs(k.t - t) <= tol) add(k.label, k.color);
  return out.slice(0, 4);
}

function swatch(s) {
  return h('span', { class: `swatch${s.dash ? ' dash' : ''}`, style: s.dash ? { borderColor: s.color } : { background: s.color } });
}

/** Tooltip: time, every visible series at the cursor and the incidents and events there. */
function tooltipPlugin(specs, getMarkers, head = fmtTime) {
  let tt;
  return {
    hooks: {
      init: u => { tt = h('div', { class: 'tt' }); u.over.appendChild(tt); },
      setCursor: u => {
        const i = u.cursor.idx;
        if (i === null || i === undefined || u.cursor.left < 0) { tt.style.display = 'none'; return; }
        const ts = u.data[0][i];
        const rows = [];
        specs.forEach((s, k) => {
          if (s.hideInTooltip || !u.series[k + 1].show) return;
          const v = u.data[k + 1][i];
          rows.push(h('div', { class: 'r' }, swatch(s), s.label,
            h('b', null, v === null || v === undefined ? 'n/a' : s.fmt(v))));
        });
        const marks = cursorMarks(u, getMarkers());
        tt.replaceChildren(h('div', { class: 't' }, head(ts)), ...rows,
          marks.length ? h('div', { class: 'tt-marks' }, marks.map(m => h('div', { class: 'r' },
            h('span', { class: 'tt-mark', style: { background: m.color } }), m.label))) : '');
        tt.style.display = 'block';
        const left = u.cursor.left, w = tt.offsetWidth, W = u.over.clientWidth;
        tt.style.left = `${left + 14 + w > W ? left - w - 14 : left + 14}px`;
        tt.style.top = `${Math.max(0, Math.min(u.cursor.top - 10, u.over.clientHeight - tt.offsetHeight))}px`;
      },
    },
  };
}

/** The marks within 6 px of the cursor - the width the ticks are drawn merged at. */
function cursorMarks(u, m) {
  if (!m || u.cursor.left === null || u.cursor.left < 0) return [];
  const t = u.posToVal(u.cursor.left, 'x');
  const tol = Math.abs(u.posToVal(u.cursor.left + 6, 'x') - t);
  return marksAt(m, t, tol);
}

function nullPlugin() { return { hooks: {} }; }

/** Hatching over periods without measurements - so that "not measured" does not look like 0. */
function drawGaps(u, gaps) {
  const ctx = u.ctx;
  const top = u.bbox.top, hgt = u.bbox.height, left = u.bbox.left, right = left + u.bbox.width;
  ctx.save();
  ctx.fillStyle = withAlpha(cssVar('--text-muted') || '#888', 0.10);
  for (const g of gaps) {
    const x0 = Math.max(left, u.valToPos(g[0], 'x', true));
    const x1 = Math.min(right, u.valToPos(g[1], 'x', true));
    if (x1 <= x0) continue;
    ctx.fillRect(x0, top, x1 - x0, hgt);
    // narrow diagonals so that the area clearly reads as "no data"
    ctx.save();
    ctx.beginPath();
    ctx.rect(x0, top, x1 - x0, hgt);
    ctx.clip();
    ctx.strokeStyle = withAlpha(cssVar('--text-muted') || '#888', 0.18);
    ctx.lineWidth = 1 * devicePixelRatio;
    for (let x = x0 - hgt; x < x1 + hgt; x += 7 * devicePixelRatio) {
      ctx.moveTo(x, top + hgt);
      ctx.lineTo(x + hgt, top);
    }
    ctx.stroke();
    ctx.restore();
  }
  ctx.restore();
}

/** Incident bands (behind the data) and event ticks (on top). */
function markerPlugin(getMarkers) {
  return {
    hooks: {
      drawClear: u => {
        const m = getMarkers();
        if (!m) return;
        if (m.gaps && m.gaps.length) drawGaps(u, m.gaps);
        if (!m.bands) return;
        const ctx = u.ctx, t = theme();
        ctx.save();
        for (const b of m.bands) {
          const x0 = u.valToPos(b.t0, 'x', true), x1 = u.valToPos(Math.max(b.t1, b.t0 + 1), 'x', true);
          if (x1 < u.bbox.left || x0 > u.bbox.left + u.bbox.width) continue;
          // A faint wash plus a solid strip at the bottom: a full-strength band hid the lines
          // whenever an incident covered most of the chart.
          const l = Math.max(x0, u.bbox.left), r = Math.min(x1, u.bbox.left + u.bbox.width), w = Math.max(2, r - l);
          ctx.fillStyle = withAlpha(b.color || t.critical, (b.alpha || 0.12) * 0.5);
          ctx.fillRect(l, u.bbox.top, w, u.bbox.height);
          ctx.fillStyle = withAlpha(b.color || t.critical, 0.85);
          ctx.fillRect(l, u.bbox.top + u.bbox.height - 3 * devicePixelRatio, w, 3 * devicePixelRatio);
        }
        ctx.restore();
      },
      draw: u => {
        const m = getMarkers();
        if (!m || !m.ticks) return;
        const ctx = u.ctx, dpr = devicePixelRatio, top = u.bbox.top, bottom = top + u.bbox.height;
        // A triangle at the top and a faint line down through the data: 3-pixel squares were
        // hard to see and to tie to the curve below. Ticks closer than 6 px are drawn once,
        // the more severe one wins (critical before warning before context).
        const th = theme();
        const rank = c => (c === th.critical ? 2 : c === th.warning ? 1 : 0);
        const shown = [];
        for (const k of [...m.ticks].sort((a, b) => a.t - b.t)) {
          const x = u.valToPos(k.t, 'x', true);
          if (x < u.bbox.left || x > u.bbox.left + u.bbox.width) continue;
          const last = shown[shown.length - 1];
          if (last && x - last.x < 6 * dpr) { if (rank(k.color) > rank(last.color)) last.color = k.color; continue; }
          shown.push({ x, color: k.color });
        }
        ctx.save();
        for (const k of shown) {
          ctx.strokeStyle = withAlpha(k.color, 0.35);
          ctx.lineWidth = dpr;
          ctx.setLineDash([3 * dpr, 3 * dpr]);
          ctx.beginPath();
          ctx.moveTo(Math.round(k.x) + 0.5, top + 7 * dpr);
          ctx.lineTo(Math.round(k.x) + 0.5, bottom);
          ctx.stroke();
          ctx.fillStyle = k.color;
          ctx.beginPath();
          ctx.moveTo(k.x - 5 * dpr, top);
          ctx.lineTo(k.x + 5 * dpr, top);
          ctx.lineTo(k.x, top + 8 * dpr);
          ctx.closePath();
          ctx.fill();
        }
        ctx.restore();
      },
    },
  };
}

/** Area under a line: strong at the line, fading towards the axis - a flat wash hid the grid. */
function areaFill(color, alpha) {
  return u => {
    const g = u.ctx.createLinearGradient(0, u.bbox.top, 0, u.bbox.top + u.bbox.height);
    g.addColorStop(0, withAlpha(color, Math.min(0.6, alpha * 2.4)));
    g.addColorStop(1, withAlpha(color, 0));
    return g;
  };
}

// ---------------------------------------------------------------- zoom
// Drag across a chart to zoom in; every chart with the same sync key follows, so the panels
// of a page keep showing the same moment. Double-click or "Reset zoom" goes back. Charts that
// handle a selection themselves (opts.onSelect: the timeline loads finer data) do not take part.
function zoomPeers(api) {
  return api.syncKey ? [...charts].filter(c => c.syncKey === api.syncKey && c.zoomable) : [api];
}
function zoomTo(api, min, max) {
  for (const c of zoomPeers(api)) c.applyZoom([min, max]);
}
function resetZoom(api) {
  for (const c of zoomPeers(api)) c.applyZoom(null);
}

/**
 * Time series chart.
 * specs: [{label, color, width, dash, fill, fmt, bars}]
 */
export function timeChart(container, specs, opts = {}) {
  const t = theme();
  let height = opts.height || 180;
  const el = h('div', { class: 'chart' });
  container.appendChild(el);
  let markers = opts.markers || (() => null);
  const zoomable = !opts.onSelect && opts.zoom !== false;
  const series = [{}].concat(specs.map(s => ({
    label: s.label, stroke: s.color, width: s.width || 2, dash: s.dash, spanGaps: false,
    fill: s.fill ? (s.bars ? withAlpha(s.color, s.fill) : areaFill(s.color, s.fill)) : undefined,
    paths: s.bars ? uPlot.paths.bars({ size: [0.9, 6], align: 0 }) : undefined,
    points: { show: false },
  })));
  const yFmt = opts.yFmt || (v => String(v));
  // xTime: false turns the time chart into a plain x/y chart (e.g. SNR over frequency)
  const xTime = opts.xTime !== false;
  const uopts = {
    width: Math.max(200, container.clientWidth || 600), height,
    series,
    padding: [10, 24, 0, 0],   // fixed geometry → all charts on a page line up exactly
    cursor: {
      // setSeries: false - the charts of a page have different series; switching one off in
      // the legend must not switch off "series 2" in all the others.
      sync: opts.sync ? { key: opts.sync, setSeries: false } : undefined,
      // The zoom is applied by hand (setSelect below) so that the peers follow.
      drag: { x: !!opts.onSelect || zoomable, y: false, setScale: false },
      bind: { dblclick: () => null },
      points: { size: 8, width: 2 },
    },
    legend: { show: false },
    scales: { x: { time: xTime }, y: { range: opts.yRange || ((u, min, max) => [0, Math.max((max || 0) * 1.12, opts.yMinMax || 1)]) } },
    axes: [
      { stroke: t.text, grid: { stroke: t.grid, width: 1 }, ticks: { stroke: t.axis, width: 1 }, font: '11px system-ui', space: 70,
        // days: one value per day - ticks on whole days, labelled with the date only
        ...(opts.days ? { incrs: [86400, 2 * 86400, 7 * 86400, 14 * 86400, 28 * 86400] } : {}),
        values: xTime ? xValues : (u, vals) => vals.map(opts.xFmt || String), show: opts.xAxis !== false,
        size: opts.xAxis === false ? 0 : (opts.xLabel ? 44 : 30), label: opts.xLabel, labelSize: opts.xLabel ? 14 : 0,
        labelFont: '11px system-ui' },
      { stroke: t.text, grid: { stroke: t.grid, width: 1 }, ticks: { show: false }, font: '11px system-ui', size: 52, space: height < 130 ? 18 : 28,
        values: (u, vals) => vals.map(yFmt), label: opts.yLabel, labelSize: opts.yLabel ? 16 : 0, labelFont: '11px system-ui' },
    ],
    plugins: [opts.tooltip === false ? nullPlugin() : tooltipPlugin(specs, () => markers(), opts.days ? fmtDay : xTime ? fmtTime : (opts.xFmt || String)),
      markerPlugin(() => markers())],
    hooks: {
      setSelect: [u => {
        if (u.select.width > 5) {
          const a = u.posToVal(u.select.left, 'x'), b = u.posToVal(u.select.left + u.select.width, 'x');
          if (opts.onSelect) opts.onSelect(a, b);
          else if (zoomable) zoomTo(api, a, b);
        }
        u.setSelect({ width: 0, height: 0 }, false);
      }],
      // report the values at the cursor position to the outside (shared readout bar)
      setCursor: opts.onCursor ? [u => {
        const i = u.cursor.idx;
        opts.onCursor(i === null || i === undefined || u.cursor.left < 0
          ? null
          : { ts: u.data[0][i], values: specs.map((_s, k) => (u.series[k + 1].show ? u.data[k + 1][i] : null)),
            marks: cursorMarks(u, markers()) });
      }] : [],
    },
  };
  const data = opts.data || [[], ...specs.map(() => [])];
  const u = new uPlot(uopts, data, el);
  if (opts.onClick) {
    u.over.addEventListener('click', () => {
      const i = u.cursor.idx;
      if (i !== null && i !== undefined) opts.onClick(u.data[0][i]);
    });
    u.over.style.cursor = 'pointer';
  }
  const resetBtn = h('button', { class: 'chart-reset', type: 'button', hidden: '' }, 'Reset zoom');
  resetBtn.addEventListener('click', () => resetZoom(api));
  if (zoomable) {
    el.appendChild(resetBtn);
    u.over.addEventListener('dblclick', () => resetZoom(api));
    u.over.title = 'Drag to zoom in · double-click to reset';
  }
  const na = h('div', { class: 'na', style: { display: 'none' } });
  el.appendChild(na);
  const ro = new ResizeObserver(() => {
    const w = container.clientWidth;
    if (w > 0 && Math.abs(w - u.width) > 2) u.setSize({ width: w, height });
  });
  ro.observe(container);
  let zoom = null;
  const api = {
    u,
    syncKey: opts.sync || null,
    zoomable,
    get zoomed() { return zoom !== null; },
    setData(d, resetScales = true) {
      // Zoomed in, new data (the live page every second) must not throw the view back out
      if (zoom) { u.setData(d, false); u.setScale('x', { min: zoom[0], max: zoom[1] }); } else u.setData(d, resetScales);
      const hasAny = d.slice(1).some(s => s.some(v => v !== null && v !== undefined));
      if (!hasAny && opts.naText) { na.textContent = opts.naText; na.style.display = 'flex'; } else { na.style.display = 'none'; }
    },
    applyZoom(range) {
      zoom = range;
      resetBtn.hidden = !range;
      if (range) u.setScale('x', { min: range[0], max: range[1] });
      else u.setData(u.data, true);
    },
    resetZoom() { resetZoom(api); },
    /** Legend entries become switches for their series. */
    bindLegend(legendEl) {
      if (!legendEl) return;
      legendEl.querySelectorAll('[data-k]').forEach(btn => {
        btn.addEventListener('click', () => {
          const k = +btn.dataset.k + 1;
          const show = !u.series[k].show;
          // One series always stays: a chart with nothing in it reads as "no data"
          if (!show && u.series.slice(1).filter(s => s.show).length <= 1) return;
          u.setSeries(k, { show });
          btn.classList.toggle('off', !show);
          btn.setAttribute('aria-pressed', String(show));
        });
      });
    },
    setNa(text) { na.textContent = text || ''; na.style.display = text ? 'flex' : 'none'; },
    setMarkers(fn) { markers = fn; u.redraw(false); },
    setHeight(px) { height = px; u.setSize({ width: u.width, height: px }); },
    destroy() { ro.disconnect(); u.destroy(); charts.delete(api); },
  };
  charts.add(api);
  return api;
}

export function destroyAll() { for (const c of [...charts]) c.destroy(); }

/**
 * Legend; with interactive (the default) every entry is a button that switches its series on
 * and off once the chart is bound to it (bindLegend).
 */
export function legend(specs, { interactive = true } = {}) {
  return h('div', { class: 'legend' }, specs.map((s, k) => {
    if (s.hideInLegend) return null;
    return interactive
      ? h('button', { type: 'button', class: 'lg-item', 'data-k': String(k), 'aria-pressed': 'true',
        title: 'Show or hide this line' }, swatch(s), s.label)
      : h('span', null, swatch(s), s.label);
  }));
}

/** Card frame with title + legend + chart. */
export function chartCard(title, specs, opts = {}) {
  const card = h('div', { class: 'card chart-card' });
  const head = h('div', { class: 'chart-title' }, h('h3', null, title), opts.sub ? h('span', { class: 'muted small' }, opts.sub) : null);
  card.append(head);
  const lg = specs.length > 1 || opts.forceLegend ? legend(specs, { interactive: specs.length > 1 }) : null;
  if (lg) card.append(lg);
  const body = h('div');
  card.append(body);
  return {
    card, body,
    mount: () => { const c = timeChart(body, specs, opts); if (lg && specs.length > 1) c.bindLegend(lg); return c; },
  };
}

export const fmt = {
  ms: v => `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ms`,
  pct: v => `${v.toFixed(1)} %`,
  mbit: v => `${(v / 1e6).toFixed(v >= 1e7 ? 1 : 2)} Mbit/s`,
  mbitAxis: v => `${+(v / 1e6).toFixed(1)}`,
  msAxis: v => `${+v.toFixed(0)}`,
};
