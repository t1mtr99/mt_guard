// Small dependency-free SVG/HTML charts. Colours come from CSS classes (design tokens).
import { h, s } from '../lib/dom.js';
import { compact, num } from '../lib/format.js';

function niceMax(v) {
  // Max of the axis such that each of the 4 gridline steps is a round number.
  if (v <= 0) return 4;
  const raw = v / 4;
  const p = 10 ** Math.floor(Math.log10(raw));
  const steps = raw < 10 ? [1, 2, 5, 10] : [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10];
  const n = raw / p;
  const step = Math.max(1, steps.find((x) => x >= n - 1e-9) * p);
  return step * 4;
}

let tip;
function tooltip() {
  if (!tip) { tip = h('div.chart-tip', { role: 'tooltip' }); document.body.appendChild(tip); }
  return tip;
}
function showTip(e, lines) {
  const t = tooltip();
  t.replaceChildren(...lines.map(([k, v, cls], i) => h(`div${i === 0 ? '.tip-title' : ''}`, cls ? h(`i.sw.${cls}`) : null, k, v !== undefined ? h('b', v) : null)));
  t.style.display = 'block';
  const x = Math.min(window.innerWidth - t.offsetWidth - 12, e.clientX + 14);
  const y = Math.max(8, e.clientY - t.offsetHeight - 10);
  t.style.left = `${x}px`;
  t.style.top = `${y}px`;
}
const hideTip = () => { if (tip) tip.style.display = 'none'; };

/**
 * Column chart. series: [{key, label, cls}]; stacked or grouped (single series common).
 * line: optional {key, label, cls, format} drawn on a secondary scale.
 */
export function columnChart({ data, x, xLabel = (v) => v, series, stacked = true, line, height = 220, width = 760, yFormat = compact, tipFormat = num, minLabelGap = 56 }) {
  const W = Math.min(width, Math.max(340, window.innerWidth - 56)), H = height, padL = 44, padR = line ? 52 : 12, padT = 12, padB = 26;
  const iw = W - padL - padR, ih = H - padT - padB;
  const totals = data.map((d) => (stacked ? series.reduce((a, se) => a + (d[se.key] || 0), 0) : Math.max(...series.map((se) => d[se.key] || 0))));
  const max = niceMax(Math.max(0, ...totals));
  const lmax = line ? niceMax(Math.max(0, ...data.map((d) => d[line.key] || 0))) : 1;
  const step = iw / Math.max(1, data.length);
  const bw = Math.max(1.5, Math.min(28, step * 0.68));
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', preserveAspectRatio: 'none' });
  for (let i = 0; i <= 4; i++) {
    const y = padT + ih - (ih * i) / 4;
    svg.appendChild(s('line', { x1: padL, x2: W - padR, y1: y, y2: y, class: i === 0 ? 'axis' : 'grid' }));
    svg.appendChild(s('text', { x: padL - 6, y: y + 3.5, class: 'tick', 'text-anchor': 'end', text: yFormat((max * i) / 4) }));
    if (line) svg.appendChild(s('text', { x: W - padR + 6, y: y + 3.5, class: 'tick', 'text-anchor': 'start', text: (line.format || compact)((lmax * i) / 4) }));
  }
  const every = Math.max(1, Math.ceil(minLabelGap / step));
  data.forEach((d, i) => {
    const cx = padL + step * i + step / 2;
    let acc = 0;
    series.forEach((se, si) => {
      const v = d[se.key] || 0;
      const bh = (v / max) * ih;
      const bx = stacked ? cx - bw / 2 : cx - bw / 2 + (si * bw) / series.length;
      const w = stacked ? bw : bw / series.length;
      if (v > 0) svg.appendChild(s('rect', { x: bx, y: padT + ih - acc - bh, width: w, height: Math.max(0.5, bh), class: `bar ${se.cls}`, rx: 1 }));
      if (stacked) acc += bh;
    });
    if (i % every === 0) svg.appendChild(s('text', { x: cx, y: H - 8, class: 'tick', 'text-anchor': 'middle', text: xLabel(d[x], i) }));
    const hit = s('rect', { x: padL + step * i, y: padT, width: step, height: ih, class: 'hit' });
    hit.addEventListener('mousemove', (e) => showTip(e, [[String(d[x])],
      ...series.map((se) => [se.label + ' ', tipFormat(d[se.key] || 0), se.cls]),
      ...(line ? [[line.label + ' ', (line.tipFormat || line.format || num)(d[line.key] || 0), line.cls]] : [])]));
    hit.addEventListener('mouseleave', hideTip);
    svg.appendChild(hit);
  });
  if (line && data.length) {
    const pts = data.map((d, i) => `${padL + step * i + step / 2},${padT + ih - ((d[line.key] || 0) / lmax) * ih}`).join(' ');
    svg.insertBefore(s('polyline', { points: pts, class: `line ${line.cls}`, fill: 'none' }), svg.querySelector('.hit'));
  }
  const legend = h('div.legend', [...series, ...(line ? [line] : [])].map((se) => h('span', h(`i.sw.${se.cls}`), se.label)));
  return h('figure.chart-fig', svg, series.length + (line ? 1 : 0) > 1 ? legend : null);
}

/** Horizontal bars as HTML (readable labels, accessible). items: [{label, value, sub, cls}] */
export function hbars(items, { format = num, max, onClick } = {}) {
  const m = max ?? Math.max(1, ...items.map((i) => i.value));
  return h('ul.hbars', items.map((it) => h(`li${onClick ? '.clickable' : ''}`, onClick ? { on: { click: () => onClick(it) }, tabindex: '0' } : null,
    h('div.hbar-top', h('span.hbar-label', it.label), h('span.hbar-val', format(it.value)), it.sub ? h('span.hbar-sub', it.sub) : null),
    h('div.hbar-track', h(`div.hbar-fill.${it.cls || 'c-base1'}`, { style: { width: `${(it.value / m) * 100}%` } })))));
}

/** One horizontal proportion bar with legend. segments: [{label, value, cls}] */
export function proportion(segments, { format = num } = {}) {
  const total = segments.reduce((a, x) => a + x.value, 0);
  return h('div.prop',
    h('div.prop-bar', { role: 'img', 'aria-label': segments.map((x) => `${x.label} ${x.value}`).join(', ') },
      total ? segments.filter((x) => x.value).map((x) => h(`span.${x.cls}`, { style: { flexGrow: x.value }, title: `${x.label}: ${format(x.value)}` }))
        : h('span.prop-empty')),
    h('ul.prop-legend', segments.map((x) => h('li', h(`i.sw.${x.cls}`), h('span', x.label), h('b', format(x.value)),
      h('em', total ? `${((x.value / total) * 100).toFixed(1)}%` : '—')))));
}

/** 24-cell hour strip (heat). */
export function hourStrip(hours, { highlight } = {}) {
  const max = Math.max(1, ...hours.map((x) => x.count));
  return h('div.hourstrip', hours.map((x) => h(`span${highlight === x.hour ? '.hl' : ''}`, {
    style: { '--a': (x.count / max).toFixed(3) }, title: `${String(x.hour).padStart(2, '0')}h — ${num(x.count)}`,
  })), h('div.hourstrip-axis', ['00', '06', '12', '18', '23'].map((t) => h('span', t))));
}
