// Safe DOM builder. Text is always set via textContent, never innerHTML (XSS protection).

/**
 * h('div.class#id', {attrs, on: {click}}, ...children)
 * children: Node | string | number | null | false | arrays
 */
export function h(tag, props, ...children) {
  if (props && (props instanceof Node || Array.isArray(props) || typeof props !== 'object')) {
    children.unshift(props);
    props = null;
  }
  const [name, ...rest] = tag.split(/(?=[.#])/);
  const el = name === 'svg' || props?.svg ? document.createElementNS('http://www.w3.org/2000/svg', name) : document.createElement(name || 'div');
  for (const part of rest) {
    if (part[0] === '.') el.classList.add(part.slice(1));
    else if (part[0] === '#') el.id = part.slice(1);
  }
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
      else if (k === 'class') String(v).split(/\s+/).filter(Boolean).forEach((c) => el.classList.add(c));
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'style' && typeof v === 'object') {
        // CSSOM assignment is allowed under the strict CSP (inline style attributes are not).
        for (const [p, val] of Object.entries(v)) {
          if (val === null || val === undefined) continue;
          if (p.startsWith('--')) el.style.setProperty(p, val);
          else el.style[p] = val;
        }
      }
      else if (k === 'svg') continue;
      else if (k === 'value' && 'value' in el) el.value = v;
      else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = !!v;
      else if (k === 'text') el.textContent = v;
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  append(el, children);
  return el;
}

export function append(el, ...children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function mount(el, ...children) {
  clear(el);
  return append(el, children);
}

const SVG_NS = 'http://www.w3.org/2000/svg';
export function s(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (k === 'text') el.textContent = v;
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else el.setAttribute(k, String(v));
  }
  for (const c of children.flat()) if (c) el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

// Inline icon set (stroke icons, 16px grid). Paths only; no external assets.
const ICONS = {
  dashboard: 'M3 3h6v8H3zM11 3h6v5h-6zM11 10h6v7h-6zM3 13h6v4H3z',
  bell: 'M10 2.5a4.5 4.5 0 0 0-4.5 4.5v3.2L4 13h12l-1.5-2.8V7A4.5 4.5 0 0 0 10 2.5zM8 15.5a2 2 0 0 0 4 0',
  store: 'M3 8l1.5-5h11L17 8M3 8v9h14V8M3 8h14M8 17v-5h4v5',
  alert: 'M10 2 1.5 17h17L10 2zM10 8v4M10 14.5v.5',
  risk: 'M10 2l7 3v5c0 4-3 7-7 8-4-1-7-4-7-8V5l7-3zM7 10l2 2 4-4',
  tx: 'M3 6h12l-3-3M17 14H5l3 3',
  users: 'M7 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM1.5 17c.5-3 3-4.5 5.5-4.5S12 14 12.5 17M13 3.5a3 3 0 0 1 0 5.5M15 12.5c2 .5 3.2 2 3.5 4.5',
  qr: 'M3 3h5v5H3zM12 3h5v5h-5zM3 12h5v5H3zM12 12h2v2h-2zM15 15h2v2h-2zM12 16h1M16 12h1',
  product: 'M3 6l7-3 7 3v8l-7 3-7-3zM3 6l7 3 7-3M10 9v8',
  device: 'M6 2h8v16H6zM9 15h2',
  chart: 'M3 17V3M3 17h14M6 13l3-4 3 2 4-6',
  settings: 'M10 7a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM10 1.5v2M10 16.5v2M3.9 3.9l1.4 1.4M14.7 14.7l1.4 1.4M1.5 10h2M16.5 10h2M3.9 16.1l1.4-1.4M14.7 5.3l1.4-1.4',
  search: 'M8.5 3a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM12.5 12.5 17 17',
  menu: 'M3 5h14M3 10h14M3 15h14',
  close: 'M5 5l10 10M15 5 5 15',
  plus: 'M10 4v12M4 10h12',
  download: 'M10 3v10M6 9l4 4 4-4M3 17h14',
  upload: 'M10 13V3M6 7l4-4 4 4M3 17h14',
  chevron: 'M7 4l6 6-6 6',
  back: 'M13 4l-6 6 6 6',
  filter: 'M3 4h14l-5 6v5l-4 2v-7z',
  edit: 'M13 3l4 4-9 9H4v-4z',
  trash: 'M4 6h12M8 6V3h4v3M6 6l1 11h6l1-11',
  refresh: 'M16 10a6 6 0 1 1-2-4.5M16 3v4h-4',
  logout: 'M8 3H3v14h5M13 6l4 4-4 4M17 10H8',
  user: 'M10 9a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM3 18c.7-3.5 3.5-5.5 7-5.5s6.3 2 7 5.5',
  info: 'M10 2a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM10 9v5M10 6v.5',
  check: 'M4 10l4 4 8-8',
  link: 'M8 12l4-4M7 6l2-2a3 3 0 0 1 4 4l-2 2M13 14l-2 2a3 3 0 0 1-4-4l2-2',
  org: 'M3 17V5l7-3v15M10 7h7v10M6 8h1M6 11h1M6 14h1M13 10h1M13 13h1',
  play: 'M6 4l10 6-10 6z',
  shield: 'M10 2l7 3v5c0 4-3 7-7 8-4-1-7-4-7-8V5l7-3z',
  key: 'M12.5 3a4.5 4.5 0 1 1-3.9 6.7L3 15.3V17h2.5v-1.5H7V14h1.5l1.4-1.4A4.5 4.5 0 0 1 12.5 3zM13.5 6.5h.01',
  bank: 'M2 8l8-5 8 5M4 8v7M8 8v7M12 8v7M16 8v7M2 17h16',
  clock: 'M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM10 6v4l3 2',
  globe: 'M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM2 10h16M10 2c2.5 2.5 2.5 13.5 0 16M10 2c-2.5 2.5-2.5 13.5 0 16',
  print: 'M5 7V2h10v5M5 14H3V8h14v6h-2M5 11h10v7H5z',
  block: 'M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM4.5 4.5l11 11',
  bolt: 'M11 2 4 11h5l-1 7 7-9h-5l1-7z',
  camera: 'M2 6h4l2-2h4l2 2h4v10H2zM10 8a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  copy: 'M7 7h10v10H7zM3 13V3h10',
  send: 'M3 10h13M11 5l5 5-5 5',
  idcard: 'M2 4h16v12H2zM5 8a2 2 0 1 0 4 0 2 2 0 0 0-4 0M4.5 13c.5-1.5 1.5-2 2.5-2s2 .5 2.5 2M12 8h4M12 11h3',
  file: 'M5 2h7l4 4v12H5zM12 2v4h4',
};

export function icon(name, size = 16) {
  const svg = s('svg', { viewBox: '0 0 20 20', width: size, height: size, fill: 'none', stroke: 'currentColor',
    'stroke-width': 1.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: 'icon', 'data-name': name });
  svg.appendChild(s('path', { d: ICONS[name] || ICONS.info }));
  return svg;
}

export function debounce(fn, ms = 300) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}
