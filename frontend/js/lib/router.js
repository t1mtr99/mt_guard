// Hash router: #/path/:param?query
const routes = [];
let notFound = null;
let current = null;

export function route(pattern, handler, meta = {}) {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/\//g, '\\/').replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
  routes.push({ pattern, re, keys, handler, meta });
}

export function fallback(handler) { notFound = handler; }

export function parse() {
  const raw = location.hash.slice(1) || '/';
  const [path, query = ''] = raw.split('?');
  return { path, query: Object.fromEntries(new URLSearchParams(query)) };
}

export function navigate(path, query) {
  const q = query ? new URLSearchParams(Object.entries(query).filter(([, v]) => v !== '' && v != null)).toString() : '';
  const target = `#${path}${q ? `?${q}` : ''}`;
  if (location.hash === target) dispatch();
  else location.hash = target;
}

/** Replace the query string without re-rendering the page (keeps filters shareable). */
export function setQuery(query) {
  const { path } = parse();
  const q = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== '' && v != null)).toString();
  history.replaceState(null, '', `#${path}${q ? `?${q}` : ''}`);
}

export function dispatch() {
  const { path, query } = parse();
  for (const r of routes) {
    const m = path.match(r.re);
    if (m) {
      const params = Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])]));
      current = { ...r, params, query, path };
      r.handler({ params, query, path, meta: r.meta });
      return;
    }
  }
  notFound?.({ path });
}


export function start() {
  window.addEventListener('hashchange', dispatch);
  dispatch();
}
