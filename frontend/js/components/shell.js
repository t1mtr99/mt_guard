import { h, icon, mount } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { session, can } from '../lib/state.js';
import { navigate, parse } from '../lib/router.js';
import { toast } from './ui.js';
import { brandLogo, brandSymbol } from './brand.js';
import { prefsControl } from '../lib/prefs.js';
import { t } from '../lib/i18n.js';

const NAV = [
  ['Overview', [['/', 'Dashboard', 'dashboard'], ['/bank', 'Bank console', 'bank']]],
  ['Monitoring', [['/alerts', 'Alerts', 'alert'], ['/risk', 'Fraud & risk', 'risk']]],
  ['Records', [['/transactions', 'Transactions', 'tx'], ['/users', 'Users', 'users'], ['/products', 'Products & services', 'product']]],
  ['Compliance', [['/compliance', 'KYC, KYB & AML', 'idcard']]],
  ['Intelligence', [['/devices', 'Devices & IP', 'device'], ['/analytics', 'Analytics', 'chart']]],
  ['Administration', [['/settings', 'Settings', 'settings']]],
];

let root, pageEl, navEl, crumbsEl, alertCountEl;

export function renderShell(onLogout) {
  root = document.getElementById('app');
  alertCountEl = h('span.nav-count', { hidden: true });
  const NAV_PERMS = { '/risk': 'investigation:read', '/compliance': 'investigation:read' };
  // Bank staff work on their bank's records; platform-wide views are for platform staff only.
  const PLATFORM_ONLY = new Set(['/', '/risk', '/devices', '/analytics']);
  const bank = session.account.bank;
  const PRIVATE = new Set(session.privacy ? ['/devices'] : []);  // would list buyers' devices and addresses
  const visible = (path) => !PRIVATE.has(path) && (!NAV_PERMS[path] || can(NAV_PERMS[path])) && !(bank && PLATFORM_ONLY.has(path));
  navEl = h('nav.nav', { 'aria-label': 'Main' }, NAV.map(([group, items]) => [group, items.filter(([path]) => visible(path))])
    .filter(([, items]) => items.length).map(([group, items]) => h('div.nav-group',
    h('div.nav-group-label', group),
    items.map(([path, label, ic]) => h('a.nav-link', { href: `#${path}`, dataset: { path } }, icon(ic), h('span', path === '/users' && session.privacy ? 'Businesses' : label),
      path === '/alerts' ? alertCountEl : null)))));
  const sidebar = h('aside.sidebar', { id: 'sidebar' },
    h('a.brand', { href: '#/', 'aria-label': 'MTGUARD' }, brandLogo('white'), h('div.brand-sub', 'AML · Fraud intelligence')),
    navEl,
    h('div.sidebar-foot', bank ? h('div.bank-tag', icon('bank', 14), h('span', { dataset: { noI18n: '' } }, bank.name)) : null,
      h('span.detector-note', icon('info', 14), 'Scores: rule-based baseline')));
  const scrim = h('div.scrim', { on: { click: () => document.body.classList.remove('nav-open') } });
  crumbsEl = h('ol.crumbs', { 'aria-label': 'Breadcrumb' });
  const search = h('form.topsearch', { role: 'search', on: { submit: (e) => { e.preventDefault(); quickFind(e.target.q.value.trim()); e.target.q.value = ''; } } },
    icon('search'), h('input', { name: 'q', type: 'search', placeholder: session.privacy ? 'Go to transaction or business ID' : 'Go to transaction or user ID', 'aria-label': 'Find by ID', autocomplete: 'off' }));
  const acct = session.account;
  const menu = h('div.account-menu', { hidden: true },
    h('div.account-head', h('strong', acct.full_name), h('span', `${acct.username} · `, h('span', roleName(acct.role)))),
    h('a', { href: '#/settings/profile' }, icon('user'), 'Profile & password'),
    h('a', { href: '#/settings/security' }, icon('shield'), 'Security Center'),
    h('button', { type: 'button', on: { click: onLogout } }, icon('logout'), 'Sign out'));
  const acctBtn = h('button.account-btn', { type: 'button', 'aria-haspopup': 'true', 'aria-expanded': 'false', on: {
    click: (e) => { e.stopPropagation(); menu.hidden = !menu.hidden; acctBtn.setAttribute('aria-expanded', String(!menu.hidden)); },
  } }, h('span.avatar', initials(acct.full_name)), h('span.account-name', acct.full_name));
  document.addEventListener('click', () => { menu.hidden = true; acctBtn.setAttribute('aria-expanded', 'false'); });
  const top = h('header.topbar',
    h('button.icon-btn.menu-btn', { type: 'button', 'aria-label': 'Open navigation', on: { click: () => document.body.classList.toggle('nav-open') } }, icon('menu')),
    h('a.top-symbol', { href: '#/', 'aria-label': 'MTGUARD' }, brandSymbol()),
    crumbsEl, search, prefsControl(), h('div.account', acctBtn, menu));
  pageEl = h('main.page', { id: 'main', tabindex: '-1' });
  const tfaBanner = !acct.two_factor && !acct.two_factor_required
    ? h('div.tfa-banner', { role: 'status' }, icon('alert', 14),
      h('span', 'Protect this account with two-factor authentication.'), h('a', { href: '#/settings/security' }, 'Turn it on')) : null;
  const modeBanner = session.mode === 'real'
    ? h('div.mode-banner.mode-real', { role: 'note' }, icon('bank', 14), h('span', h('b', 'Real banking mode'), ' · Decisions are used by the connected bank to execute payments.'))
    : h('div.mode-banner', { role: 'note' }, icon('info', 14), h('span', h('b', 'Simulation mode'), ' · No real bank is connected. Executions are simulated and no money moves.'));
  mount(root, h('a.skip', { href: '#main', on: { click: (e) => { e.preventDefault(); pageEl.focus(); } } }, 'Skip to content'),
    sidebar, scrim, h('div.workspace', modeBanner, top, tfaBanner, pageEl));
  refreshAlertCount();
  setInterval(refreshAlertCount, 60000);
}

const roleName = (r) => ({ admin: 'Administrator', analyst: 'Analyst', viewer: 'Viewer' }[r] || r);

function initials(name) {
  return name.split(/\s+/).map((p) => p[0]).slice(0, 2).join('').toUpperCase();
}

export async function refreshAlertCount() {
  try {
    const r = await api.get('/api/alerts', { status: 'open', page_size: 1 });
    alertCountEl.hidden = !r.total;
    alertCountEl.textContent = r.total > 99 ? '99+' : String(r.total);
  } catch { /* non-critical */ }
}

async function quickFind(q) {
  if (!q) return;
  const tries = [[`/api/transactions/${encodeURIComponent(q)}`, `/transactions/${q}`], [`/api/users/${encodeURIComponent(q)}`, `/users/${q}`]];
  for (const [url, path] of tries) {
    try { await api.get(url); navigate(path); return; } catch (e) { if (e.status !== 404 && e.code !== 'buyer_private') { toast(e.message, 'error'); return; } }
  }
  navigate('/transactions', { q });
  toast(t('No exact match for “{q}”. Showing transactions containing it.', { q }), 'info');
}

/** Prepare the page area: breadcrumbs, title, actions. Returns the content container. */
export function page({ title, crumbs = [], actions = [], subtitle, wide = false }) {
  const { path } = parse();
  navEl.querySelectorAll('.nav-link').forEach((a) => {
    const p = a.dataset.path;
    a.classList.toggle('active', p === '/' ? path === '/' : path === p || path.startsWith(p + '/'));
    a.setAttribute('aria-current', a.classList.contains('active') ? 'page' : 'false');
  });
  document.body.classList.remove('nav-open');
  document.querySelectorAll('.overlay').forEach((o) => o.remove()); // dialogs never outlive their page
  mount(crumbsEl, [...crumbs, [title]].map(([label, href], i, arr) => h('li', href && i < arr.length - 1 ? h('a', { href }, label) : h('span', label))));
  document.title = `${t(title)} · MTGUARD`;
  const content = h('div.page-content');
  mount(pageEl, h(`div.page-inner${wide ? '.page-wide' : ''}`,
    h('div.page-head', h('div', h('h1.page-title', title), subtitle ? h('p.page-sub', subtitle) : null),
      h('div.page-actions', actions.filter(Boolean))),
    content));
  pageEl.scrollTop = 0;
  window.scrollTo(0, 0);
  return content;
}

export { can };
