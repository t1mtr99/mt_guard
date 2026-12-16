import { h, icon } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { navigate } from '../lib/router.js';
import { page } from '../components/shell.js';
import { columnChart, hbars, proportion } from '../components/charts.js';
import { emptyState, riskBadge, statusBadge, withData, button, typeTag, txStatus } from '../components/ui.js';
import { num, dzd, compactDzd, relative, date, actionLabel } from '../lib/format.js';

export function dashboardPage() {
  let days = 30;
  const content = page({ title: 'Dashboard', subtitle: 'Financial activity and fraud signals across the platform' });
  const load = () => withData(content, () => api.get('/api/dashboard', { days }), render, { skeletonRows: 10 });

  function render(d) {
    if (!d.transactions.total && !d.users.total) {
      content.appendChild(emptyState({
        iconName: 'dashboard', title: 'No data yet',
        text: 'The dashboard fills in from real payments, as soon as customers make them.',
      }));
      return;
    }
    const t = d.transactions;
    const open = d.open_alerts_by_level;
    const openTotal = open.medium + open.high + open.critical;

    // KPI band (one ruled strip, not a grid of cards)
    content.appendChild(h('section.kpis', { 'aria-label': 'Key figures' },
      kpi('Registered users', num(d.users.total), `${num(d.users.persons)} persons · ${num(d.users.organizations)} organizations`, '#/users'),
      kpi('Transactions', num(t.total), t.unscored ? `${num(t.unscored)} not yet scored` : 'All scored', '#/transactions'),
      kpi('Total volume', compactDzd(t.volume), `Average ${dzd(t.average)}`),
      kpi('Suspicious', num(d.suspicious), t.scored ? `${((d.suspicious / t.scored) * 100).toFixed(2)}% of scored` : '—', '#/transactions?risk=suspicious', 'accent'),
      kpi('Open alerts', num(openTotal), `${num(open.critical)} critical`, '#/alerts?status=open', openTotal ? 'accent' : '')));

    const rangeSel = h('div.seg', [30, 90, 180].map((n) => h(`button${n === days ? '.active' : ''}`, { type: 'button', on: { click: () => { days = n; load(); } } }, String(n), ' ', h('span', 'days'))));
    const series = d.series;
    const activity = h('section.panel.span-8',
      h('header.panel-head', h('div', h('h2', 'Transaction activity'),
        h('p.panel-sub', d.bounds.last_date ? `${days} days ending ${date(d.bounds.last_date)} (latest recorded transaction)` : '')), rangeSel),
      series.length ? columnChart({
        data: series, x: 'period', xLabel: (v) => v.slice(5).replace('-', '/'),
        series: [{ key: 'count', label: 'Transactions', cls: 'c-base1' }],
        line: { key: 'suspicious', label: 'Suspicious', cls: 'c-accent', format: (v) => num(v) },
      }) : emptyState({ compact: true, title: 'No transactions in this window' }));

    const severity = h('section.panel.span-4',
      h('header.panel-head', h('h2', 'Open alerts by severity'), h('a.panel-link', { href: '#/alerts?status=open' }, 'Alert center')),
      openTotal ? proportion([
        { label: 'Critical', value: open.critical, cls: 'r-critical' },
        { label: 'High', value: open.high, cls: 'r-high' },
        { label: 'Medium', value: open.medium, cls: 'r-medium' },
      ]) : emptyState({ compact: true, iconName: 'check', title: 'No open alerts' }),
      h('div.status-mini', Object.entries(d.alerts_by_status).map(([s, c]) => h('a', { href: `#/alerts?status=${s}` }, statusBadge(s), h('b', num(c))))));

    const st = d.statuses;
    const decisions = h('section.panel.span-4',
      h('header.panel-head', h('h2', 'Transaction decisions'), h('a.panel-link', { href: '#/transactions' }, 'Transactions')),
      h('div.decisions', ['APPROVED', 'REVIEW', 'BLOCKED'].map((k) => h(`a.decision.d-${k}`, { href: `#/transactions?status=${k}` },
        txStatus(k), h('b', num(st[k].count)), h('span', `${st[k].percent.toFixed(1)}% · ${compactDzd(st[k].volume)}`)))),
      // Bar only: the rows above already carry the numbers.
      proportion(['APPROVED', 'REVIEW', 'BLOCKED'].map((k) => ({ label: k[0] + k.slice(1).toLowerCase(), value: st[k].count, cls: `s-${k}` }))).querySelector('.prop-bar'));

    const types = h('section.panel.span-4',
      h('header.panel-head', h('h2', 'By transaction type')),
      d.by_type.length ? hbars(d.by_type.map((x) => ({ label: x.type, value: x.count, sub: compactDzd(x.volume), cls: `c-${x.type}` })),
        { onClick: (it) => navigate('/transactions', { type: it.label }) }) : emptyState({ compact: true, title: 'No transactions' }));

    const recent = h('section.panel.span-12',
      h('header.panel-head', h('h2', 'Recent suspicious activity')),
      d.recent_alerts.length ? h('ul.feed', d.recent_alerts.map((a) => h('li', { on: { click: () => navigate(`/alerts/${a.alert_id}`) }, tabindex: '0' },
        riskBadge(a.risk_level),
        h('div.feed-main', h('div.feed-title', a.detection_reason), h('div.feed-meta', h('span.mono', a.transaction_id), ' · ', typeTag(a.transaction_type), ' · ', dzd(a.transaction_amount))),
        h('span.feed-time', relative(a.detected_at))))) : emptyState({ compact: true, iconName: 'check', title: 'Nothing flagged yet' }));

    const activityLog = h('section.panel.span-4',
      h('header.panel-head', h('h2', 'System activity')),
      d.recent_activity.length ? h('ol.timeline', d.recent_activity.map((a) => h('li', h('span.tl-dot'),
        h('div', h('div.tl-title', actionLabel(a.action)), h('div.tl-meta', `${a.username || 'system'} · ${relative(a.created_at)}`))))) :
        emptyState({ compact: true, title: 'No activity recorded' }));

    content.appendChild(h('div.grid-12', activity, severity, decisions, types, activityLog, recent));
  }

  load();
}

function kpi(label, value, sub, href, tone = '') {
  const inner = [h('div.kpi-label', label), h('div.kpi-value', value), h('div.kpi-sub', sub)];
  return href ? h(`a.kpi${tone ? '.kpi-' + tone : ''}`, { href }, inner, h('span.kpi-go', icon('chevron', 14))) : h(`div.kpi${tone ? '.kpi-' + tone : ''}`, inner);
}
