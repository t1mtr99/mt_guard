import { h, mount } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { can } from '../lib/state.js';
import { navigate, setQuery } from '../lib/router.js';
import { page } from '../components/shell.js';
import { dataTable } from '../components/table.js';
import { columnChart, hbars, proportion } from '../components/charts.js';
import { button, emptyState, withData, toast, userTypeTag, txStatus } from '../components/ui.js';
import { num, dzd, compactDzd, compact, date, WEEKDAYS } from '../lib/format.js';

export function analyticsPage({ query }) {
  const f = { date_from: query.date_from || '', date_to: query.date_to || '', granularity: query.granularity || 'day', status: query.status || '' };
  const content = page({
    title: 'Analytics', wide: true, subtitle: 'Volumes, risk and behaviour over a chosen period',
    actions: [can('export') ? button('Export activity CSV', { iconName: 'download', onClick: () => api.download('/api/analytics/export.csv', f, 'activity.csv').catch((e) => toast(e.message, 'error')) }) : null],
  });
  const controls = h('div.an-controls');
  const body = h('div');
  content.append(controls, body);

  function drawControls(bounds) {
    const input = (name, label) => h('label.flt', h('span.flt-label', label), h('input.input', { type: 'date', value: f[name], min: bounds?.first_date, max: bounds?.last_date,
      on: { change: (e) => { f[name] = e.target.value; load(); } } }));
    const preset = (label, days) => h('button', { type: 'button', on: { click: () => {
      if (!bounds?.last_date) return;
      if (days === null) { f.date_from = ''; f.date_to = ''; } else {
        const end = new Date(`${bounds.last_date}T00:00:00`);
        const start = new Date(end); start.setDate(end.getDate() - days + 1);
        f.date_from = start.toISOString().slice(0, 10); f.date_to = bounds.last_date;
      }
      load();
    } } }, label);
    mount(controls,
      h('div.seg', preset('All data', null), preset('Last 7 days', 7), preset('Last 30 days', 30), preset('Last 90 days', 90)),
      input('date_from', 'From'), input('date_to', 'To'),
      h('label.flt', h('span.flt-label', 'Status'), h('select.input', { on: { change: (e) => { f.status = e.target.value; load(); } } },
        [['', 'All statuses'], ['APPROVED', 'Approved'], ['REVIEW', 'Review'], ['BLOCKED', 'Blocked']].map(([v, l]) => h('option', { value: v, selected: v === f.status }, l)))),
      h('label.flt', h('span.flt-label', 'Group by'), h('select.input', { on: { change: (e) => { f.granularity = e.target.value; load(); } } },
        [['day', 'Day'], ['week', 'Week'], ['month', 'Month']].map(([v, l]) => h('option', { value: v, selected: v === f.granularity }, l)))),
      bounds?.first_date ? h('span.muted.small', `Data available ${date(bounds.first_date)} – ${date(bounds.last_date)}. Periods refer to transaction dates.`) : null);
  }

  function load() {
    setQuery({ ...f, granularity: f.granularity === 'day' ? '' : f.granularity });
    withData(body, () => api.get('/api/analytics', f), render, { skeletonRows: 14 });
  }

  function render(a) {
    drawControls(a.range.bounds);
    const s = a.summary;
    if (!s.count) {
      body.appendChild(emptyState({ iconName: 'chart', title: a.range.bounds.first_date ? 'No transactions in this period' : 'No transactions recorded yet',
        text: a.range.bounds.first_date ? 'Pick another date range.' : 'Analytics are computed from stored transactions only.' }));
      return;
    }
    body.appendChild(h('section.kpis.kpis-flat',
      stat('Transactions', num(s.count), `${s.per_day ?? '—'} per active day`), stat('Volume', compactDzd(s.volume)),
      stat('Average', dzd(s.average)), stat('Median', dzd(s.median)), stat('90th percentile', dzd(s.p90)),
      stat('Largest', dzd(s.max)), stat('Senders / receivers', `${num(s.senders)} / ${num(s.receivers)}`)));

    const trend = panel('Transaction volume', columnChart({
      data: a.volume_trend, x: 'period', xLabel: (v) => (a.range.granularity === 'day' ? v.slice(5).replace('-', '/') : v),
      series: [{ key: 'approved', label: 'Approved', cls: 's-APPROVED' }, { key: 'review', label: 'Review', cls: 's-REVIEW' }, { key: 'blocked', label: 'Blocked', cls: 's-BLOCKED' }],
      line: { key: 'volume', label: 'Volume (DZD)', cls: 'c-base1', format: compact, tipFormat: dzd },
    }), 'span-8', 'Transactions per period by status, with volume');
    const st = a.statuses;
    const statuses = panel('Status distribution', h('div',
      proportion(['APPROVED', 'REVIEW', 'BLOCKED'].map((k) => ({ label: k[0] + k.slice(1).toLowerCase(), value: st[k].count, cls: `s-${k}` }))).querySelector('.prop-bar'),
      h('table.table.table-dense.mt.tbl-x', h('thead', h('tr', h('th', 'Status'), h('th.num', 'Count'), h('th.num', 'Share'), h('th.num', 'Volume'))),
        h('tbody', ['APPROVED', 'REVIEW', 'BLOCKED'].map((k) => h('tr', { class: 'clickable', on: { click: () => navigate('/transactions', { status: k, date_from: f.date_from, date_to: f.date_to }) } },
          h('td', txStatus(k)), h('td.num', num(st[k].count)), h('td.num', `${st[k].percent.toFixed(1)}%`), h('td.num', compactDzd(st[k].volume)))))),
      f.status ? h('p.muted.small.mt', 'Shares cover every status in the period; other panels follow the status filter.') : null), 'span-4');
    const risk = panel('Risk distribution', proportion([
      { label: 'Low', value: a.risk_distribution.low, cls: 'r-low' }, { label: 'Medium', value: a.risk_distribution.medium, cls: 'r-medium' },
      { label: 'High', value: a.risk_distribution.high, cls: 'r-high' }, { label: 'Critical', value: a.risk_distribution.critical, cls: 'r-critical' },
      { label: 'Not scored', value: a.risk_distribution.unscored, cls: 'r-unscored' },
    ]), 'span-4');
    const alerts = panel('Fraud detection trend', a.alert_trend.length ? columnChart({
      data: a.alert_trend, x: 'period', xLabel: (v) => v.slice(5).replace('-', '/'), height: 180,
      series: [{ key: 'medium', label: 'Medium', cls: 'r-medium' }, { key: 'high', label: 'High', cls: 'r-high' }, { key: 'critical', label: 'Critical', cls: 'r-critical' }],
    }) : emptyState({ compact: true, iconName: 'check', title: 'No alerts in this period' }), 'span-8', 'Alerts by transaction date and severity');
    const rules = panel('Signals that fired', a.rule_frequency.length ? hbars(a.rule_frequency.map((r) => ({ label: r.title, value: r.count, cls: 'c-accent' })),
      { onClick: () => navigate('/risk') }) : emptyState({ compact: true, title: 'No rule fired' }), 'span-4');
    const types = panel('B2B / P2B / P2P', h('div',
      proportion(a.by_type.map((t) => ({ label: t.type, value: t.count, cls: `c-${t.type}` }))),
      h('table.table.table-dense.mt.tbl-x', h('thead', h('tr', h('th', 'Type'), h('th.num', 'Count'), h('th.num', 'Volume'), h('th.num', 'Average'))),
        h('tbody', a.by_type.map((t) => h('tr', h('td', t.type), h('td.num', num(t.count)), h('td.num', compactDzd(t.volume)), h('td.num', dzd(t.average))))))), 'span-4');
    const buckets = panel('Amount ranges (DZD)', hbars(a.amount_buckets.map((b) => ({ label: b.bucket, value: b.count, cls: 'c-base2' }))), 'span-4');
    const hours = panel('Daily activity by hour', columnChart({ data: a.by_hour, x: 'hour', xLabel: (v) => `${String(v).padStart(2, '0')}h`, height: 200, width: 560,
      series: [{ key: 'count', label: 'Transactions', cls: 'c-base1' }], minLabelGap: 60 }), 'span-4');
    const weekdays = panel('By weekday', columnChart({ data: [1, 2, 3, 4, 5, 6, 0].map((d) => a.by_weekday.find((x) => x.weekday === d)), x: 'weekday',
      xLabel: (v) => WEEKDAYS[v], height: 200, width: 560, series: [{ key: 'count', label: 'Transactions', cls: 'c-base2' }], minLabelGap: 20 }), 'span-4');
    const infra = panel('Devices, IPs and QR codes', h('div.stat-list',
      row('Distinct devices', num(a.devices.distinct_devices)), row('Shared devices (2+ senders)', num(a.devices.shared_devices), a.devices.shared_devices),
      row('Distinct IP addresses', num(a.devices.distinct_ips)), row('Shared IPs (2+ senders)', num(a.devices.shared_ips), a.devices.shared_ips),
      row('Transactions with a QR code', num(a.qr.transactions_with_qr)), row('QR codes used', num(a.qr.codes_used)),
      row('QR codes used more than once', num(a.qr.codes_reused), a.qr.codes_reused)), 'span-4');
    const top = panel('Top senders by volume', dataTable({
      dense: true, rows: a.top_senders, onRowClick: (u) => navigate(`/users/${u.user_id}`),
      columns: [
        { label: 'User', primary: true, render: (u) => h('span.party', userTypeTag(u.user_type), h('span.mono', u.user_id)) },
        { label: 'Transactions', align: 'right', render: (u) => num(u.count) },
        { label: 'Volume', align: 'right', render: (u) => compactDzd(u.volume) },
        { label: 'Average', align: 'right', render: (u) => dzd(u.average) },
        { label: 'Recipients', align: 'right', render: (u) => num(u.recipients) },
        { label: 'Devices', align: 'right', render: (u) => num(u.devices) },
      ],
    }), 'span-12');
    body.appendChild(h('div.grid-12', trend, statuses, risk, alerts, rules, types, buckets, infra, hours, weekdays, top));
  }

  drawControls(null);
  load();
}

function panel(title, content, span = 'span-6', sub) {
  return h(`section.panel.${span}`, h('header.panel-head', h('div', h('h2', title), sub ? h('p.panel-sub', sub) : null)), content);
}
function stat(label, value, sub) {
  return h('div.kpi', h('div.kpi-label', label), h('div.kpi-value', value), sub ? h('div.kpi-sub', sub) : null);
}
function row(label, value, flag) {
  return h('div.stat-row', h('span', label), h(`b${flag ? '.text-accent' : ''}`, value));
}
