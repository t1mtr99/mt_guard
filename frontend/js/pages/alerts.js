import { h, icon, mount, append } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { can, session } from '../lib/state.js';
import { navigate, setQuery } from '../lib/router.js';
import { page, refreshAlertCount } from '../components/shell.js';
import { filterBar } from '../components/filters.js';
import { pager } from '../components/table.js';
import { button, emptyState, riskBadge, statusBadge, typeTag, withData, dl, section, toast, scoreBar, tabs } from '../components/ui.js';
import { num, dzd, dateTime, relative, STATUS_LABEL } from '../lib/format.js';

const STATUS_TABS = [['open', 'Open'], ['new', 'New'], ['investigating', 'Investigating'], ['escalated', 'Escalated'],
  ['confirmed_fraud', 'Confirmed'], ['false_positive', 'False positive'], ['closed', 'Closed'], ['', 'All']];

export function alertsPage({ params, query }) {
  const values = { q: query.q || '', level: query.level || '', assigned: query.assigned || '', date_from: query.date_from || '', date_to: query.date_to || '', rule: query.rule || '' };
  let status = query.status ?? 'open';
  let sort = query.sort || '-detected_at';
  let pageNo = Number(query.page || 1);
  let selected = params.id ? Number(params.id) : null;
  const content = page({
    title: 'Alerts', wide: true, subtitle: 'Investigation queue for transactions that crossed the risk threshold',
    actions: [can('export') ? button('Export CSV', { iconName: 'download', onClick: () => api.download('/api/alerts/export.csv', { ...values, status, sort }, 'alerts.csv').catch((e) => toast(e.message, 'error')) }) : null],
  });
  const tabsHost = h('div');
  const list = h('div.alert-list');
  const detail = h('div.alert-detail');
  const layout = h(`div.master-detail${selected ? '.has-detail' : ''}`, h('div.md-list', list), detail);
  append(content, tabsHost, filterBar({
    primary: [
      { name: 'q', label: 'Search', type: 'search', placeholder: session.privacy ? 'Transaction ID' : 'Transaction or user ID' },
      { name: 'level', label: 'Severity', type: 'select', options: [['', 'Any severity'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium']] },
      { name: 'assigned', label: 'Assignee', type: 'select', options: [['', 'Anyone'], ['me', 'Assigned to me'], ['none', 'Unassigned']] },
    ],
    secondary: [{ name: 'date_from', label: 'Detected from', type: 'date' }, { name: 'date_to', label: 'Detected to', type: 'date' }],
    values, onChange: (v, reset) => { Object.assign(values, v); pageNo = 1; if (reset) navigate('/alerts'); else loadList(); },
  }), values.rule ? h('div.active-chip', 'Rule: ', h('b', values.rule.replace(/_/g, ' ')),
    h('button', { type: 'button', 'aria-label': 'Remove rule filter', on: { click: (e) => { values.rule = ''; e.currentTarget.parentElement.remove(); loadList(); } } }, icon('close', 12))) : null, layout);

  let counts = {};
  function drawTabs() {
    const open = (counts.new || 0) + (counts.investigating || 0) + (counts.escalated || 0);
    const all = Object.values(counts).reduce((a, b) => a + b, 0);
    mount(tabsHost, tabs(STATUS_TABS.map(([k, l]) => [k, l, k === 'open' ? open : k === '' ? all : (counts[k] || 0)]), status,
      (k) => { status = k; pageNo = 1; drawTabs(); loadList(); }));
  }

  function loadList() {
    setQuery({ ...values, status: status === 'open' ? '' : status || 'all', sort: sort === '-detected_at' ? '' : sort, page: pageNo > 1 ? pageNo : '' });
    withData(list, () => api.get('/api/alerts', { ...values, status: status === 'all' ? '' : status, sort, page: pageNo, page_size: 20 }), (r) => {
      counts = r.status_counts;
      drawTabs();
      const sortSel = h('select.input.input-sm', { 'aria-label': 'Sort alerts', on: { change: (e) => { sort = e.target.value; loadList(); } } },
        [['-detected_at', 'Newest first'], ['detected_at', 'Oldest first'], ['-score', 'Highest score'], ['-amount', 'Largest amount'], ['-updated_at', 'Recently updated']]
          .map(([v, l]) => h('option', { value: v, selected: v === sort }, l)));
      list.appendChild(h('div.list-tools', h('span.muted.small', `${num(r.total)} alert${r.total === 1 ? '' : 's'}`), sortSel));
      if (!r.items.length) {
        list.appendChild(emptyState({ iconName: 'check', title: status === 'open' ? 'No open alerts' : 'No alerts here',
          text: status === 'open' ? 'Every flagged transaction has been handled, or nothing has crossed the threshold yet.' : 'Try another status or filter.' }));
        return;
      }
      list.appendChild(h('ul.alert-items', r.items.map((a) => h(`li${a.alert_id === selected ? '.selected' : ''}`, {
        tabindex: '0', dataset: { id: a.alert_id },
        on: { click: () => select(a.alert_id), keydown: (e) => { if (e.key === 'Enter') select(a.alert_id); } },
      },
      h('div.ai-top', riskBadge(a.risk_level), h('span.ai-score', `${a.risk_score}`), h('span.ai-time', relative(a.detected_at))),
      h('div.ai-reason', a.detection_reason),
      h('div.ai-meta', h('span.mono', a.transaction_id), typeTag(a.transaction_type), h('span', dzd(a.transaction_amount))),
      h('div.ai-foot', statusBadge(a.status), a.assignee_name ? h('span.muted.small', a.assignee_name) : h('span.muted.small', 'Unassigned'))))));
      list.appendChild(pager({ page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; loadList(); } }));
    }, { skeletonRows: 8 });
  }

  function select(id) {
    selected = id;
    history.replaceState(null, '', `#/alerts/${id}${location.hash.includes('?') ? '?' + location.hash.split('?')[1] : ''}`);
    list.querySelectorAll('li').forEach((li) => li.classList.toggle('selected', Number(li.dataset.id) === id));
    layout.classList.add('has-detail');
    loadDetail();
  }

  function loadDetail() {
    if (!selected) {
      mount(detail, emptyState({ iconName: 'alert', title: 'Select an alert', text: 'Its detection reasons, related transaction and investigation history appear here.' }));
      return;
    }
    withData(detail, () => Promise.all([api.get(`/api/alerts/${selected}`), can('alerts:work') ? api.get('/api/assignees') : Promise.resolve([])]),
      ([a, assignees]) => renderDetail(a, assignees), { skeletonRows: 10 });
  }

  function renderDetail(a, assignees) {
    const back = h('button.btn.btn-ghost.btn-sm.md-back', { type: 'button', on: { click: () => { layout.classList.remove('has-detail'); selected = null; history.replaceState(null, '', '#/alerts'); } } }, icon('back'), 'All alerts');
    const header = h('div.ad-head',
      h('div', h('div.ad-title', `Alert #${a.alert_id}`), h('div.muted.small', `Detected ${dateTime(a.detected_at)} · ${a.detector === 'rules' ? 'rule-based baseline' : 'trained model'} ${a.detector_version}`)),
      h('div.ad-score', scoreBar(a.risk_score, a.risk_level), riskBadge(a.risk_level)));
    const tx = section('Related transaction', dl([
      ['Transaction', h('a.mono', { href: `#/transactions/${encodeURIComponent(a.transaction_id)}` }, a.transaction_id)],
      ['When', `${a.transaction_date} ${a.transaction_time}`],
      ['Amount', dzd(a.transaction_amount)], ['Type', typeTag(a.transaction_type)],
      ['Sender', a.sender_id ? h('a.mono', { href: `#/users/${encodeURIComponent(a.sender_id)}` }, a.sender_id) : 'Private buyer'],
      ['Receiver', a.receiver_id ? h('a.mono', { href: `#/users/${encodeURIComponent(a.receiver_id)}` }, a.receiver_id) : 'Private buyer'],
      a.private ? null : ['Device / IP', h('span.mono', `${a.device_id || '—'} / ${a.ip || '—'}`)],
    ]));
    const reasons = section('Detection reasons', h('ul.reasons', a.triggered_rules.map((r) => h('li', h('span.reason-weight', `+${r.weight}`),
      h('div', h('strong', r.title), h('p', r.reason))))));

    let work = null;
    if (can('alerts:work')) {
      const statusSel = h('select.input', { 'aria-label': 'New status' }, h('option', { value: '' }, `Keep: ${STATUS_LABEL[a.status]}`),
        a.allowed_transitions.map((s) => h('option', { value: s, selected: s === a.recommended_status && a.status === 'new' }, STATUS_LABEL[s])));
      const assignSel = h('select.input', { 'aria-label': 'Assignee' }, h('option', { value: '' }, 'Unassigned'),
        assignees.map((s) => h('option', { value: s.account_id, selected: s.account_id === a.assigned_to }, s.full_name)));
      const note = h('textarea.input', { rows: 3, maxlength: 2000, placeholder: 'Investigation note (required when confirming, dismissing or closing)' });
      const err = h('div.form-banner', { hidden: true, role: 'alert' });
      const save = button('Update alert', { variant: 'primary', onClick: async () => {
        const payload = {};
        if (statusSel.value) payload.status = statusSel.value;
        const assigned = assignSel.value ? Number(assignSel.value) : null;
        if (assigned !== a.assigned_to) payload.assigned_to = assigned;
        if (note.value.trim()) payload.note = note.value.trim();
        if (!Object.keys(payload).length) { err.hidden = false; err.textContent = 'Nothing to update.'; return; }
        save.disabled = true;
        try {
          const updated = await api.patch(`/api/alerts/${a.alert_id}`, payload);
          toast('Alert updated');
          renderDetail(updated, assignees);
          loadList();
          refreshAlertCount();
        } catch (e) { err.hidden = false; err.textContent = e.message; } finally { save.disabled = false; }
      } });
      const assignMe = h('button.link-btn', { type: 'button', on: { click: () => { assignSel.value = String(session.account.account_id); } } }, 'Assign to me');
      work = section('Investigation', h('div.work',
        h('div.work-row', h('label', 'Status', statusSel), h('label', h('span', 'Assignee ', assignMe), assignSel)),
        a.status === 'new' ? h('p.muted.small', `Recommended: ${STATUS_LABEL[a.recommended_status]}`) : null,
        note, err, h('div.work-actions', save)));
    }
    const resolution = a.resolution_notes ? section('Resolution', h('p.resolution', a.resolution_notes)) : null;
    const events = section('History', h('ol.timeline', a.events.map((e) => h('li', h('span.tl-dot'), h('div',
      h('div.tl-title', eventText(e, assignees)), e.note ? h('p.tl-note', e.note) : null,
      h('div.tl-meta', `${e.actor || (e.account_id ? 'Staff member' : 'Detection engine')} · ${dateTime(e.created_at)}`))))));
    mount(detail, back, header, h('div.ad-status', 'Status ', statusBadge(a.status), a.assignee_name ? h('span.muted', ` · assigned to ${a.assignee_name}`) : null),
      reasons, work, resolution, tx, events);
  }

  function eventText(e, assignees) {
    if (e.event_type === 'created') return `Alert opened (${e.to_value})`;
    if (e.event_type === 'status_changed') return `${STATUS_LABEL[e.from_value]} → ${STATUS_LABEL[e.to_value]}`;
    if (e.event_type === 'assigned') {
      const who = assignees.find((x) => String(x.account_id) === e.to_value)?.full_name;
      return e.to_value ? `Assigned to ${who || `account #${e.to_value}`}` : 'Unassigned';
    }
    if (e.event_type === 'rescored') return `Re-scored: ${e.from_value} → ${e.to_value}`;
    return 'Note added';
  }

  if (status === 'all') status = '';
  drawTabs();
  loadList();
  loadDetail();
}
