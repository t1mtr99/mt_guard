import { h, icon, mount } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { can, session } from '../lib/state.js';
import { t as tr } from '../lib/i18n.js';
import { navigate, setQuery } from '../lib/router.js';
import { page } from '../components/shell.js';
import { dataTable } from '../components/table.js';
import { filterBar } from '../components/filters.js';
import { button, dialog, emptyState, riskBadge, statusBadge, typeTag, userTypeTag, withData, dl, section, toast, confirmDialog, scoreBar, txStatus, lifecycleBadge } from '../components/ui.js';
import { num, dzd, date, dateTime, USER_TYPE_LABEL } from '../lib/format.js';

const FILTER_KEYS = ['q', 'status', 'lifecycle', 'channel', 'location', 'type', 'risk', 'date_from', 'date_to', 'amount_min', 'amount_max', 'sender_id', 'receiver_id', 'device_id', 'ip', 'product_id', 'user_id'];

export function transactionsPage({ query }) {
  const values = Object.fromEntries(FILTER_KEYS.map((k) => [k, query[k] || '']));
  let sort = query.sort || '-datetime';
  let pageNo = Number(query.page || 1);
  const actions = [
    can('export') ? button('Export CSV', { iconName: 'download', onClick: () => api.download('/api/transactions/export.csv', { ...values, sort }, 'transactions.csv').catch((e) => toast(e.message, 'error')) }) : null,
  ];
  const content = page({ title: 'Transactions', actions, subtitle: session.privacy ? 'Business payments, and buyers’ payments that need a security decision. Buyers stay private.' : 'Every payment with its parties, product and risk score' });
  const results = h('div');
  const summary = h('div.list-summary');
  content.append(filterBar({
    primary: [
      { name: 'q', label: 'Transaction ID', type: 'search', placeholder: 'Search ID' },
      { name: 'status', label: 'Decision', type: 'select', options: [['', 'All decisions'], ['APPROVED', 'Approved'], ['REVIEW', 'Review'], ['REJECTED', 'Rejected'], ['BLOCKED', 'Blocked']] },
      { name: 'type', label: 'Type', type: 'select', options: [['', 'All types'], ['P2P', 'P2P'], ['P2B', 'P2B'], ['B2B', 'B2B']] },
      { name: 'risk', label: 'Risk', type: 'select', options: [['', 'Any risk'], ['suspicious', 'Suspicious (medium+)'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['unscored', 'Not scored']] },
      { name: 'date_from', label: 'From', type: 'date' },
      { name: 'date_to', label: 'To', type: 'date' },
    ],
    secondary: [
      { name: 'lifecycle', label: 'Execution', type: 'select', options: [['', 'Any execution state'], ['approved_not_executed', 'Approved, not executed'], ['processing', 'Processing'], ['executed', 'Executed'], ['failed', 'Failed'], ['reversal_requested', 'Reversal requested'], ['reversed', 'Reversed']] },
      { name: 'channel', label: 'Channel', type: 'select', options: [['', 'All channels'], ['portal', 'Customer portal'], ['bank_api', 'Bank API'], ['staff', 'Staff entry'], ['import', 'Import']] },
      ...(session.privacy ? [] : [{ name: 'location', label: 'Location', type: 'text' }]),
      { name: 'amount_min', label: 'Min amount (DZD)', type: 'money' },
      { name: 'amount_max', label: 'Max amount (DZD)', type: 'money' },
      ...(session.privacy ? [] : [{ name: 'sender_id', label: 'Sender ID', type: 'text' },
        { name: 'receiver_id', label: 'Receiver ID', type: 'text' },
        { name: 'user_id', label: 'Sender or receiver', type: 'text' },
        { name: 'device_id', label: 'Device ID', type: 'text' },
        { name: 'ip', label: 'IP address', type: 'text' },
        { name: 'product_id', label: 'Product ID', type: 'text' }]),
    ],
    values,
    onChange: (v, reset) => { Object.assign(values, v); pageNo = 1; if (reset) navigate('/transactions'); else load(); },
  }), summary, results);

  function load() {
    setQuery({ ...values, sort: sort === '-datetime' ? '' : sort, page: pageNo > 1 ? pageNo : '' });
    withData(results, () => api.get('/api/transactions', { ...values, sort, page: pageNo, page_size: 25 }), (r) => {
      mount(summary, r.total ? [h('b', num(r.total)), ' ', h('span', r.total === 1 ? 'transaction' : 'transactions'), ' · ', h('b', dzd(r.total_amount)), ' ', h('span', 'total')] : null);
      const hasFilters = FILTER_KEYS.some((k) => values[k]);
      results.appendChild(dataTable({
        caption: 'Transactions',
        columns: [
          { label: 'ID', primary: true, render: (t) => h('a.mono', { href: `#/transactions/${encodeURIComponent(t.transaction_id)}` }, t.transaction_id), sort: 'id' },
          { label: 'Date', sort: 'datetime', render: (t) => h('span.nowrap', `${date(t.transaction_date)} `, h('span.muted', t.transaction_time.slice(0, 5))) },
          { label: 'Type', render: (t) => typeTag(t.transaction_type), sort: 'type' },
          { label: 'Sender', render: (t) => party(t.sender) },
          { label: 'Receiver', render: (t) => party(t.receiver) },
          { label: 'Amount', align: 'right', sort: 'amount', render: (t) => h('span.amount', dzd(t.transaction_amount)) },
          { label: 'Channel', hideMobile: true, hideTablet: true, render: (t) => h('span.chan', t.channel === 'portal' ? h('span.chan-tag.chan-portal', 'Portal') : t.channel === 'bank_api' ? h('span.chan-tag.chan-portal', 'Bank API') : null, t.paid_by_qr ? h('span.chan-tag', 'QR') : null, t.product ? h('span.chan-tag', 'Product') : null, t.device_id ? h('span.muted.mono.trunc', String(t.device_id)) : null) },
          { label: 'Risk', sort: 'risk', render: (t) => t.risk ? h('span.risk-cell', riskBadge(t.risk.level), h('span.muted', String(t.risk.score))) : riskBadge(null) },
          { label: 'Status', sort: 'status', render: (t) => h('span.st-cell', txStatus(t.transaction_status, { manual: t.status_source === 'manual' }),
            t.execution_status ? lifecycleBadge(t.execution_status) : null) },
        ],
        rows: r.items, sort, onSort: (s) => { sort = s; load(); },
        rowClass: (t) => (t.transaction_status === 'BLOCKED' ? 'row-critical' : t.risk && ['high', 'critical'].includes(t.risk.level) ? `row-${t.risk.level}` : ''),
        onRowClick: (t) => navigate(`/transactions/${t.transaction_id}`),
        page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
        empty: hasFilters ? emptyState({ iconName: 'filter', title: 'No transactions match these filters', text: 'Widen the date range or clear some filters.' })
          : emptyState({ iconName: 'tx', title: 'No transactions recorded', text: 'Payments appear here as soon as customers make them.' }),
      }));
    });
  }
  load();
}

function party(p) {
  if (p.external) return h('span.party', userTypeTag(p.user_type), h('span.muted', p.private ? 'Private buyer' : 'Customer of another bank'));
  return h('span.party', userTypeTag(p.user_type), h('a', { href: `#/users/${encodeURIComponent(p.user_id)}` }, p.name || p.user_id));
}

export function transactionDetailPage({ params }) {
  const id = params.id;
  const content = page({ title: id, crumbs: [['Transactions', '#/transactions']] });
  const load = () => withData(content, () => api.get(`/api/transactions/${encodeURIComponent(id)}`), render, { skeletonRows: 12 });

  function render(t) {
    const actions = h('div.detail-actions',
      can('data:write') ? button('Re-run detection', { iconName: 'refresh', size: 'sm', onClick: async () => {
        try { const r = await api.post(`/api/transactions/${encodeURIComponent(id)}/rescore`); toast(`Scored ${r.score}/100 (${r.level})`); load(); } catch (e) { toast(e.message, 'error'); }
      } }) : null);

    const risk = t.risk;
    const hero = h('div.tx-hero',
      h('div.tx-hero-main',
        h('div.tx-amount', dzd(t.transaction_amount)),
        h('div.tx-meta', typeTag(t.transaction_type), h('span', `${date(t.transaction_date)} at ${t.transaction_time}`))),
      h('div.tx-hero-risk', risk ? [h('div.muted.small', 'Risk score'), scoreBar(risk.score, risk.level), riskBadge(risk.level)] : riskBadge(null),
        t.alert ? h('a.alert-link', { href: `#/alerts/${t.alert.alert_id}` }, 'Alert #', String(t.alert.alert_id), ' ', statusBadge(t.alert.status)) : null),
      statusBox(t, load),
      actions);
    const exec = executionSection(t, load);

    const flow = h('div.flow',
      partyCard('Sender', t.sender),
      h('div.flow-arrow', h('span', t.transaction_type), icon('chevron', 18)),
      partyCard('Receiver', t.receiver));

    const isPrivate = t.sender.private || t.receiver.private;
    const links = isPrivate ? h('p.muted', 'The product, device and place of a buyer’s payment are private.') : h('div.relations',
      relation('Product / service', t.product ? [h('a', { href: `#/products/${encodeURIComponent(t.product.product_id)}` }, t.product.name),
        h('span.muted', [t.product.category, t.product.type].filter(Boolean).join(' · ') || ''),
        t.product.price != null ? h('span', `Price ${dzd(t.product.price)}`) : null,
        t.product.is_recurring ? h('span.chan-tag', 'Recurring') : null] : 'None (CONCERNS 0,1)'),
      relation('Device', t.device_id ? [h('a.mono', { href: `#/devices?tab=devices&open=${encodeURIComponent(t.device_id)}` }, String(t.device_id)),
        t.device ? h('span.mono', t.device.device_IP) : null, t.device ? h('span', t.device.device_location) : null]
        : t.device_ref ? [h('span.mono', t.device_ref), h('span.muted.small', tr('Identifier not registered as a device'))] : 'Not recorded'),
      relation('IP address', t.ip ? [h('a.mono', { href: `#/devices?tab=ips&open=${encodeURIComponent(t.ip)}` }, t.ip)] : 'Not recorded'),
      relation('Location', t.transaction_location ? [h('span', t.transaction_location),
        h('span.muted.small', usualText(t))] : 'Not recorded'),
      relation('Channel', t.portal ? [h('span.chan-tag.chan-portal', 'Customer portal'),
        h('span.small', t.portal.payment_method === 'qr_code' ? 'QR code payment' : 'Account transfer'), h('span.muted.small', dateTime(t.portal.initiated_at))]
        : ({ bank_api: 'Bank API', import: 'Import', staff: 'Staff entry' }[t.origin] || 'Staff entry')));

    const explain = risk ? section('Why this score', h('div',
      h('p.muted.small', `${risk.detector === 'rules' ? 'Rule-based baseline (not a trained model)' : 'Trained model'} · ${risk.detector_version} · assessed ${dateTime(risk.assessed_at)}`),
      risk.triggered_rules.length ? h('ul.reasons', risk.triggered_rules.map((r) => h('li', h('span.reason-weight', `+${r.weight}`),
        h('div', h('strong', r.title), h('p', r.reason))))) : h('p.ok-note', icon('check'), ' No rule fired for this transaction.'),
      isPrivate ? null : h('details.indicators', h('summary', 'Computed indicators at the time of the transaction'), indicatorTable(risk.indicators))))
      : section('Why this score', emptyState({ compact: true, title: 'Not scored yet', text: 'Run detection to score this transaction.' }));

    mount(content, hero, h('div.detail-grid', h('div', section('Parties', flow), section('Related records', links)),
      h('div', exec, statusSection(t), explain)));
  }
  load();
}

// ------------------------------------------------------------------ status management
const STATUS_ACTIONS = {
  APPROVED: { label: 'Approve', cls: 'approve', iconName: 'check' },
  REVIEW: { label: 'Send to review', cls: 'review', iconName: 'refresh' },
  REJECTED: { label: 'Reject', cls: 'reject', iconName: 'close' },
  BLOCKED: { label: 'Block', cls: 'blk', iconName: 'alert' },
};

function statusBox(t, reload) {
  const st = t.status;
  const buttons = can('status:change') && !t.execution.status ? h('div.status-actions', Object.entries(STATUS_ACTIONS)
    .filter(([k]) => k !== st.value)
    .map(([k, a]) => h(`button.btn.btn-sm.btn-${a.cls}`, { type: 'button', on: { click: () => openStatusDialog(t, k, reload) } }, a.label))) : null;
  return h('div.status-box',
    h('div.muted.small', 'Transaction status'),
    txStatus(st.value, { manual: st.source === 'manual' }),
    h('div.status-meta', st.source === 'manual'
      ? `Manual decision${st.changed_by ? ` by ${st.changed_by}` : ''} · ${dateTime(st.changed_at)}`
      : `Set by detection · ${dateTime(st.changed_at)}`),
    h('div.lc-line', h('span.muted.small', 'Lifecycle'), lifecycleBadge(t.execution.lifecycle)),
    buttons);
}

// Approved is not executed: execution, its integrity check, approvals and reversal.
function executionSection(t, reload) {
  const ex = t.execution;
  const st = t.status;
  const steps = ['approved', 'processing', 'executed'];
  const reached = ex.status === 'reversed' || ex.status === 'reversal_requested' ? 3 : ex.status === 'executed' ? 3 : ex.status === 'processing' ? 2 : st.value === 'APPROVED' ? 1 : 0;
  const track = h('ol.lc-track', steps.map((k, i) => h(`li${i < reached ? '.done' : ''}${ex.status === 'failed' && k === 'executed' ? '.failed' : ''}`, lifecycleLabel(k))));
  const integrity = ex.approval_integrity && ex.approval_integrity !== 'ok'
    ? h('div.status-note.blocked', icon('alert', 14), h('span', 'The approval no longer matches the transaction details. It cannot be executed without a new review.')) : null;
  const pending = st.value !== 'APPROVED' && st.approvals.some((a) => !a.consumed_at && !a.invalidated_at)
    ? h('div.status-note', icon('clock', 14), h('span', 'One approval recorded. A second, different person must approve.')) : null;
  const dual = st.dual_approval_required ? h('p.muted.small', icon('shield', 12), ' ', h('span', 'Two different approvers are required (risk level, block or amount).')) : null;
  const buttons = [];
  if (ex.can_be_authorized && can('transactions:authorize')) {
    buttons.push(button('Hand over for execution', { size: 'sm', variant: 'primary', iconName: 'play', onClick: async () => {
      if (!(await confirmDialog({ title: 'Hand over for execution?', text: 'The integrity of the approval is checked, then the transaction is handed to the payment system once. This cannot be repeated.', confirmLabel: 'Hand over' }))) return;
      try { await api.post(`/api/transactions/${encodeURIComponent(t.transaction_id)}/authorize`); toast('Handed over for execution'); reload(); } catch (e) { toast(e.message, 'error'); }
    } }));
  }
  if (ex.status === 'processing' && session.mode !== 'real' && can('transactions:authorize')) {
    buttons.push(button('Simulate: executed', { size: 'sm', onClick: () => simulate('executed') }), button('Simulate: failed', { size: 'sm', variant: 'ghost', onClick: () => simulate('failed') }));
  }
  if (ex.status === 'executed' && can('transactions:reverse')) {
    buttons.push(button('Request reversal', { size: 'sm', variant: 'danger-ghost', onClick: () => reverseDialog(t, reload) }));
  }
  async function simulate(outcome) {
    try { await api.post(`/api/transactions/${encodeURIComponent(t.transaction_id)}/simulate-execution`, { outcome }); toast(tr('Simulated execution recorded'), 'info'); reload(); } catch (e) { toast(e.message, 'error'); }
  }
  const approvals = st.approvals.length ? h('ul.sec-list.small', st.approvals.map((a) => h('li',
    h('div', h('strong', a.username || tr('Approver')), h('span.muted', ` · ${dateTime(a.created_at)}`), a.reason ? h('div.muted', a.reason) : null),
    h('span.chip', a.consumed_at ? 'Used' : a.invalidated_at ? 'Invalidated' : 'Waiting for second approver')))) : null;
  return section('Execution', h('div', track,
    h('div.lc-meta', ex.status ? [h('span', ex.source === 'simulator' ? 'Simulated by the demo simulator' : 'Reported by the bank'),
      ex.reference ? h('span.mono.small', ` · ${ex.reference}`) : null, h('span.muted.small', ` · ${dateTime(ex.updated_at)}`)]
      : h('span.muted.small', st.value === 'APPROVED' ? 'Approved, not executed yet.' : 'Not approved: it cannot be executed.')),
    integrity, pending, dual, approvals ? [h('h4.sub-head', 'Approvals'), approvals] : null,
    buttons.length ? h('div.form-actions', buttons) : null), { aside: h('span.muted.small', 'Approved ≠ Executed') });
}

const lifecycleLabel = (k) => ({ approved: 'Approved', processing: 'Processing', executed: 'Executed' }[k]);

function reverseDialog(t, reload) {
  const reason = h('textarea.input', { rows: 3, maxlength: 500, id: 'rv-reason', placeholder: 'Why must this payment be reversed? (required)' });
  const err = h('div.form-banner', { hidden: true, role: 'alert' });
  const d = dialog({ title: 'Request a reversal', width: 520, body: [
    h('p.dialog-text', 'Executed transactions are never edited or deleted. A reversal is recorded next to the original, which stays unchanged. A second administrator must approve it.'),
    err, h('div.field.mt', h('label.field-label', { for: 'rv-reason' }, 'Reason'), reason)],
  footer: [button('Cancel', { onClick: () => d.close() }), button('Request reversal', { variant: 'danger', onClick: async () => {
    if (reason.value.trim().length < 3) { err.hidden = false; err.textContent = tr('Give a reason (at least 3 characters).'); return; }
    try {
      const r = await api.post(`/api/transactions/${encodeURIComponent(t.transaction_id)}/reverse`, { reason: reason.value.trim() });
      d.close();
      toast(r.status === 'pending' ? tr('Reversal requested. A second administrator must approve it.') : tr('Transaction reversed'), r.status === 'pending' ? 'info' : 'success');
      reload();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  } })] });
}

function statusSection(t) {
  const st = t.status;
  const note = st.differs_from_detection ? h(`div.status-note${st.recommended_by_detection === 'BLOCKED' ? '.blocked' : ''}`, icon('info', 14),
    h('span', st.source === 'manual'
      ? `Detection now recommends ${st.recommended_by_detection}. The manual decision is kept; it is never overwritten automatically.`
      : `Detection recommends ${st.recommended_by_detection}.`)) : null;
  const reason = st.reason ? h('p.small', h('span.muted', 'Reason: '), st.reason) : null;
  return section('Status history', h('div',
    reason, note,
    h('ol.timeline.mt', st.history.slice().reverse().map((e) => h('li', h(`span.tl-dot.d-${e.to_status}`),
      h('div',
        h('div.tl-title', e.from_status ? [txStatus(e.from_status), ' → '] : 'Recorded as ', txStatus(e.to_status), h('span.tl-src', SOURCE_LABEL[e.source] || e.source)),
        e.reason ? h('p.tl-note', e.reason) : null,
        h('div.tl-meta', `${e.username || (e.source === 'manual' ? 'Staff member' : e.source === 'direct' ? 'Outside the application' : 'Detection engine')} · ${dateTime(e.created_at)}`))))),
    can('investigation:read') ? null : h('p.muted.small', 'Reasons and reviewer names are visible to analysts and administrators only.')),
  { aside: h('span.muted.small', 'Immutable record') });
}

const SOURCE_LABEL = { auto: 'Detection', manual: 'Manual', migration: 'Migration', direct: 'Direct DB change' };

function openStatusDialog(t, target, reload) {
  const blocking = target === 'BLOCKED';
  const reason = h('textarea.input', { rows: 3, maxlength: 1000, id: 'st-reason', placeholder: 'Why are you taking this decision? (required)' });
  const err = h('div.form-banner', { hidden: true, role: 'alert' });
  const confirmBox = blocking ? h('input', { type: 'checkbox', id: 'st-confirm' }) : null;
  const body = h('div',
    blocking ? h('div.block-warning', h('strong', 'Block this transaction?'),
      h('p', `Transaction ${t.transaction_id} (${dzd(t.transaction_amount)}) will be refused by the processing gate and cannot be completed as a successful payment. The decision is recorded with your name.`)) : null,
    h('p.small', 'Current status ', txStatus(t.status.value), ' → new status ', txStatus(target)),
    err,
    h('div.field.mt', h('label.field-label', { for: 'st-reason' }, 'Reason', h('span.req', ' *')), reason),
    blocking ? h('label.field-check.mt', { for: 'st-confirm' }, confirmBox, h('span', 'I confirm this transaction must be blocked.')) : null);
  const save = h(`button.btn.btn-${blocking ? 'blk' : 'primary'}`, { type: 'button', on: { click: async () => {
    err.hidden = true;
    if (reason.value.trim().length < 3) { err.hidden = false; err.textContent = 'Give a reason (at least 3 characters).'; reason.focus(); return; }
    if (blocking && !confirmBox.checked) { err.hidden = false; err.textContent = 'Tick the confirmation to block the transaction.'; return; }
    save.disabled = true;
    try {
      const r = await api.post(`/api/transactions/${encodeURIComponent(t.transaction_id)}/status`, { transaction_status: target, reason: reason.value.trim() });
      d.close();
      if (r.decision && r.decision.effective === false) toast(tr('Approval recorded. A second authorised person must approve before it takes effect.'), 'info', { title: tr('Waiting for a second approver') });
      else toast(tr({ APPROVED: 'Transaction approved', REVIEW: 'Transaction sent to review', REJECTED: 'Transaction rejected', BLOCKED: 'Transaction blocked' }[target]));
      reload();
    } catch (e) { err.hidden = false; err.textContent = e.message; } finally { save.disabled = false; }
  } } }, blocking ? 'Block transaction' : STATUS_ACTIONS[target].label);
  const d = dialog({ title: `${STATUS_ACTIONS[target].label} · ${t.transaction_id}`, width: 520, body,
    footer: [button('Cancel', { onClick: () => d.close() }), save] });
}

function usualText(t) {
  const usual = t.sender.profile?.usual_locations;
  return usual && usual.length ? `Sender's usual location: ${usual[0]}` : 'Sender has no usual location on file';
}

function partyCard(role, p) {
  const prof = p.profile;
  if (p.external || !prof) {
    return h('div.party-card.party-external', h('div.party-role', role), h('div.party-name', userTypeTag(p.user_type), h('span', p.private ? 'Private buyer' : 'Customer of another bank')),
      h('div.muted.small', p.private ? 'Identity and purchase stay private, also during a security review.' : 'Details are visible only to that bank.'));
  }
  return h('a.party-card', { href: `#/users/${encodeURIComponent(p.user_id)}` },
    h('div.party-role', role),
    h('div.party-name', userTypeTag(p.user_type), prof.display_name),
    h('div.muted.small', (USER_TYPE_LABEL[p.user_type] || 'Details missing'), ' · ', h('span.mono', p.user_id)),
    h('div.small', 'Account ', h('span.mono', prof.bank_account_number)));
}

function relation(label, content) {
  return h('div.relation', h('div.relation-label', label), h('div.relation-val', content));
}

const IND_LABELS = {
  amount: ['Amount', 'cents'], sender_tx_count: ['Prior transactions of sender'], sender_avg_amount: ['Sender average amount', 'cents'],
  sender_std_amount: ['Sender amount std. deviation', 'cents'], sender_max_amount: ['Sender maximum amount', 'cents'], sender_min_amount: ['Sender minimum amount', 'cents'],
  amount_deviation: ['Amount deviation', 'cents'], amount_zscore: ['Amount z-score'], amount_ratio: ['Ratio to average'],
  sender_active_days: ['Sender active days'], sender_rate_per_day: ['Transactions per active day'], same_day_count: ['Transactions that day'],
  same_day_total: ['Amount sent that day', 'cents'], tx_last_5min: ['Within 5 minutes'], tx_last_10min: ['Within 10 minutes'], tx_last_hour: ['Within 1 hour'],
  hour: ['Hour'], hour_share: ['Share of sender history in this hour', 'pct'], receiver_seen_before: ['Recipient paid before'],
  distinct_recipients: ['Distinct prior recipients'], device_seen_before: ['Device used before by sender'], distinct_devices_window: ['Distinct devices in window'],
  device_distinct_senders: ['Senders on this device'], ip_distinct_senders: ['Senders on this IP'], qr_prior_uses: ['Prior uses of QR code'], qr_expired: ['QR expired at payment'],
};

function indicatorTable(ind) {
  const fmt = (v, kind) => {
    if (v === null || v === undefined) return '—';
    if (typeof v === 'boolean') return v ? 'Yes' : 'No';
    if (kind === 'cents') return dzd(v / 100);
    if (kind === 'pct') return `${(v * 100).toFixed(1)}%`;
    return typeof v === 'number' && !Number.isInteger(v) ? v.toFixed(2) : num(v);
  };
  return dl(Object.entries(IND_LABELS).filter(([k]) => k in ind).map(([k, [label, kind]]) => [label, fmt(ind[k], kind)]), 'dl-compact');
}
