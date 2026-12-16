// Bank console: the bank's own customers, applications and payment monitoring.
// Every figure comes from /api/bank-console, which the server limits to the signed-in staff
// member's bank (platform staff: the whole platform). Nothing is filtered in the browser.
import { h, icon, mount as put } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { session, can } from '../lib/state.js';
import { navigate, setQuery } from '../lib/router.js';
import { page } from '../components/shell.js';
import { dataTable } from '../components/table.js';
import { filterBar } from '../components/filters.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { dialog, emptyState, toast, withData, button } from '../components/ui.js';
import { num, dzd, date, relative } from '../lib/format.js';

export const ACCOUNT_STATUS = {
  PENDING_KYC: 'Pending KYC', PENDING_VERIFICATION: 'Pending verification', UNDER_REVIEW: 'Under review',
  APPROVED: 'Approved', REJECTED: 'Rejected', SUSPENDED: 'Suspended',
};
const TONE = { APPROVED: 'ok', REJECTED: 'bad', SUSPENDED: 'bad', UNDER_REVIEW: 'warn' };
export const accountBadge = (s) => h(`span.acct.acct-${TONE[s] || 'neutral'}`, ACCOUNT_STATUS[s] || s);

const EVENT = {
  opened: 'Application opened', identity_matching: 'Identity matched', screening: 'Screened', document_reviewed: 'Document reviewed',
};
const STATUS_WORD = {
  PENDING: 'pending', IN_REVIEW: 'in review', NEEDS_REVIEW: 'needs review', VERIFIED: 'approved', REJECTED: 'rejected', EXPIRED: 'expired',
};

function kpi(label, value, sub, href, tone = '') {
  const inner = [h('div.kpi-label', label), h('div.kpi-value', value), h('div.kpi-sub', sub)];
  return href ? h(`a.kpi${tone ? '.kpi-' + tone : ''}`, { href }, inner, h('span.kpi-go', icon('chevron', 14))) : h(`div.kpi${tone ? '.kpi-' + tone : ''}`, inner);
}

export function bankConsolePage({ query }) {
  const bank = session.account.bank;
  const content = page({
    title: bank ? 'Bank console' : 'Bank console (platform)',
    subtitle: bank ? 'Accounts, verifications and totals of your bank' : 'All banks. Bank staff only see their own bank.',
  });
  const head = h('div');
  const places = h('div');
  const table = h('div');
  content.append(head, places, table);
  if (can('investigation:read')) locations(places);
  withData(head, () => api.get('/api/bank-console/overview'), (o) => mount(o), { skeletonRows: 6 });

  function mount(o) {
    const pendingReview = o.kyc.pending_review + o.kyb.pending_review;
    head.append(
      h('section.kpis', { 'aria-label': 'Key figures' },
        kpi('Individual customers', num(o.customers.individuals), `${num(o.customers.total)} customers in total`, '#/bank?type=individual'),
        kpi('Business customers', num(o.customers.businesses), `${num(o.active_sellers)} can sell now`, '#/bank?type=business'),
        kpi('KYC to review', num(o.kyc.pending_review), `${num(o.kyc.not_submitted)} not submitted yet`, '#/compliance/cases?status=open&type=KYC', o.kyc.pending_review ? 'accent' : ''),
        kpi('KYB to review', num(o.kyb.pending_review), `${num(o.kyb.not_submitted)} not submitted yet`, '#/compliance/cases?status=open&type=KYB', o.kyb.pending_review ? 'accent' : ''),
        kpi('Approved accounts', num(o.approved_accounts), `${num(o.suspended_accounts)} suspended`, '#/bank?status=APPROVED')),
      h('div.grid-12',
        h('section.panel.span-6',
          h('header.panel-head', h('h2', 'Payments, last 30 days'), h('a.panel-link', { href: '#/transactions' }, 'Transactions')),
          h('table.mini-table', h('tbody',
            row('Payments involving your customers', num(o.payments_30d.total)),
            row('Approved', num(o.payments_30d.approved)),
            row('Held for review', num(o.payments_30d.review)),
            row('Blocked or rejected', num(o.payments_30d.blocked + o.payments_30d.rejected)),
            row('Executed', `${num(o.payments_30d.executed)} · ${dzd(o.payments_30d.executed_volume)}`))),
          h('p.panel-sub', 'Totals only. Individual buyers and what they buy are never shown.')),
        h('section.panel.span-6',
          h('header.panel-head', h('h2', 'Fraud monitoring'), h('a.panel-link', { href: '#/alerts?status=open' }, 'Alerts')),
          h('table.mini-table', h('tbody',
            row('Open alerts', num(o.fraud.open_alerts)),
            row('High or critical', num(o.fraud.open_high_alerts)),
            row('Applications waiting for a decision', num(pendingReview)))),
          pendingReview && can('alerts:work') ? h('div.panel-foot', button('Review applications', { variant: 'primary', size: 'sm', onClick: () => navigate('/compliance/cases', { status: 'open' }) })) : null),
        h('section.panel.span-12',
          h('header.panel-head', h('h2', 'Recent verification activity')),
          o.recent_activity.length ? h('ul.activity', o.recent_activity.map((e) => h('li',
            h('span.activity-when', relative(e.created_at)),
            h('span.activity-what', e.private ? h('span.mono', e.user_id) : h('a', { href: `#/compliance/cases/${encodeURIComponent(e.user_id)}` }, e.name || e.user_id), ' · ', e.case_type, ' · ',
              e.event === 'status' ? `${STATUS_WORD[e.from_value] || '—'} → ${STATUS_WORD[e.to_value] || e.to_value}` : (EVENT[e.event] || e.event)))))
            : emptyState({ compact: true, title: 'No verification activity yet' }))));
  }
  const row = (k, v) => h('tr', h('th', { scope: 'row' }, k), h('td.num', v));

  // ---------------------------------------------------------------- customer management
  const values = { q: query.q || '', type: query.type || '', status: query.status || '' };
  let pageNo = 1;
  const results = h('div');
  table.append(h('h2.section-title', 'Accounts'),
    filterBar({
      primary: [
        { name: 'q', label: 'Search', type: 'search', placeholder: session.privacy ? 'Business name, ID or account reference (AC-…)' : 'Name or customer ID' },
        { name: 'type', label: 'Account type', type: 'select', options: [['', 'All'], ['individual', 'Individual (KYC)'], ['business', 'Business (KYB)']] },
        { name: 'status', label: 'Status', type: 'select', options: [['', 'Any'], ...Object.entries(ACCOUNT_STATUS)] },
      ],
      values, onChange: (v) => { Object.assign(values, v); pageNo = 1; load(); },
    }), results);
  const load = () => {
    setQuery(values);
    withData(results, () => api.get('/api/bank-console/customers', { ...values, page: pageNo }), (r) => {
      results.appendChild(dataTable({
        caption: 'Accounts',
        columns: [
          { label: 'Account', primary: true, render: (c) => (c.private ? h('span', 'Individual') : h('a', { href: `#/compliance/cases/${encodeURIComponent(c.user_id)}` }, c.name || c.user_id)) },
          { label: 'ID', hideMobile: true, render: (c) => h('span.mono', c.user_id) },
          { label: 'Type', render: (c) => (c.type === 'business' ? 'Business · KYB' : c.type === 'individual' ? 'Individual · KYC' : '—') },
          { label: 'Account status', render: (c) => accountBadge(c.account_status) },
          { label: 'Submitted', hideMobile: true, render: (c) => (c.submitted_at ? date(c.submitted_at) : '—') },
          { label: 'Decided', hideMobile: true, render: (c) => (c.decided_at ? date(c.decided_at) : '—') },
          { label: 'Portal', hideMobile: true, render: (c) => (c.portal_access ? 'Yes' : 'No') },
          can('investigation:read') || can('customers:manage') ? { label: '', render: (c) => h('div.row-actions',
            c.reviewable && can('alerts:work') ? button('Review', { size: 'sm', variant: 'primary', onClick: (e) => { e?.stopPropagation?.(); navigate(`/compliance/cases/${c.user_id}`); } }) : null,
            can('customers:manage') ? manageButton(c) : null) } : null,
          !bank ? { label: 'Bank', hideMobile: true, render: (c) => c.bank_id || h('span.muted', 'None') } : null,
        ].filter(Boolean),
        rows: r.items, onRowClick: (c) => { if (!c.private || c.reviewable) navigate(`/compliance/cases/${c.user_id}`); },
        page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
        empty: emptyState({ compact: true, iconName: 'users', title: 'No account matches', text: 'Change the filters or the search.' }),
      }));
    }, { skeletonRows: 6 });
  };
  // ---------------------------------------------------------------- one account: suspend, reactivate, open portal access
  function manageButton(c) {
    const name = c.name || c.user_id;
    if (!c.portal_access) {
      return button('Activation code', { size: 'sm', onClick: async (e) => {
        e?.stopPropagation?.();
        try {
          const r = await api.post(`/api/admin/customers/${encodeURIComponent(c.user_id)}/activation`);
          const d = dialog({ title: 'Activation code', width: 420, body: [h('p.dialog-text', 'Give it to the account holder through a trusted channel. It is shown once and expires after 48 hours.'), h('code.secret', r.activation_code)],
            footer: [button('Close', { variant: 'primary', onClick: () => d.close() })] });
        } catch (x) { toast(x.message, 'error'); }
      } });
    }
    const off = c.account_status === 'SUSPENDED';
    return button(off ? 'Reactivate' : 'Suspend', { size: 'sm', variant: off ? 'secondary' : 'danger-ghost', onClick: (e) => {
      e?.stopPropagation?.();
      const banner = formBanner();
      const form = createForm([{ name: 'reason', label: 'Reason', type: 'textarea', required: true, max: 300 }], {}, { columns: 1 });
      const ok = button(off ? 'Reactivate' : 'Suspend', { variant: off ? 'primary' : 'danger', onClick: async () => {
        try {
          await submitWith(form, ok, banner, (v) => api.post(`/api/bank-console/accounts/${encodeURIComponent(c.user_id)}/status`, { action: off ? 'reactivate' : 'suspend', reason: v.reason }));
          d.close(); toast(off ? 'Account reactivated' : 'Account suspended'); load();
        } catch { /* shown */ }
      } });
      const d = dialog({ title: off ? 'Reactivate this account?' : 'Suspend this account?', width: 460,
        body: [h('p.dialog-text', h('b', { dataset: { noI18n: '' } }, name)), h('p.dialog-text', off ? 'The holder can sign in again.' : 'Every open session ends now and the holder cannot sign in, sell or pay.'), banner, form.el],
        footer: [button('Cancel', { onClick: () => d.close() }), ok] });
    } });
  }
  load();
}

// ------------------------------------------------------------------ business locations waiting for a decision
function locations(box) {
  const load = () => api.get('/api/bank-console/locations').then((r) => {
    put(box, r.items.length ? h('section.panel', h('header.panel-head', h('h2', 'Business locations to verify'), h('span.muted.small', 'The accepted location is the reference of the fraud checks')),
      h('ul.activity', r.items.map((x) => h('li.loc-item',
        h('div', h('b', { dataset: { noI18n: '' } }, x.name), h('div.small', { dataset: { noI18n: '' } }, `${x.address} · ${x.wilaya}${x.latitude != null ? ` (${x.latitude}, ${x.longitude})` : ''}`),
          x.current_address ? h('div.muted.small', 'Now: ', h('span', { dataset: { noI18n: '' } }, `${x.current_address} · ${x.current_wilaya}`)) : null,
          x.reason ? h('div.muted.small', 'Reason: ', h('span', { dataset: { noI18n: '' } }, x.reason)) : null),
        can('alerts:work') ? h('div.row-actions', button('Accept', { size: 'sm', variant: 'primary', onClick: () => decide(x, 'accept') }), button('Refuse', { size: 'sm', onClick: () => refuse(x) })) : null)))) : null);
  }).catch(() => put(box));
  const decide = async (x, decision, note) => {
    try { await api.post(`/api/bank-console/locations/${x.location_id}/decision`, { decision, note }); toast(decision === 'accept' ? 'Location accepted' : 'Location refused'); load(); } catch (e) { toast(e.message, 'error'); }
  };
  const refuse = (x) => {
    const form = createForm([{ name: 'note', label: 'Reason', type: 'textarea', required: true, max: 500 }], {}, { columns: 1 });
    const ok = button('Refuse', { variant: 'danger', onClick: () => { const v = form.values(); if (!v.note) return; d.close(); decide(x, 'refuse', v.note); } });
    const d = dialog({ title: 'Refuse this location?', width: 440, body: form.el, footer: [button('Cancel', { onClick: () => d.close() }), ok] });
  };
  load();
}
