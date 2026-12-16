import { WILAYAS } from '../lib/wilayas.js';
import { userCompliancePanel } from './compliance.js';
import { h, icon, mount } from '../lib/dom.js';
import { t as tr } from '../lib/i18n.js';
import { api } from '../lib/api.js';
import { can, session } from '../lib/state.js';
import { navigate, setQuery } from '../lib/router.js';
import { page } from '../components/shell.js';
import { dataTable } from '../components/table.js';
import { filterBar } from '../components/filters.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { hourStrip } from '../components/charts.js';
import { button, dialog, emptyState, userTypeTag, withData, dl, section, toast, confirmDialog, tabs, riskBadge, typeTag } from '../components/ui.js';
import { num, dzd, date, dateTime, USER_TYPE_LABEL, shortDT } from '../lib/format.js';

export function usersPage({ query }) {
  const values = { q: query.q || '', legal_form: query.legal_form || '', location: query.location || '' };
  let utype = query.user_type || '';
  let sort = query.sort || '-created_at';
  let pageNo = Number(query.page || 1);
  const content = page({
    title: session.privacy ? 'Businesses' : 'Users', subtitle: session.privacy ? 'Business accounts. Individuals are administered in the bank console, without their details.' : 'Individuals (P) and organizations (ORG) holding accounts',
    actions: [can('data:write') ? button('New user', { variant: 'primary', iconName: 'plus', onClick: () => openUserForm(null, (u) => (u.private ? (toast('Account created'), navigate('/bank', { q: u.user_id })) : navigate(`/users/${u.user_id}`))) }) : null],
  });
  const tabsHost = h('div');
  const results = h('div');
  const lfOptions = [['', 'Any legal form'], ...session.reference.legal_forms.map((l) => [l.code, `${l.code} — ${l.label}`])];
  // Exact identifiers are looked up with POST so they never land in URLs or server logs.
  const lookupInput = h('input.input', { type: 'search', placeholder: 'Account no., ID number, NIF, email or phone', 'aria-label': 'Exact identifier', autocomplete: 'off', maxlength: 34 });
  const lookup = can('sensitive:read') ? h('form.lookup', { on: { submit: async (e) => {
    e.preventDefault();
    try {
      const r = await api.post('/api/users/lookup', { identifier: lookupInput.value.trim() });
      lookupInput.value = '';
      if (r.user_ids.length === 1) { if (r.user_ids[0].startsWith('AC-')) navigate('/bank', { q: r.user_ids[0] }); else navigate(`/users/${r.user_ids[0]}`); }
      else if (!r.user_ids.length) toast('No user holds this identifier.', 'info');
      else toast(`${r.user_ids.length} users match: ${r.user_ids.join(', ')}`, 'info');
    } catch (err) { toast(err.message, 'error'); }
  } } }, h('span.flt-label', 'Find by exact identifier'), h('div.lookup-row', lookupInput, button('Find', { type: 'submit', size: 'sm' }))) : null;
  content.append(tabsHost, ...(lookup ? [lookup] : []), filterBar({
    primary: [
      { name: 'q', label: 'Search', type: 'search', placeholder: 'Name, commercial name or user ID' },
      { name: 'location', label: 'Usual location', type: 'text' },
      { name: 'legal_form', label: 'Legal form', type: 'select', options: lfOptions },
    ],
    values, onChange: (v, reset) => { Object.assign(values, v); pageNo = 1; if (reset) navigate('/users'); else load(); },
  }), results);

  function drawTabs() {
    if (session.privacy) return;  // businesses only
    mount(tabsHost, tabs([['', 'All'], ['P', 'Persons'], ['ORG', 'Organizations'], ['none', 'Details missing']], utype, (k) => { utype = k; pageNo = 1; drawTabs(); load(); }));
  }
  function load() {
    setQuery({ ...values, user_type: utype, sort: sort === '-created_at' ? '' : sort, page: pageNo > 1 ? pageNo : '' });
    withData(results, () => api.get('/api/users', { ...values, user_type: utype, sort, page: pageNo }), (r) => {
      results.appendChild(dataTable({
        caption: 'Users',
        columns: [
          { label: 'Name', sort: 'name', primary: true, render: (u) => h('span.party', userTypeTag(u.user_type), h('a', { href: `#/users/${encodeURIComponent(u.user_id)}` }, u.display_name)) },
          { label: 'User ID', sort: 'user_id', render: (u) => h('span.mono', u.user_id) },
          { label: 'Type', hideMobile: true, render: (u) => (u.user_type === 'ORG' ? (u.organization.legal_form.code ? `${USER_TYPE_LABEL.ORG} · ${u.organization.legal_form.code}` : USER_TYPE_LABEL.ORG) : u.user_type === 'P' ? USER_TYPE_LABEL.P : h('span.muted', 'Details missing')) },
          { label: 'Account', render: (u) => h('span.mono', u.bank_account_number) },
          { label: 'Contact', hideMobile: true, render: (u) => h('span.muted', u.email || u.phone_number || '—') },
          { label: 'Transactions', align: 'right', sort: 'tx_count', render: (u) => num(u.tx_count) },
          { label: 'Since', sort: 'created_at', hideMobile: true, render: (u) => date(u.created_at) },
        ],
        rows: r.items, sort, onSort: (s) => { sort = s; load(); }, onRowClick: (u) => navigate(`/users/${u.user_id}`),
        page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
        empty: values.q || values.location || values.legal_form || utype
          ? emptyState({ iconName: 'filter', title: 'No users match', text: 'Try another search or clear the filters.' })
          : emptyState({ iconName: 'users', title: 'No users yet', text: 'Create a person or an organization.' }),
      }));
    });
  }
  drawTabs();
  load();
}

export function userDetailPage({ params }) {
  const id = params.id;
  const content = page({ title: 'User', crumbs: [['Users', '#/users']] });
  const load = () => withData(content, () => api.get(`/api/users/${encodeURIComponent(id)}`), render, { skeletonRows: 12 });

  function render(u) {
    document.querySelector('.page-title').textContent = u.display_name;
    document.title = `${u.display_name} · MTGUARD`;
    const ind = u.indicators;
    const isP = u.user_type === 'P';
    const isOrg = u.user_type === 'ORG';
    const head = h('div.profile-head',
      h('div.profile-id', h('div.profile-avatar', { class: `utype-bg-${u.user_type || 'none'}` }, isP ? 'P' : isOrg ? 'ORG' : '?'),
        h('div', h('div.profile-type', isP ? 'Individual (P_USER)' : !isOrg ? 'Details missing' : (u.organization.legal_form.code ? `Organization (ORG_USER) · ${u.organization.legal_form.label || u.organization.legal_form.code}` : 'Organization (ORG_USER)')),
          h('div.mono.muted', u.user_id),
          u.open_alerts ? h('a.alert-chip', { href: `#/transactions?user_id=${encodeURIComponent(u.user_id)}&risk=suspicious` }, `${u.open_alerts} open alert${u.open_alerts > 1 ? 's' : ''}`) : null)),
      h('div.detail-actions',
        button('Transactions', { iconName: 'tx', size: 'sm', onClick: () => navigate('/transactions', { user_id: u.user_id }) }),
        can('data:write') && can('sensitive:read') && u.user_type ? button('Edit', { iconName: 'edit', size: 'sm', onClick: () => openUserForm(u, () => load()) }) : null,
        can('data:delete') ? button('Delete', { iconName: 'trash', size: 'sm', variant: 'danger-ghost', onClick: async () => {
          if (!(await confirmDialog({ title: 'Delete user?', text: 'Users who appear in transactions cannot be deleted.', confirmLabel: 'Delete', danger: true }))) return;
          try { await api.del(`/api/users/${encodeURIComponent(u.user_id)}`); toast('User deleted'); navigate('/users'); } catch (e) { toast(e.message, 'error'); }
        } }) : null));

    const account = section('Account', dl([
      ['Bank account', h('span.mono', u.bank_account_number)], ['Phone', u.phone_number], ['Email', u.email],
      ['Usual location', u.usual_locations[0] || '—'],
      ['Created', dateTime(u.created_at)],
    ]));
    const profile = !u.details_complete ? section(isP ? 'Person' : 'Organization', h('p.status-note', 'The identity details of this user are not recorded yet.'))
      : isP ? section('Person', dl([
      ['First name', u.person.first_name], ['Last name', u.person.last_name], ['NIN', h('span.mono', u.person.id_number)], ['Residence', u.person.residence],
    ])) : section('Organization', dl([
      ['Commercial name', u.organization.commercial_name], ['Tax ID (NIF)', h('span.mono', u.organization.tax_id_number)],
      ['Legal form', `${u.organization.legal_form.code} — ${u.organization.legal_form.label || ''}`], ['Location', u.organization.location],
    ]));

    const indicators = section('Behaviour indicators', h('div',
      h('p.muted.small', 'Calculated from the transactions on record; never stored.'),
      u.reference_profile && (u.reference_profile.avg_transaction_amount != null || u.reference_profile.transaction_rate_per_day != null)
        ? h('p.small', h('span.muted', tr('Reference values supplied at import (not used by detection):')), ' ',
          u.reference_profile.avg_transaction_amount != null ? `avg_transaction_amount ${dzd(u.reference_profile.avg_transaction_amount)}` : '',
          u.reference_profile.avg_transaction_amount != null && u.reference_profile.transaction_rate_per_day != null ? ' · ' : '',
          u.reference_profile.transaction_rate_per_day != null ? `transaction_rate_per_day ${num(u.reference_profile.transaction_rate_per_day)}` : '') : null,
      h('div.metric-grid',
        metric('Sent', num(ind.sent_count), dzd(ind.total_sent)),
        metric('Received', num(ind.received_count), dzd(ind.total_received)),
        metric('Average amount', dzd(ind.avg_transaction_amount)),
        metric('Rate per active day', ind.transaction_rate_per_day ?? '—'),
        metric('Max / min amount', dzd(ind.max_amount), dzd(ind.min_amount)),
        metric('Distinct recipients', num(ind.distinct_recipients)),
        metric('Devices / IPs', `${num(ind.distinct_devices)} / ${num(ind.distinct_ips)}`),
        metric('Busiest day', ind.busiest_day ? `${num(ind.busiest_day.count)} tx` : '—', ind.busiest_day ? date(ind.busiest_day.date) : ''),
      ),
      ind.hour_profile.length ? h('div.hour-block', h('div.small.muted', 'Usual sending hours'), hourStrip(Array.from({ length: 24 }, (_, i) => ({ hour: i, count: ind.hour_profile.find((x) => x.hour === i)?.count || 0 })))) : null));

    const devices = section('Devices and IP addresses', u.devices.length || u.ips.length ? h('div.two-col',
      h('div', h('h4.sub-h', 'Devices'), u.devices.length ? h('ul.plain-list', u.devices.map((d) => h('li', d.device_id != null
        ? h('span', h('a.mono', { href: `#/devices?tab=devices&open=${encodeURIComponent(d.device_id)}` }, String(d.device_id)), d.device_location ? h('span.muted', ` · ${d.device_location}`) : null)
        : h('a.mono', { href: '#/devices?tab=unregistered' }, d.device_ref),
        h('span.muted', `${num(d.tx_count)} tx · last ${dateTime(d.last_seen)}`)))) : h('p.muted', 'None recorded')),
      h('div', h('h4.sub-h', 'IP addresses'), u.ips.length ? h('ul.plain-list', u.ips.map((d) => h('li', h('a.mono', { href: `#/devices?tab=ips&open=${encodeURIComponent(d.ip)}` }, d.ip),
        h('span.muted', `${num(d.tx_count)} tx · last ${dateTime(d.last_seen)}`)))) : h('p.muted', 'None recorded')))
      : emptyState({ compact: true, title: 'No device or IP recorded', text: 'Transactions sent by this user carry no device_id or IP.' }));

    const history = h('div');
    const historySec = section('Recent transactions', history, { aside: h('a.panel-link', { href: `#/transactions?user_id=${encodeURIComponent(u.user_id)}` }, 'View all') });
    mount(content, head, h('div.detail-grid', h('div', account, profile, userCompliancePanel(u.user_id), portalSection(u, load), devices), h('div', indicators, historySec)));
    withData(history, () => api.get('/api/transactions', { user_id: u.user_id, page_size: 10 }), (r) => {
      history.appendChild(dataTable({
        dense: true, rows: r.items, onRowClick: (t) => navigate(`/transactions/${t.transaction_id}`),
        columns: [
          { label: 'Date', primary: true, render: (t) => h('span.nowrap', shortDT(t)) },
          { label: 'Direction', render: (t) => (t.sender.user_id === u.user_id ? `→ ${t.receiver.name}` : `← ${t.sender.name}`) },
          { label: 'Type', render: (t) => typeTag(t.transaction_type) },
          { label: 'Amount', align: 'right', render: (t) => dzd(t.transaction_amount) },
          { label: 'Risk', render: (t) => riskBadge(t.risk?.level) },
        ],
        empty: emptyState({ compact: true, title: 'No transactions yet' }),
      }));
    }, { skeletonRows: 4 });
  }
  load();
}

function portalSection(u, reload) {
  const p = u.portal;
  if (!can('sensitive:read')) return p ? section('Customer portal', h('p', p.is_active ? 'Has portal access.' : 'Portal access suspended.')) : null;
  if (!p) {
    return section('Customer portal', h('div',
      h('p.muted', 'This customer has no portal access yet.'),
      can('customers:manage') ? h('div.form-actions', button('Issue activation code', { size: 'sm', iconName: 'link', onClick: async () => {
        try {
          const r = await api.post(`/api/admin/customers/${encodeURIComponent(u.user_id)}/activation`);
          const d = dialog({ title: 'Activation code', width: 480, body: [h('p', r.note), h('code.secret.token', r.activation_code),
            h('p.muted.small', `Valid ${r.expires_in_hours} hours, single use. The customer opens the portal, chooses “Activate an existing account”, and enters their account number and this code.`)],
          footer: [button('Done', { variant: 'primary', onClick: () => d.close() })] });
        } catch (e) { toast(e.message, 'error'); }
      } })) : null));
  }
  return section('Customer portal', h('div', dl([
    ['Access', p.is_active ? h('span.ok-note', icon('check', 14), 'Active') : h('span.flag', 'Suspended')],
    ['Sign-in email', p.login_email], ['Registered', dateTime(p.registered_at)],
    ['Last sign-in', p.last_login_at ? dateTime(p.last_login_at) : 'Never'], ['Open sessions', num(p.active_sessions)],
    ['Payments from the portal', h('a', { href: `#/transactions?channel=portal&sender_id=${encodeURIComponent(u.user_id)}` }, num(p.portal_payments))],
  ]), can('customers:manage') ? h('div.form-actions', button(p.is_active ? 'Suspend portal access' : 'Restore portal access', {
    size: 'sm', variant: p.is_active ? 'danger-ghost' : 'secondary', onClick: async () => {
      if (p.is_active && !(await confirmDialog({ title: 'Suspend portal access?', text: 'The customer is signed out at once and cannot sign in or pay from the portal until access is restored.', confirmLabel: 'Suspend', danger: true }))) return;
      try { await api.put(`/api/admin/customers/${encodeURIComponent(u.user_id)}`, { is_active: !p.is_active }); toast(p.is_active ? 'Portal access suspended' : 'Portal access restored'); reload(); }
      catch (e) { toast(e.message, 'error'); }
    } })) : null));
}

function metric(label, value, sub) {
  return h('div.metric', h('div.metric-label', label), h('div.metric-value', String(value)), sub ? h('div.metric-sub', sub) : null);
}

export function openUserForm(existing, onSaved) {
  let utype = existing?.user_type || 'P';
  const editing = !!existing;
  const body = h('div');
  const banner = formBanner();
  let form;
  const lf = session.reference.legal_forms;
  const draw = () => {
    const init = existing ? {
      ...existing, person: existing.person, organization: existing.organization ? { ...existing.organization, legal_form: existing.organization.legal_form.code } : undefined,
    } : {};
    const common = [
      { name: 'user_id', label: 'User ID', disabled: editing, hint: editing ? 'Identifier cannot change.' : 'Leave empty to generate one.', max: 64 },
      { name: 'bank_account_number', label: 'Bank account number', required: true, max: 34 },
      { name: 'phone_number', label: 'Phone number', type: 'tel', max: 20 },
      { name: 'email', label: 'Email', type: 'email', max: 254 },
      { name: 'usual_locations', label: 'Usual location', type: 'select', asList: true, placeholder: 'Choose…',
        options: [...new Set([...WILAYAS, ...(existing?.usual_locations || [])])].map((w) => [w, w]) },
    ];
    const sub = utype === 'P' ? [
      { type: 'heading', label: 'Person', name: '_h' },
      { name: 'person.first_name', label: 'First name', required: true, max: 80 },
      { name: 'person.last_name', label: 'Last name', required: true, max: 80 },
      { name: 'person.id_number', label: 'ID number', required: true, max: 32 },
      { name: 'person.residence', label: 'Residence', max: 160 },
    ] : [
      { type: 'heading', label: 'Organization', name: '_h' },
      { name: 'organization.commercial_name', label: 'Commercial name', required: true, max: 160 },
      { name: 'organization.tax_id_number', label: 'Tax ID (NIF)', required: true, max: 32 },
      { name: 'organization.legal_form', label: 'Legal form', type: 'select', required: true, placeholder: lf.length ? 'Choose…' : 'No legal forms defined yet',
        options: lf.map((l) => [l.code, `${l.code} — ${l.label}`]), hint: lf.length ? null : 'An administrator must add legal forms in Settings → Legal forms.' },
      { name: 'organization.location', label: 'Location', max: 160 },
    ];
    form = createForm([...common, ...sub], init);
    mount(body,
      editing ? h('p.muted.small', `Type: ${USER_TYPE_LABEL[utype]} (cannot be changed)`)
        : h('div.type-switch', { role: 'radiogroup', 'aria-label': 'Person or organization' }, [['P', 'Individual (P_USER)'], ['ORG', 'Organization (ORG_USER)']].map(([k, l]) =>
          h(`button${k === utype ? '.active' : ''}`, { type: 'button', role: 'radio', 'aria-checked': String(k === utype), on: { click: () => { utype = k; draw(); } } }, l))),
      banner, form.el);
  };
  draw();
  const save = button(editing ? 'Save changes' : 'Create user', { variant: 'primary', onClick: async () => {
    try {
      const v = form.values();
      delete v._h;
      if (editing) delete v.user_id;
      const r = await submitWith(form, save, banner, () => (editing ? api.put(`/api/users/${encodeURIComponent(existing.user_id)}`, v) : api.post('/api/users', v)));
      d.close();
      toast(editing ? 'User updated' : 'User created');
      onSaved?.(r);
    } catch { /* shown in form */ }
  } });
  const d = dialog({ title: editing ? 'Edit user' : 'New user', width: 660, body, footer: [button('Cancel', { onClick: () => d.close() }), save] });
}
