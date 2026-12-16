import { h, mount } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { can } from '../lib/state.js';
import { t as tr } from '../lib/i18n.js';
import { navigate, setQuery } from '../lib/router.js';
import { page } from '../components/shell.js';
import { dataTable } from '../components/table.js';
import { filterBar } from '../components/filters.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { button, confirmDialog, dialog, drawer, dl, emptyState, iconButton, withData, section, tabs, userTypeTag, riskBadge, toast, typeTag } from '../components/ui.js';
import { num, dzd, date, dateTime, shortDT } from '../lib/format.js';

// DEVICE (data_types.docx): device_id (integer, primary key), device_IP, device_location.
// TRANSACTION.device_id references it.

export function devicesPage({ query }) {
  let tab = ['devices', 'unregistered', 'ips', 'changes'].includes(query.tab) ? query.tab : 'devices';
  const values = { q: query.q || '', shared: query.shared || '' };
  let sort = query.sort || '-last_seen';
  let pageNo = 1;
  const content = page({
    title: 'Devices & IP',
    subtitle: 'Registered devices (ID, IP address, location) and the transactions linked to them. No fingerprinting or geolocation is inferred.',
    actions: can('data:write') ? [button('Add device', { variant: 'primary', iconName: 'plus', onClick: () => openForm(null, () => load()) })] : [],
  });
  const tabsHost = h('div');
  const barHost = h('div');
  const results = h('div');
  content.append(tabsHost, barHost, results);

  function drawTabs(unregCount) {
    mount(tabsHost, tabs([['devices', 'Devices'], ['unregistered', 'Unregistered identifiers', unregCount || null], ['ips', 'IP addresses'], ['changes', 'Device changes']], tab, (k) => {
      tab = k; pageNo = 1; values.q = ''; values.shared = ''; sort = k === 'devices' ? '-last_seen' : '-senders'; drawTabs(unregCount); drawBar(); load();
    }));
  }
  function drawBar() {
    if (tab === 'changes' || tab === 'unregistered') { mount(barHost); return; }
    mount(barHost, filterBar({
      primary: [
        { name: 'q', label: tab === 'devices' ? 'Device ID, IP or location' : 'IP address', type: 'search' },
        { name: 'shared', label: 'Usage', type: 'select', options: [['', 'All'], ['true', 'Shared by several senders']] },
      ],
      values, onChange: (v) => { Object.assign(values, v); pageNo = 1; load(); },
    }));
  }

  function load() {
    setQuery({ tab, ...values, sort: '' });
    if (tab === 'changes') return loadChanges();
    if (tab === 'unregistered') return loadUnregistered();
    if (tab === 'ips') return loadIps();
    withData(results, () => api.get('/api/devices', { ...values, sort, page: pageNo }), (r) => {
      drawTabs(r.unregistered_identifiers);
      results.appendChild(dataTable({
        rows: r.items, sort, onSort: (s) => { sort = s; load(); },
        onRowClick: (x) => openDevice(x.device_id, load),
        rowClass: (x) => (x.distinct_senders > 1 ? 'row-flag' : ''),
        columns: [
          { label: 'Device ID', primary: true, sort: 'id', render: (x) => h('span.mono.strong', String(x.device_id)) },
          { label: 'IP address', render: (x) => h('span.mono', x.device_ip) },
          { label: 'Location', sort: 'location', render: (x) => x.device_location },
          { label: 'Senders', align: 'right', sort: 'senders', hideMobile: true, render: (x) => h(`span${x.distinct_senders > 1 ? '.text-accent.strong' : ''}`, num(x.distinct_senders)) },
          { label: 'Transactions', align: 'right', sort: 'tx', render: (x) => num(x.tx_count) },
          { label: 'Flagged', align: 'right', sort: 'flagged', hideMobile: true, render: (x) => (x.flagged ? h('span.flag', num(x.flagged)) : h('span.muted', '0')) },
          { label: 'Last seen', sort: 'last_seen', hideMobile: true, render: (x) => (x.last_seen ? dateTime(x.last_seen) : h('span.muted', 'Not used yet')) },
          ...(can('data:write') ? [{ label: 'Actions', align: 'right', render: (x) => rowActions(x, load) }] : []),
        ],
        page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
        empty: emptyState({ iconName: 'device', title: values.q || values.shared ? 'No device matches' : 'No devices registered',
          text: 'A device appears here at its first payment.' }),
      }));
    });
  }

  function loadIps() {
    withData(results, () => api.get('/api/ips', { ...values, sort: sort === '-last_seen' ? '-senders' : sort, page: pageNo }), (r) => {
      results.appendChild(dataTable({
        rows: r.items, sort, onSort: (s) => { sort = s; load(); },
        onRowClick: (x) => openIp(x.key),
        rowClass: (x) => (x.distinct_senders > 1 ? 'row-flag' : ''),
        columns: [
          { label: 'IP address', primary: true, render: (x) => h('span.mono', x.key) },
          { label: 'Senders', align: 'right', sort: 'senders', render: (x) => h(`span${x.distinct_senders > 1 ? '.text-accent.strong' : ''}`, num(x.distinct_senders)) },
          { label: 'Receivers', align: 'right', hideMobile: true, render: (x) => num(x.distinct_receivers) },
          { label: 'Transactions', align: 'right', sort: 'tx', render: (x) => num(x.tx_count) },
          { label: 'Flagged', align: 'right', sort: 'flagged', render: (x) => (x.flagged ? h('span.flag', num(x.flagged)) : h('span.muted', '0')) },
          { label: 'First seen', hideMobile: true, render: (x) => dateTime(x.first_seen) },
          { label: 'Last seen', sort: 'last_seen', render: (x) => dateTime(x.last_seen) },
        ],
        page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
        empty: emptyState({ iconName: 'device', title: 'No IP addresses recorded', text: 'Transactions store the IP address when the payment channel provides it.' }),
      }));
    });
  }

  function loadChanges() {
    withData(results, () => api.get('/api/devices/changes', { page: pageNo }), (r) => {
      results.appendChild(h('p.muted.small.list-note', `Senders using more than one device within ${r.window_days} days before their latest transaction.`));
      results.appendChild(dataTable({
        rows: r.items, onRowClick: (x) => navigate(`/users/${x.user_id}`),
        columns: [
          { label: 'User', primary: true, render: (x) => h('a.mono', { href: `#/users/${encodeURIComponent(x.user_id)}` }, x.user_id) },
          { label: 'Distinct devices', align: 'right', render: (x) => h('strong', num(x.devices)) },
          { label: 'Transactions in window', align: 'right', render: (x) => num(x.tx_count) },
          { label: 'Latest transaction', render: (x) => date(x.last_date) },
        ],
        empty: emptyState({ iconName: 'device', title: 'No device changes detected', text: 'No sender used more than one device in the window.' }),
      }));
    });
  }

  function loadUnregistered() {
    withData(results, () => api.get('/api/devices/unregistered', { page: pageNo }), (r) => {
      results.appendChild(h('p.muted.small.list-note', 'Device identifiers recorded on transactions before the device registry, or sent without an IP address or location. Register one to link its transactions. Detection already uses them.'));
      results.appendChild(dataTable({
        rows: r.items,
        columns: [
          { label: 'Identifier', primary: true, render: (x) => h('span.mono', x.ref) },
          { label: 'Transactions', align: 'right', render: (x) => num(x.tx_count) },
          { label: 'Senders', align: 'right', hideMobile: true, render: (x) => num(x.distinct_senders) },
          { label: 'Last IP', hideMobile: true, render: (x) => (x.last_ip ? h('span.mono', x.last_ip) : h('span.muted', 'Not recorded')) },
          { label: 'Last seen', hideMobile: true, render: (x) => dateTime(x.last_seen) },
          ...(can('data:write') ? [{ label: 'Actions', align: 'right', render: (x) => button('Register', { size: 'sm', onClick: () => openRegister(x, load) }) }] : []),
        ],
        page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
        empty: emptyState({ iconName: 'check', title: 'Every identifier is registered', text: 'All device identifiers on transactions are linked to a registered device.' }),
      }));
    });
  }

  drawTabs();
  drawBar();
  load();
  if (query.open) {
    if (tab === 'ips') openIp(query.open);
    else if (/^\d+$/.test(query.open)) openDevice(Number(query.open), load);
  }
}

function rowActions(x, reload) {
  const stop = (fn) => (e) => { e.stopPropagation(); fn(); };
  return h('span.row-actions',
    iconButton('edit', tr('Edit device'), stop(() => openForm(x, reload))),
    can('data:delete') ? iconButton('trash', tr('Delete device'), stop(() => removeDevice(x, reload))) : null);
}

async function removeDevice(x, reload, after) {
  if (x.tx_count > 0) {
    toast(tr('This device is linked to transactions and cannot be deleted. Transactions are never deleted, so the device stays as their evidence.'), 'warning');
    return;
  }
  const ok = await confirmDialog({ title: tr('Delete this device?'), text: `${tr('Device')} ${x.device_id} · ${x.device_ip} · ${x.device_location}. ${tr('It has no linked transactions. The deletion is recorded in the audit log.')}`, confirmLabel: 'Delete device', danger: true });
  if (!ok) return;
  try {
    await api.del(`/api/devices/${x.device_id}`);
    toast(tr('Device deleted'));
    after?.();
    reload?.();
  } catch (e) { toast(e.message, 'error'); }
}

function openForm(existing, onSaved) {
  const editing = !!existing;
  const form = createForm([
    { name: 'device_id', label: 'Device ID', type: 'number', min: 1, step: 1, required: !editing, disabled: editing,
      hint: editing ? 'Identifier cannot change.' : 'Positive whole number, unique.' },
    { name: 'device_IP', label: 'IP address', required: true, max: 45, placeholder: '192.0.2.10', hint: 'IPv4 or IPv6.' },
    { name: 'device_location', label: 'Location (city / wilaya)', required: true, max: 120, span: 2 },
  ], editing ? { device_id: existing.device_id, device_IP: existing.device_ip, device_location: existing.device_location } : {});
  const banner = formBanner();
  const save = button(editing ? 'Save changes' : 'Add device', { variant: 'primary', onClick: async () => {
    try {
      const v = form.values();
      if (editing) delete v.device_id;
      const r = await submitWith(form, save, banner, () => (editing ? api.put(`/api/devices/${existing.device_id}`, v) : api.post('/api/devices', v)));
      d.close();
      toast(editing ? tr('Device updated') : tr('Device added'));
      onSaved?.(r);
    } catch { /* errors displayed in form */ }
  } });
  const d = dialog({ title: editing ? 'Edit device' : 'Add device', width: 560, body: [banner, form.el],
    footer: [button('Cancel', { onClick: () => d.close() }), save] });
}

function openRegister(ref, onSaved) {
  const form = createForm([
    { name: 'device_id', label: 'Device ID', type: 'number', min: 1, step: 1, hint: 'Leave empty to use the next free number.' },
    { name: 'device_IP', label: 'IP address', required: true, max: 45, hint: ref.last_ip ? 'Last IP seen with this identifier.' : 'No IP was recorded: enter the known one.' },
    { name: 'device_location', label: 'Location (city / wilaya)', required: true, max: 120, span: 2, hint: ref.last_location ? `Last transaction location: ${ref.last_location}` : 'Required. It is never guessed.' },
  ], { device_IP: ref.last_ip || '' });
  const banner = formBanner();
  const save = button('Register and link', { variant: 'primary', onClick: async () => {
    try {
      const v = { ...form.values(), device_ref: ref.ref };
      if (v.device_id == null) delete v.device_id;
      const r = await submitWith(form, save, banner, () => api.post('/api/devices/unregistered/register', v));
      d.close();
      toast(`${tr('Device registered')} · ${num(r.linked_transactions)} ${tr('transaction(s) linked')}`);
      onSaved?.(r);
    } catch { /* errors displayed in form */ }
  } });
  const d = dialog({ title: `Register ${ref.ref}`, width: 560,
    body: [h('p.muted.small', `${num(ref.tx_count)} transaction(s) carry this identifier. They will be linked to the new device; existing links are never replaced.`), banner, form.el],
    footer: [button('Cancel', { onClick: () => d.close() }), save] });
}

function txTable(items) {
  return dataTable({
    dense: true, rows: items, onRowClick: (t) => navigate(`/transactions/${t.transaction_id}`),
    columns: [
      { label: 'When', primary: true, render: (t) => h('span.nowrap', shortDT(t)) },
      { label: 'Sender', render: (t) => t.sender.name },
      { label: 'Type', render: (t) => typeTag(t.transaction_type) },
      { label: 'Amount', align: 'right', render: (t) => dzd(t.transaction_amount) },
      { label: 'Risk', render: (t) => riskBadge(t.risk?.level) },
    ],
    empty: emptyState({ compact: true, title: 'No linked transactions', text: 'No transaction references this device yet.' }),
  });
}

function sendersList(users) {
  return users.length ? h('ul.plain-list', users.map((u) => h('li',
    h('span.party', userTypeTag(u.user_type), h('a', { href: `#/users/${encodeURIComponent(u.user_id)}` }, u.name || u.user_id)),
    h('span.muted', `${num(u.tx_count)} tx · ${dateTime(u.first_seen)} → ${dateTime(u.last_seen)}`)))) : h('p.muted', 'None recorded');
}

function openDevice(id, reload) {
  const body = h('div');
  const actions = h('span.drawer-btns');
  const dr = drawer({ title: `${tr('Device')} ${id}`, subtitle: 'Device', body, actions, wide: true });
  withData(body, () => Promise.all([api.get(`/api/devices/${id}`), api.get('/api/transactions', { device_id: id, page_size: 20 })]), ([d, tx]) => {
    mount(actions,
      can('data:write') ? button('Edit', { size: 'sm', iconName: 'edit', onClick: () => openForm(d, () => { dr.close(); reload?.(); openDevice(id, reload); }) }) : null,
      can('data:delete') ? button('Delete', { size: 'sm', variant: 'danger', iconName: 'trash', disabled: d.tx_count > 0,
        title: d.tx_count > 0 ? tr('Linked to transactions: cannot be deleted') : '', onClick: () => removeDevice(d, reload, () => dr.close()) }) : null);
    body.append(
      section('Device', dl([
        ['Device ID', h('span.mono', String(d.device_id))],
        ['IP address', h('span.mono', d.device_ip)],
        ['Location', d.device_location],
        ['Transactions', num(d.tx_count)],
        ['Senders', num(d.distinct_senders)],
        ['Flagged', num(d.flagged)],
        ['First seen', d.first_seen ? dateTime(d.first_seen) : '—'],
        ['Last seen', d.last_seen ? dateTime(d.last_seen) : '—'],
      ])),
      section(`Senders using this device (${d.users.length})`, sendersList(d.users)),
      section('IP addresses seen on its transactions', d.related.length
        ? h('ul.plain-list', d.related.map((x) => h('li', h('a.mono', { href: `#/devices?tab=ips&open=${encodeURIComponent(x.key)}` }, x.key), h('span.muted', `${num(x.tx_count)} tx`))))
        : h('p.muted', 'None recorded')),
      section(`Linked transactions (${num(tx.total)})`, txTable(tx.items), {
        aside: tx.total > tx.items.length ? h('a.small', { href: `#/transactions?device_id=${d.device_id}` }, tr('Open all in Transactions')) : null,
      }));
  });
}

function openIp(key) {
  const body = h('div');
  drawer({ title: key, subtitle: 'IP address', body, wide: true });
  withData(body, () => Promise.all([api.get('/api/ips/detail', { ip: key }), api.get('/api/transactions', { ip: key, page_size: 20 })]), ([d, tx]) => {
    body.append(
      section(`Senders using this IP (${d.users.length})`, sendersList(d.users)),
      section('Devices seen on this IP', d.related.length
        ? h('ul.plain-list', d.related.map((x) => h('li', h('a.mono', { href: `#/devices?tab=devices&open=${encodeURIComponent(x.key)}` }, String(x.key)), h('span.muted', `${num(x.tx_count)} tx`))))
        : h('p.muted', 'None recorded')),
      section('Recent transactions', txTable(tx.items)));
  });
}
