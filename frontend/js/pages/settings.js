import { h, icon, mount, append } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { can, session } from '../lib/state.js';
import { page } from '../components/shell.js';
import { dataTable } from '../components/table.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { button, dialog, emptyState, withData, section, toast, confirmDialog } from '../components/ui.js';
import { num, dateTime, relative, actionLabel } from '../lib/format.js';
import { loadReference } from '../main-ref.js';
import { staffSecurity } from './security.js';
import { approvalsSection, banksSection, systemSection, apiClientsSection } from './admin-extra.js';

const SECTIONS = [
  ['profile', 'Profile & password', null],
  ['security', 'Security Center', null],
  ['approvals', 'Pending approvals', 'actions:approve'],
  ['staff', 'Staff & roles', 'staff:manage'],
  ['banks', 'Banks', 'api_clients:manage'],
  ['detection', 'Detection thresholds', 'investigation:read'],
  ['legal-forms', 'Legal forms', 'data:read'],
  ['api-clients', 'API clients', 'api_clients:manage'],
  ['audit', 'Audit log', 'audit:read'],
  ['system', 'System & backups', 'settings:manage'],
];

export function settingsPage({ params }) {
  const available = SECTIONS.filter(([, , p]) => !p || can(p));
  const current = available.find(([k]) => k === params.section) ? params.section : 'profile';
  const content = page({ title: 'Settings', subtitle: 'Accounts, detection configuration and system administration' });
  const panel = h('div.settings-panel');
  content.appendChild(h('div.settings',
    h('nav.settings-nav', { 'aria-label': 'Settings sections' }, available.map(([k, label]) => h(`a${k === current ? '.active' : ''}`, { href: `#/settings/${k}` }, label))),
    panel));
  ({ profile, security: (el) => staffSecurity(el, () => { location.hash = '#/'; location.reload(); }), approvals: approvalsSection,
    staff, banks: banksSection, detection, 'legal-forms': legalForms, 'api-clients': apiClientsSection, audit,
    system: systemSection })[current](panel);
}

// ------------------------------------------------------------------ profile
function profile(el) {
  const a = session.account;
  const form = createForm([
    { name: 'current_password', label: 'Current password', type: 'password', required: true, autocomplete: 'current-password' },
    { name: 'new_password', label: 'New password', type: 'password', required: true, autocomplete: 'new-password', hint: 'At least 12 characters with letters and digits.' },
  ], {}, { columns: 1 });
  const banner = formBanner();
  const save = button('Change password', { variant: 'primary', onClick: async () => {
    try { await submitWith(form, save, banner, (v) => api.post('/api/auth/password', v)); toast('Password changed'); profile(el); } catch { /* shown */ }
  } });
  mount(el,
    section('Your account', h('div.dl', h('dt', 'Name'), h('dd', a.full_name), h('dt', 'Username'), h('dd', a.username), h('dt', 'Role'), h('dd', roleLabel(a.role)),
      h('dt', 'Scope'), h('dd', a.bank ? h('span', { dataset: { noI18n: '' } }, a.bank.name) : 'Platform (all banks)'),
      h('dt', 'Two-factor'), h('dd', a.two_factor ? h('span.ok-note', icon('shield', 14), 'On') : h('a', { href: '#/settings/security' }, 'Set up')),
      h('dt', 'Permissions'), h('dd', h('span.chips', [...session.permissions].sort().map((p) => h('span.chip.chip-quiet', p)))))),
    section('Change password', h('div.narrow', banner, form.el, h('div.form-actions', save),
      h('p.muted.small', 'Changing your password signs you out on every other device and removes trusted devices. It asks for a code from your authenticator app.'))));
}

const roleLabel = (r) => ({ admin: 'Administrator', analyst: 'Analyst', viewer: 'Viewer' }[r] || r);
const ROLE_TEXT = {
  admin: 'Everything, including staff accounts, thresholds, imports, full re-scans, the audit log and second approvals of sensitive operations. Bank administrators are limited to their bank.',
  analyst: 'Reads all data unmasked, creates and edits records, works alerts and exports CSV.',
  viewer: 'Read-only access with bank accounts, ID numbers and contact details masked.',
};

// ------------------------------------------------------------------ staff
function staff(el) {
  withData(el, async () => {
    const [rows, banks] = await Promise.all([api.get('/api/admin/staff'), api.get('/api/admin/banks').catch(() => [])]);
    staffForm.banks = banks;
    return rows;
  }, (rows) => {
    append(el, 
      h('div.section-bar', h('h3', 'Staff accounts'), button('Add account', { variant: 'primary', iconName: 'plus', size: 'sm', onClick: () => staffForm(null, () => staff(el)) })),
      dataTable({
        rows,
        columns: [
          { label: 'Name', primary: true, render: (s) => h('div', h('strong', s.full_name), h('div.muted.small', s.username)) },
          { label: 'Role', render: (s) => roleLabel(s.role) },
          session.account.bank ? null : { label: 'Bank', render: (s) => (s.bank_id ? h('span.mono', s.bank_id) : h('span.muted', 'Platform')) },
          { label: 'State', render: (s) => (s.is_active ? 'Active' : h('span.muted', 'Disabled')) },
          { label: '2FA', render: (s) => (s.two_factor ? h('span.ok-note', icon('check', 14), 'On') : h('span.muted', 'Off')) },
          { label: 'Last sign-in', render: (s) => (s.last_login_at ? relative(s.last_login_at) : h('span.muted', 'Never')) },
          { label: '', render: (s) => h('span.row-actions', button('Edit', { size: 'sm', variant: 'ghost', onClick: () => staffForm(s, () => staff(el)) }),
            s.two_factor && s.account_id !== session.account.account_id ? button('Reset 2FA', { size: 'sm', variant: 'danger-ghost', onClick: async () => {
              if (!(await confirmDialog({ title: 'Reset two-factor authentication?', text: 'Their authenticator and recovery codes stop working and they are signed out. Do this only after verifying their identity. A second administrator must approve.', confirmLabel: 'Request reset', danger: true }))) return;
              try {
                const r = await api.post(`/api/admin/staff/${s.account_id}/reset-2fa`, { reason: 'Lost authenticator — identity verified' });
                toast(r.status === 'pending' ? 'Request sent for a second approval' : 'Two-factor reset', r.status === 'pending' ? 'info' : 'success');
                staff(clearEl(el));
              } catch (e) { toast(e.message, 'error'); }
            } }) : null) },
        ].filter(Boolean),
      }),
      section('Roles and permissions', h('dl.dl.roles', Object.entries(ROLE_TEXT).map(([r, t]) => [h('dt', roleLabel(r)), h('dd', t)]))));
  });
}

function staffForm(existing, done) {
  const editing = !!existing;
  const form = createForm([
    { name: 'username', label: 'Username', required: !editing, disabled: editing, max: 40, autocomplete: 'off' },
    { name: 'full_name', label: 'Full name', required: true, max: 120 },
    { name: 'role', label: 'Role', type: 'select', required: true, options: [['analyst', 'Analyst'], ['viewer', 'Viewer'], ['admin', 'Administrator']] },
    { name: 'password', label: editing ? 'Reset password' : 'Initial password', type: 'password', required: !editing, autocomplete: 'new-password',
      hint: editing ? 'Leave empty to keep. Resetting signs the person out everywhere.' : 'At least 12 characters with letters and digits.' },
    editing || session.account.bank ? null : { name: 'bank_id', label: 'Bank', type: 'select', options: [['', 'Platform staff (all banks)'], ...(staffForm.banks || []).map((b) => [b.bank_id, b.name])],
      hint: 'Bank staff only see their bank’s customers and transactions.' },
    editing ? { name: 'is_active', label: 'Account active', type: 'checkbox' } : null,
  ].filter(Boolean), existing || { role: 'analyst' });
  const banner = formBanner();
  const save = button(editing ? 'Save' : 'Create account', { variant: 'primary', onClick: async () => {
    try {
      const v = form.values();
      if (editing) { delete v.username; if (!v.password) delete v.password; }
      if (!v.bank_id) delete v.bank_id;
      await submitWith(form, save, banner, () => (editing ? api.put(`/api/admin/staff/${existing.account_id}`, v) : api.post('/api/admin/staff', v)));
      d.close(); toast(editing ? 'Account updated' : 'Account created'); done();
    } catch { /* shown */ }
  } });
  const d = dialog({ title: editing ? `Edit ${existing.username}` : 'New staff account', body: [banner, form.el], footer: [button('Cancel', { onClick: () => d.close() }), save] });
}

// ------------------------------------------------------------------ detection thresholds
const THRESHOLDS = [
  ['General', [['min_history', 'Minimum prior transactions before behaviour rules apply', 1]]],
  ['Amount', [['large_amount_dzd', 'Large payment from (DZD)', 1000], ['new_sender_amount_dzd', 'Little history: large payment from (DZD)', 100],
    ['amount_zscore', 'Amount z-score', 0.1], ['amount_ratio', 'Ratio to sender average', 0.1], ['max_multiplier', 'Multiplier over historical maximum', 0.1],
    ['new_recipient_amount_ratio', 'New recipient: ratio to average', 0.1],
    ['structuring_band', 'Structuring: lower bound as share of the large amount (0.5–0.99)', 0.01], ['structuring_count', 'Structuring: payments near the threshold per day', 1]]],
  ['Frequency & time', [['daily_count_limit', 'Transactions per day (absolute)', 1], ['daily_rate_multiplier', 'Multiplier over usual daily rate', 0.1],
    ['burst_5min_count', 'Transactions within 5 minutes', 1], ['burst_10min_count', 'Transactions within 10 minutes', 1],
    ['unusual_hour_share', 'Unusual hour: max share of history (0–0.5)', 0.005], ['unusual_hour_min_history', 'Unusual hour: minimum history', 1]]],
  ['Devices, IP & QR', [['shared_device_users', 'Senders per device', 1], ['shared_ip_users', 'Senders per IP', 1], ['device_change_window_days', 'Device change window (days)', 1],
    ['device_change_count', 'Distinct devices in window', 1], ['qr_reuse_limit', 'Payments allowed per QR code', 1]]],
  ['Location', [['seller_distance_km', 'Far from the seller, from (km)', 10], ['travel_speed_kmh', 'Impossible travel, from (km/h)', 50]]],
  ['Risk levels (score 0–100)', [['level_medium', 'Medium from', 1], ['level_high', 'High from', 1], ['level_critical', 'Critical from', 1]]],
];
const WEIGHT_LABELS = {
  amount_deviation: 'Amount deviation', large_amount: 'Large amount', new_sender_high_amount: 'High amount, little history', unusual_location: 'Unusual location', above_historical_max: 'Above historical maximum', high_daily_frequency: 'High daily frequency', rapid_succession: 'Rapid succession',
  unusual_time: 'Unusual time', new_recipient_high_amount: 'New recipient, high amount', shared_device: 'Shared device', shared_ip: 'Shared IP', device_change: 'Frequent device changes',
  qr_expired: 'Expired QR code', qr_reuse: 'QR code reuse', structuring: 'Possible structuring',
  seller_distance: 'Far from the seller', impossible_travel: 'Impossible travel', suspicious_coordinates: 'Suspicious coordinates', location_unavailable: 'Location not available',
};

function detection(el) {
  const editable = can('settings:manage');
  const versionsBox = h('div');
  withData(el, () => api.get('/api/admin/detection-settings'), ({ values, defaults }) => {
    const inputs = {};
    const numInput = (key, step, val, def) => {
      const i = h('input.input.input-num', { type: 'number', step, value: val, disabled: !editable, 'aria-label': key });
      inputs[key] = i;
      return h('div.th-ctl', i, val !== def ? h('span.th-def', `default ${def}`) : null);
    };
    const groups = THRESHOLDS.map(([title, items]) => h('fieldset.th-group', h('legend', title),
      items.map(([k, label, step]) => h('label.th-row', h('span', label), numInput(k, step, values[k], defaults[k])))));
    const alertMin = h('select.input', { disabled: !editable }, ['medium', 'high', 'critical'].map((l) => h('option', { value: l, selected: values.alert_min_level === l }, l[0].toUpperCase() + l.slice(1))));
    const lvlSel = (key, opts) => h('select.input', { disabled: !editable, 'aria-label': key },
      opts.map((l) => h('option', { value: l, selected: values[key] === l }, l[0].toUpperCase() + l.slice(1))));
    const reviewSel = lvlSel('status_review_level', ['medium', 'high', 'critical']);
    const blockSel = lvlSel('status_block_level', ['high', 'critical']);
    const weightInputs = {};
    const weights = h('fieldset.th-group', h('legend', 'Rule weights (points added when the rule fires; 0 disables)'),
      Object.entries(values.weights).map(([k, v]) => {
        const i = h('input.input.input-num', { type: 'number', step: 1, min: 0, max: 100, value: v, disabled: !editable, 'aria-label': k });
        weightInputs[k] = i;
        return h('label.th-row', h('span', WEIGHT_LABELS[k] || k), h('div.th-ctl', i, v !== defaults.weights[k] ? h('span.th-def', `default ${defaults.weights[k]}`) : null));
      }));
    const banner = formBanner();
    const save = editable ? button('Save thresholds', { variant: 'primary', onClick: async () => {
      const payload = { alert_min_level: alertMin.value, status_review_level: reviewSel.value, status_block_level: blockSel.value, weights: {} };
      for (const [k, i] of Object.entries(inputs)) payload[k] = Number(i.value);
      for (const [k, i] of Object.entries(weightInputs)) payload.weights[k] = Number(i.value);
      save.disabled = true; banner.hidden = true;
      try {
        const r = await api.put('/api/admin/detection-settings', { ...payload, _reason: reason.value.trim() || 'Threshold update' });
        if (r.status === 'pending') {
          toast('Change requested. A second administrator must approve it before it applies.', 'info', { title: 'Waiting for approval' });
          detection(clearEl(el));
          return;
        }
        toast('Thresholds saved');
        if (can('detection:run') && await confirmDialog({ title: 'Apply to existing transactions?', text: `${r.note} Re-run detection now?`, confirmLabel: 'Re-run detection' })) {
          const s = await api.post('/api/detection/scan', {});
          toast(`Re-scored ${num(s.scanned)} transactions`);
        }
        detection(el);
      } catch (e) {
        banner.hidden = false;
        banner.textContent = `${e.message} ${Object.entries(e.fields || {}).map(([k, v]) => `${k}: ${v}`).join(' · ')}`;
      } finally { save.disabled = false; }
    } }) : null;
    const reason = h('input.input', { maxlength: 300, placeholder: 'Reason for the change (shown to the approver)', 'aria-label': 'Reason' });
    const reset = editable ? button('Restore defaults', { variant: 'ghost', onClick: () => {
      for (const [k, i] of Object.entries(inputs)) i.value = defaults[k];
      for (const [k, i] of Object.entries(weightInputs)) i.value = defaults.weights[k];
      alertMin.value = defaults.alert_min_level;
      reviewSel.value = defaults.status_review_level;
      blockSel.value = defaults.status_block_level;
    } }) : null;
    append(el, 
      h('p.muted', 'Thresholds of the rule-based baseline. Changes apply to new transactions; re-run detection to re-score history.'),
      editable ? null : h('p.notice', icon('info', 14), ' Read-only: only administrators can change thresholds.'),
      banner, h('div.th-grid', groups, h('fieldset.th-group', h('legend', 'Alerts'), h('label.th-row', h('span', 'Open an alert from level'), alertMin)),
        h('fieldset.th-group', h('legend', 'Automatic transaction status'),
          h('label.th-row', h('span', 'REVIEW from risk level'), reviewSel),
          h('label.th-row', h('span', 'BLOCKED from risk level'), blockSel),
          h('p.muted.small', 'Below the REVIEW level the status is APPROVED. Manual decisions are never changed by detection. Recommended hybrid policy: high risk → REVIEW with escalation and two approvers; only critical → BLOCKED.')),
        weights),
      editable ? h('div.form-actions.sticky-actions', reason, reset, save) : null,
      versionsBox);
    api.get('/api/admin/detection-settings/versions').then((vs) => mount(versionsBox, section('Configuration history', vs.length
      ? dataTable({ dense: true, rows: vs, columns: [
        { label: 'Version', primary: true, render: (v) => h('strong.mono', `cfg${v.version}`) },
        { label: 'When', render: (v) => dateTime(v.created_at) },
        { label: 'Requested by', render: (v) => v.created_by || '—' },
        { label: 'Approved by', render: (v) => v.approved_by || h('span.muted', '—') },
      ] })
      : h('p.muted', 'Defaults in use (version 0). Every saved change gets a version, recorded on each assessment.')))).catch(() => {});
  });
}

// ------------------------------------------------------------------ legal forms
function legalForms(el) {
  const editable = can('settings:manage');
  withData(el, () => api.get('/api/admin/legal-forms'), (rows) => {
    append(el, 
      h('div.section-bar', h('div', h('h3', 'Legal forms'), h('p.muted.small', 'legal_form is a class: organizations must use one of these values. The reference documents do not list them, so they are maintained here.')),
        editable ? button('Add legal form', { variant: 'primary', iconName: 'plus', size: 'sm', onClick: () => lfForm(null, () => legalForms(el)) }) : null),
      dataTable({
        rows,
        columns: [
          { label: 'Code', primary: true, render: (r) => h('strong.mono', r.code) },
          { label: 'Label', render: (r) => r.label },
          { label: 'Description', hideMobile: true, render: (r) => h('span.muted', r.description || '—') },
          { label: 'Organizations', align: 'right', render: (r) => num(r.org_count) },
          { label: '', render: (r) => editable ? h('span.row-actions',
            button('Edit', { size: 'sm', variant: 'ghost', onClick: () => lfForm(r, () => legalForms(el)) }),
            button('Delete', { size: 'sm', variant: 'danger-ghost', disabled: r.org_count > 0, title: r.org_count ? 'In use' : null, onClick: async () => {
              if (!(await confirmDialog({ title: `Delete ${r.code}?`, text: 'This legal form will no longer be available.', confirmLabel: 'Delete', danger: true }))) return;
              try { await api.del(`/api/admin/legal-forms/${encodeURIComponent(r.code)}`); toast('Deleted'); await loadReference(); legalForms(el); } catch (e) { toast(e.message, 'error'); }
            } })) : null },
        ],
        empty: emptyState({ iconName: 'org', title: 'No legal forms defined', text: editable ? 'Add the legal forms your institution uses (for example SARL, SPA, EURL) before creating organizations.' : 'An administrator must define legal forms before organizations can be created.' }),
      }));
  });
}

function lfForm(existing, done) {
  const editing = !!existing;
  const form = createForm([
    { name: 'code', label: 'Code', required: true, disabled: editing, max: 20 },
    { name: 'label', label: 'Label', required: true, max: 120 },
    { name: 'description', label: 'Description', type: 'textarea', max: 300 },
  ], existing || {}, { columns: 1 });
  const banner = formBanner();
  const save = button('Save', { variant: 'primary', onClick: async () => {
    try {
      const v = form.values();
      await submitWith(form, save, banner, () => (editing ? api.put(`/api/admin/legal-forms/${encodeURIComponent(existing.code)}`, v) : api.post('/api/admin/legal-forms', v)));
      d.close(); toast('Legal form saved'); await loadReference(); done();
    } catch { /* shown */ }
  } });
  const d = dialog({ title: editing ? `Edit ${existing.code}` : 'New legal form', width: 460, body: [banner, form.el], footer: [button('Cancel', { onClick: () => d.close() }), save] });
}

function clearEl(el) { el.replaceChildren(); return el; }

// ------------------------------------------------------------------ audit log
function audit(el) {
  let pageNo = 1;
  let action = '';
  const host = h('div');
  const sel = h('select.input', { 'aria-label': 'Action', on: { change: (e) => { action = e.target.value; pageNo = 1; load(); } } },
    [['', 'All actions'], ['auth', 'Sign-ins'], ['user', 'Users'], ['transaction', 'Transactions'], ['alert', 'Alerts'], ['staff', 'Staff'],
      ['settings', 'Settings'], ['data', 'Imports'], ['detection', 'Detection runs'], ['portal', 'Customer portal'], ['customer', 'Customer access'], ['api_client', 'API clients'],
      ['bank_api', 'Bank API'], ['pending_action', 'Approvals (four-eyes)'], ['bank', 'Banks'], ['system', 'System']].map(([v, l]) => h('option', { value: v }, l)));
  const verify = session.account.bank ? null : button('Verify integrity', { size: 'sm', iconName: 'shield', onClick: async () => {
    try {
      const r = await api.get('/api/admin/audit/verify');
      if (r.ok) toast(`Audit chain intact: ${num(r.checked)} entries verified.`, 'success', { title: 'Integrity verified' });
      else toast(`Audit chain broken at entry ${r.broken_at} (${r.problem}). Investigate immediately.`, 'error', { title: 'Tampering detected' });
    } catch (e) { toast(e.message, 'error'); }
  } });
  el.append(h('div.section-bar', h('h3', 'Audit log'), h('div.row-actions', sel, verify)),
    h('p.muted.small', 'Every entry is chained to the previous one with a keyed hash: editing, deleting or inserting an entry breaks the chain.'), host);
  function load() {
    withData(host, () => api.get('/api/admin/audit', { action, page: pageNo }), (r) => host.appendChild(dataTable({
      dense: true, rows: r.items,
      columns: [
        { label: 'When', primary: true, render: (a) => dateTime(a.created_at) },
        { label: 'Who', render: (a) => h('span', a.username || h('span.muted', '—'), a.actor_type && a.actor_type !== 'staff' ? h('span.tl-src', a.actor_type) : null) },
        { label: 'Action', render: (a) => actionLabel(a.action) },
        { label: 'Target', render: (a) => (a.entity ? h('span.mono', `${a.entity}${a.entity_id ? ' ' + a.entity_id : ''}`) : '—') },
        { label: 'IP', hideMobile: true, render: (a) => h('span.mono.muted', a.ip || '—') },
        { label: 'Details', hideMobile: true, render: (a) => (a.details ? h('code.details', a.details.length > 90 ? a.details.slice(0, 90) + '…' : a.details) : '—') },
      ],
      page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
      empty: emptyState({ compact: true, title: 'No entries' }),
    })));
  }
  load();
}
