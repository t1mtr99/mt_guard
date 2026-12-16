// Administration views added with dual control, banks, machine API and operations.
import { h, icon, append } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { can, session } from '../lib/state.js';
import { dataTable } from '../components/table.js';
import { button, dialog, emptyState, withData, section, toast, confirmDialog, dl } from '../components/ui.js';
import { num, dateTime, relative, dzd } from '../lib/format.js';
import { t } from '../lib/i18n.js';

const reload = (el, fn) => { el.replaceChildren(); fn(el); };

function secretBox(label, value) {
  return h('div.secret-row', h('div.field-label', label), h('code.secret.token', value),
    button('Copy', { size: 'sm', variant: 'ghost', onClick: async () => {
      try { await navigator.clipboard.writeText(value); toast('Copied to the clipboard', 'info'); } catch { toast('Copy it by hand.', 'warning'); }
    } }));
}

function showSecrets(result, done) {
  const rows = [];
  if (result.token) rows.push(secretBox('Bearer token', result.token));
  if (result.client_uid) rows.push(h('div.secret-row', h('div.field-label', 'client_id'), h('code.secret', result.client_uid)));
  if (result.client_secret) rows.push(secretBox('client_secret', result.client_secret));
  if (result.signing_secret) rows.push(secretBox('Signing secret (HMAC)', result.signing_secret));
  if (!rows.length) { done(); return; }
  const d = dialog({ title: 'Copy the secrets now', width: 620,
    body: [h('p.warn-note', icon('alert'), ' They are shown only once and are not stored in readable form.'), ...rows,
      result.previous_valid_until ? h('p.muted.small', `Previous secrets stay valid until ${dateTime(result.previous_valid_until)}.`) : null],
    footer: [button('I stored them safely', { variant: 'primary', onClick: () => { d.close(); done(); } })] });
}

// ------------------------------------------------------------------ four-eyes approvals
export function approvalsSection(el) {
  let filter = 'pending';
  const host = h('div');
  const tabs = h('div.seg', [['pending', 'Waiting'], ['', 'All']].map(([k, l]) => h(`button${k === filter ? '.active' : ''}`, { type: 'button', on: { click: (e) => {
    filter = k; tabs.querySelectorAll('button').forEach((b) => b.classList.remove('active')); e.currentTarget.classList.add('active'); load();
  } } }, l)));
  el.append(h('div.section-bar', h('div', h('h3', 'Pending approvals'),
    h('p.muted.small', 'Sensitive operations take effect only after a second administrator approves them (four-eyes principle). Requests expire after 24 hours.')), tabs), host);
  const load = () => withData(host, () => api.get('/api/admin/pending-actions', filter ? { status: filter } : {}), (rows) => host.appendChild(dataTable({
    rows,
    columns: [
      { label: 'Request', primary: true, render: (a) => h('div', h('strong', a.label), h('div.muted.small', a.target ? `${a.action_type} · ${a.target}` : a.action_type)) },
      { label: 'Requested by', render: (a) => h('div', a.requested_by_name, h('div.muted.small', relative(a.requested_at))) },
      { label: 'Reason', render: (a) => h('span', a.reason) },
      { label: 'State', render: (a) => h(`span.chip.pa-${a.status}`, { pending: 'Waiting', executed: 'Approved', rejected: 'Rejected', expired: 'Expired', failed: 'Failed' }[a.status]) },
      { label: '', render: (a) => (a.status === 'pending' ? h('span.row-actions',
        button('Details', { size: 'sm', variant: 'ghost', onClick: () => dialog({ title: a.label, width: 560,
          body: [dl([['Requested by', a.requested_by_name], ['When', dateTime(a.requested_at)], ['Expires', dateTime(a.expires_at)], ['Reason', a.reason]]),
            h('pre.payload', JSON.stringify(a.payload, null, 2))] }) }),
        a.mine ? h('span.muted.small', 'Your request — another administrator must decide') : [
          button('Reject', { size: 'sm', variant: 'danger-ghost', onClick: async () => {
            if (!(await confirmDialog({ title: 'Reject this request?', text: a.label, confirmLabel: 'Reject', danger: true }))) return;
            try { await api.post(`/api/admin/pending-actions/${a.action_id}/reject`, {}); toast('Request rejected'); load(); } catch (e) { toast(e.message, 'error'); }
          } }),
          button('Approve', { size: 'sm', variant: 'primary', onClick: async () => {
            if (!(await confirmDialog({ title: 'Approve and execute?', text: `${t(a.label)} — ${a.reason}`, confirmLabel: 'Approve' }))) return;
            try {
              const r = await api.post(`/api/admin/pending-actions/${a.action_id}/approve`, {});
              toast('Approved and executed');
              showSecrets(r.result || {}, load);
            } catch (e) { toast(e.message, 'error'); }
          } })]) : (a.decided_by_name ? h('span.muted.small', `${a.decided_by_name} · ${relative(a.decided_at)}`) : null)) },
    ],
    empty: emptyState({ compact: true, iconName: 'check', title: filter ? 'Nothing waiting for approval' : 'No requests yet' }),
  })));
  load();
}

// ------------------------------------------------------------------ banks (tenants)
export function banksSection(el) {
  const platform = !session.account.bank;
  withData(el, () => api.get('/api/admin/banks'), (rows) => {
    append(el,
      h('div.section-bar', h('div', h('h3', 'Banks'),
        h('p.muted.small', 'Each bank is a separate tenant: its staff, customers, transactions and API clients are isolated from other banks.')),
      platform && can('banks:manage') ? button('Add bank', { variant: 'primary', iconName: 'plus', size: 'sm', onClick: () => bankForm(() => reload(el, banksSection)) }) : null),
      dataTable({
        rows,
        columns: [
          { label: 'Bank', primary: true, render: (b) => h('div', h('strong', { dataset: { noI18n: '' } }, b.name), h('div.mono.small', b.bank_id)) },
          { label: 'Customers', align: 'right', render: (b) => num(b.customers) },
          { label: 'Staff', align: 'right', render: (b) => num(b.staff) },
          { label: 'Webhook', render: (b) => (b.webhook_url ? h('span.mono.small', b.webhook_url) : h('span.muted', 'Not set')) },
          { label: 'State', render: (b) => (b.is_active ? 'Active' : h('span.muted', 'Disabled')) },
          { label: '', render: (b) => h('span.row-actions',
            button('Webhook', { size: 'sm', variant: 'ghost', onClick: () => webhookForm(b, () => reload(el, banksSection)) }),
            platform && can('banks:manage') ? button(b.is_active ? 'Disable' : 'Enable', { size: 'sm', variant: b.is_active ? 'danger-ghost' : 'ghost', onClick: async () => {
              if (b.is_active && !(await confirmDialog({ title: 'Disable this bank?', text: 'Its staff are signed out and its API clients are revoked immediately.', confirmLabel: 'Disable', danger: true }))) return;
              try { await api.put(`/api/admin/banks/${encodeURIComponent(b.bank_id)}`, { is_active: !b.is_active }); toast('Bank updated'); reload(el, banksSection); } catch (e) { toast(e.message, 'error'); }
            } }) : null) },
        ],
        empty: emptyState({ compact: true, iconName: 'bank', title: 'No banks yet', text: 'Without banks every record belongs to the platform. Add banks to isolate their data.' }),
      }));
  });
}

function bankForm(done) {
  const id = h('input.input', { maxlength: 32, placeholder: 'BANK-A', id: 'bk-id' });
  const name = h('input.input', { maxlength: 120, id: 'bk-name' });
  const err = h('div.form-banner', { role: 'alert', hidden: true });
  const d = dialog({ title: 'New bank', width: 460, body: [err,
    h('div.field', h('label.field-label', { for: 'bk-id' }, 'Bank ID'), id, h('div.field-hint', 'Capital letters, digits, - or _.')),
    h('div.field.mt', h('label.field-label', { for: 'bk-name' }, 'Name'), name)],
  footer: [button('Cancel', { onClick: () => d.close() }), button('Create', { variant: 'primary', onClick: async () => {
    try { await api.post('/api/admin/banks', { bank_id: id.value.trim(), name: name.value.trim() }); d.close(); toast('Bank created'); done(); }
    catch (e) { err.hidden = false; err.textContent = `${e.message} ${Object.values(e.fields || {}).join(' ')}`; }
  } })] });
}

function webhookForm(b, done) {
  const url = h('input.input', { type: 'url', placeholder: 'https://…', value: b.webhook_url || '', id: 'wh-url' });
  const err = h('div.form-banner', { role: 'alert', hidden: true });
  const d = dialog({ title: 'Decision webhook', width: 520, body: [err,
    h('p.muted.small', 'MTGUARD notifies the bank when a decision or an execution changes. Each call is signed: X-AMLG-Signature: t=<time>,v1=HMAC-SHA256(secret, "<time>." + body). Only public HTTPS addresses are accepted.'),
    h('div.field.mt', h('label.field-label', { for: 'wh-url' }, 'HTTPS endpoint'), url)],
  footer: [button('Cancel', { onClick: () => d.close() }), button('Save', { variant: 'primary', onClick: async () => {
    try {
      const r = await api.put(`/api/admin/banks/${encodeURIComponent(b.bank_id)}/webhook`, { url: url.value.trim() });
      d.close();
      const s = dialog({ title: 'Webhook signing secret', width: 560, body: [h('p.warn-note', icon('alert'), ' Shown once.'), secretBox('Signing secret', r.signing_secret)],
        footer: [button('Done', { variant: 'primary', onClick: () => { s.close(); done(); } })] });
    } catch (e) { err.hidden = false; err.textContent = `${e.message} ${Object.values(e.fields || {}).join(' ')}`; }
  } })] });
}

// ------------------------------------------------------------------ machine API clients
export function apiClientsSection(el) {
  withData(el, async () => {
    const [data, banks] = await Promise.all([api.get('/api/admin/api-clients'), api.get('/api/admin/banks').catch(() => [])]);
    return { ...data, banks };
  }, ({ clients, scopes, banks }) => {
    append(el,
      h('div.section-bar', h('div', h('h3', 'API clients'),
        h('p.muted.small', 'Machine-to-machine access for banks (OAuth 2.0 client credentials, signed requests, least-privilege scopes). Humans never use these credentials; codes from authenticator apps are never used between systems.')),
      button('New client', { variant: 'primary', iconName: 'plus', size: 'sm', onClick: () => clientForm(scopes, banks, () => reload(el, apiClientsSection)) })),
      dataTable({
        rows: clients,
        columns: [
          { label: 'Client', primary: true, render: (c) => h('div', h('strong', c.name), h('div.mono.small', c.client_uid || `amlg_…${c.token_hint}`)) },
          { label: 'Type', render: (c) => (c.auth_type === 'oauth2' ? 'OAuth2 + HMAC' : h('span', 'Legacy token ', h('span.chip.chip-quiet', 'deprecated'))) },
          { label: 'Bank', render: (c) => (c.bank_id ? h('span.mono', c.bank_id) : h('span.muted', 'Platform')) },
          { label: 'Scopes', render: (c) => h('span.chips', c.scopes.map((s) => h('span.chip.chip-quiet.mono', s))) },
          { label: 'Last used', render: (c) => (c.last_used_at ? relative(c.last_used_at) : h('span.muted', 'Never')) },
          { label: 'State', render: (c) => (c.is_active ? h('span', 'Active', c.mtls ? h('span.chip', 'mTLS') : null) : h('span.muted', 'Revoked')) },
          { label: '', render: (c) => (c.is_active ? h('span.row-actions',
            c.auth_type === 'oauth2' ? button('Rotate', { size: 'sm', variant: 'ghost', onClick: async () => {
              if (!(await confirmDialog({ title: 'Rotate the secrets?', text: 'New secrets are issued; the previous ones keep working for 24 hours.', confirmLabel: 'Rotate' }))) return;
              try {
                const r = await api.post(`/api/admin/api-clients/${c.client_id}/rotate`, { reason: 'Scheduled rotation' });
                if (r.status === 'pending') { toast('Rotation requested. A second administrator must approve it.', 'info', { title: 'Waiting for approval' }); return; }
                showSecrets(r.result, () => reload(el, apiClientsSection));
              } catch (e) { toast(e.message, 'error'); }
            } }) : null,
            button('Revoke', { size: 'sm', variant: 'danger-ghost', onClick: async () => {
              if (!(await confirmDialog({ title: 'Revoke this client?', text: 'Requests with its credentials and tokens are refused immediately.', confirmLabel: 'Revoke', danger: true }))) return;
              try { await api.post(`/api/admin/api-clients/${c.client_id}/revoke`); toast('Client revoked'); reload(el, apiClientsSection); } catch (e) { toast(e.message, 'error'); }
            } })) : null) },
        ],
        empty: emptyState({ compact: true, iconName: 'link', title: 'No API clients', text: 'Create one for each bank system that submits transactions or executes payments.' }),
      }),
      section('Integration summary', h('ol.steps.small',
        h('li', h('code', 'POST /api/bank/oauth/token'), ' — grant_type=client_credentials → 15-minute bearer token.'),
        h('li', 'Every call: ', h('code', 'X-AMLG-Timestamp'), ', ', h('code', 'X-AMLG-Nonce'), ', ', h('code', 'X-AMLG-Signature: v1=HMAC'), ' — replayed or unsigned requests are refused.'),
        h('li', 'POST calls also need ', h('code', 'Idempotency-Key'), '.'),
        h('li', h('code', 'POST /api/bank/v1/transactions'), ' → decision · ', h('code', '…/authorize'), ' → execution starts once · ', h('code', '…/execution'), ' → executed / failed / reversed.'))));
  });
}

function clientForm(scopes, banks, done) {
  const platform = !session.account.bank;
  const name = h('input.input', { maxlength: 80, id: 'ac-name', placeholder: 'Core banking' });
  const type = h('select.input', { id: 'ac-type' }, h('option', { value: 'oauth2' }, 'OAuth2 + signed requests (recommended)'), h('option', { value: 'legacy_token' }, 'Legacy bearer token (processing gate only)'));
  const bank = platform ? h('select.input', { id: 'ac-bank' }, h('option', { value: '' }, '—'), banks.map((b) => h('option', { value: b.bank_id }, b.name))) : null;
  const boxes = Object.entries(scopes).map(([k, label]) => h('label.check', h('input', { type: 'checkbox', value: k, checked: k === 'transactions:read' || k === 'transactions:submit' }), h('span', h('code', k), ' — ', label)));
  const mtls = h('input.input.mono', { maxlength: 128, placeholder: 'SHA-256 fingerprint (optional)', id: 'ac-mtls' });
  const reason = h('input.input', { maxlength: 300, id: 'ac-reason', placeholder: 'Why is this client needed?' });
  const err = h('div.form-banner', { role: 'alert', hidden: true });
  const d = dialog({ title: 'New API client', width: 600, body: [err,
    h('div.field', h('label.field-label', { for: 'ac-name' }, 'Name'), name),
    h('div.field.mt', h('label.field-label', { for: 'ac-type' }, 'Authentication'), type),
    bank ? h('div.field.mt', h('label.field-label', { for: 'ac-bank' }, 'Bank'), bank) : null,
    h('fieldset.th-group.mt', h('legend', 'Scopes (least privilege)'), boxes),
    h('div.field.mt', h('label.field-label', { for: 'ac-mtls' }, 'Client certificate (mTLS)'), mtls,
      h('div.field-hint', 'When set, the reverse proxy must present this verified client certificate.')),
    h('div.field.mt', h('label.field-label', { for: 'ac-reason' }, 'Reason'), reason)],
  footer: [button('Cancel', { onClick: () => d.close() }), button('Create', { variant: 'primary', onClick: async () => {
    const body = { name: name.value.trim(), auth_type: type.value, scopes: boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => i.value),
      reason: reason.value.trim() || 'New integration' };
    if (bank?.value) body.bank_id = bank.value;
    if (mtls.value.trim()) body.mtls_fingerprint = mtls.value.trim();
    try {
      const r = await api.post('/api/admin/api-clients', body);
      d.close();
      if (r.status === 'pending') { toast('Request sent. The secrets are shown to the administrator who approves it.', 'info', { title: 'Waiting for approval' }); done(); return; }
      showSecrets(r.result, done);
    } catch (e) { err.hidden = false; err.textContent = `${e.message} ${Object.values(e.fields || {}).join(' ')}`; }
  } })] });
}

// ------------------------------------------------------------------ system
const JOB_LABEL = { qr_lifecycle: 'QR lifecycle', backup: 'Database backup', verify_audit: 'Audit chain check', webhooks: 'Webhook delivery', audit_export: 'External audit copy' };

export function systemSection(el) {
  withData(el, () => api.get('/api/admin/system'), (s) => {
    const sec = s.security;
    const flag = (ok, on = 'On', off = 'Off') => (ok ? h('span.ok-note', icon('check', 14), on) : h('span.warn-note', icon('alert', 14), off));
    append(el,
      section('Operating mode', h('div',
        h(`p.mode-pill.mode-${s.mode}`, s.real_mode ? 'Real banking mode' : 'Simulation mode'),
        h('p.muted', s.real_mode
          ? 'Decisions are used by an authorised, reviewed bank integration. Execution happens in the bank.'
          : 'No real bank is connected. Executions are simulated and no money moves. Real banking mode needs an authorised bank integration, sandbox tests and a legal and security review; the server refuses to start in that mode otherwise.'))),
      section('Security posture', dl([
        ['Two-factor for every account', flag(sec.two_factor_mandatory, 'Mandatory', 'Optional')],
        ['Two-person approval (dual control)', flag(sec.dual_control)],
        ['Secure cookies (HTTPS only)', flag(sec.secure_cookies)],
        ['Trusted devices', h('span', String(sec.trusted_device_days), ' ', 'days')],
        ['Step-up validity', h('span', String(sec.stepup_minutes), ' ', 'min')],
        ['Encryption key', (() => {
          const k = sec.key || {};
          if (k.source === 'env') return h('span.ok-note', icon('check', 14), 'Environment / secrets manager (AMLG_SECRET_KEY)');
          if (k.source === 'file' && k.outside_database_folder && k.private) return h('span.ok-note', icon('check', 14), 'Separate key file (owner-only)', h('span.muted.small', ` · ${k.location}`));
          return h('span.warn-note', icon('alert', 14), k.private === false ? 'Key file readable by other accounts' : 'Key file next to the database (development) — run manage.py key-move');
        })()],
        ['Key fingerprint', h('span.mono.small', sec.key?.fingerprint || '—')],
        ['Database file permissions', flag(sec.database_file_private, 'Owner only', `Too open (${sec.database_file_permissions})`)],
        ['External audit copy', (() => {
          const ae = sec.audit_export || {};
          if (!ae.configured) return h('span.warn-note', icon('alert', 14), 'Not configured (AMLG_AUDIT_FILE / AMLG_AUDIT_SYSLOG)');
          return h('div', Object.entries(ae.sinks).map(([name, st]) => h('div', st.last_error
            ? h('span.warn-note', icon('alert', 14), `${name === 'syslog' ? 'Syslog over TLS' : 'Append-only file'}: delivery failing — ${st.last_error}`)
            : st.pending_entries > 0 ? h('span.warn-note', icon('alert', 14), `${name === 'syslog' ? 'Syslog over TLS' : 'Append-only file'}: ${st.pending_entries} entries waiting`)
              : h('span.ok-note', icon('check', 14), `${name === 'syslog' ? 'Syslog over TLS' : 'Append-only file'}: up to date`, st.last_success_at ? h('span.muted.small', ` · ${dateTime(st.last_success_at)}`) : null))));
        })()],
        ['Trusted reverse proxies', sec.proxy?.trusted?.length
          ? (sec.proxy.explicit ? h('span.ok-note', icon('check', 14), sec.proxy.trusted.join(', ')) : h('span.warn-note', icon('alert', 14), `${sec.proxy.trusted.join(', ')} (implicit — set AMLG_TRUSTED_PROXY_IPS)`))
          : h('span', 'None — forwarded headers are ignored')],
        ['HTTPS enforced (redirect)', flag(sec.https?.force_https, 'Enabled', 'Not enforced')],
        ['This page was loaded over HTTPS', flag(sec.https?.this_request_https, 'Yes', 'No')],
        ['HSTS', sec.https?.hsts_max_age > 0 ? h('span.ok-note', icon('check', 14), `max-age ${num(sec.https.hsts_max_age)} s${sec.https.hsts_include_subdomains ? ' · includeSubDomains' : ''}${sec.https.hsts_preload ? ' · preload' : ''}`)
          : h('span.warn-note', icon('alert', 14), 'Off (enable after HTTPS is verified)')],
        ['Job failure alerts', flag(sec.alert_webhook, 'Webhook configured', 'Log and audit only (AMLG_ALERT_WEBHOOK not set)')],
      ])),
      section('Scheduled jobs', s.jobs.length ? dataTable({
        dense: true, rows: s.jobs,
        columns: [
          { label: 'Job', primary: true, render: (j) => JOB_LABEL[j.job] || j.job },
          { label: 'Last run', render: (j) => dateTime(j.finished_at || j.started_at) },
          { label: 'Result', render: (j) => (j.ok === 0 ? h('span.warn-note', icon('alert', 14), 'Failed') : j.overdue ? h('span.warn-note', icon('alert', 14), 'Overdue')
            : j.ok === 1 ? h('span.ok-note', icon('check', 14), 'Succeeded') : h('span.muted', 'Running')) },
          { label: 'Attempts', align: 'right', hideMobile: true, render: (j) => num(j.attempts) },
          { label: 'Last success', hideMobile: true, render: (j) => (j.last_success ? dateTime(j.last_success) : '—') },
        ],
      }) : h('p.muted', 'No scheduled job has run yet. Start `python manage.py scheduler` (or the systemd timers in deploy/) so QR codes expire and backups run even when nobody uses the platform.')),
      section('Database', dl([
        ['Engine', s.database.engine], ['Integrity check', s.database.quick_check === 'ok' ? h('span.ok-note', icon('check', 14), 'ok') : s.database.quick_check],
        ['Migrations', h('span.mono.small', s.database.migrations.join(', '))], ['Size', `${num(Math.round((s.database.size_bytes || 0) / 1024))} KB`],
        ['Transactions', num(s.counts.transactions)], ['Banks', num(s.counts.banks)], ['Open alerts', num(s.counts.open_alerts)],
        ['Waiting approvals', num(s.counts.pending_actions)], ['Webhooks to deliver', num(s.counts.webhooks_pending)],
        ['Active QR codes', num(s.counts.qr_active)], ['Products without an active QR code', num(s.counts.products_without_active_qr)],
        ['Backups kept', num(s.backups.keep)],
      ]), { aside: button('Back up now', { size: 'sm', iconName: 'download', onClick: async () => {
        try {
          const r = await api.post('/api/admin/backup');
          toast(r.restore_test.ok ? `Backup ${r.file} created and verified by a restore test.` : `Backup ${r.file} failed its restore test.`, r.restore_test.ok ? 'success' : 'error');
        } catch (e) { toast(e.message, 'error'); }
      } }) }),
      section('Detection', dl([
        ['Active detector', s.detection.active_detector === 'rules' ? 'Rule-based baseline (explainable)' : 'Trained model'],
        ['Configuration version', `cfg${s.detection.config_version}`],
        ['Model integrity', s.detection.model.integrity === 'verified' ? h('span.ok-note', icon('check', 14), 'Verified (SHA-256 pin)') : h('span.muted', s.detection.model.message || '—')],
      ])),
      section('Customer limits', dl([
        ['Daily amount per customer', dzd(s.limits.portal_daily_amount_dzd)], ['Daily payments per customer', num(s.limits.portal_daily_count)],
        ['Code required from', dzd(s.limits.portal_stepup_amount_dzd)], ['Two approvers from', dzd(s.limits.dual_approval_amount_dzd)],
      ])));
  });
}
