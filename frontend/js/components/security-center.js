// Two-factor enrolment and Security Center, shared by the staff app and the customer portal.
import { h, icon, mount } from '../lib/dom.js';
import { button, confirmDialog, dialog, section, toast, withData } from './ui.js';
import { dateTime, relative, actionLabel } from '../lib/format.js';

export const STAFF_EP = {
  status: '/api/auth/2fa', setup: '/api/auth/2fa/setup', enable: '/api/auth/2fa/enable', recovery: '/api/auth/2fa/recovery-codes',
  security: '/api/auth/security', session: (id) => `/api/auth/sessions/${id}/revoke`, others: '/api/auth/sessions/revoke-others',
  logoutAll: '/api/auth/logout-all', device: (id) => `/api/auth/devices/${id}/revoke`, devices: '/api/auth/devices/revoke-all',
};
export const CUSTOMER_EP = {
  status: '/api/portal/auth/2fa', setup: '/api/portal/auth/2fa/setup', enable: '/api/portal/auth/2fa/enable',
  recovery: '/api/portal/auth/2fa/recovery-codes', security: '/api/portal/security',
  session: (id) => `/api/portal/security/sessions/${id}/revoke`, others: '/api/portal/security/sessions/revoke-others',
  logoutAll: '/api/portal/security/logout-all', device: (id) => `/api/portal/security/devices/${id}/revoke`,
  devices: '/api/portal/security/devices/revoke-all', disable: '/api/portal/auth/2fa/disable',
};

export function recoveryCodes(codes) {
  return h('div.recovery', h('strong', 'Recovery codes — save them now'),
    h('p.muted.small', 'Each code works once if you lose your phone. They will not be shown again.'),
    h('ul.codes', codes.map((c) => h('li', h('code', c)))),
    button('Copy codes', { size: 'sm', variant: 'ghost', iconName: 'download', onClick: async () => {
      try { await navigator.clipboard.writeText(codes.join('\n')); toast('Copied to the clipboard', 'info'); } catch { toast('Copy them by hand.', 'warning'); }
    } }));
}

/** Setup steps inside `box`: key -> code -> recovery codes. `onEnabled(response)` after success. */
export async function enrolWizard(box, { api, ep, label, onEnabled }) {
  const s1 = await api.post(ep.setup);
  const code = h('input.input.otp-input', { inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, placeholder: '123456', id: 'tfa-code' });
  const err = h('div.form-banner', { role: 'alert', hidden: true });
  const confirm = button('Confirm and turn on', { variant: 'primary', onClick: async () => {
    confirm.disabled = true;
    try {
      const r = await api.post(ep.enable, { code: code.value.trim() });
      await onEnabled(r);
    } catch (e) { err.hidden = false; err.textContent = e.message; code.value = ''; code.focus(); }
    finally { confirm.disabled = false; }
  } });
  code.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); confirm.click(); } });
  mount(box,
    h('ol.steps',
      h('li', 'Install an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 2FAS…).'),
      h('li', 'Add an account with “Enter a setup key”: ', h('span.muted', 'account '), h('b', { dataset: { noI18n: '' } }, label),
        h('code.secret', s1.secret.replace(/(.{4})/g, '$1 ').trim()), h('span.muted.small', 'Time-based, 6 digits, 30 seconds.')),
      h('li', 'On a phone, you can open the setup link directly: ', h('a.otp-link', { href: s1.otpauth_uri }, 'Open in authenticator app')),
      h('li', 'Enter the 6-digit code the app shows.')),
    err, h('div.field.mt', h('label.field-label', { for: 'tfa-code' }, 'Code from the app'), code),
    h('div.form-actions', confirm));
  code.focus();
}

/** Security Center: 2FA state, recovery codes, sessions, trusted devices, sign-in history. */
export function securityCenter(el, { api, ep, label, onSignedOutEverywhere, optional = false }) {
  withData(el, () => api.get(ep.security), (sc) => {
    const tfa = sc.two_factor;
    const tfaBox = h('div.narrow');
    const drawTfa = () => mount(tfaBox,
      tfa.enabled
        ? h('p.ok-note', icon('shield'), ' Two-factor authentication is on', tfa.enabled_at ? h('span.muted.small', ` · ${dateTime(tfa.enabled_at)}`) : null)
        : optional ? h('p', 'Optional. With it, signing in and confirming payments also asks for a 6-digit code from an app on your phone, so a stolen password is not enough.')
          : h('p.warn-note', icon('alert'), ' Two-factor authentication is not set up.'),
      tfa.enabled ? h('p.muted.small', `${tfa.recovery_codes_left} recovery code(s) left.`) : null,
      h('div.form-actions',
        tfa.enabled ? button('New recovery codes', { size: 'sm', onClick: async () => {
          if (!(await confirmDialog({ title: 'Replace recovery codes?', text: 'Your current recovery codes stop working.', confirmLabel: 'Replace' }))) return;
          try {
            const r = await api.post(ep.recovery);
            const d = dialog({ title: 'New recovery codes', body: recoveryCodes(r.recovery_codes), footer: [button('I saved them', { variant: 'primary', onClick: () => { d.close(); securityCenter(el, { api, ep, label, onSignedOutEverywhere, optional }); } })] });
          } catch (e) { toast(e.message, 'error'); }
        } }) : null,
        button(tfa.enabled ? 'Replace authenticator' : 'Set up two-factor', { size: 'sm', variant: tfa.enabled ? 'secondary' : 'primary', onClick: async () => {
          try {
            await enrolWizard(tfaBox, { api, ep, label, onEnabled: (r) => {
              mount(tfaBox, h('p.ok-note', icon('check'), ' Two-factor authentication is on.'), recoveryCodes(r.recovery_codes),
                h('div.form-actions', button('Done', { variant: 'primary', onClick: () => location.reload() })));
            } });
          } catch (e) { toast(e.message, 'error'); }
        } }),
        tfa.enabled && optional ? button('Turn off', { size: 'sm', variant: 'danger-ghost', onClick: turnOff }) : null));
    const turnOff = () => {
      const pw = h('input.input', { type: 'password', autocomplete: 'current-password', maxlength: 200, id: 'tfa-off-pw' });
      const err = h('div.form-banner', { role: 'alert', hidden: true });
      const go = button('Turn off', { variant: 'danger', onClick: async () => {
        if (!pw.value) { pw.focus(); return; }
        go.disabled = true;
        try { await api.post(ep.disable, { password: pw.value }); d.close(); toast('Two-factor authentication turned off'); securityCenter(el, { api, ep, label, onSignedOutEverywhere, optional }); }
        catch (e) { err.hidden = false; err.textContent = e.fields?.password ? 'Current password is incorrect.' : e.message; }
        finally { go.disabled = false; }
      } });
      const d = dialog({ title: 'Turn off two-factor authentication?', width: 440,
        body: [h('p.dialog-text', 'Your password alone will open your account. Recovery codes stop working and your other sessions end. Passkeys are kept.'),
          err, h('div.field.mt', h('label.field-label', { for: 'tfa-off-pw' }, 'Password'), pw)],
        footer: [button('Cancel', { onClick: () => d.close() }), go] });
    };
    drawTfa();

    const sessions = h('ul.sec-list', sc.sessions.map((s) => h('li',
      h('div', h('strong', s.device), s.current ? h('span.chip.chip-ok', 'This session') : null,
        h('div.muted.small', `${s.ip || '—'} · `, relative(s.last_seen_at), ' · ', s.auth_method || '')),
      s.current ? null : button('Sign out', { size: 'sm', variant: 'ghost', onClick: async () => {
        try { await api.post(ep.session(s.session_id)); toast('Session ended'); securityCenter(el, { api, ep, label, onSignedOutEverywhere, optional }); } catch (e) { toast(e.message, 'error'); }
      } }))));
    const devices = sc.devices.length ? h('ul.sec-list', sc.devices.map((d) => h('li',
      h('div', h('strong', d.label || 'Device'), d.current ? h('span.chip.chip-ok', 'This device') : null,
        d.active ? h('span.chip', 'Trusted') : h('span.chip.chip-quiet', d.revoked_at ? 'Revoked' : 'Expired'),
        h('div.muted.small', 'Trusted ', dateTime(d.created_at), ' · ', d.active ? ['until ', dateTime(d.expires_at)] : (d.revoked_reason || ''))),
      d.active ? button('Revoke', { size: 'sm', variant: 'danger-ghost', onClick: async () => {
        try { await api.post(ep.device(d.device_id)); toast('Device no longer trusted'); securityCenter(el, { api, ep, label, onSignedOutEverywhere, optional }); } catch (e) { toast(e.message, 'error'); }
      } }) : null)))
      : h('p.muted', 'No trusted device. When you sign in, you can choose to trust a personal device for 7 days.');
    const history = h('ul.sec-hist', sc.history.slice(0, 15).map((e) => h('li',
      h('span', actionLabel(e.action)), h('span.muted.small', `${dateTime(e.created_at)} · ${e.ip || '—'}`))));
    el.append(
      section('Two-factor authentication', tfaBox),
      section('Active sessions', sessions, { aside: sc.sessions.length > 1 ? button('Sign out other sessions', { size: 'sm', onClick: async () => {
        try { const r = await api.post(ep.others); toast(`${r.revoked} session(s) ended`); securityCenter(el, { api, ep, label, onSignedOutEverywhere, optional }); } catch (e) { toast(e.message, 'error'); }
      } }) : null }),
      section('Trusted devices', [devices, h('p.muted.small.mt', `A trusted device skips the code at sign-in for exactly ${sc.trusted_device_days} days. It never skips the check for sensitive operations.`)],
        { aside: sc.devices.some((d) => d.active) ? button('Revoke all', { size: 'sm', variant: 'danger-ghost', onClick: async () => {
          try { await api.post(ep.devices); toast('All devices revoked'); securityCenter(el, { api, ep, label, onSignedOutEverywhere, optional }); } catch (e) { toast(e.message, 'error'); }
        } }) : null }),
      section('Recent sign-in activity', history.children.length ? history : h('p.muted', 'No activity yet.')),
      section('Lost access or suspicious activity?', h('div',
        h('p.muted', 'Sign out everywhere ends every session and removes all trusted devices. Then change your password.'),
        h('div.form-actions', button('Sign out everywhere', { variant: 'danger', onClick: async () => {
          if (!(await confirmDialog({ title: 'Sign out everywhere?', text: 'All sessions end, including this one, and no device stays trusted.', confirmLabel: 'Sign out everywhere', danger: true }))) return;
          try { await api.post(ep.logoutAll); } catch { /* signed out anyway */ }
          onSignedOutEverywhere();
        } })))));
  });
}
