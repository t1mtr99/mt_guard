// Mandatory two-factor enrolment (shown after sign-in until 2FA is on) and the staff Security Center.
import { h, mount } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { session, setSession } from '../lib/state.js';
import { brandLogo } from '../components/brand.js';
import { prefsControl } from '../lib/prefs.js';
import { button, toast } from '../components/ui.js';
import { STAFF_EP, enrolWizard, recoveryCodes, securityCenter } from '../components/security-center.js';

export function enrolmentView({ onDone, onLogout }) {
  document.title = 'Two-factor setup · MTGUARD';
  const box = h('div');
  const start = button('Start setup', { variant: 'primary', onClick: async () => {
    try {
      await enrolWizard(box, { api, ep: STAFF_EP, label: session.account.username, onEnabled: (r) => {
        setSession(r);
        mount(box, recoveryCodes(r.recovery_codes), h('div.form-actions', button('I saved them — continue', { variant: 'primary', onClick: onDone })));
      } });
    } catch (e) { toast(e.message, 'error'); }
  } });
  mount(box, h('p', 'Two-factor authentication is mandatory on this platform. Until it is set up, your account can only open this page.'),
    h('div.form-actions', start));
  mount(document.getElementById('app'), h('div.login',
    h('div.login-side',
      h('div.brand.brand-lg', brandLogo('white'), h('div.brand-sub', 'Fraud intelligence')),
      h('p.login-claim', 'Protect your account with a second factor.'),
      h('p.muted-inverse', 'A password alone is not enough to reach financial data. You will enter a 6-digit code from your phone when you sign in and before sensitive operations.')),
    h('div.login-main', h('div.login-top', prefsControl()),
      h('div.login-card.login-card-wide', h('h1', 'Set up two-factor authentication'),
        h('p.muted', `Signed in as ${session.account.username}.`), box,
        h('p.login-alt', h('a', { href: '#', on: { click: (e) => { e.preventDefault(); onLogout(); } } }, 'Sign out'))))));
}

export function staffSecurity(el, logout) {
  securityCenter(el, { api, ep: STAFF_EP, label: session.account.username, onSignedOutEverywhere: logout });
}
