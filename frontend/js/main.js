import { h, icon, mount } from './lib/dom.js';
import { api, onStepUp } from './lib/api.js';
import { session, setSession, can } from './lib/state.js';
import { route, fallback, start, navigate, dispatch } from './lib/router.js';
import { brandLogo, brandPrimary } from './components/brand.js';
import { mountMegu, unmountMegu } from './components/megu.js';
import { complianceOverviewPage, complianceCasesPage, complianceCasePage, complianceFindingsPage, complianceScreeningPage } from './pages/compliance.js';
import { initPrefs, adoptAccountPrefs, prefsControl } from './lib/prefs.js';
import { renderShell, page } from './components/shell.js';
import { emptyState, button, stepUpDialog } from './components/ui.js';
import { loadReference } from './main-ref.js';
import { dashboardPage } from './pages/dashboard.js';
import { transactionsPage, transactionDetailPage } from './pages/transactions.js';
import { usersPage, userDetailPage } from './pages/users.js';
import { alertsPage } from './pages/alerts.js';
import { riskPage } from './pages/risk.js';
import { productsPage, productDetailPage } from './pages/catalog.js';
import { devicesPage } from './pages/devices.js';
import { analyticsPage } from './pages/analytics.js';
import { settingsPage } from './pages/settings.js';
import { enrolmentView } from './pages/security.js';
import { bankConsolePage } from './pages/bank.js';

initPrefs();
onStepUp(() => stepUpDialog('/api/auth/step-up', api));
let started = false;

function loginView(message) {
  document.title = 'Sign in · MTGUARD';
  const err = h('div.form-banner', { role: 'alert', hidden: !message }, message || '');
  const user = h('input.input', { id: 'lg-user', name: 'username', autocomplete: 'username', required: true, maxlength: 40, autofocus: true });
  const pass = h('input.input', { id: 'lg-pass', name: 'password', type: 'password', autocomplete: 'current-password', required: true, maxlength: 200 });
  const otp = h('input.input', { id: 'lg-otp', name: 'otp', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 20, placeholder: '123456 or recovery code' });
  const trust = h('input', { type: 'checkbox', id: 'lg-trust' });
  const otpField = h('div.field', { hidden: true }, h('label.field-label', { for: 'lg-otp' }, 'Verification code'), otp,
    h('div.field-hint', 'From your authenticator app. Lost your phone? Use one of your recovery codes.'),
    h('label.check.mt', { for: 'lg-trust' }, trust, h('span', 'Trust this device for 7 days')),
    h('div.field-hint', 'Only on a personal, protected device. Sensitive operations still ask for a code.'));
  const submit = h('button.btn.btn-primary.btn-block', { type: 'submit' }, 'Sign in');
  const form = h('form.login-form', { on: { submit: async (e) => {
    e.preventDefault();
    submit.disabled = true;
    err.hidden = true;
    try {
      const me = await api.post('/api/auth/login', { username: user.value.trim(), password: pass.value,
        otp: otpField.hidden ? undefined : otp.value.trim(), trust_device: !otpField.hidden && trust.checked });
      setSession(me);
      await boot();
    } catch (ex) {
      if (ex.code === 'otp_required') {
        otpField.hidden = false;
        otp.focus();
        return;
      }
      err.hidden = false;
      err.textContent = ex.message;
      if (ex.code === 'otp_invalid') { otp.value = ''; otp.focus(); return; }
      pass.value = '';
      pass.focus();
    } finally { submit.disabled = false; }
  } } },
  h('div.field', h('label.field-label', { for: 'lg-user' }, 'Username'), user),
  h('div.field', h('label.field-label', { for: 'lg-pass' }, 'Password'), pass),
  otpField,
  err, submit);
  mount(document.getElementById('app'), h('div.login',
    h('div.login-side',
      h('div.brand.brand-lg', h('span.show-wide', brandPrimary('white')), h('span.show-narrow', brandLogo('white')),
        h('div.brand-sub', 'Financial security intelligence')),
      h('p.login-claim', 'Transaction monitoring, explainable risk scoring and alert investigation for instant payments.'),
      h('ul.login-points', ['Two-factor authentication for every account', 'Every score explained rule by rule',
        'Two-person approval of sensitive decisions', 'Tamper-evident audit trail'].map((t) => h('li', icon('check', 14), t)))),
    h('div.login-main', h('div.login-top', prefsControl()),
      h('div.login-card', h('h1', 'Bank administration'), h('p.muted', 'Use the staff account provided by your administrator.'), form,
        h('p.login-alt', h('a', { href: '/' }, 'Customers and businesses: go to the home page'))))));
  setTimeout(() => user.focus(), 50);
}

async function logout() {
  unmountMegu();
  try { await api.post('/api/auth/logout'); } catch { /* ignore */ }
  setSession(null);
  location.hash = '#/';
  loginView();
}

async function boot() {
  adoptAccountPrefs(session.account.preferences, (p) => api.put('/api/auth/preferences', p));
  if (session.account.mfa_enrollment_required) {
    enrolmentView({ onDone: async () => { setSession(await api.get('/api/auth/me')); await boot(); }, onLogout: logout });
    return;
  }
  await loadReference();
  renderShell(logout);
  if (can('data:read')) mountMegu({ owner: `staff:${session.account.account_id}` }); else unmountMegu();
  if (!started) {
    route('/', dashboardPage);
    route('/bank', bankConsolePage);
    route('/alerts', alertsPage);
    route('/alerts/:id', alertsPage);
    route('/risk', riskPage);
    route('/transactions', transactionsPage);
    route('/transactions/:id', transactionDetailPage);
    route('/users', usersPage);
    route('/users/:id', userDetailPage);
    route('/products', productsPage);
    route('/products/:id', productDetailPage);
    route('/devices', devicesPage);
    route('/analytics', analyticsPage);
    route('/compliance', complianceOverviewPage);
    route('/compliance/cases', complianceCasesPage);
    route('/compliance/cases/:id', complianceCasePage);
    route('/compliance/findings', complianceFindingsPage);
    route('/compliance/screening', complianceScreeningPage);
    route('/settings', (ctx) => settingsPage({ ...ctx, params: { section: 'profile' } }));
    route('/settings/:section', settingsPage);
    fallback(() => {
      const c = page({ title: 'Page not found' });
      c.appendChild(emptyState({ title: 'This page does not exist', text: 'Check the address or go back to the dashboard.', action: button('Dashboard', { variant: 'primary', onClick: () => navigate(session.account.bank ? '/bank' : '/') }) }));
    });
    start();
    started = true;
  } else {
    dispatch();
  }
  if (session.account.bank && (location.hash === '' || location.hash === '#/')) navigate('/bank');
}

window.addEventListener('amlg:unauthenticated', () => {
  unmountMegu();
  setSession(null);
  loginView('Your session ended. Sign in again.');
});
window.addEventListener('amlg:enrol', async () => {
  try { setSession(await api.get('/api/auth/me')); await boot(); } catch { loginView(); }
});

(async function init() {
  try {
    const me = await api.get('/api/auth/me');
    setSession(me);
    await boot();
  } catch {
    loginView();
  }
}());
