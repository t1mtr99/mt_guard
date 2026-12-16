// The two customer portals, from one set of screens. <body data-portal> decides which one this page is:
//   buyer  (/portal)  MTGUARD Pay       /api/portal/*   shop, scan, New payment, receipts
//   seller (/seller)  MTGUARD Business  /api/seller/*   products, stock, QR codes, CSV, sales
// Each has its own navigation, session cookie and API; the server refuses an account of the other portal.
import { h, icon, mount } from '../lib/dom.js';
import { api, onStepUp, useSellerApi } from '../lib/api.js';
import { initPrefs, adoptAccountPrefs, prefsControl } from '../lib/prefs.js';
import { t } from '../lib/i18n.js';
import { brandLogo, brandSymbol } from '../components/brand.js';
import { CUSTOMER_EP, enrolWizard, recoveryCodes } from '../components/security-center.js';
import { session } from '../lib/state.js';
import { route, fallback, start, navigate, parse, dispatch } from '../lib/router.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { button, emptyState, stepUpDialog, toast } from '../components/ui.js';
import { homePage, shopPage, productPage, payPage, resultPage, historyPage, profilePage, securityPage, receivePage } from './pages.js';
import { closeScanner } from './scanner.js';
import { mountMegu, unmountMegu, customerMegu } from '../components/megu.js';
import { verificationPage } from './verification.js';
import { bell, checkoutPage, notificationsPage, receiptPage, receiptsPage } from './commerce.js';
import { sellerDashboardPage, sellerImportPage, sellerProductsPage, sellerSalesPage } from './seller.js';
import { WILAYAS } from '../lib/wilayas.js';

export const SELLER = document.body.dataset.portal === 'seller';
export const PORTAL = SELLER ? { name: 'MTGUARD Business', sub: 'Business portal', other: ['/portal', 'customer portal'] }
  : { name: 'MTGUARD Pay', sub: 'Customer portal', other: ['/seller', 'business portal'] };
if (SELLER) useSellerApi();

initPrefs();
onStepUp((e) => stepUpDialog('/api/portal/auth/step-up', api, e?.fields?.method));

export const me = { user: null };
let started = false;
let navEl;
const PUBLIC = new Set(['/login', '/register', '/activate']);

const NAV = SELLER
  ? [['/', 'Dashboard', 'dashboard'], ['/seller/products', 'Products', 'product'], ['/sales', 'Sales', 'chart'], ['/receive', 'Receive', 'qr'], ['/receipts', 'Receipts', 'file'],
    ['/verification', 'Verification', 'idcard'], ['/profile', 'Profile', 'store'], ['/security', 'Security', 'shield']]
  : [['/', 'Home', 'dashboard'], ['/shop', 'Shop', 'product'], ['/pay', 'Pay', 'tx'], ['/history', 'History', 'chart'], ['/receipts', 'Receipts', 'file'],
    ['/verification', 'Verification', 'idcard'], ['/profile', 'Profile', 'user'], ['/security', 'Security', 'shield']];

function brand() {
  return h('a.p-brand', { href: '#/', 'aria-label': PORTAL.name }, brandSymbol({ alt: '' }), brandLogo('auto'),
    h('span.p-brand-product', h('b', PORTAL.name), h('small', PORTAL.sub)));
}

function demoBanner() {
  if (me.user?.mode === 'real') return null;
  return h('div.p-demo', { role: 'note' }, icon('info', 14),
    h('span', h('b', 'Demonstration'), ' · Payments are simulated. No money is moved and no bank is contacted.'));
}

// ------------------------------------------------------------------ shell
export function shell({ title, back, actions } = {}) {
  const { path } = parse();
  navEl?.querySelectorAll('a').forEach((a) => {
    const p = a.dataset.path;
    a.classList.toggle('active', p === '/' ? path === '/' : path === p || path.startsWith(`${p}/`));
  });
  document.title = `${title ? `${t(title)} · ` : ''}${PORTAL.name}`;
  closeScanner();  // never leave a camera running behind a page change
  document.querySelectorAll('.overlay').forEach((o) => o.remove());
  const content = h('div.p-content');
  mount(document.getElementById('p-main'),
    h('div.p-inner',
      back || title ? h('div.p-head', back ? h('a.p-back', { href: back[1] }, icon('back', 14), back[0]) : null,
        title ? h('h1', title) : null, actions ? h('div.p-head-actions', actions) : null) : null,
      content));
  window.scrollTo(0, 0);
  return content;
}

function renderShell() {
  const nav = NAV;
  navEl = h('nav.p-nav', { 'aria-label': 'Main' }, nav.map(([p, label, ic]) => h('a', { href: `#${p}`, title: label, dataset: { path: p } }, icon(ic, 18), h('span', label))));
  mount(document.getElementById('app'),
    demoBanner(),
    h(`header.p-top${nav.length > 6 ? '.p-many' : ''}${nav.length > 9 ? '.p-xl' : ''}`, brand(), navEl,
      h('div.p-user', bell(), prefsControl(), h('span.p-user-name', { dataset: { noI18n: '' } }, me.user.display_name),
        h('button.icon-btn', { type: 'button', title: 'Sign out', 'aria-label': 'Sign out', on: { click: logout } }, icon('logout')))),
    h('main.p-main', { id: 'p-main', tabindex: '-1' }),
    h('footer.p-foot', h('span', 'Every payment is checked by the bank’s anti-fraud system before it is completed.'),
      h('a', { href: '/' }, 'MTGUARD home page')));
  // MEGU on every signed-in page; scoped on the server to this customer's own account
  mountMegu({ ...customerMegu(SELLER), owner: `customer:${me.user.user_id}` });
}

// ------------------------------------------------------------------ auth views
function authLayout(title, sub, body, alt) {
  unmountMegu(); // never on sign-in, registration or enrolment screens; the conversation is discarded
  document.title = `${t(title)} · ${PORTAL.name}`;
  mount(document.getElementById('app'), demoBanner(),
    h('div.p-auth', h('div.p-auth-top', prefsControl()),
      h('div.p-auth-card', brand(), h('h1', title), h('p.muted', sub), body, alt ? h('div.p-auth-alt', alt) : null)));
}

function loginView(message) {
  const banner = formBanner();
  if (message) { banner.hidden = false; banner.textContent = message; }
  const form = createForm([
    { name: 'email', label: 'Email', type: 'email', required: true, autocomplete: 'username' },
    { name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'current-password' },
  ], {}, { columns: 1 });
  const otp = h('input.input.otp-input', { id: 'p-otp', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 20, placeholder: '123456' });
  const trust = h('input', { type: 'checkbox', id: 'p-trust' });
  const otpBox = h('div.field', { hidden: true }, h('label.field-label', { for: 'p-otp' }, 'Verification code'), otp,
    h('div.field-hint', 'From your authenticator app, or one of your recovery codes.'),
    h('label.check.mt', { for: 'p-trust' }, trust, h('span', 'Trust this device for 7 days')),
    h('div.field-hint', 'Only on your own phone or computer. Large payments still ask for a code.'));
  const submit = button('Sign in', { variant: 'primary', type: 'submit' });
  const el = h('form.p-form', { on: { submit: async (e) => {
    e.preventDefault();
    try {
      await submitWith(form, submit, banner, (v) => api.post('/api/portal/auth/login',
        otpBox.hidden ? v : { ...v, otp: otp.value.trim(), trust_device: trust.checked })).then(onSignedIn);
    } catch (ex) {
      if (ex.code === 'otp_required') { banner.hidden = true; otpBox.hidden = false; otp.focus(); }
      if (ex.code === 'otp_invalid') { otp.value = ''; otp.focus(); }
      if (ex.code === 'wrong_portal') mount(banner, t(ex.message), ' ', h('a', { href: `${PORTAL.other[0]}#/login` }, `Go to the ${PORTAL.other[1]}`));
    }
  } } }, banner, form.el, otpBox, submit);
  authLayout('Sign in', SELLER ? 'Your products, stock, QR codes and sales.' : 'Pay merchants, send money and follow your payments.', el,
    [h('span', SELLER ? 'New business? ' : 'New customer? ', h('a', { href: '#/register' }, 'Create an account')),
      h('span', 'Already a bank customer? ', h('a', { href: '#/activate' }, 'Activate portal access')),
      h('span', SELLER ? 'Buying something? ' : 'Selling something? ', h('a', { href: `${PORTAL.other[0]}#/login` }, `Go to the ${PORTAL.other[1]}`))]);
}

function registerView() {
  const banner = formBanner();
  const form = createForm([
    { type: 'heading', label: 'Sign-in', name: '_a' },
    { name: 'email', label: 'Email', type: 'email', required: true, autocomplete: 'email', span: 2 },
    { name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'new-password', hint: '12+ characters, letters and digits.', span: 2 },
    { type: 'heading', label: SELLER ? 'Your business' : 'Your account', name: '_b' },
    ...(SELLER ? [
      { name: 'organization.commercial_name', label: 'Commercial name', required: true, max: 160 },
      { name: 'organization.tax_id_number', label: 'Tax ID (NIF)', required: true, max: 32 },
      { name: 'organization.legal_form', label: 'Legal form code', required: true, max: 20, hint: 'As registered with the bank, e.g. SARL.' },
    ] : [
      { name: 'person.first_name', label: 'First name', required: true, max: 80, autocomplete: 'given-name' },
      { name: 'person.last_name', label: 'Last name', required: true, max: 80, autocomplete: 'family-name' },
      { name: 'person.id_number', label: 'National ID number', required: true, max: 32 },
      { name: 'person.residence', label: 'Residence', max: 160 },
    ]),
    { name: 'bank_account_number', label: 'Bank account number', required: true, max: 34 },
    { name: 'phone_number', label: 'Phone', type: 'tel', max: 20, placeholder: '+213…' },
    ...(SELLER ? [
      { type: 'heading', label: 'Where your business is', name: '_c' },
      { name: 'shop_location.address', label: 'Address', required: true, max: 160 },
      { name: 'shop_location.wilaya', label: 'Wilaya', type: 'select', required: true, placeholder: 'Choose…', options: WILAYAS.map((w) => [w, w]),
        hint: 'The bank checks it with your business verification. It is then used to protect your sales against fraud.' },
    ] : [
      { name: 'usual_locations', label: 'Where do you usually pay from?', type: 'select', asList: true, span: 2, placeholder: 'Choose…',
        options: WILAYAS.map((w) => [w, w]), hint: 'One wilaya. Payments from elsewhere may get an extra security check.' },
    ]),
  ], {}, { columns: 2 });
  const submit = button('Create my account', { variant: 'primary', type: 'submit' });
  const el = h('form.p-form', { on: { submit: async (e) => {
    e.preventDefault();
    try {
      await submitWith(form, submit, banner, (v) => api.post('/api/portal/auth/register',
        SELLER ? { ...v, organization: { ...v.organization, location: v.shop_location.wilaya } } : v)).then(onSignedIn);
    } catch { /* shown */ }
  } } }, banner, form.el,
  h('p.muted.small', 'Your data is used to run your payments and to protect them against fraud (Law 18-07 on personal data protection).'), submit);
  authLayout(SELLER ? 'Create a business account' : 'Create a customer account',
    SELLER ? 'After registering, send your documents: your bank verifies the business before you can sell.' : 'After registering, your bank verifies your identity before you can pay.', el,
    h('span', 'Already registered? ', h('a', { href: '#/login' }, 'Sign in')));
}

function activateView() {
  const banner = formBanner();
  const form = createForm([
    { name: 'bank_account_number', label: 'Bank account number', required: true, max: 34 },
    { name: 'activation_code', label: 'Activation code', required: true, max: 40, placeholder: 'XXXXXX-XXXXXX-XXXXXX', hint: 'Given by your bank. Valid 48 hours, single use.' },
    { name: 'email', label: 'Email for signing in', type: 'email', required: true, autocomplete: 'email' },
    { name: 'password', label: 'Choose a password', type: 'password', required: true, autocomplete: 'new-password', hint: '12+ characters, letters and digits.' },
  ], {}, { columns: 1 });
  const submit = button('Activate', { variant: 'primary', type: 'submit' });
  const el = h('form.p-form', { on: { submit: async (e) => {
    e.preventDefault();
    try { await submitWith(form, submit, banner, (v) => api.post('/api/portal/auth/activate', v)).then(onSignedIn); } catch { /* shown */ }
  } } }, banner, form.el, submit);
  authLayout('Activate portal access', 'For customers who already hold an account with the bank.', el,
    h('span', h('a', { href: '#/login' }, 'Back to sign in')));
}

async function onSignedIn(res) {
  session.csrf = res.csrf_token;
  me.user = res;
  adoptAccountPrefs(res.preferences, (p) => api.put('/api/portal/auth/preferences', p));
  if (res.mfa_enrollment_required) { enrolView(); return; }
  location.hash = '#/';
  await boot();
}

// Only when the operator made two-factor authentication mandatory for customers (AMLG_REQUIRE_CUSTOMER_2FA=1).
function enrolView() {
  const box = h('div');
  mount(box, h('p', 'Protect your payments with a second factor: a 6-digit code from an authenticator app on your phone, asked at sign-in and before large payments.'),
    h('div.p-actions', button('Set up now', { variant: 'primary', onClick: async () => {
      try {
        await enrolWizard(box, { api, ep: CUSTOMER_EP, label: PORTAL.name, onEnabled: (r) => {
          session.csrf = r.csrf_token;
          me.user = r;
          mount(box, recoveryCodes(r.recovery_codes), h('div.p-actions', button('I saved them — continue', { variant: 'primary', onClick: async () => { location.hash = '#/'; await boot(); } })));
        } });
      } catch (e) { toast(e.message, 'error'); }
    } })));
  authLayout('Set up two-factor authentication', 'Required before you can use your account.', box,
    h('a', { href: '#/login', on: { click: (e) => { e.preventDefault(); logout(); } } }, 'Sign out'));
}

async function logout() {
  unmountMegu();
  try { await api.post('/api/portal/auth/logout'); } catch { /* ignore */ }
  session.csrf = null;
  me.user = null;
  location.hash = '#/login';
  loginView();
}

// ------------------------------------------------------------------ routing
function guard(fn) {
  return (ctx) => {
    if (!me.user) { loginView(); return; }
    if (me.user.mfa_enrollment_required) { enrolView(); return; }
    if (!document.getElementById('p-main')) renderShell();
    fn(ctx);
  };
}

async function boot() {
  if (!started) {
    route('/login', () => (me.user ? navigate('/') : loginView()));
    route('/register', () => (me.user ? navigate('/') : registerView()));
    route('/activate', () => (me.user ? navigate('/') : activateView()));
    if (SELLER) {
      route('/', guard(sellerDashboardPage));
      route('/seller', guard(sellerDashboardPage));
      route('/seller/products', guard(sellerProductsPage));
      route('/seller/import', guard(sellerImportPage));
      route('/sales', guard(sellerSalesPage));
      route('/receive', guard(receivePage));
    } else {
      route('/', guard(homePage));
      route('/shop', guard(shopPage));
      route('/shop/:id', guard(productPage));
      route('/pay', guard(payPage));
      route('/buy/:id', guard(checkoutPage));
      route('/history', guard(historyPage));
    }
    route('/receipts', guard(receiptsPage));
    route('/receipts/:id', guard(receiptPage));
    route('/notifications', guard(notificationsPage));
    route('/payments/:ref', guard(resultPage));
    route('/verification', guard(verificationPage));
    route('/profile', guard(profilePage));
    route('/security', guard((ctx) => securityPage(ctx, logout)));
    fallback(guard(() => {
      const c = shell({ title: 'Page not found' });
      c.appendChild(emptyState({ title: 'This page does not exist', action: button('Home', { variant: 'primary', onClick: () => navigate('/') }) }));
    }));
    started = true;
    start();
  } else {
    if (me.user && !me.user.mfa_enrollment_required) renderShell();
    dispatch();
  }
}

window.addEventListener('amlg:enrol', async () => {
  try { me.user = await api.get('/api/portal/auth/me'); session.csrf = me.user.csrf_token; enrolView(); } catch { loginView(); }
});

window.addEventListener('amlg:unauthenticated', () => {
  unmountMegu();
  me.user = null;
  session.csrf = null;
  loginView('Your session ended. Sign in again.');
});

(async function init() {
  try {
    const r = await api.get('/api/portal/auth/me');
    session.csrf = r.csrf_token;
    me.user = r;
    adoptAccountPrefs(r.preferences, (p) => api.put('/api/portal/auth/preferences', p));
  } catch { /* not signed in */ }
  const { path } = parse();
  if (!me.user && !PUBLIC.has(path)) location.hash = '#/login';
  if (me.user && !me.user.mfa_enrollment_required) renderShell();
  await boot();
}());
