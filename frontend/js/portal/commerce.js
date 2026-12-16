// Checkout, payment confirmation (passkey or 2FA code), receipts, notifications, passkeys and
// account status for MTGUARD Pay. Every amount shown here comes from the server; the browser only
// sends the customer's choices (which product, how many, where they are).
import { h, icon, mount, debounce } from '../lib/dom.js';
import { api, url } from '../lib/api.js';
import { devicePosition, positionRefused } from '../lib/geo.js';
import { navigate } from '../lib/router.js';
import { session } from '../lib/state.js';
import { button, dialog, emptyState, toast, withData, dl, stepUpDialog } from '../components/ui.js';
import { dzd, date, dateTime, relative } from '../lib/format.js';
import { shell, me, SELLER, PORTAL } from './main.js';

// ------------------------------------------------------------------ account status
export const ACCOUNT_STATUS = {
  PENDING_KYC: ['Identity not verified yet', 'Complete your identity verification (KYC). Your bank reviews it before you can pay.'],
  PENDING_VERIFICATION: ['Business not verified yet', 'Complete your business verification (KYB). Your bank reviews it before you can sell.'],
  UNDER_REVIEW: ['Verification under review', 'Your bank is checking your documents. You will be notified of the decision.'],
  APPROVED: ['Account active', 'Your verification is approved.'],
  REJECTED: ['Verification not approved', 'Read the reason below, correct your details and contact your bank.'],
  SUSPENDED: ['Account suspended', 'Contact your bank.'],
};

export function accountStatusCard(st, { compact = false } = {}) {
  const [title, text] = ACCOUNT_STATUS[st.status] || [st.status, ''];
  const tone = st.state === 'APPROVED' ? 'ok' : (st.state === 'REJECTED' || st.state === 'SUSPENDED') ? 'no' : 'hold';
  if (compact && st.state === 'APPROVED') return null;
  return h(`section.p-status.p-status-${tone}`, { role: 'status' },
    h('span.p-status-icon', icon(tone === 'ok' ? 'check' : tone === 'no' ? 'block' : 'clock', 18)),
    h('div.p-status-main', h('b', title), h('p', text),
      st.rejection_reason ? h('p', h('span.muted', 'Reason: '), st.rejection_reason) : null,
      st.info_request && st.state === 'PENDING' ? h('p', h('span.muted', 'Your bank asks: '), st.info_request) : null),
    st.state !== 'APPROVED' && st.state !== 'SUSPENDED' && st.state !== 'UNDER_REVIEW'
      ? button(st.state === 'REJECTED' ? 'See my verification' : 'Start verification', { variant: 'primary', size: 'sm', onClick: () => navigate('/verification') }) : null);
}

/** Choose the bank that reviews the application (only while none is set). */
export function bankChooser(onChosen) {
  const box = h('div');
  withData(box, () => api.get('/api/portal/banks'), (r) => {
    if (r.current || !r.items.length) { mount(box); return; }
    const sel = h('select.input', { id: 'bank-choice' }, h('option', { value: '' }, 'Choose your bank'),
      r.items.map((b) => h('option', { value: b.bank_id }, b.name)));
    const save = button('Confirm', { variant: 'primary', onClick: async () => {
      if (!sel.value) { sel.focus(); return; }
      try { await api.put('/api/portal/account/bank', { bank_id: sel.value }); toast('Bank saved'); onChosen?.(); } catch (e) { toast(e.message, 'error'); }
    } });
    mount(box, h('section.p-card', h('h2', 'Which bank holds your account?'),
      h('p.muted.small', 'That bank reviews your application and sees your account. You cannot change it yourself once chosen.'),
      h('div.field', h('label.field-label', { for: 'bank-choice' }, 'Bank'), h('div.p-row', sel, save))));
  }, { skeletonRows: 2 });
  return box;
}

// ------------------------------------------------------------------ payment sending
export function deviceId() {
  // A random identifier for this browser, kept locally. Not a fingerprint: it only lets the
  // bank notice a new device. Clearing browser data creates a new one.
  try {
    let id = localStorage.getItem('gp-device');
    if (!id) { id = crypto.randomUUID(); localStorage.setItem('gp-device', id); }
    return id;
  } catch { return null; }
}

export async function fetchPay(body, key, retried = false) {
  // api.post cannot set custom headers, so this call is made here with the same CSRF token.
  const res = await fetch(url('/api/portal/payments'), {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-Token': session.csrf || '',
      'Idempotency-Key': key, ...(deviceId() ? { 'X-Device-Id': deviceId() } : {}) },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && data?.error?.code !== 'otp_invalid') window.dispatchEvent(new CustomEvent('amlg:unauthenticated'));
    if (res.status === 403 && data?.error?.code === 'step_up_required' && !retried) {
      // per-payment confirmation off: a fresh check from a threshold, same Idempotency-Key
      if (await stepUpDialog('/api/portal/auth/step-up', api, data.error.fields?.method)) return fetchPay(body, key, true);
    }
    const e = new Error(data?.error?.message || 'The payment could not be sent.');
    e.fields = data?.error?.fields || {};
    e.code = data?.error?.code;
    throw e;
  }
  return data;
}

// ------------------------------------------------------------------ WebAuthn (passkeys)
const b64uToBuf = (s) => {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0)).buffer;
};
const bufToB64u = (buf) => {
  let s = '';
  new Uint8Array(buf).forEach((x) => { s += String.fromCharCode(x); });
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
export const passkeysSupported = () => typeof window.PublicKeyCredential === 'function' && !!navigator.credentials && window.isSecureContext;

function credentialJSON(c) {
  const r = c.response;
  const out = { id: c.id, rawId: bufToB64u(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults?.() || {},
    response: { clientDataJSON: bufToB64u(r.clientDataJSON) } };
  if (r.attestationObject) {
    out.response.attestationObject = bufToB64u(r.attestationObject);
    out.response.transports = r.getTransports?.() || [];
  } else {
    out.response.authenticatorData = bufToB64u(r.authenticatorData);
    out.response.signature = bufToB64u(r.signature);
    out.response.userHandle = r.userHandle ? bufToB64u(r.userHandle) : null;
  }
  return out;
}

async function devicePasskey(publicKey) {
  const opts = { ...publicKey, challenge: b64uToBuf(publicKey.challenge),
    allowCredentials: (publicKey.allowCredentials || []).map((x) => ({ ...x, id: b64uToBuf(x.id) })) };
  return credentialJSON(await navigator.credentials.get({ publicKey: opts }));
}

const STEP_UP_REASON = {
  high_value: 'the amount is high', unusual_activity: 'it differs from your usual payments', new_device: 'this browser is new',
  failed_attempts: 'there were several wrong attempts',
};

/**
 * Confirm and send a payment. The browser first asks to share the position (a refusal is sent as a
 * refusal). The server answers with its own summary, how this payment must be confirmed and a
 * single-use challenge bound to these exact details:
 *   confirm      ordinary payment of an account without passkey or 2FA: the button just pressed is the confirmation,
 *                provided the server's total is the one that was on it (`shownAmount`)
 *   passkey / totp   always, for accounts that have them
 *   email_code / password   when the server judges the payment risky
 */
export async function payWithConfirmation(details, key, shownAmount = null) {
  const payload = { ...details, geo: await devicePosition() };
  if (!me.user?.auth_every_payment) return fetchPay(payload, key);
  const ch = await api.post('/api/portal/payments/challenge', payload, deviceId() ? { 'X-Device-Id': deviceId() } : {});
  if (ch.methods.includes('confirm') && shownAmount !== null && ch.summary.amount === shownAmount) {
    return fetchPay({ ...payload, auth: { challenge_id: ch.challenge_id, method: 'confirm' } }, key);
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, v) => { if (!settled) { settled = true; d.close(); fn(v); } };
    const err = h('div.form-banner', { role: 'alert', hidden: true });
    const show = (m) => { err.hidden = false; err.textContent = m; };
    const send = async (auth, btn) => {
      err.hidden = true;
      btn.disabled = true;
      try { finish(resolve, await fetchPay({ ...payload, auth: { challenge_id: ch.challenge_id, ...auth } }, key)); }
      catch (e) {
        if (['challenge_used', 'challenge_expired', 'challenge_invalid', 'challenge_locked', 'confirmation_changed', 'payment_changed', 'price_changed'].includes(e.code)) { finish(reject, e); return; }
        show(e.message);
      } finally { btn.disabled = false; }
    };
    const s = ch.summary;
    const parts = [];
    const canPasskey = ch.methods.includes('passkey') && passkeysSupported();
    if (canPasskey) {
      const pk = button('Confirm with Face ID, fingerprint or device PIN', { variant: 'primary', iconName: 'key', onClick: async () => {
        try { await send({ method: 'passkey', credential: await devicePasskey(ch.publicKey) }, pk); }
        catch (e) { if (e?.name === 'NotAllowedError') show('The device did not confirm. Try again or use a code.'); else show(e.message || 'Passkey not available.'); }
      } });
      pk.classList.add('btn-block');
      parts.push(pk);
    }
    if (ch.methods.includes('totp')) {
      const code = h('input.input.otp-input', { id: 'pc-code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, placeholder: '123456' });
      const ok = button('Confirm with code', { variant: canPasskey ? 'secondary' : 'primary', onClick: () => {
        if (!/^\d{6}$/.test(code.value.trim())) { code.focus(); show('Enter the 6-digit code from your authenticator app.'); return; }
        send({ method: 'totp', code: code.value.trim() }, ok);
      } });
      code.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); ok.click(); } });
      parts.push(h('div.field', h('label.field-label', { for: 'pc-code' }, canPasskey ? 'Or a code from your authenticator app' : 'Code from your authenticator app'),
        h('div.p-row', code, ok)));
    }
    if (ch.methods.includes('confirm')) {
      const ok = button('Confirm', { variant: 'primary', onClick: () => send({ method: 'confirm' }, ok) });
      ok.classList.add('btn-block');
      parts.push(ok);
    }
    if (ch.methods.includes('email_code') || ch.methods.includes('password')) {
      const mail = ch.methods.includes('email_code');
      const inp = mail ? h('input.input.otp-input', { id: 'pc-su', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, placeholder: '123456' })
        : h('input.input', { id: 'pc-su', type: 'password', autocomplete: 'current-password', maxlength: 200 });
      const ok = button('Confirm', { variant: 'primary', onClick: () => {
        if (mail ? !/^\d{6}$/.test(inp.value.trim()) : !inp.value) { inp.focus(); return; }
        send(mail ? { method: 'email_code', code: inp.value.trim() } : { method: 'password', password: inp.value }, ok);
      } });
      inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); ok.click(); } });
      parts.push(h('div.field', h('label.field-label', { for: 'pc-su' }, mail ? 'Code sent to your email address' : 'Your password'), h('div.p-row', inp, ok),
        mail && ch.sent_to ? h('div.field-hint', { dataset: { noI18n: '' } }, ch.sent_to) : null));
    }
    const why = ch.step_up?.required ? ch.step_up.reasons.map((r) => STEP_UP_REASON[r]).filter(Boolean) : [];
    const d = dialog({
      title: 'Confirm the payment', width: 460, onClose: () => { const e = new Error('Payment not confirmed.'); e.cancelled = true; finish(reject, e); },
      body: [
        h('div.p-review-amount', dzd(s.amount)),
        dl([
          ['To', s.recipient?.name],
          s.product ? ['Item', s.product.name] : null,
          s.quantity > 1 ? ['Quantity', `${s.quantity} × ${dzd(s.unit_price)}`] : null,
          ['Total', h('b', dzd(s.amount))],
        ]),
        why.length ? h('p.p-notice', icon('shield', 14), h('span', 'This payment needs an extra check: ', h('span', why.map((x, i) => [i ? ', ' : '', h('span', x)])), '.')) : null,
        ch.will_be_held ? h('p.p-notice', icon('clock', 14), h('span', 'Your bank will look at it before it goes through. With a passkey or two-factor authentication you could confirm it yourself: ',
          h('a', { href: '#/security' }, 'Security'), '.')) : null,
        err, ...parts,
        h('p.muted.small', `This confirmation is valid ${Math.round(ch.expires_in / 60)} minutes and only for this payment.`),
      ],
    });
  });
}

/** What happens with the position, said before the browser asks. */
export function locationNotice() {
  const box = h('p.p-geo', icon('globe', 16), h('span', 'When you pay, your browser asks to share your location. It is compared with the seller’s registered address to detect fraud. You can refuse: the payment may then need an extra check.'));
  positionRefused().then((off) => {
    if (off) { box.classList.add('p-geo-off'); mount(box, icon('info', 16), h('span', 'Location is blocked for this site in your browser. You can still pay; the payment may need an extra check.')); }
  });
  return box;
}

// ------------------------------------------------------------------ live QR code of a product
/**
 * A product's QR code on screen. The server makes a new one every 120 seconds and after every purchase, and refuses
 * the previous ones; this only shows it, with the time left. It stops by itself when it leaves the page.
 */
export function liveQr(endpoint, { size = 240 } = {}) {
  const img = h('img.p-qrimg', { alt: 'Product QR code', width: size, height: size, hidden: true });
  const bar = h('i');
  const left = h('b', { dir: 'ltr' });
  const note = h('p.p-live-note', { role: 'status', hidden: true });
  const clock = h('div.p-live-clock', h('div.p-live-bar', bar), h('p.small.muted', h('span', 'New code in'), ' ', left));
  const el = h('div.p-live', h('div.p-qrwrap', img), clock, note);
  let sale = null; let until = 0; let total = 1; let busy = false; let seen = false; let lastAsk = 0;
  const ask = async (force) => {
    if (busy) return;
    busy = true;
    lastAsk = Date.now();
    try {
      const r = await api.get(endpoint, force || sale === null ? {} : { sale });
      if (r.changed) {
        if (sale !== null && r.sale !== sale) { note.hidden = false; note.className = 'p-live-note ok'; note.textContent = 'Purchase received. The code has changed.'; setTimeout(() => { if (note.classList.contains('ok')) note.hidden = true; }, 6000); }
        else if (!note.classList.contains('ok')) note.hidden = true;
        img.src = r.image; img.hidden = false; clock.hidden = false;
        sale = r.sale; total = r.seconds; until = Date.now() + r.seconds * 1000;
      }
    } catch (e) {
      if (e.status === 409 || Date.now() >= until) {  // sold out, expired product, or no connection: never show a dead code
        img.hidden = true; clock.hidden = true; sale = null; until = 0;
        note.hidden = false; note.className = 'p-live-note'; note.textContent = e.message;
      }
    } finally { busy = false; }
  };
  const timer = setInterval(() => {
    if (el.isConnected) seen = true; else if (seen) { clearInterval(timer); return; }
    const ms = Math.max(0, until - Date.now());
    const s = Math.ceil(ms / 1000);
    left.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
    bar.style.width = `${(ms / (total * 1000)) * 100}%`;
    if (until && ms === 0) ask(true);
    else if (Date.now() - lastAsk >= 3000) ask(false);  // was it bought meanwhile?
  }, 500);
  ask(true);
  return el;
}

// ------------------------------------------------------------------ order fields
/**
 * Unit price (the seller's, read from the QR code), quantity (1 by default, the only field the buyer fills) and total.
 * The total follows the quantity at once; `confirmTotal` then shows the amount the server computed, the one that is paid.
 */
export function orderFields({ unitPrice, quantity = 1, service = false, onQuantity }) {
  const MAX = 10000;
  const locked = (id, label, value) => {
    const el = h('input.input.p-locked', { id, value, readonly: true, tabindex: '-1', dir: 'ltr' });
    return [h('div.field', h('label.field-label', { for: id }, label), el), el];
  };
  const totalOf = (n) => dzd((Math.round(unitPrice * 100) * n) / 100);
  const [unitField] = locked('co-unit', 'Unit price', dzd(unitPrice));
  const [totalField, total] = locked('co-total', 'Total', totalOf(quantity));
  total.classList.add('p-total');
  total.setAttribute('aria-live', 'polite');
  const qty = h('input.input.p-qty-input', { id: 'co-qty', type: 'number', min: 1, max: MAX, step: 1, value: quantity, inputmode: 'numeric' });
  let current = quantity;
  const read = () => Math.max(1, Math.min(MAX, Math.floor(Number(qty.value)) || 1));
  const changed = () => {
    if (read() === current) return;
    current = read();
    total.value = totalOf(current);
    onQuantity?.(current);
  };
  const step = (d) => { qty.value = String(Math.max(1, Math.min(MAX, read() + d))); changed(); };
  qty.addEventListener('input', changed);
  qty.addEventListener('change', () => { qty.value = String(read()); changed(); });  // empty, 0 or 2.5 becomes a real quantity
  const el = h('div.p-order', unitField,
    h('div.field', h('label.field-label', { for: 'co-qty' }, service ? 'Units of service' : 'Quantity'),
      h('div.p-qty', h('button.icon-btn', { type: 'button', 'aria-label': 'Decrease', on: { click: () => step(-1) } }, '−'), qty,
        h('button.icon-btn', { type: 'button', 'aria-label': 'Increase', on: { click: () => step(1) } }, '+'))),
    totalField);
  return { el, confirmTotal: (amount) => { total.value = dzd(amount); } };
}

// ------------------------------------------------------------------ New payment (dynamic per-buyer session)
// A scanned code goes to the server as it was read; the server checks it and answers with the product.
let scanned = null;
export function payScannedProduct(productId, qr) { scanned = { productId, qr }; navigate(`/buy/${encodeURIComponent(productId)}`); }

export function checkoutPage({ params }) {
  const c = shell({ title: 'New payment', back: ['Shop', '#/shop'] });
  const host = h('div');
  c.append(host);
  (async () => {
    mount(host, h('p.muted', 'Preparing your checkout…'));
    const fromQr = scanned?.productId === params.id ? scanned.qr : null;
    scanned = null;
    let s;
    try { s = await api.post('/api/portal/checkout/sessions', fromQr ? { qr: fromQr } : { product_id: params.id }); }
    catch (e) {
      mount(host, e.code === 'verification_required'
        ? h('section.p-card', h('h2', 'Verification needed'), h('p', e.message), h('div.p-actions', button('Go to verification', { variant: 'primary', onClick: () => navigate('/verification') })))
        : emptyState({ iconName: 'product', title: 'This product cannot be bought now', text: e.message, action: button('Back to the shop', { onClick: () => navigate('/shop') }) }));
      return;
    }
    render(s, !!fromQr);
  })();

  function render(s, fromQr) {
    const p = s.product;
    const state = { quantity: 1, key: crypto.randomUUID(), amount: null };
    const err = h('div.form-banner', { role: 'alert', hidden: true });
    const charges = h('div');
    // everything else (product, seller, price, total) is the server's
    const payload = () => ({ purpose: 'purchase', payment_method: 'qr_code', qr: s.payload, quantity: state.quantity });
    const order = orderFields({ unitPrice: s.unit_price, service: (p.type || '').toLowerCase() === 'service', onQuantity: (n) => {
      state.quantity = n;
      pay.disabled = true;  // until the server has priced this quantity
      pay.querySelector('span').textContent = 'Confirm and pay';
      refresh();
    } });
    let asked = 0;
    const refresh = debounce(async () => {
      const mine = ++asked;
      err.hidden = true;
      try {
        const pv = await api.post('/api/portal/payments/preview', { ...payload(), geo: { status: 'unavailable' } });
        if (mine !== asked || pv.quantity !== state.quantity) return;  // the quantity changed meanwhile: a newer answer follows
        order.confirmTotal(pv.amount);
        mount(charges, pv.fees + pv.taxes ? h('p.muted.small', 'Fees and taxes', ` ${dzd(pv.fees + pv.taxes)}`) : null);
        state.amount = pv.amount;
        pay.disabled = false;
        pay.querySelector('span').textContent = `Confirm and pay ${dzd(pv.amount)}`;
      } catch (e) {
        if (mine !== asked) return;
        err.hidden = false; err.textContent = e.fields?.quantity || e.message; pay.disabled = true;
      }
    }, 250);
    const pay = button('Confirm and pay', { variant: 'primary', onClick: async () => {
      pay.disabled = true;
      err.hidden = true;
      try {
        const res = await payWithConfirmation(payload(), state.key, state.amount);
        navigate(`/payments/${encodeURIComponent(res.reference)}`, { new: 1 });
      } catch (e) {
        if (!e.cancelled) { err.hidden = false; err.textContent = e.message; }
        if (['challenge_used', 'challenge_expired', 'challenge_locked', 'confirmation_changed', 'payment_changed'].includes(e.code)) state.key = crypto.randomUUID();
        if (e.code === 'price_changed') err.append(' ', button('See the current price', { size: 'sm', onClick: () => checkoutPage({ params }) }));
      } finally { pay.disabled = false; }
    } });
    mount(host, h('div.p-checkout',
      h('section.p-card.p-co-product',
        p.image_id ? h('img.p-co-img', { src: url(`/api/portal/catalog/images/${p.image_id}`), alt: p.name, width: 320, height: 240 }) : null,
        h('span.p-prod-cat', [p.category, p.type].filter(Boolean).join(' · ')),
        h('h2', p.name),
        p.seller ? h('p.muted', 'Sold by ', h('b', { dataset: { noI18n: '' } }, p.seller.name), p.seller.location ? ` · ${p.seller.location}` : '') : null,
        p.description ? h('p', p.description) : null,
        h('div.p-product-price', `${dzd(p.price)} `, h('span.muted', (p.type || '').toLowerCase() === 'service' ? 'per unit of service' : 'per unit'))),
      h('section.p-card.p-co-pay',
        h('h2', 'Your order'),
        fromQr ? h('p.p-ok', icon('qr', 14), h('span', 'Filled in from the QR code')) : null,
        order.el, charges, err, locationNotice(),
        h('p.muted.small', `Single-use checkout ${s.reference} · valid until ${dateTime(s.expires_at)}.`),
        h('div.p-actions', pay))));
    refresh();
  }
}

// ------------------------------------------------------------------ receipts
export function receiptsPage() {
  const c = shell({ title: 'Receipts' });
  withData(c, () => api.get('/api/portal/receipts'), (r) => {
    mount(c, r.items.length ? h('section.p-card', h('div.table-scroll', h('table.p-table',
      h('thead', h('tr', ['Receipt', 'Date', 'Paid to', 'Item', 'Total', ''].map((x) => h('th', x)))),
      h('tbody', r.items.map((x) => h('tr', { tabindex: 0, on: { click: () => navigate(`/receipts/${x.receipt_id}`), keydown: (e) => { if (e.key === 'Enter') navigate(`/receipts/${x.receipt_id}`); } } },
        h('td.mono', x.receipt_id), h('td', date(x.date)), h('td', x.role === 'payee' ? 'You (received)' : x.payee.name),
        h('td', x.product ? `${x.product.name} × ${x.quantity}` : '—'), h('td.num', dzd(x.total)), h('td', icon('chevron', 14))))))))
      : emptyState({ iconName: 'file', title: 'No receipts yet', text: 'A receipt is issued when a payment is completed.' }));
  });
}

export function receiptPage({ params }) {
  const c = shell({ back: ['Receipts', '#/receipts'] });
  withData(c, () => api.get(`/api/portal/receipts/${encodeURIComponent(params.id)}`), (r) => {
    document.title = `${r.receipt_id} · ${PORTAL.name}`;
    mount(c, h('article.p-card.p-receipt',
      h('header.p-receipt-head', h('div', h('div.muted.small', 'Payment receipt'), h('h1.mono', r.receipt_id)),
        h('span.p-pill.p-pill-ok', r.payment_status === 'PAID' ? 'Paid' : r.payment_status)),
      dl([
        ['Transaction', h('span.mono', r.transaction_reference)],
        ['Date', `${date(r.date)} ${r.time.slice(0, 5)}`],
        ['Paid to', h('span', h('b', { dataset: { noI18n: '' } }, r.payee.name), r.payee.location ? ` · ${r.payee.location}` : '')],
        ['Paid by', h('span', { dataset: { noI18n: '' } }, r.buyer.name)],
      ]),
      h('table.p-table.p-receipt-lines',
        h('thead', h('tr', h('th', 'Item'), h('th.num', 'Unit price'), h('th.num', 'Qty'), h('th.num', 'Amount'))),
        h('tbody', h('tr', h('td', r.product ? r.product.name : 'Payment'), h('td.num', dzd(r.unit_price)), h('td.num', String(r.quantity)), h('td.num', dzd(r.subtotal)))),
        h('tfoot',
          h('tr', h('td', { colspan: 3 }, 'Fees and taxes'), h('td.num', dzd(r.fees + r.taxes))),
          h('tr.p-receipt-total', h('td', { colspan: 3 }, `Total (${r.currency})`), h('td.num', dzd(r.total))))),
      dl([
        ['Payment reference', h('span.mono', r.payment_reference || '—')],
        ['Issued', dateTime(r.created_at)],
        ['Integrity', h('span.mono.small', r.content_sha256.slice(0, 16) + '…')],
      ]),
      r.simulated ? h('p.p-notice', icon('info', 14), h('span', 'Demonstration: executed by the simulator. No money was moved.')) : null,
      h('div.p-actions.no-print', button('Print or save as PDF', { iconName: 'print', onClick: () => window.print() }),
        button('Payment details', { onClick: () => navigate(`/payments/${encodeURIComponent(r.transaction_id)}`) }))));
  });
}

// ------------------------------------------------------------------ notifications
const SELLER_TEXT = () => (SELLER ? 'Sales, low stock, expired products and verification decisions will appear here.' : 'Verification decisions and receipts will appear here.');

export function notificationsPage() {
  const c = shell({ title: 'Notifications', actions: [button('Mark all as read', { size: 'sm', onClick: async () => { await api.post('/api/portal/notifications/read', {}); load(); refreshBell(); } })] });
  const load = () => withData(c, () => api.get('/api/portal/notifications'), (r) => {
    mount(c, r.items.length ? h('section.p-card', h('ul.p-notes', r.items.map((n) => h(`li${n.read_at ? '' : '.unread'}`,
      h('div.p-note-main', h('b', n.title), n.body ? h('p', n.body) : null, h('small.muted', relative(n.created_at))),
      n.ref_type === 'receipt' ? button('Receipt', { size: 'sm', onClick: () => navigate(`/receipts/${n.ref_id}`) })
        : n.ref_type === 'product' ? button('Products', { size: 'sm', onClick: () => navigate('/seller/products') })
        : n.ref_type === 'location' ? button('Profile', { size: 'sm', onClick: () => navigate('/profile') })
        : n.ref_type === 'kyc' ? button('Verification', { size: 'sm', onClick: () => navigate('/verification') }) : null))))
      : emptyState({ iconName: 'bell', title: 'No notifications', text: SELLER_TEXT() }));
    if (r.unread) api.post('/api/portal/notifications/read', {}).then(refreshBell).catch(() => {});
  });
  load();
}

let bellEl = null;
export function bell() {
  bellEl = h('a.icon-btn.p-bell', { href: '#/notifications', title: 'Notifications', 'aria-label': 'Notifications' }, icon('bell'), h('span.p-bell-n', { hidden: true }));
  refreshBell();
  return bellEl;
}
export async function refreshBell() {
  if (!bellEl) return;
  try {
    const r = await api.get('/api/portal/notifications');
    const n = bellEl.querySelector('.p-bell-n');
    n.hidden = !r.unread;
    n.textContent = r.unread > 9 ? '9+' : String(r.unread);
    bellEl.setAttribute('aria-label', r.unread ? `Notifications (${r.unread} unread)` : 'Notifications');
  } catch { /* the bell is optional */ }
}

// ------------------------------------------------------------------ passkeys (Security page)
export function passkeysCard() {
  const box = h('section.p-card');
  const load = () => withData(box, () => api.get('/api/portal/passkeys'), (r) => {
    const supported = passkeysSupported();
    const add = button('Add a passkey on this device', { variant: 'primary', iconName: 'key', disabled: !supported, onClick: async () => {
      add.disabled = true;
      try {
        const o = await api.post('/api/portal/passkeys/options');  // asks for a fresh 2FA code, or the password, first
        const pk = o.publicKey;
        const cred = await navigator.credentials.create({ publicKey: { ...pk, challenge: b64uToBuf(pk.challenge),
          user: { ...pk.user, id: b64uToBuf(pk.user.id) },
          excludeCredentials: (pk.excludeCredentials || []).map((x) => ({ ...x, id: b64uToBuf(x.id) })) } });
        const label = (navigator.userAgentData?.platform || navigator.platform || 'This device').slice(0, 60);
        await api.post('/api/portal/passkeys', { challenge_id: o.challenge_id, credential: credentialJSON(cred), label });
        toast('Passkey added. You can now confirm payments with this device.');
        load();
      } catch (e) {
        toast(e?.name === 'NotAllowedError' ? 'The device did not create the passkey.' : (e?.name === 'InvalidStateError' ? 'This device already has a passkey for your account.' : e.message), 'error');
      } finally { add.disabled = !supported; }
    } });
    mount(box, h('h2', 'Passkeys'),
      h('p.muted.small', 'A passkey lets you confirm payments with Face ID, your fingerprint or your device PIN. Your face or fingerprint never leaves your device: the bank only receives a signature.'),
      !supported ? h('p.p-notice', icon('info', 14), h('span', 'This browser or connection does not support passkeys. Confirm with a code from your authenticator app or with your password.')) : null,
      r.items.length ? h('ul.p-keys', r.items.map((k) => h('li', icon('key', 16),
        h('div', h('b', k.label || 'Passkey'), h('small.muted', `Added ${date(k.created_at)}${k.last_used_at ? ` · last used ${relative(k.last_used_at)}` : ''}${k.synced ? ' · synced' : ''}`)),
        button('Remove', { size: 'sm', variant: 'danger-ghost', onClick: async () => {
          try { await api.post(`/api/portal/passkeys/${encodeURIComponent(k.id)}/revoke`); toast('Passkey removed'); load(); } catch (e) { toast(e.message, 'error'); }
        } })))) : h('p.muted', 'No passkey yet.'),
      h('div.p-actions', add));
  }, { skeletonRows: 2 });
  load();
  return box;
}
