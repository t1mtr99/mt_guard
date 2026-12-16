import { h, icon, mount, debounce } from '../lib/dom.js';
import { api, url } from '../lib/api.js';
import { navigate, setQuery } from '../lib/router.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { button, dialog, emptyState, toast, withData, dl } from '../components/ui.js';
import { CUSTOMER_EP, securityCenter } from '../components/security-center.js';
import { t as tr } from '../lib/i18n.js';
import { pager } from '../components/table.js';
import { dzd, date, dateTime } from '../lib/format.js';
import { shell, me, SELLER, PORTAL } from './main.js';
import { openScanner } from './scanner.js';
import { accountStatusCard, liveQr, locationNotice, orderFields, passkeysCard, payScannedProduct, payWithConfirmation } from './commerce.js';
import { locationCard } from './seller.js';
import { WILAYAS } from '../lib/wilayas.js';

const STATUS = {
  APPROVED: { label: 'Approved', cls: 'ok', iconName: 'check' },
  REVIEW: { label: 'On hold', cls: 'hold', iconName: 'info' },
  BLOCKED: { label: 'Declined', cls: 'no', iconName: 'close' },
  REJECTED: { label: 'Not accepted', cls: 'no', iconName: 'close' },
};
const EXEC = { executed: 'Completed', processing: 'Processing', failed: 'Failed', reversal_requested: 'Reversal in progress', reversed: 'Reversed' };
const METHOD = { account_transfer: 'Account transfer', qr_code: 'QR code' };

const pill = (st, direction, ex) => (st ? h(`span.p-pill.p-pill-${ex === 'failed' || ex === 'reversed' ? 'hold' : STATUS[st].cls}`, ex && EXEC[ex] ? EXEC[ex] : STATUS[st].label)
  : h('span.p-pill.p-pill-in', direction === 'received' ? 'Received' : '—'));

function activityItem(t) {
  const sign = t.direction === 'sent' ? '−' : '+';
  return h('li', h('a.p-act', { href: `#/payments/${encodeURIComponent(t.reference)}` },
    h(`span.p-act-icon.${t.direction}`, icon(t.direction === 'sent' ? (t.payment_method === 'qr_code' ? 'qr' : 'tx') : 'download', 16)),
    h('span.p-act-main', h('b', t.counterparty.name), h('small', [t.product?.name, `${date(t.date)} · ${t.time.slice(0, 5)}`].filter(Boolean).join(' · '))),
    h('span.p-act-side', h(`b.p-amt.${t.direction}`, `${sign} ${dzd(t.amount)}`), pill(t.status, t.direction, t.execution_status))));
}

// ================================================================== home
export function homePage() {
  const c = shell();
  withData(c, () => Promise.all([api.get('/api/portal/profile'), api.get('/api/portal/transactions', { page_size: 6 }),
    api.get('/api/portal/account/status')]), ([p, hist, st]) => {
    const s = p.summary;
    mount(c, accountStatusCard(st, { compact: true }),
      h('section.p-hello', h('div', h('p.muted', 'Welcome back'), h('h1', p.display_name),
        h('p.p-acct', 'Account ', h('span.mono', p.bank_account_number))),
      h('div.p-quick',
        quick('Pay a merchant', 'product', () => navigate('/pay', { purpose: 'purchase' })),
        quick('Send money', 'tx', () => navigate('/pay', { purpose: 'transfer' })),
        quick('Scan QR Code', 'camera', () => navigate('/pay', { purpose: 'purchase', method: 'qr_code', scan: 1 })),
        quick('Browse the shop', 'search', () => navigate('/shop')))),
      h('section.p-stats',
        stat('Paid (approved)', dzd(s.sent_approved_amount), `${s.sent_count} payment${s.sent_count === 1 ? '' : 's'} sent`),
        stat('Received', dzd(s.received_amount), `${s.received_count} payment${s.received_count === 1 ? '' : 's'}`),
        stat('On hold', String(s.on_hold), 'Being checked by the bank', s.on_hold ? 'hold' : ''),
        stat('Declined', String(s.declined), 'Not processed', s.declined ? 'no' : '')),
      h('section.p-card', h('header.p-card-head', h('h2', 'Recent activity'), h('a', { href: '#/history' }, 'See all')),
        hist.items.length ? h('ul.p-acts', hist.items.map(activityItem))
          : emptyState({ compact: true, iconName: 'tx', title: 'No payments yet', text: 'Your payments and the money you receive will appear here.' })));
  });
}

const quick = (label, ic, onClick) => h('button.p-quick-btn', { type: 'button', on: { click: onClick } }, h('span', icon(ic, 20)), label);
const stat = (label, value, sub, tone = '') => h(`div.p-stat${tone ? '.p-stat-' + tone : ''}`, h('span', label), h('b', value), h('small', sub));

// ================================================================== shop
export function shopPage({ query }) {
  const c = shell({ title: 'Shop', actions: [button('Pay by QR code', { iconName: 'qr', onClick: () => navigate('/pay', { purpose: 'purchase', method: 'qr_code' }) })] });
  let q = query.q || '';
  let category = query.category || '';
  const search = h('input.input', { type: 'search', value: q, placeholder: 'Search products and services', 'aria-label': 'Search' });
  const cats = h('div.p-chips');
  const grid = h('div');
  c.append(h('div.p-shopbar', h('label.flt-search.flt', h('span.flt-icon', icon('search', 14)), search), cats), grid);
  const load = () => {
    setQuery({ q, category });
    withData(grid, () => api.get('/api/portal/catalog', { q, category }), (r) => {
      mount(cats, [['', 'All'], ...r.categories.map((x) => [x, x])].map(([v, l]) =>
        h(`button${v === category ? '.active' : ''}`, { type: 'button', on: { click: () => { category = v; load(); } } }, l)));
      grid.appendChild(r.items.length ? h('div.p-grid', r.items.map((p) => h('a.p-prod', { href: `#/shop/${encodeURIComponent(p.product_id)}` },
        p.image_id ? h('img.p-prod-img', { src: url(`/api/portal/catalog/images/${p.image_id}`), alt: '', loading: 'lazy', width: 240, height: 150 }) : null,
        h('span.p-prod-cat', [p.category, p.type].filter(Boolean).join(' · ') || 'Service'),
        h('b', p.name),
        p.seller ? h('small', { dataset: { noI18n: '' } }, p.seller.name) : (p.payment_purpose ? h('small', p.payment_purpose) : null),
        h('span.p-prod-foot', h('span.p-price', p.seller ? dzd(p.price) : p.max_price != null ? `${tr('Up to')} ${dzd(p.max_price)}` : 'Amount of your choice'), p.is_recurring ? h('span.p-tag', 'Recurring') : null,
          p.available === false ? h('span.p-tag.p-tag-off', p.availability === 'expired' ? 'No longer available' : 'Out of stock') : null))))
        : emptyState({ iconName: 'product', title: q || category ? 'Nothing matches' : 'The catalog is empty', text: q || category ? 'Try another search.' : 'No verified seller has products on sale yet.' }));
    }, { skeletonRows: 6 });
  };
  search.addEventListener('input', debounce(() => { q = search.value.trim(); load(); }, 300));
  load();
}

export function productPage({ params }) {
  const c = shell({ back: ['Shop', '#/shop'] });
  withData(c, () => api.get(`/api/portal/catalog/${encodeURIComponent(params.id)}`), (p) => {
    document.title = `${p.name} · ${PORTAL.name}`;
    mount(c, h('section.p-card.p-product',
      p.images?.length ? h('div.p-gallery', p.images.map((id) => h('img', { src: url(`/api/portal/catalog/images/${id}`), alt: p.name, width: 320, height: 240, loading: 'lazy' }))) : null,
      h('span.p-prod-cat', [p.category, p.type].filter(Boolean).join(' · ') || 'Service'),
      h('h1', p.name),
      p.seller ? h('p.muted', 'Sold by ', h('b', { dataset: { noI18n: '' } }, p.seller.name), p.seller.location ? ` · ${p.seller.location}` : '') : null,
      p.description ? h('p', p.description) : (p.payment_purpose ? h('p', p.payment_purpose) : null),
      h('div.p-product-price', p.seller ? `${dzd(p.price)} ${tr(String(p.type).toLowerCase() === 'service' ? 'per unit of service' : 'per unit')}`
        : p.max_price != null ? `${tr('Maximum price')} · ${dzd(p.max_price)}` : 'You choose the amount'),
      p.is_recurring ? h('p.muted.small', 'Recurring payment (for example a monthly bill). Each payment is made separately.') : null,
      p.available === false ? h('p.p-bad', icon('block', 14), p.availability === 'expired' ? 'This product is no longer available.' : 'This product is out of stock.') : null,
      p.available === false ? null : h('div.p-actions',
        p.seller ? button('Show the QR code', { iconName: 'qr', onClick: () => { const d = dialog({ title: p.name, width: 360,
          body: [liveQr(`/api/portal/catalog/${encodeURIComponent(p.product_id)}/qr/live`),
            h('p.muted.small', 'Scan it from another phone to pay for this product. It changes every 2 minutes and after every purchase.')],
          footer: [button('Close', { onClick: () => d.close() })] }); } }) : null,
        p.seller ? button('Buy', { variant: 'primary', iconName: 'tx', onClick: () => navigate(`/buy/${encodeURIComponent(p.product_id)}`) })
          : button('Buy now', { variant: 'primary', iconName: 'tx', onClick: () => navigate('/pay', { purpose: 'purchase', product: p.product_id }) }))));
  });
}

// ================================================================== payment wizard
export function payPage({ query }) {
  const state = {
    purpose: query.purpose === 'transfer' ? 'transfer' : 'purchase',
    payment_method: query.method === 'qr_code' ? 'qr_code' : 'account_transfer',
    product_id: query.product || '', merchant_id: '', recipient_account: '', qr: '', amount: '',
    qrMerchant: null, recipient: null, key: null, request: null, accQr: null,
  };
  const c = shell({ title: 'New payment', back: ['Home', '#/'] });
  const steps = h('ol.p-steps', ['Details', 'Review', 'Result'].map((s, i) => h('li', { dataset: { i } }, h('span', String(i + 1)), s)));
  const body = h('div');
  c.append(steps, body);
  const setStep = (i) => steps.querySelectorAll('li').forEach((li) => { li.classList.toggle('done', Number(li.dataset.i) < i); li.classList.toggle('current', Number(li.dataset.i) === i); });

  withData(body, () => Promise.all([api.get('/api/portal/catalog', { page_size: 60 }), api.get('/api/portal/merchants')]), ([cat, merchants]) => {
    details();
    if (query.method === 'qr_code' && query.scan) body.querySelector('.p-scan-btn')?.click();

    function details() {
      setStep(0);
      const banner = formBanner();
      const err = {};
      const fieldErr = (name) => { err[name] = h('div.field-error', { role: 'alert' }); return err[name]; };
      const seg = (name, options, onPick) => h('div.p-seg', { role: 'radiogroup' }, options.map(([v, l, ic]) => h(`button${state[name] === v ? '.active' : ''}`, {
        type: 'button', role: 'radio', 'aria-checked': String(state[name] === v), on: { click: () => { state[name] = v; onPick?.(); details(); } },
      }, ic ? icon(ic, 16) : null, l)));

      const amount = h('input.input.p-amount-input', { id: 'pay-amount', inputmode: 'decimal', value: state.amount, placeholder: '0.00', 'aria-label': 'Amount in DZD',
        on: { input: (e) => { state.amount = e.target.value.trim(); } } });

      // Recipient block
      let recipientBlock;
      if (state.payment_method === 'qr_code') {
        const forget = () => { state.request = null; state.accQr = null; state.qrMerchant = null; state.qrProduct = null; state.qrBad = null; state.qrRead = false; };
        const qrIn = h('input.input', { id: 'pay-qr', value: state.request ? state.request.reference : state.qr, placeholder: 'Reference printed under the QR code (PR-…)', autocomplete: 'off', spellcheck: 'false',
          on: { input: (e) => {
            const filled = state.qrRead;
            forget(); state.qr = e.target.value.trim();
            if (filled) { details(); const again = body.querySelector('#pay-qr'); again.focus(); again.setSelectionRange(state.qr.length, state.qr.length); }  // the fields of the previous code go away
          }, keydown: (e) => { if (e.key === 'Enter') { e.preventDefault(); resolve(); } } } });
        const qrInfo = h('div.p-qrinfo');
        const showQr = () => mount(qrInfo,
          state.qrBad ? h('span.p-bad', icon('block', 14), state.qrBad) : null,
          state.qrMerchant && !state.request ? h('span.p-ok', icon('check', 14), 'Pays ', h('b', state.qrMerchant.name), state.qrMerchant.location ? ` · ${state.qrMerchant.location}` : '') : null,
          state.qrProduct && !state.request ? h('span.p-ok', icon('check', 14), 'Product ', h('b', state.qrProduct.name), state.qrProduct.max_price != null ? ` · ${tr('up to')} ${dzd(state.qrProduct.max_price)}` : '',
            state.qrValidUntil ? h('span.muted', ` · ${tr('valid until')} ${dateTime(state.qrValidUntil)}`) : null) : null,
          state.accQr && state.recipient ? h('span.p-ok', icon('check', 14), 'Account holder: ', h('b', state.recipient.name)) : null);
        // Returns true when the code is accepted, or the message to show (used by the scanner too).
        const resolve = async (raw) => {
          const value = (raw ?? state.qr ?? '').trim();
          if (!value) return 'Scan the QR code or type its reference.';
          try {
            const r = await api.post('/api/portal/qr/resolve', { qr: value });
            forget(); state.qrRead = true;
            if (r.type === 'PRODUCT' && r.checkout_required) {  // a product's printed code opens a fresh checkout
              payScannedProduct(r.product.product_id, value);
              return true;
            }
            if (r.type === 'MERCHANT_PAYMENT') {
              state.purpose = 'purchase'; state.request = r.request; state.qr = value;
              state.qrMerchant = r.merchant; state.merchant_id = r.merchant?.merchant_id || '';
              state.product_id = r.product?.product_id || ''; state.amount = r.request.amount != null ? String(r.request.amount) : '';
              state.quantity = 1;
              if (r.request.pricing === 'per_unit') details(); else await toReview();  // the quantity is the customer's to choose
              return true;
            }
            if (r.type === 'ACCOUNT') {
              state.purpose = 'transfer'; state.accQr = value; state.recipient = r.recipient; state.qr = value; state.recipient_account = '';
              details();
              return true;
            }
            state.qr = value.startsWith('AMLG-') ? value : r.qr_code_id;
            state.qrMerchant = r.merchant; state.qrProduct = r.product || null; state.qrValidUntil = r.valid_until || null;
            if (r.merchant) state.merchant_id = r.merchant.merchant_id;
            if (r.product) state.product_id = r.product.product_id;
            details();
            if (!r.merchant && state.purpose === 'purchase') toast('QR code recognised. Choose the merchant below.', 'info');
            return true;
          } catch (e) {
            // unknown, expired, already used, cancelled, out of stock, withdrawn or replaced codes are clearly refused
            const filled = state.qrRead;
            forget(); state.qrBad = e.message;
            if (filled) details(); else showQr();  // keep the field and its focus when nothing else changes
            return e.message;
          }
        };
        showQr();
        const scan = button('Scan QR Code', { variant: 'primary', iconName: 'camera', onClick: () => openScanner({
          onResult: (text) => resolve(text),
          onManual: () => setTimeout(() => qrIn.focus(), 50),
        }) });
        scan.classList.add('p-scan-btn');
        recipientBlock = h('div.field.p-qrblock',
          h('span.field-label', 'QR code'),
          scan,
          h('div.p-or', h('span', 'or enter the reference')),
          h('div.p-row', qrIn, button('Check', { onClick: () => resolve() })),
          qrInfo, fieldErr('qr'));
        if (state.request) {
          const rq = state.request;
          recipientBlock = h('div.p-reqcard', { role: 'group', 'aria-label': 'Payment request' },
            h('div.p-reqcard-head', icon('qr', 18), h('b', 'Merchant payment request'), h('button.link-btn', { type: 'button', on: { click: () => { state.request = null; state.qrMerchant = null; state.qrRead = false; state.qr = ''; state.amount = ''; details(); } } }, 'Scan another code')),
            dl([
              ['Merchant', h('span', h('b', rq.merchant.name), rq.merchant.location ? ` · ${rq.merchant.location}` : '')],
              ['Merchant ID', h('span.mono', rq.merchant.merchant_id)],
              rq.pricing === 'per_unit' ? ['Unit price', h('b', dzd(rq.unit_price))] : ['Amount', h('b', dzd(rq.amount))],
              rq.product ? ['Product or service', rq.product.name] : null,
              rq.description ? ['Description', rq.description] : null,
              ['Reference', h('span.mono', rq.reference)],
              ['Valid until', dateTime(rq.expires_at)],
            ]));
        }
      }
      const waiting = state.payment_method === 'qr_code' && !state.qrRead;  // the code says who is paid, for what and how much
      let partyBlock = null;
      if (waiting) partyBlock = h('p.p-notice', icon('info', 14), h('span', 'The seller, the product and the price are filled in from the QR code. You only choose the quantity.'));
      else if (state.purpose === 'purchase' && !state.qrMerchant && !state.request) {
        const sel = h('select.input', { id: 'pay-merchant', on: { change: (e) => { state.merchant_id = e.target.value; } } },
          h('option', { value: '' }, merchants.length ? 'Choose a shop or provider' : 'No merchants available'),
          merchants.map((m) => h('option', { value: m.merchant_id, selected: m.merchant_id === state.merchant_id }, `${m.name}${m.location ? ` · ${m.location}` : ''}`)));
        partyBlock = h('div.field', h('label.field-label', { for: 'pay-merchant' }, 'Pay to'), sel, fieldErr('merchant_id'));
      } else if (state.purpose === 'transfer' && !(state.payment_method === 'qr_code' && (state.qrMerchant || state.accQr))) {
        const acc = h('input.input', { id: 'pay-acc', value: state.recipient_account, inputmode: 'numeric', autocomplete: 'off', placeholder: 'Recipient account number',
          on: { input: (e) => { state.recipient_account = e.target.value.trim(); state.recipient = null; who.replaceChildren(); } } });
        const who = h('div.p-qrinfo', state.recipient ? h('span.p-ok', icon('check', 14), 'Account holder: ', h('b', state.recipient.name)) : null);
        const check = button('Check', { onClick: async () => {
          try {
            state.recipient = await api.post('/api/portal/recipients/lookup', { account_number: state.recipient_account });
            mount(who, h('span.p-ok', icon('check', 14), 'Account holder: ', h('b', state.recipient.name)));
            err.recipient_account.textContent = '';
          } catch (e) { err.recipient_account.textContent = e.message; }
        } });
        partyBlock = h('div.field', h('label.field-label', { for: 'pay-acc' }, 'Send to'), h('div.p-row', acc, check), who, fieldErr('recipient_account'));
      }
      const productBlock = !waiting && state.purpose === 'purchase' && !state.request && !me.user?.account?.gates_on ? h('div.field', h('label.field-label', { for: 'pay-prod' }, 'Product or service (optional)'),
        h('select.input', { id: 'pay-prod', on: { change: (e) => {
          state.product_id = e.target.value;
        } } }, h('option', { value: '' }, 'None'), cat.items.map((p) => h('option', { value: p.product_id, selected: p.product_id === state.product_id, disabled: p.available === false },
          `${p.name}${p.max_price != null ? ` · ${tr('up to')} ${dzd(p.max_price)}` : ''}${p.available === false ? ` · ${tr(p.availability === 'expired' ? 'no longer available' : 'out of stock')}` : ''}`))), fieldErr('product_id')) : null;

      const next = button('Continue', { variant: 'primary', onClick: async () => {
        for (const e of Object.values(err)) e.textContent = '';
        next.disabled = true;
        banner.hidden = true;
        try {
          await toReview(true);
        } catch (e) {
          banner.hidden = false;
          banner.textContent = e.message;
          for (const [k, v] of Object.entries(e.fields || {})) if (err[k]) err[k].textContent = v;
        } finally { next.disabled = false; }
      } });

      mount(body, h('section.p-card.p-payform',
        banner,
        h('div.field', h('span.field-label', 'What are you doing?'), seg('purpose', [['purchase', 'Pay a merchant', 'product'], ['transfer', 'Send money', 'tx']])),
        h('div.field', h('span.field-label', 'Payment method'), seg('payment_method', [['account_transfer', 'Account transfer', 'tx'], ['qr_code', 'QR code', 'qr']],
          () => { state.qrMerchant = null; state.request = null; state.accQr = null; state.qrRead = false; state.qr = ''; })),
        recipientBlock, partyBlock, productBlock,
        state.request?.pricing === 'per_unit' ? orderFields({ unitPrice: state.request.unit_price, quantity: state.quantity || 1,
          onQuantity: (n) => { state.quantity = n; } }).el : null,
        waiting || state.request?.pricing === 'per_unit' ? fieldErr('quantity') : h('div.p-two',
          state.request ? h('div.field', h('span.field-label', 'Amount (DZD)'), h('div.p-amount-locked', dzd(state.request.amount)),
            h('div.field-hint', 'Set by the merchant.'), fieldErr('amount'))
            : h('div.field', h('label.field-label', { for: 'pay-amount' }, 'Amount (DZD)'), amount, fieldErr('amount')),
          null),
        waiting ? null : h('div.p-actions', next)));
    }

    async function toReview(raise = false) {
      try {
        review(await api.post('/api/portal/payments/preview', { ...payload(), geo: { status: 'unavailable' } }));
      } catch (e) {
        if (raise) throw e;
        details();
        toast(e.message, 'error');
      }
    }

    function payload() {
      if (state.request) {  // merchant payment request: amount, merchant and product come from the bank, not the browser
        return { purpose: 'purchase', payment_method: 'qr_code', qr: state.qr,
          ...(state.request.pricing === 'per_unit' ? { quantity: state.quantity || 1 } : {}) };
      }
      const p = { purpose: state.purpose, payment_method: state.payment_method, amount: state.amount };
      if (state.payment_method === 'qr_code') p.qr = state.qr;
      if (state.purpose === 'purchase') {
        if (state.product_id) p.product_id = state.product_id;
        if (!state.qrMerchant && state.merchant_id) p.merchant_id = state.merchant_id;
      } else if (!(state.payment_method === 'qr_code' && (state.qrMerchant || state.accQr))) {
        p.recipient_account = state.recipient_account;
      }
      return p;
    }

    function review(pv) {
      setStep(1);
      state.key = state.key || crypto.randomUUID();
      const err = formBanner();
      const confirm = button(`Confirm and pay ${dzd(pv.amount)}`, { variant: 'primary', onClick: async () => {
        confirm.disabled = true;
        err.hidden = true;
        try {
          const res = await payWithConfirmation(payload(), state.key, pv.amount);
          navigate(`/payments/${encodeURIComponent(res.reference)}`, { new: 1 });
        } catch (e) {
          if (!e.cancelled) { err.hidden = false; err.textContent = e.message; }
          if (['challenge_used', 'challenge_expired', 'challenge_locked', 'confirmation_changed', 'payment_changed'].includes(e.code)) state.key = crypto.randomUUID();
          confirm.disabled = false;
        }
      } });
      const rq = state.request;
      mount(body, h('section.p-card.p-review',
        h('h2', rq ? 'Confirm the payment' : 'Check the details'),
        h('div.p-review-amount', dzd(pv.amount)),
        dl([
          [rq ? 'Merchant' : 'To', h('span', h('b', pv.recipient.name), pv.recipient.location ? ` · ${pv.recipient.location}` : '')],
          rq ? ['Merchant ID', h('span.mono', rq.merchant.merchant_id)] : null,
          pv.product ? ['Product or service', pv.product.name] : null,
          pv.quantity > 1 || rq?.pricing === 'per_unit' ? ['Quantity', `${pv.quantity} × ${dzd(pv.unit_price)}`] : null,
          rq?.description ? ['Description', rq.description] : null,
          rq ? ['Transaction reference', h('span.mono', rq.reference)] : null,
          ['Payment method', METHOD[pv.payment_method] + (pv.qr_code_id && !rq ? ` (${pv.qr_code_id})` : '')],
          ['Type', pv.purpose === 'purchase' ? 'Payment to a merchant' : 'Money transfer'],
          rq ? ['Valid until', dateTime(rq.expires_at)] : null,
        ]),
        h('p.p-notice', icon('info', 14), h('span', pv.notice)), locationNotice(),
        err,
        h('div.p-actions', button('Change details', { onClick: () => details() }), confirm)));
    }
  }, { skeletonRows: 8 });
}

// ================================================================== result
export function resultPage({ params, query }) {
  const c = shell({ back: SELLER ? ['Sales', '#/sales'] : ['History', '#/history'] });
  const load = () => withData(c, () => api.get(`/api/portal/transactions/${encodeURIComponent(params.ref)}`), (t) => {
    document.title = `${t.reference} · ${PORTAL.name}`;
    const st = t.status ? STATUS[t.status] : null;
    const failed = ['failed', 'reversed', 'reversal_requested'].includes(t.execution_status);
    const outcome = t.direction === 'sent' && st
      ? h(`section.p-outcome.p-outcome-${failed ? 'hold' : st.cls}`, h('span.p-outcome-icon', icon(failed ? 'info' : st.iconName, 28)),
        h('h1', t.message.title), h('p', t.message.text),
        t.status === 'REVIEW' ? button('Check again', { iconName: 'refresh', onClick: load }) : null)
      : h('section.p-outcome.p-outcome-in', h('span.p-outcome-icon', icon('download', 28)), h('h1', 'Payment received'),
        h('p', h('span', { dataset: { noI18n: '' } }, t.counterparty.name), ' · ', dzd(t.amount)));
    mount(c, query.new ? h('ol.p-steps', ['Details', 'Review', 'Result'].map((s, i) => h(`li${i < 2 ? '.done' : '.current'}`, h('span', String(i + 1)), s))) : null,
      outcome,
      h('section.p-card', h('h2', 'Payment details'), dl([
        ['Reference', h('span.mono', t.reference)],
        ['Amount', h('b', dzd(t.amount))],
        [t.direction === 'sent' ? 'To' : 'From', t.counterparty.name],
        t.product ? ['For', t.quantity > 1 ? `${t.product.name} × ${t.quantity}` : t.product.name] : null,
        ['Date', `${date(t.date)} at ${t.time.slice(0, 5)}`],
        ['Method', METHOD[t.payment_method] + (t.qr_code_id ? ` (${t.qr_code_id})` : '')],
        t.location ? ['Location', t.location] : null,
        t.direction === 'sent' && t.status === 'APPROVED' ? ['Execution', EXEC[t.execution_status] || 'Waiting for the bank'] : null,
        t.simulated ? ['Demo simulator', 'Execution simulated — nothing was transferred.'] : (t.simulated_result && t.status !== 'APPROVED' ? ['Demo simulator', SIM_TEXT[t.simulated_result]] : null),
      ])),
      h('div.p-actions', t.receipt_id ? button('Receipt', { iconName: 'file', onClick: () => navigate(`/receipts/${t.receipt_id}`) }) : null,
        SELLER ? null : button('New payment', { variant: 'primary', iconName: 'plus', onClick: () => navigate('/pay') }),
        button('Home', { onClick: () => navigate('/') })));
  });
  load();
}

const SIM_TEXT = {
  authorized: 'Processing gate authorized the payment (simulation — nothing was transferred).',
  held: 'Processing gate holds the payment until the bank’s review (simulation).',
  refused: 'Processing gate refused the payment (simulation).',
};

// ================================================================== history
export function historyPage({ query }) {
  let tab = query.tab || 'all';
  let status = query.status || '';
  let pageNo = 1;
  const c = shell({ title: 'History' });
  const tabsEl = h('div.p-chips');
  const st = h('select.input.input-sm', { 'aria-label': 'Status', on: { change: (e) => { status = e.target.value; pageNo = 1; load(); } } },
    [['', 'Any status'], ['APPROVED', 'Approved'], ['REVIEW', 'On hold'], ['REJECTED', 'Not accepted'], ['BLOCKED', 'Declined']].map(([v, l]) => h('option', { value: v, selected: v === status }, l)));
  const list = h('div');
  c.append(h('div.p-shopbar', tabsEl, st), list);
  const drawTabs = () => mount(tabsEl, [['all', 'All'], ['sent', 'Sent'], ['received', 'Received'], ['purchases', 'Purchases']].map(([k, l]) =>
    h(`button${k === tab ? '.active' : ''}`, { type: 'button', on: { click: () => { tab = k; pageNo = 1; drawTabs(); load(); } } }, l)));
  const load = () => {
    setQuery({ tab: tab === 'all' ? '' : tab, status });
    const params = { page: pageNo, status };
    if (tab === 'sent' || tab === 'received') params.direction = tab;
    if (tab === 'purchases') params.kind = 'purchases';
    withData(list, () => api.get('/api/portal/transactions', params), (r) => {
      list.appendChild(r.items.length ? h('section.p-card', h('ul.p-acts', r.items.map(activityItem)),
        pager({ page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); } }))
        : emptyState({ iconName: 'chart', title: 'Nothing here yet', text: 'Payments matching this view will appear here.' }));
    });
  };
  drawTabs();
  load();
}

// ================================================================== profile
export function profilePage() {
  const c = shell({ title: 'Profile' });
  const load = () => withData(c, () => api.get('/api/portal/profile'), (p) => {
    const isP = p.user_type === 'P';
    const form = createForm([
      { name: 'phone_number', label: 'Phone', type: 'tel', max: 20 },
      ...(isP ? [{ name: 'residence', label: 'Residence', max: 160 }] : []),
      // a business has one place: its registered location, verified by the bank (the card above)
      ...(SELLER ? [] : [{ name: 'usual_locations', label: 'Usual location', type: 'select', asList: true, span: 2, placeholder: 'Choose…',
        options: WILAYAS.map((w) => [w, w]), hint: 'The wilaya you usually pay from. Only one.' }]),
    ], { phone_number: p.phone_number, residence: p.person?.residence, usual_locations: p.usual_locations });
    const banner = formBanner();
    const save = button('Save changes', { variant: 'primary', onClick: async () => {
      try { await submitWith(form, save, banner, (v) => api.put('/api/portal/profile', v)); toast('Profile updated'); } catch { /* shown */ }
    } });
    const pw = createForm([
      { name: 'current_password', label: 'Current password', type: 'password', required: true, autocomplete: 'current-password' },
      { name: 'new_password', label: 'New password', type: 'password', required: true, autocomplete: 'new-password', hint: '12+ characters, letters and digits.' },
    ], {}, { columns: 1 });
    const pwBanner = formBanner();
    const pwSave = button('Change password', { onClick: async () => {
      try { await submitWith(pw, pwSave, pwBanner, (v) => api.post('/api/portal/profile/password', v)); toast('Password changed. Other devices were signed out.'); load(); } catch { /* shown */ }
    } });
    mount(c,
      h('section.p-card', h('h2', isP ? `${p.person.first_name} ${p.person.last_name}` : p.organization?.commercial_name || p.display_name),
        dl([
          ['Account number', h('span.mono', p.bank_account_number)],
          isP ? ['National ID', h('span.mono', p.person.id_number)] : p.organization ? ['Tax ID (NIF)', h('span.mono', p.organization.tax_id_number)] : null,
          p.organization ? ['Legal form', p.organization.legal_form.label || p.organization.legal_form.code] : null,
          ['Sign-in email', p.portal.login_email],
          ['Customer since', date(p.portal.member_since)],
          ['Last sign-in', p.portal.last_login_at ? dateTime(p.portal.last_login_at) : '—'],
        ]),
        h('p.muted.small', 'Name, ID and account number are verified by the bank. Contact your branch to change them.')),
      SELLER ? locationCard() : null,
      accountQrCard(),
      h('section.p-card', h('h2', SELLER ? 'Contact' : 'Contact and location'), banner, form.el, h('div.p-actions', save)),
      h('section.p-card', h('h2', 'Password'), pwBanner, pw.el, h('div.p-actions', pwSave)));
  });
  load();
}


// ================================================================== security center
export function securityPage(_ctx, logout) {
  const c = shell({ title: 'Security' });
  c.append(passkeysCard());
  const sc = h('div');
  c.append(sc);
  securityCenter(sc, { api, ep: CUSTOMER_EP, label: PORTAL.name, onSignedOutEverywhere: logout, optional: !!me.user?.two_factor_optional });
}

// ================================================================== merchant: receive a payment (business accounts)
const REQ_STATUS = {
  pending: ['Waiting for payment', 'hold'], paid: ['Paid', 'ok'], processing: ['Approved, being processed', 'ok'],
  under_review: ['Held for review by the bank', 'hold'], declined: ['Declined by the bank', 'no'],
  expired: ['Expired', 'no'], cancelled: ['Cancelled', 'no'],
};
const reqPill = (st) => h(`span.p-pill.p-pill-${(REQ_STATUS[st] || ['', 'hold'])[1]}`, (REQ_STATUS[st] || [st])[0]);

export function receivePage({ query }) {
  const c = shell({ title: 'Receive a payment' });
  let poll = null;
  const stopPoll = () => { clearTimeout(poll); poll = null; };
  window.addEventListener('hashchange', stopPoll, { once: true });
  const left = h('div');
  const right = h('div');
  const recent = h('div');
  c.append(h('div.p-receive', left, right), recent);

  const gates = !!me.user?.account?.gates_on;
  withData(left, () => (gates ? api.get('/api/portal/seller/products') : api.get('/api/portal/catalog', { page_size: 60 })), (cat) => {
    const banner = formBanner();
    const sellable = cat.items.filter((p) => p.available !== false && p.is_available !== false && (p.availability || 'available') === 'available');
    const form = createForm([
      { name: 'pricing', label: 'Amount', type: 'select', required: true,
        options: [['fixed', 'I enter the amount'], ...(sellable.length ? [['per_unit', 'Unit price of a product, the customer chooses the quantity']] : [])] },
      { name: 'amount', label: 'Amount (DZD)', type: 'money', placeholder: '0.00', hint: 'For “I enter the amount”. The customer cannot change it.' },
      { name: 'product_id', label: 'Product or service', type: 'select', placeholder: 'None',
        options: sellable.map((p) => [p.product_id, `${p.name} · ${dzd(p.price ?? p.max_price)}`]) },
      { name: 'description', label: 'Note for the customer (optional)', max: 140, placeholder: 'e.g. Order 1042' },
      { name: 'expires_minutes', label: 'Valid for', type: 'select', required: true,
        options: [['5', '5 minutes'], ['15', '15 minutes'], ['30', '30 minutes'], ['60', '1 hour'], ['1440', '24 hours']] },
    ], { expires_minutes: '15', pricing: 'fixed' }, { columns: 1 });
    const create = button('Create payment QR code', { variant: 'primary', iconName: 'qr', onClick: async () => {
      try {
        const r = await submitWith(form, create, banner, (v) => api.post('/api/portal/merchant/requests', v.pricing === 'per_unit'
          ? { pricing: 'per_unit', product_id: v.product_id, description: v.description, expires_minutes: Number(v.expires_minutes) }
          : { amount: v.amount, product_id: v.product_id, description: v.description, expires_minutes: Number(v.expires_minutes) }));
        show(r); loadRecent();
      } catch { /* shown in the form */ }
    } });
    mount(left, h('section.p-card', h('h2', 'New payment request'),
      h('p.muted.small', 'Choose the amount, show the QR code to your customer: they scan it in MTGUARD Pay, check the details and confirm.'),
      banner, form.el, h('div.p-actions', create)));
  });

  function show(r) {
    stopPoll();
    setQuery({ ref: r.reference });
    const img = h('img.p-qrimg', { src: url(`/api/portal/merchant/requests/${encodeURIComponent(r.reference)}/qr.png?v=${encodeURIComponent(r.status)}`),
      alt: `Payment QR code ${r.reference}`, width: 260, height: 260 });
    const live = r.status === 'pending';
    const copy = button('Copy reference', { iconName: 'copy', size: 'sm', onClick: async () => {
      try { await navigator.clipboard.writeText(r.reference); toast('Reference copied'); } catch { toast('Copy is not available in this browser. Select the reference instead.', 'warning'); }
    } });
    const actions = [];
    if (live) actions.push(button('Cancel request', { variant: 'danger-ghost', onClick: async () => { try { show(await api.post(`/api/portal/merchant/requests/${encodeURIComponent(r.reference)}/cancel`)); loadRecent(); } catch (e) { toast(e.message, 'error'); } } }));
    if (['expired', 'cancelled', 'declined'].includes(r.status)) {
      actions.push(button('Regenerate', { iconName: 'refresh', onClick: async () => { try { show(await api.post(`/api/portal/merchant/requests/${encodeURIComponent(r.reference)}/regenerate`)); loadRecent(); } catch (e) { toast(e.message, 'error'); } } }));
    }
    const done = ['paid', 'processing'].includes(r.status);
    mount(right, h(`section.p-card.p-reqshow.p-req-${r.status}`, { 'aria-live': 'polite' },
      h('div.p-reqshow-head', h('div', h('div.muted.small', 'Pay to'), h('b.p-reqshow-merchant', r.merchant?.name || '—')), reqPill(r.status)),
      h('div.p-reqshow-amount', r.pricing === 'per_unit' ? (r.total_amount != null ? dzd(r.total_amount) : `${dzd(r.unit_price)} ${tr('per unit')}`) : dzd(r.amount)),
      r.pricing === 'per_unit' && r.quantity ? h('p.muted', `${r.quantity} × ${dzd(r.unit_price)}`) : null,
      live || !done ? h('div.p-qrwrap', live ? img : h('div.p-qrimg', { style: 'width:260px;height:260px' }), !live ? h('div.p-qr-void', REQ_STATUS[r.status]?.[0] || r.status) : null)
        : h('div.p-outcome.p-outcome-ok', h('span.p-outcome-icon', icon('check', 28)), h('h1', 'Payment received'),
          h('p', r.paid_by ? h('span', { dataset: { noI18n: '' } }, r.paid_by) : null)),
      dl([
        ['Reference', h('span.p-refline', h('span.mono', r.reference), copy)],
        r.product ? ['Product or service', r.product.name] : null,
        r.description ? ['Note', r.description] : null,
        ['Valid until', dateTime(r.expires_at)],
        r.transaction_id ? ['Transaction', h('span.mono', r.transaction_id)] : null,
      ]),
      live ? h('ol.p-howto', h('li', 'The customer opens MTGUARD Pay → Pay → Pay a merchant → QR code.'),
        h('li', 'They tap “Scan QR Code” and point the camera at this code (or type the reference).'),
        h('li', 'They check the amount and confirm. This page updates by itself.')) : null,
      actions.length ? h('div.p-actions', actions) : null));
    if (['pending', 'processing', 'under_review'].includes(r.status)) {
      poll = setTimeout(async () => {
        try { const n = await api.get(`/api/portal/merchant/requests/${encodeURIComponent(r.reference)}`); if (n.status !== r.status) loadRecent(); show(n); } catch { /* keep the last state */ }
      }, 3000);
    }
  }

  function loadRecent() {
    withData(recent, () => api.get('/api/portal/merchant/requests'), (res) => {
      if (!right.childElementCount) {
        const pick = res.items.find((x) => x.reference === query.ref) || res.items.find((x) => x.status === 'pending');
        if (pick) show(pick); else mount(right, h('section.p-card.p-reqempty', icon('qr', 40), h('p.muted', 'Your payment QR code will appear here.')));
      }
      mount(recent, h('section.p-card', h('h2', 'Recent requests'), res.items.length ? h('div.table-scroll', h('table.p-table',
        h('thead', h('tr', ['Reference', 'Amount', 'Status', 'Created'].map((x) => h('th', x)))),
        h('tbody', res.items.map((x) => h('tr', { tabindex: 0, on: { click: () => show(x), keydown: (e) => { if (e.key === 'Enter') show(x); } } },
          h('td.mono', x.reference), h('td', x.total_amount != null ? dzd(x.total_amount) : x.pricing === 'per_unit' ? `${dzd(x.unit_price)} / ${tr('unit')}` : dzd(x.amount)),
          h('td', reqPill(x.status)), h('td', dateTime(x.created_at))))))) : h('p.muted', 'No payment requests yet.')));
    });
  }
  loadRecent();
}

// ================================================================== my account QR (receive a transfer)
export function accountQrCard() {
  const box = h('section.p-card.p-accqr', h('h2', 'Receive money'));
  const draw = (v) => mount(box, h('h2', 'Receive money'),
    h('p.muted.small', 'Another customer can scan this code to send you money. It does not contain your account number.'),
    h('div.p-qrwrap', h('img.p-qrimg', { src: url(`/api/portal/account-qr.png?v=${encodeURIComponent(v)}`), alt: 'Your account QR code', width: 200, height: 200 })),
    h('div.p-actions', button('Renew the code', { iconName: 'refresh', size: 'sm', onClick: async () => {
      try { const r = await api.post('/api/portal/account-qr/rotate'); draw(r.payload.slice(-6)); toast('A new code was created. The old one no longer works.'); } catch (e) { toast(e.message, 'error'); }
    } })));
  api.get('/api/portal/account-qr').then((r) => draw(r.payload.slice(-6))).catch((e) => mount(box, h('p.muted', e.message)));
  return box;
}
