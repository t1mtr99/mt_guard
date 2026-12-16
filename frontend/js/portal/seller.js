// Seller workspace (business accounts): dashboard, products and services, CSV import.
// The server answers with the signed-in seller's own records only and refuses every change
// until the business is verified (KYB) and approved; this page only presents those answers.
import { h, icon, mount, debounce } from '../lib/dom.js';
import { api, url } from '../lib/api.js';
import { devicePosition } from '../lib/geo.js';
import { WILAYAS } from '../lib/wilayas.js';
import { navigate } from '../lib/router.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { button, confirmDialog, dialog, dl, emptyState, toast, withData } from '../components/ui.js';
import { dzd, date, dateTime } from '../lib/format.js';
import { shell } from './main.js';
import { accountStatusCard, liveQr } from './commerce.js';

const AVAIL = { available: 'Available', exhausted: 'Out of stock', expired: 'Expired' };
const SALE = { paid: 'Paid', processing: 'Processing', under_review: 'Under review', declined: 'Declined' };

const table = (head, rows) => h('div.table-scroll', h('table.p-table', h('thead', h('tr', head.map((x) => h('th', x)))), h('tbody', rows)));

function availability(p) {
  if (!p.is_available) return h('span.p-pill.p-pill-hold', 'Hidden');
  return h(`span.p-pill.p-pill-${p.availability === 'available' ? 'ok' : 'no'}`, AVAIL[p.availability] || p.availability);
}

// ================================================================== dashboard
export function sellerDashboardPage() {
  const c = shell({ title: 'Seller dashboard', actions: [
    button('New product', { variant: 'primary', iconName: 'plus', onClick: () => openProductForm(null, () => navigate('/seller/products')) }),
    button('Import CSV', { iconName: 'upload', onClick: () => navigate('/seller/import') }),
  ] });
  withData(c, () => api.get('/api/portal/seller/dashboard'), (d) => {
    const t = d.transactions;
    mount(c,
      accountStatusCard(d.account, { compact: true }),
      h('section.p-figures', { 'aria-label': 'Key figures' },
        fig('Products and services', String(d.products.total), `${d.products.products} products · ${d.products.services} services`),
        fig('Units in stock', String(d.products.units_in_stock), `${d.products.available} on sale`),
        fig('Completed sales', String(t.completed), `${t.pending} pending`),
        fig('Revenue, 30 days', dzd(t.revenue_30d), `Total ${dzd(t.revenue)}`)),
      h('div.p-two-col',
        h('section.p-card', h('header.p-card-head', h('h2', 'Low stock'), h('span.muted.small', `${d.low_stock_threshold} units or fewer`)),
          d.low_stock.length ? table(['Product', 'Units'], d.low_stock.map((p) => h('tr', h('td', p.name), h('td.num', String(p.stock_quantity)))))
            : h('p.muted', 'No product is running low.')),
        h('section.p-card', h('header.p-card-head', h('h2', 'Expiring soon'), h('span.muted.small', `next ${d.expiring_days} days`)),
          d.expiring.length ? table(['Product', 'Expires'], d.expiring.map((p) => h('tr', h('td', p.name), h('td', dateTime(p.expires_at)))))
            : h('p.muted', 'Nothing expires soon.'))),
      h('section.p-card', h('header.p-card-head', h('h2', 'Recent sales'), h('a', { href: '#/sales' }, 'See all')),
        d.recent_sales.length ? table(['Date', 'Item', 'Qty', 'Buyer', 'Amount', 'Status'], d.recent_sales.map((s) => h('tr',
          h('td', `${date(s.date)} ${s.time.slice(0, 5)}`), h('td', s.product || '—'), h('td.num', String(s.quantity)),
          h('td', { dataset: { noI18n: '' } }, s.buyer), h('td.num', dzd(s.amount)), h('td', SALE[s.state] || s.state))))
          : h('p.muted', 'No sales yet. Share your products or show a payment QR code from “Receive”.')),
      h('section.p-card', h('header.p-card-head', h('h2', 'CSV imports'), h('a', { href: '#/seller/import' }, 'Import')),
        d.imports.length ? importTable(d.imports) : h('p.muted', 'No import yet.')));
  });
}

const fig = (label, value, sub) => h('div.p-fig', h('span', label), h('b', value), h('small', sub));

function importTable(items) {
  return table(['Date', 'File', 'Rows', 'Result'], items.map((x) => h('tr',
    h('td', dateTime(x.created_at)), h('td', x.filename || '—'), h('td.num', `${x.rows_valid}/${x.rows_total}`),
    h('td', x.committed ? 'Imported' : x.dry_run ? 'Checked only' : 'Not imported (errors)'))));
}

// ================================================================== products
export function sellerProductsPage() {
  const c = shell({ title: 'My products and services', actions: [
    button('New', { variant: 'primary', iconName: 'plus', onClick: () => openProductForm(null, load) }),
    button('Import CSV', { iconName: 'upload', onClick: () => navigate('/seller/import') }),
  ] });
  let q = '';
  let type = '';
  const search = h('input.input', { type: 'search', placeholder: 'Search your products', 'aria-label': 'Search' });
  const typeSel = h('select.input.input-sm', { 'aria-label': 'Type', on: { change: (e) => { type = e.target.value; load(); } } },
    [['', 'Products and services'], ['product', 'Products'], ['service', 'Services']].map(([v, l]) => h('option', { value: v }, l)));
  const list = h('div');
  c.append(h('div.p-shopbar', h('label.flt-search.flt', h('span.flt-icon', icon('search', 14)), search), typeSel), list);
  search.addEventListener('input', debounce(() => { q = search.value.trim(); load(); }, 300));
  function load() {
    withData(list, () => api.get('/api/portal/seller/products', { q, type }), (r) => {
      mount(list, r.items.length ? h('section.p-card', table(['QR', 'Name', 'Type', 'Unit price', 'Stock', 'Reserved', 'Sold', 'Status'],
        r.items.map((p) => h('tr', { tabindex: 0, on: { click: () => openProductForm(p, load), keydown: (e) => { if (e.key === 'Enter') openProductForm(p, load); } } },
          h('td', p.availability === 'available' ? h('button.icon-btn', { type: 'button', title: 'Show the QR code', 'aria-label': 'Show the QR code', on: { click: (e) => { e.stopPropagation(); showLive(p); }, keydown: (e) => e.stopPropagation() } }, icon('qr', 18)) : null),
          h('td', h('b', p.name), p.category ? h('div.muted.small', p.category) : null), h('td', p.type === 'service' ? 'Service' : 'Product'),
          h('td.num', dzd(p.price)), h('td.num', p.stock_quantity == null ? '—' : String(p.stock_quantity)), h('td.num', String(p.reserved)),
          h('td.num', `${p.sales_count} · ${dzd(p.sales_amount)}`), h('td', availability(p))))))
        : emptyState({ iconName: 'product', title: q || type ? 'Nothing matches' : 'No products yet',
          text: 'Add your products and services one by one, or import them from a CSV file.',
          action: button('New product', { variant: 'primary', onClick: () => openProductForm(null, load) }) }));
    });
  }
  load();
}

/** The code alone, large, for the counter. */
function showLive(p) {
  const d = dialog({ title: p.name, width: 420, body: [h('div.p-live-price', dzd(p.price)),
    liveQr(`/api/portal/seller/products/${encodeURIComponent(p.product_id)}/qr/live`, { size: 300 })],
  footer: [button('Close', { onClick: () => d.close() })] });
}

function openProductForm(p, onSaved) {
  const editing = !!p;
  const banner = formBanner();
  const form = createForm([
    { name: 'name', label: 'Name', required: true, max: 160, span: 2 },
    { name: 'type', label: 'Type', type: 'select', required: true, options: [['product', 'Product'], ['service', 'Service']] },
    { name: 'price', label: 'Unit price (DZD)', type: 'money', required: true, placeholder: '0.00' },
    { name: 'stock_quantity', label: 'Units in stock', type: 'number', min: 0, step: 1, hint: 'Leave empty if you do not track stock (usual for services).' },
    { name: 'expires_at', label: 'Expires', type: 'datetime', hint: 'Optional. The product stops being sold at this time.' },
    { name: 'category', label: 'Category', max: 80 },
    { name: 'is_available', label: 'On sale', type: 'checkbox' },
    { name: 'description', label: 'Description', type: 'textarea', max: 1000, span: 2 },
  ], p ? { ...p, price: p.price != null ? String(p.price) : '' } : { type: 'product', is_available: true }, { columns: 2 });
  const images = h('div');
  const qr = h('div');
  const remove = editing ? button('Delete', { variant: 'danger-ghost', iconName: 'trash', onClick: async () => {
    if (!(await confirmDialog({ title: 'Delete this product?', text: 'It leaves the shop and its QR code stops working. Past sales and receipts are kept.', confirmLabel: 'Delete', danger: true }))) return;
    try { await api.del(`/api/portal/seller/products/${encodeURIComponent(p.product_id)}`); d.close(); toast('Product deleted'); onSaved?.(); } catch (e) { toast(e.message, 'error'); }
  } }) : null;
  const save = button(editing ? 'Save' : 'Create', { variant: 'primary', onClick: async () => {
    try {
      const v = await submitWith(form, save, banner, (vals) => {
        const body = { ...vals, stock_quantity: vals.stock_quantity === null || vals.stock_quantity === '' ? null : vals.stock_quantity };
        return editing ? api.put(`/api/portal/seller/products/${encodeURIComponent(p.product_id)}`, body) : api.post('/api/portal/seller/products', body);
      });
      toast(editing ? 'Saved' : 'Product created');
      if (!editing) { d.close(); onSaved?.(); openProductForm(v, onSaved); return; }
      onSaved?.();
    } catch { /* shown in the form */ }
  } });
  const d = dialog({ title: editing ? p.name : 'New product or service', width: 640,
    body: [banner, form.el, editing ? [qr, images] : h('p.muted.small', 'You can add photos after creating it.')],
    footer: [remove, button('Close', { onClick: () => d.close() }), save].filter(Boolean) });
  if (editing) { drawQr(); drawImages(); }

  function drawQr() {
    const base = `/api/portal/seller/products/${encodeURIComponent(p.product_id)}`;
    withData(qr, () => api.get(`${base}/qr`), (r) => {
      const a = r.active;
      mount(qr, h('div.form-heading', 'QR code'), a ? h('div',
        h('p.small', 'Show it to the customer on your screen. It changes every 2 minutes and after every purchase; the previous code stops working.'),
        liveQr(`${base}/qr/live`),
        r.printed ? h('div.p-actions', button('Download PNG', { size: 'sm', iconName: 'download', onClick: () => api.download(`${base}/qr.png`, {}, `${a.qr_code_id}.png`).catch((e) => toast(e.message, 'error')) }),
          button('Printable label', { size: 'sm', iconName: 'print', onClick: () => api.download(`${base}/label.pdf`, {}, `${a.qr_code_id}-label.pdf`).catch((e) => toast(e.message, 'error')) }),
          button('Replace', { size: 'sm', iconName: 'refresh', onClick: () => replaceQr(base) })) : null)
        : h('p.muted.small', 'No valid QR code: the product is out of stock or expired. A new one is made when you add stock or change the date.'));
    }, { skeletonRows: 2 });
  }

  async function replaceQr(base) {
    if (!(await confirmDialog({ title: 'Replace the QR code?', text: 'The printed code stops working at once. Print the new one.', confirmLabel: 'Replace' }))) return;
    try { await api.post(`${base}/qr/replace`, { reason: 'Replaced from the product page' }); toast('New QR code ready'); drawQr(); } catch (e) { toast(e.message, 'error'); }
  }

  function drawImages() {
    const input = h('input', { type: 'file', accept: 'image/jpeg,image/png,image/webp', id: 'pi-file', class: 'sr' });
    input.addEventListener('change', async () => {
      const f = input.files[0];
      if (!f) return;
      const fd = new FormData();
      fd.append('file', f);
      try { await api.upload(`/api/portal/seller/products/${encodeURIComponent(p.product_id)}/images`, fd); p.images = (await api.get(`/api/portal/seller/products/${encodeURIComponent(p.product_id)}`)).images; drawImages(); onSaved?.(); }
      catch (e) { toast(e.message, 'error'); }
    });
    mount(images, h('div.form-heading', 'Photos'),
      h('div.p-thumbs', (p.images || []).map((id) => h('figure.p-thumb', h('img', { src: url(`/api/portal/seller/images/${id}`), alt: '', width: 96, height: 96 }),
        h('button.icon-btn', { type: 'button', 'aria-label': 'Remove photo', on: { click: async () => {
          try { await api.del(`/api/portal/seller/products/${encodeURIComponent(p.product_id)}/images/${id}`); p.images = p.images.filter((x) => x !== id); drawImages(); }
          catch (e) { toast(e.message, 'error'); }
        } } }, icon('trash', 14)))),
      (p.images || []).length < 6 ? h('label.btn.btn-secondary.btn-sm', { for: 'pi-file' }, icon('upload'), h('span', 'Add a photo'), input) : null),
      h('p.muted.small', 'JPEG, PNG or WebP, 2 MB at most, 6 photos per product.'));
  }
}

// ================================================================== sales
export function sellerSalesPage() {
  const c = shell({ title: 'Sales', actions: [button('Export CSV', { iconName: 'download', onClick: () => api.download('/api/portal/seller/sales.csv', {}, 'sales.csv').catch((e) => toast(e.message, 'error')) })] });
  withData(c, () => api.get('/api/portal/seller/sales'), (r) => {
    mount(c, r.items.length ? h('section.p-card', table(['Date', 'Item', 'Qty', 'Buyer', 'Amount', 'Status', ''], r.items.map((s) => h('tr',
      h('td', `${date(s.date)} ${s.time.slice(0, 5)}`), h('td', { dataset: { noI18n: '' } }, s.product || '—'), h('td.num', String(s.quantity)),
      h('td', { dataset: { noI18n: '' } }, s.buyer), h('td.num', dzd(s.amount)),
      h('td', h(`span.p-pill.p-pill-${{ paid: 'ok', declined: 'no' }[s.state] || 'hold'}`, SALE[s.state] || s.state)),
      h('td', s.receipt_id ? h('a', { href: `#/receipts/${s.receipt_id}` }, 'Receipt') : null)))))
      : emptyState({ iconName: 'chart', title: 'No sales yet', text: 'Completed and pending sales of your products will appear here.' }));
  });
}

// ================================================================== registered location (shown in the profile)
export function locationCard() {
  const box = h('section.p-card');
  const load = () => withData(box, () => api.get('/api/portal/seller/location'), (v) => {
    const place = (x) => [x.address, x.wilaya].join(' · ') + (x.latitude != null ? ` (${x.latitude}, ${x.longitude})` : '');
    const refused = v.history[0]?.status === 'rejected' ? v.history[0] : null;
    mount(box, h('h2', 'Registered location'),
      h('p.muted.small', 'Your bank verifies it. Buyers cannot change it, and it is compared with the position of each payment.'),
      v.verified ? dl([['Verified', h('b', { dataset: { noI18n: '' } }, place(v.verified))], ['Since', date(v.verified.decided_at)]])
        : h('p', v.reference ? h('span', 'Known from your verification: ', h('b', { dataset: { noI18n: '' } }, v.reference.wilaya)) : 'No verified location yet.'),
      v.pending ? h('div.p-loc-pending', h('b', 'Waiting for your bank: '), h('span', { dataset: { noI18n: '' } }, place(v.pending))) : null,
      refused ? h('div.p-loc-pending', h('b', 'Last request not accepted: '), h('span', { dataset: { noI18n: '' } }, refused.decision_note || '')) : null,
      h('div.p-actions', button(v.verified ? 'Ask for a change' : 'Give my location', { onClick: () => ask(v) })));
  }, { skeletonRows: 3 });

  function ask(v) {
    const banner = formBanner();
    let pos = null;
    const posText = h('span.muted.small', 'Optional, more precise. Do it at your shop.');
    const form = createForm([
      { name: 'address', label: 'Address', required: true, max: 160 },
      { name: 'wilaya', label: 'Wilaya', type: 'select', required: true, placeholder: 'Choose…', options: WILAYAS.map((w) => [w, w]) },
      ...(v.verified ? [{ name: 'reason', label: 'Why does it change?', required: true, max: 500 }] : []),
    ], v.pending || {}, { columns: 1 });
    const here = button('Add my current position', { size: 'sm', iconName: 'globe', onClick: async () => {
      here.disabled = true;
      const r = await devicePosition({ fresh: true });
      here.disabled = false;
      if (r.status !== 'ok') { toast('The position is not available. You can continue without it.', 'warning'); return; }
      pos = { latitude: r.latitude, longitude: r.longitude };
      posText.textContent = `${r.latitude.toFixed(5)}, ${r.longitude.toFixed(5)}`;
    } });
    const send = button('Send to my bank', { variant: 'primary', onClick: async () => {
      try { await submitWith(form, send, banner, (vals) => api.post('/api/portal/seller/location', { ...vals, ...pos })); d.close(); toast('Sent. Your bank will check it.'); load(); } catch { /* shown */ }
    } });
    const d = dialog({ title: 'Business location', width: 480, body: [banner, form.el, h('div.p-row.mt', here, posText)], footer: [button('Cancel', { onClick: () => d.close() }), send] });
  }
  load();
  return box;
}

// ================================================================== CSV import
export function sellerImportPage() {
  const c = shell({ title: 'Import products from CSV', back: ['My products', '#/seller/products'] });
  const file = h('input', { type: 'file', accept: '.csv,text/csv', id: 'imp-file' });
  const out = h('div');
  const hist = h('div');
  let current = null;
  const run = async (dry) => {
    if (!file.files[0]) { file.focus(); toast('Choose a CSV file first.', 'warning'); return; }
    const fd = new FormData();
    fd.append('file', file.files[0]);
    fd.append('dry_run', dry ? 'true' : 'false');
    check.disabled = true;
    try { current = await api.upload('/api/portal/seller/import', fd); show(current); loadHist(); }
    catch (e) { mount(out, h('div.form-banner', { role: 'alert' }, e.message, e.fields?.columns ? h('div.small', e.fields.columns) : null)); }
    finally { check.disabled = false; }
  };
  const check = button('Check the file', { variant: 'primary', onClick: () => run(true) });
  file.addEventListener('change', () => { current = null; mount(out); });
  c.append(h('section.p-card',
    h('h2', '1. Download the template'),
    h('p.muted.small', 'Columns: name, type (product or service), price (unit price in DZD), stock_quantity, expires_at (YYYY-MM-DDTHH:MM), category, description. UTF-8, comma separated.'),
    h('div.p-actions', button('Download template', { iconName: 'download', onClick: () => api.download('/api/portal/seller/import/template.csv', {}, 'products-template.csv') }))),
  h('section.p-card', h('h2', '2. Check, then import'),
    h('div.field', h('label.field-label', { for: 'imp-file' }, 'CSV file'), file),
    h('div.p-actions', check), out),
  hist);

  function show(r) {
    const ok = !r.errors.length;
    mount(out,
      h(`div.p-import-sum.${r.committed ? 'ok' : ok ? 'ready' : 'bad'}`,
        r.committed ? `Imported ${r.rows_valid} rows. They belong to your business and are on sale if available.`
          : ok ? `${r.rows_total} rows are valid. Nothing is saved yet.` : `${r.errors.length} rows need correction. Nothing was imported.`),
      r.unknown_columns?.length ? h('p.p-notice', icon('info', 14), h('span', 'Ignored columns: ', r.unknown_columns.map((u) => u.column).join(', '))) : null,
      r.errors.length ? table(['Line', 'Problem'], r.errors.map((e) => h('tr', h('td.num', String(e.line)),
        h('td', e.message, Object.keys(e.fields || {}).length ? h('div.muted.small', Object.entries(e.fields).map(([k, v]) => `${k}: ${v}`).join(' · ')) : null)))) : null,
      r.preview?.length ? h('details.mt', { open: ok && !r.committed }, h('summary', `Preview of the first ${r.preview.length} rows`),
        table(Object.keys(r.preview[0]), r.preview.map((row) => h('tr', Object.values(row).map((v) => h('td', v == null ? '' : String(v))))))) : null,
      ok && !r.committed ? h('div.p-actions', button(`Import ${r.rows_valid} rows`, { variant: 'primary', iconName: 'upload', onClick: () => run(false) })) : null);
  }
  function loadHist() {
    withData(hist, () => api.get('/api/portal/seller/import/history'), (r) => mount(hist,
      h('section.p-card', h('h2', 'Import history'), r.items.length ? importTable(r.items) : h('p.muted', 'No import yet.'))), { skeletonRows: 2 });
  }
  loadHist();
}

