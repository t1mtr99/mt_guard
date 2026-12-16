import { h, mount } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { navigate, setQuery } from '../lib/router.js';
import { page } from '../components/shell.js';
import { dataTable } from '../components/table.js';
import { filterBar } from '../components/filters.js';
import { emptyState, withData, dl, section } from '../components/ui.js';
import { dzd, dateTime } from '../lib/format.js';

// Products & services, read only: what is on sale and who sells it. Products, their stock and their QR codes are
// managed by the seller in the business portal; the server gives staff nothing more than what is shown here.

const seller = (p) => (p.seller_id ? h('a', { href: `#/users/${encodeURIComponent(p.seller_id)}`, dataset: { noI18n: '' }, on: { click: (e) => e.stopPropagation() } }, p.seller_name || p.seller_id)
  : h('span.muted', 'No seller'));

export function productsPage({ query }) {
  const values = { q: query.q || '', type: query.type || '' };
  let sort = query.sort || 'name';
  let pageNo = Number(query.page || 1);
  const content = page({ title: 'Products & services', subtitle: 'What is on sale and who sells it. Only the seller can change a product.' });
  const barHost = h('div');
  const results = h('div');
  let types = null;
  content.append(barHost, results);
  const drawBar = () => mount(barHost, filterBar({
    primary: [
      { name: 'q', label: 'Search', type: 'search', placeholder: 'Name or product ID' },
      { name: 'type', label: 'Type', type: 'select', options: [['', 'All types'], ...types.map((c) => [c, c])] },
    ],
    values, onChange: (v, reset) => { Object.assign(values, v); pageNo = 1; if (reset) navigate('/products'); else load(); },
  }));
  function load() {
    setQuery({ ...values, sort: sort === 'name' ? '' : sort, page: pageNo > 1 ? pageNo : '' });
    withData(results, () => api.get('/api/products', { ...values, sort, page: pageNo }), (r) => {
      if (!types || types.join() !== r.facets.types.join()) { types = r.facets.types; drawBar(); }
      results.appendChild(dataTable({
        columns: [
          { label: 'Name', primary: true, sort: 'name', render: (p) => h('div', h('a', { href: `#/products/${encodeURIComponent(p.product_id)}`, dataset: { noI18n: '' } }, p.name), h('div.mono.muted.small', p.product_id)) },
          { label: 'Type', render: (p) => p.type || '—' },
          { label: 'Price', align: 'right', sort: 'price', render: (p) => (p.max_price == null ? h('span.muted', '—') : dzd(p.max_price)) },
          { label: 'Seller', render: seller },
        ],
        rows: r.items, sort, onSort: (s) => { sort = s; load(); }, onRowClick: (p) => navigate(`/products/${p.product_id}`),
        page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
        empty: emptyState({ iconName: 'product', title: Object.values(values).some(Boolean) ? 'No products match' : 'No products or services yet',
          text: 'Products appear here when sellers put them on sale.' }),
      }));
    });
  }
  load();
}

export function productDetailPage({ params }) {
  const content = page({ title: 'Product', crumbs: [['Products & services', '#/products']] });
  withData(content, () => api.get(`/api/products/${encodeURIComponent(params.id)}`), (p) => {
    document.querySelector('.page-title').textContent = p.name;
    mount(content, h('div.detail-grid',
      h('div', section('Product or service', dl([
        ['Name', h('span', { dataset: { noI18n: '' } }, p.name)],
        ['Product ID', h('span.mono', p.product_id)],
        ['Type', p.type || '—'],
        p.description ? ['Description', h('span', { dataset: { noI18n: '' } }, p.description)] : null,
        ['Price', p.max_price == null ? '—' : dzd(p.max_price)],
        ['Added', dateTime(p.created_at)],
      ]))),
      h('div', section('Sold by', dl([['Seller', seller(p)], p.seller_id ? ['Business ID', h('span.mono', p.seller_id)] : null])))));
  });
}
