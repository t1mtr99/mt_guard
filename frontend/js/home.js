// Public homepage: one entry for businesses, one for customers. No session, no data.
import { h, icon, mount } from './lib/dom.js';
import { initPrefs, prefsControl } from './lib/prefs.js';
import { brandLogo } from './components/brand.js';

// Bookmarks of the bank application from before it had its own address ("/#/alerts").
if (location.hash.startsWith('#/')) location.replace(`/bank${location.hash}`);

initPrefs();

function entry({ id, ic, title, text, login, create, points }) {
  return h('section.h-entry', { 'aria-labelledby': id },
    h('h2', { id }, icon(ic, 20), h('span', title)),
    h('p', text),
    h('ul', points.map((x) => h('li', icon('check', 14), h('span', x)))),
    h('div.h-entry-actions',
      h('a.btn.btn-primary', { href: login }, 'Log in'),
      h('a.btn.btn-secondary', { href: create }, 'Create an account')));
}

mount(document.getElementById('app'),
  h('header.h-top', h('a.h-brand', { href: '/', 'aria-label': 'MTGUARD' }, brandLogo('auto')), prefsControl()),
  h('main.h-main',
    h('div.h-intro', h('h1', 'QR payments between verified businesses and customers'),
      h('p', 'Every payment is checked for fraud before it is approved.')),
    h('div.h-entries',
      entry({ id: 'h-biz', ic: 'store', title: 'Businesses and merchants', text: 'Sell your products and services with QR codes.',
        login: '/seller#/login', create: '/seller#/register',
        points: ['Products, prices and stock, one by one or from a CSV file', 'A QR code for each product, withdrawn when it expires or sells out', 'Sales and receipts'] }),
      entry({ id: 'h-cust', ic: 'user', title: 'Customers', text: 'Scan a product and pay for it.',
        login: '/portal#/login', create: '/portal#/register',
        points: ['The product, seller and price appear after the scan', 'You only choose the quantity and confirm', 'A receipt for each completed payment'] })),
    h('p.h-note', 'A business account and a customer account are separate. If you need both, create each one with its own email address.')));
