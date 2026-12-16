import { h, icon } from '../lib/dom.js';
import { num } from '../lib/format.js';

/**
 * Data table with server-side sort and pagination.
 * columns: [{ key, label, render?(row), sort?: 'key', align?: 'right', className?, primary?: bool, hideMobile?: bool }]
 */
export function dataTable({ columns, rows, sort, onSort, onRowClick, rowClass, page, pageSize, total, onPage, empty, caption, dense = false }) {
  const head = h('thead', h('tr', columns.map((c) => {
    const sortable = c.sort && onSort;
    const active = sort && sort.replace('-', '') === c.sort;
    const desc = active && sort.startsWith('-');
    const th = h(`th${c.align === 'right' ? '.num' : ''}${c.hideTablet ? '.hide-t' : ''}${c.className ? '.' + c.className : ''}`, { scope: 'col', 'aria-sort': active ? (desc ? 'descending' : 'ascending') : null },
      sortable
        ? h(`button.th-sort${active ? '.active' : ''}`, { type: 'button', on: { click: () => onSort(active && !desc ? `-${c.sort}` : c.sort) } },
          c.label, h(`span.sort-ind${desc ? '.desc' : ''}`, active ? (desc ? '↓' : '↑') : '↕'))
        : c.label);
    return th;
  })));
  const body = h('tbody', rows.map((r) => {
    const tr = h('tr', {
      class: [onRowClick ? 'clickable' : '', rowClass ? rowClass(r) : ''].join(' '),
      tabindex: onRowClick ? '0' : null,
      on: onRowClick ? {
        click: (e) => { if (!e.target.closest('a,button')) onRowClick(r); },
        keydown: (e) => { if (e.key === 'Enter') onRowClick(r); },
      } : null,
    }, columns.map((c) => h(`td${c.align === 'right' ? '.num' : ''}${c.primary ? '.cell-primary' : ''}${c.hideMobile ? '.hide-m' : ''}${c.hideTablet ? '.hide-t' : ''}${c.className ? '.' + c.className : ''}`,
      { 'data-label': c.label }, c.render ? c.render(r) : (r[c.key] ?? '—'))));
    return tr;
  }));
  const table = h(`table.table${dense ? '.table-dense' : ''}`, caption ? h('caption.sr', caption) : null, head, body);
  const wrap = h('div.table-wrap', rows.length ? table : (empty || null));
  return h('div.table-block', wrap, total !== undefined && rows.length ? pager({ page, pageSize, total, onPage }) : null);
}

export function pager({ page, pageSize, total, onPage }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const from = total ? (page - 1) * pageSize + 1 : 0;
  const to = Math.min(total, page * pageSize);
  return h('nav.pager', { 'aria-label': 'Pagination' },
    h('span.pager-info', `${num(from)}–${num(to)} of ${num(total)}`),
    h('div.pager-btns',
      h('button.icon-btn', { type: 'button', disabled: page <= 1, 'aria-label': 'Previous page', on: { click: () => onPage(page - 1) } }, icon('back')),
      h('span.pager-page', `Page ${page} / ${pages}`),
      h('button.icon-btn', { type: 'button', disabled: page >= pages, 'aria-label': 'Next page', on: { click: () => onPage(page + 1) } }, icon('chevron'))));
}
