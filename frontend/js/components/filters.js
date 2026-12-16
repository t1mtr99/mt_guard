import { h, icon, debounce } from '../lib/dom.js';

/**
 * Filter bar bound to a values object. primary fields are always visible; secondary
 * fields sit behind "More filters". On small screens everything collapses behind a toggle.
 */
export function filterBar({ primary, secondary = [], values, onChange }) {
  const emit = debounce(() => onChange({ ...values }), 280);
  const control = (f) => {
    const id = `flt-${f.name}`;
    let el;
    if (f.type === 'select') {
      el = h('select.input', { id, on: { change: (e) => { values[f.name] = e.target.value; onChange({ ...values }); } } },
        f.options.map(([v, l]) => h('option', { value: v, selected: String(values[f.name] ?? '') === String(v) }, l)));
    } else {
      el = h('input.input', {
        id, type: f.type === 'search' ? 'search' : f.type === 'date' ? 'date' : 'text', value: values[f.name] ?? '',
        placeholder: f.placeholder || '', inputmode: f.type === 'money' ? 'decimal' : null,
        on: { input: (e) => { values[f.name] = e.target.value.trim(); emit(); } },
      });
    }
    return h(`label.flt${f.type === 'search' ? '.flt-search' : ''}`, { for: id },
      h('span.flt-label', f.label), f.type === 'search' ? h('span.flt-icon', icon('search', 14)) : null, el);
  };
  const activeSecondary = secondary.filter((f) => values[f.name]).length;
  const more = h('div.flt-more', { hidden: !activeSecondary }, secondary.map(control));
  const toggleMore = secondary.length ? h('button.btn.btn-ghost.btn-sm', { type: 'button', on: { click: () => { more.hidden = !more.hidden; } } },
    icon('filter'), h('span', `More filters${activeSecondary ? ` (${activeSecondary})` : ''}`)) : null;
  const reset = h('button.btn.btn-ghost.btn-sm', { type: 'button', on: { click: () => {
    for (const f of [...primary, ...secondary]) values[f.name] = '';
    onChange({ ...values }, true);
  } } }, 'Reset');
  const body = h('div.flt-body', h('div.flt-row', primary.map(control), h('div.flt-btns', toggleMore, reset)), more);
  const mobileToggle = h('button.btn.btn-secondary.btn-sm.flt-mtoggle', { type: 'button', on: { click: () => bar.classList.toggle('open') } }, icon('filter'), h('span', 'Filters'));
  const bar = h('div.filterbar', mobileToggle, body);
  return bar;
}
