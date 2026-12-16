import { h, icon } from '../lib/dom.js';

/**
 * Declarative form. Field names may be nested ("person.first_name").
 * types: text, email, tel, number, money, date, time, datetime, select, textarea, checkbox, list, password
 * select + asList: one choice, read and written as a list of 0 or 1 value (usual_locations)
 */
export function createForm(fields, initial = {}, { columns = 2 } = {}) {
  const controls = new Map();
  const errors = new Map();

  const rows = fields.map((f) => {
    if (f.type === 'heading') return h('div.form-heading', { style: { gridColumn: '1 / -1' } }, f.label);
    const id = `f-${f.name.replace(/\./g, '-')}-${Math.random().toString(36).slice(2, 7)}`;
    const value = get(initial, f.name) ?? f.default ?? (f.type === 'list' ? [] : '');
    let control;
    let getter;
    if (f.type === 'select') {
      control = h('select.input', { id, name: f.name, required: f.required, disabled: f.disabled },
        f.placeholder !== undefined ? h('option', { value: '' }, f.placeholder) : null,
        (f.options || []).map(([v, label]) => h('option', { value: v, selected: String(v) === String(f.asList ? (value[0] ?? '') : value) }, label)));
      getter = f.asList ? () => (control.value ? [control.value] : []) : () => control.value || null;
    } else if (f.type === 'textarea') {
      control = h('textarea.input', { id, name: f.name, rows: f.rows || 3, maxlength: f.max, placeholder: f.placeholder || '' });
      control.value = value || '';
      getter = () => control.value.trim() || null;
    } else if (f.type === 'checkbox') {
      control = h('input', { id, type: 'checkbox', name: f.name, checked: !!value });
      getter = () => control.checked;
    } else if (f.type === 'list') {
      const listState = [...(value || [])];
      const chips = h('div.chips');
      const input = h('input.chip-input', { id, type: 'text', placeholder: f.placeholder || 'Type and press Enter', maxlength: f.max || 120 });
      const draw = () => {
        chips.replaceChildren(...listState.map((item, i) => h('span.chip', item,
          h('button', { type: 'button', 'aria-label': `Remove ${item}`, on: { click: () => { listState.splice(i, 1); draw(); } } }, icon('close', 12)))), input);
      };
      const add = () => {
        const v = input.value.trim();
        if (v && !listState.some((x) => x.toLowerCase() === v.toLowerCase())) listState.push(v);
        input.value = '';
        draw();
        input.focus();
      };
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); add(); }
        if (e.key === 'Backspace' && !input.value && listState.length) { listState.pop(); draw(); input.focus(); }
      });
      input.addEventListener('blur', () => { if (input.value.trim()) add(); });
      draw();
      control = h('div.input.chips-wrap', { on: { click: () => input.focus() } }, chips);
      getter = () => { if (input.value.trim()) add(); return [...listState]; };
    } else {
      const typeMap = { money: 'text', datetime: 'datetime-local', number: 'number' };
      control = h('input.input', {
        id, name: f.name, type: typeMap[f.type] || f.type || 'text', required: f.required, disabled: f.disabled,
        placeholder: f.placeholder || '', maxlength: f.max, step: f.step, min: f.min, inputmode: f.type === 'money' ? 'decimal' : null,
        autocomplete: f.autocomplete || 'off', value: f.type === 'datetime' && value ? String(value).slice(0, 16) : value,
      });
      getter = () => {
        const v = control.value.trim();
        if (v === '') return null;
        if (f.type === 'number') return Number(v);
        return v;
      };
    }
    controls.set(f.name, getter);
    const err = h('div.field-error', { id: `${id}-err`, role: 'alert' });
    errors.set(f.name, { err, control });
    const label = h('label.field-label', { for: id }, f.label, f.required ? h('span.req', { 'aria-hidden': 'true' }, ' *') : null);
    const wrap = h(`div.field${f.type === 'checkbox' ? '.field-check' : ''}`, { style: f.span ? { gridColumn: `span ${f.span}` } : null },
      f.type === 'checkbox' ? [control, label] : [label, control],
      f.hint ? h('div.field-hint', f.hint) : null, err);
    return wrap;
  });

  const el = h('div.form-grid', { style: { gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` } }, rows);

  return {
    el,
    values() {
      const out = {};
      for (const [name, getter] of controls) set(out, name, getter());
      return out;
    },
    setErrors(fieldErrors = {}) {
      for (const { err, control } of errors.values()) { err.textContent = ''; control.classList?.remove('invalid'); control.removeAttribute?.('aria-invalid'); }
      let first = null;
      for (const [k, msg] of Object.entries(fieldErrors)) {
        const e = errors.get(k) || errors.get(k.replace(/^(person|organization)\./, '')) ;
        if (e) {
          e.err.textContent = msg;
          e.control.classList?.add('invalid');
          e.control.setAttribute?.('aria-invalid', 'true');
          first = first || e.control;
        }
      }
      first?.focus?.();
      return Object.keys(fieldErrors).filter((k) => !errors.has(k));
    },
  };
}

function get(obj, path) {
  return path.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
}

function set(obj, path, v) {
  const keys = path.split('.');
  let o = obj;
  keys.slice(0, -1).forEach((k) => { o[k] = o[k] || {}; o = o[k]; });
  o[keys[keys.length - 1]] = v;
}

/** Wrap a submit action: disables the button, maps 422 field errors, shows general errors. */
export async function submitWith(form, btn, banner, action) {
  btn.disabled = true;
  banner.textContent = '';
  banner.hidden = true;
  form.setErrors({});
  try {
    return await action(form.values());
  } catch (err) {
    const unmatched = form.setErrors(err.fields || {});
    banner.hidden = false;
    banner.textContent = err.message + (unmatched.length ? ` (${unmatched.map((k) => `${k}: ${err.fields[k]}`).join('; ')})` : '');
    throw err;
  } finally {
    btn.disabled = false;
  }
}

export const formBanner = () => h('div.form-banner', { role: 'alert', hidden: true });
