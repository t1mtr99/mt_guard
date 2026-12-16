import { h, icon, clear } from '../lib/dom.js';
import { LEVEL_LABEL, STATUS_LABEL, USER_TYPE_LABEL, LIFECYCLE_LABEL } from '../lib/format.js';
import { t } from '../lib/i18n.js';

export function button(label, { variant = 'secondary', iconName, onClick, type = 'button', size, disabled, title } = {}) {
  return h(`button.btn.btn-${variant}${size ? `.btn-${size}` : ''}`, { type, disabled, title, on: onClick ? { click: onClick } : null },
    iconName ? icon(iconName) : null, label ? h('span', label) : null);
}

export function iconButton(name, label, onClick, extra = {}) {
  return h('button.icon-btn', { type: 'button', 'aria-label': label, title: label, on: { click: onClick }, ...extra }, icon(name));
}

export function link(label, href, cls = '') {
  return h(`a${cls ? '.' + cls : ''}`, { href }, label);
}

export const riskBadge = (level) => h(`span.risk.risk-${level || 'unscored'}`, LEVEL_LABEL[level || 'unscored']);
export const statusBadge = (status) => h(`span.status.status-${status}`, h('i'), STATUS_LABEL[status] || status);
const TX_STATUS_LABEL = { APPROVED: 'Approved', REVIEW: 'Review', REJECTED: 'Rejected', BLOCKED: 'Blocked' };
/** Transaction decision status (APPROVED green · REVIEW amber · REJECTED grey · BLOCKED red). */
export const txStatus = (st, { manual = false } = {}) => h(`span.txs.txs-${st}`, { title: manual ? `${st} — manual decision` : st },
  h('i'), TX_STATUS_LABEL[st] || st, manual ? h('span.txs-m', { 'aria-label': 'manual decision' }, 'M') : null);
/** Lifecycle (decision + execution): Approved is not Executed. */
export const lifecycleBadge = (lc) => h(`span.lc.lc-${lc}`, LIFECYCLE_LABEL[lc] || lc);
export const userTypeTag = (t) => (t ? h(`span.utype.utype-${t}`, t === 'P' ? 'P' : 'ORG', h('span.sr', USER_TYPE_LABEL[t]))
  : h('span.utype.utype-none', { title: 'Details missing (no P_USER / ORG_USER row)' }, '?', h('span.sr', 'Details missing')));
export const typeTag = (type) => h(`span.ttype.ttype-${type}`, type);
export const mono = (text) => h('span.mono', text ?? '—');

export function scoreBar(score, level) {
  return h('span.scorebar', { title: `Risk score ${score}/100` },
    h('span.scorebar-track', h(`span.scorebar-fill.risk-fill-${level}`, { style: { width: `${Math.max(2, score)}%` } })),
    h('span.scorebar-num', String(score)));
}

export function emptyState({ title, text, action, compact = false, iconName = 'info' }) {
  return h(`div.empty${compact ? '.empty-compact' : ''}`,
    h('div.empty-icon', icon(iconName, 20)), h('div.empty-title', title), text ? h('p.empty-text', text) : null,
    action || null);
}

export function loading(label = 'Loading…') {
  return h('div.loading', { role: 'status' }, h('span.spinner'), h('span', label));
}

export function skeleton(rows = 6) {
  return h('div.skeleton', Array.from({ length: rows }, (_, i) => h('div.sk-row', { style: { width: `${70 + ((i * 37) % 30)}%` } })));
}

export function errorState(err, retry) {
  return h('div.error-state', { role: 'alert' },
    h('strong', err?.status === 403 ? 'Not allowed' : 'Could not load this view'),
    h('p', err?.message || 'Unexpected error.'),
    retry ? button('Try again', { iconName: 'refresh', onClick: retry, size: 'sm' }) : null);
}

/** Load data into a container with loading / error states. */
export async function withData(container, loader, render, { skeletonRows = 6 } = {}) {
  clear(container).appendChild(skeleton(skeletonRows));
  try {
    const data = await loader();
    clear(container);
    render(data);
  } catch (err) {
    clear(container).appendChild(errorState(err, () => withData(container, loader, render, { skeletonRows })));
  }
}

// ------------------------------------------------------------ toasts
// success · error · warning · info. Errors stay until closed (they usually need reading);
// the others leave on their own after a few seconds, pausing while hovered or focused.
let toastHost;
const TOAST_ICON = { success: 'check', error: 'alert', warning: 'alert', info: 'info' };
const TOAST_TITLE = { success: 'Done', error: 'Something went wrong', warning: 'Attention', info: 'Information' };
export function toast(message, kind = 'success', { title, duration } = {}) {
  if (!toastHost) {
    toastHost = h('div.toasts', { role: 'region', 'aria-label': 'Notifications' });
    document.body.appendChild(toastHost);
  }
  const close = () => { el.classList.add('toast-out'); setTimeout(() => el.remove(), 220); };
  const el = h(`div.toast.toast-${kind}`, { role: kind === 'error' ? 'alert' : 'status' },
    h('span.toast-icon', icon(TOAST_ICON[kind] || 'info', 16)),
    h('div.toast-body', h('strong.toast-title', title || TOAST_TITLE[kind]), h('span.toast-msg', message)),
    h('button.toast-close', { type: 'button', 'aria-label': 'Dismiss', on: { click: close } }, icon('close', 14)));
  toastHost.appendChild(el);
  while (toastHost.children.length > 4) toastHost.firstChild.remove();
  const ms = duration ?? (kind === 'error' ? 0 : kind === 'warning' ? 7000 : 4500);
  if (ms) {
    let timer = setTimeout(close, ms);
    const pause = () => clearTimeout(timer);
    const resume = () => { timer = setTimeout(close, 2000); };
    el.addEventListener('mouseenter', pause); el.addEventListener('mouseleave', resume);
    el.addEventListener('focusin', pause); el.addEventListener('focusout', resume);
  }
  return close;
}

/** Ask for a fresh authenticator code (sensitive operations). Resolves true once verified. */
/** Ask again who is there. `method`: 'totp' (code) or 'password' (accounts without two-factor authentication). */
export function stepUpDialog(endpoint, api, method = 'totp') {
  const byCode = method !== 'password';
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; d.close(); resolve(v); } };
    const code = byCode ? h('input.input.otp-input', { inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 20, placeholder: '123456', id: 'su-code' })
      : h('input.input', { type: 'password', autocomplete: 'current-password', maxlength: 200, id: 'su-code' });
    const err = h('div.form-banner', { role: 'alert', hidden: true });
    const go = async () => {
      if (!code.value.trim()) { code.focus(); return; }
      ok.disabled = true;
      try { await api.post(endpoint, byCode ? { code: code.value.trim() } : { password: code.value }); finish(true); }
      catch (e) { err.hidden = false; err.textContent = e.message; code.value = ''; code.focus(); }
      finally { ok.disabled = false; }
    };
    code.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); go(); } });
    const ok = button('Confirm', { variant: 'primary', onClick: go });
    const d = dialog({
      title: 'Confirm it is you', width: 420, onClose: () => finish(false),
      body: [h('p.dialog-text', byCode ? 'This is a sensitive operation. Enter the current code from your authenticator app (or a recovery code).'
        : 'This is a sensitive operation. Enter your password again.'),
      err, h('div.field.mt', h('label.field-label', { for: 'su-code' }, byCode ? 'Verification code' : 'Password'), code),
      byCode ? h('p.muted.small.mt', 'A trusted device never replaces this check.') : null],
      footer: [button('Cancel', { onClick: () => finish(false) }), ok],
    });
  });
}

// ------------------------------------------------------------ overlays
function trapFocus(panel, onClose) {
  const prev = document.activeElement;
  const keyHandler = (e) => {
    if (e.key === 'Escape') { e.preventDefault(); onClose(); }
    if (e.key === 'Tab') {
      const f = [...panel.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')].filter((x) => !x.disabled);
      if (!f.length) return;
      if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
    }
  };
  document.addEventListener('keydown', keyHandler);
  setTimeout(() => (panel.querySelector('[autofocus], input, select, textarea, button') || panel).focus(), 30);
  return () => { document.removeEventListener('keydown', keyHandler); prev?.focus?.(); };
}

export function dialog({ title, body, footer, width = 520, onClose }) {
  let release;
  const close = () => { release?.(); overlay.remove(); onClose?.(); };
  const panel = h('div.dialog', { role: 'dialog', 'aria-modal': 'true', 'aria-label': title, tabindex: '-1', style: { maxWidth: `${width}px` } },
    h('header.dialog-head', h('h2', title), iconButton('close', 'Close', () => close())),
    h('div.dialog-body', body),
    footer ? h('footer.dialog-foot', footer) : null);
  const overlay = h('div.overlay', { on: { mousedown: (e) => { if (e.target === overlay) close(); } } }, panel);
  document.body.appendChild(overlay);
  release = trapFocus(panel, close);
  return { close, panel };
}

export function drawer({ title, subtitle, body, actions, onClose, wide = false }) {
  let release;
  const close = () => { release?.(); overlay.classList.add('closing'); setTimeout(() => overlay.remove(), 160); onClose?.(); };
  const content = h('div.drawer-body', body);
  const panel = h(`aside.drawer${wide ? '.drawer-wide' : ''}`, { role: 'dialog', 'aria-modal': 'true', 'aria-label': title, tabindex: '-1' },
    h('header.drawer-head',
      h('div', h('div.drawer-sub', subtitle || ''), h('h2', title)),
      h('div.drawer-actions', actions || null, iconButton('close', 'Close', () => close()))),
    content);
  const overlay = h('div.overlay.overlay-drawer', { on: { mousedown: (e) => { if (e.target === overlay) close(); } } }, panel);
  document.body.appendChild(overlay);
  release = trapFocus(panel, close);
  return { close, panel, content };
}

export function confirmDialog({ title, text, confirmLabel = 'Confirm', danger = false }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; d.close(); resolve(v); } };
    const d = dialog({
      title, width: 440, body: h('p.dialog-text', text), onClose: () => finish(false),
      footer: [button('Cancel', { onClick: () => finish(false) }),
        button(confirmLabel, { variant: danger ? 'danger' : 'primary', onClick: () => finish(true) })],
    });
  });
}

// Definition list for detail views.
export function dl(pairs, cls = '') {
  return h(`dl.dl${cls ? '.' + cls : ''}`, pairs.filter(Boolean).map(([k, v]) => [h('dt', k), h('dd', v ?? '—')]));
}

export function section(title, content, { aside, id } = {}) {
  return h('section.section', { id }, h('header.section-head', h('h3', title), aside || null), content);
}

export function tabs(items, active, onChange) {
  return h('div.tabs', { role: 'tablist' }, items.map(([key, label, count]) =>
    h(`button.tab${key === active ? '.active' : ''}`, { type: 'button', role: 'tab', 'aria-selected': String(key === active), on: { click: () => onChange(key) } },
      label, count !== undefined && count !== null ? h('span.tab-count', String(count)) : null)));
}
