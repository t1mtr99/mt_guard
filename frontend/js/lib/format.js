import { getLang, locale } from './i18n.js';
import { ACTION_TEXT } from './actions.js';

// Number formats follow the interface language (Latin digits always; DZD amounts as in bank documents).
const cache = {};
function fmt(kind) {
  const key = `${getLang()}:${kind}`;
  if (!cache[key]) {
    const loc = getLang() === 'en' ? 'fr-DZ' : locale();
    cache[key] = kind === 0 ? new Intl.NumberFormat(loc, { maximumFractionDigits: 0 })
      : new Intl.NumberFormat(loc, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
  return cache[key];
}
const nf = { format: (v) => fmt(0).format(v) };
const nf2 = { format: (v) => fmt(2).format(v) };

export const num = (v) => (v === null || v === undefined ? '—' : nf.format(v));
// In Arabic the amount and its currency stay in reading order (bidi isolate).
const iso = (s) => (getLang() === 'ar' ? `\u2066${s}\u2069` : s);
export const dzd = (v) => (v === null || v === undefined ? '—' : iso(`${nf2.format(v)} DZD`));
export const pct = (v, d = 1) => (v === null || v === undefined ? '—' : `${(v * 100).toFixed(d)}%`);

export function compactDzd(v) {
  if (v === null || v === undefined) return '—';
  const a = Math.abs(v);
  if (a >= 1e9) return iso(`${(v / 1e9).toFixed(2)} Md DZD`);
  if (a >= 1e6) return iso(`${(v / 1e6).toFixed(2)} M DZD`);
  if (a >= 1e4) return iso(`${(v / 1e3).toFixed(1)} k DZD`);
  return dzd(v);
}

export function compact(v) {
  if (v === null || v === undefined) return '—';
  const a = Math.abs(v);
  if (a >= 1e6) return `${(v / 1e6).toFixed(1)}M`;
  if (a >= 1e4) return `${(v / 1e3).toFixed(1)}k`;
  return nf.format(v);
}

export function date(s) {
  if (!s) return '—';
  const d = new Date(s.length === 10 ? `${s}T00:00:00` : s);
  if (Number.isNaN(d.getTime())) return s;
  return d.toLocaleDateString(locale(), { day: '2-digit', month: 'short', year: 'numeric' });
}

export function dateTime(s) {
  if (!s) return '—';
  const d = new Date(s.replace(' ', 'T'));
  if (Number.isNaN(d.getTime())) return s;
  return `${d.toLocaleDateString(locale(), { day: '2-digit', month: 'short', year: 'numeric' })} ${d.toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' })}`;
}

export function relative(s) {
  if (!s) return '—';
  const d = new Date(s);
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  if (diff < 86400 * 7) return `${Math.floor(diff / 86400)} d ago`;
  return date(s);
}

export const LIFECYCLE_LABEL = {
  pending: 'Pending', under_review: 'Under review', approved: 'Approved', rejected: 'Rejected', blocked: 'Blocked',
  processing: 'Processing', executed: 'Executed', failed: 'Failed', reversal_requested: 'Reversal requested', reversed: 'Reversed',
};
export const LEVEL_LABEL = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical', unscored: 'Not scored' };
export const STATUS_LABEL = {
  new: 'New', investigating: 'Investigating', escalated: 'Escalated',
  confirmed_fraud: 'Confirmed fraud', false_positive: 'False positive', closed: 'Closed',
};
/** Person / organization: derived by the server from P_USER / ORG_USER membership (null = details missing). */
export const USER_TYPE_LABEL = { P: 'Person', ORG: 'Organization' };
export const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

export function actionLabel(a) {
  return ACTION_TEXT[a] || a.replace(/[._]/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
}

/** Compact "09 Dec 26 · 10:30" for dense tables. */
export function shortDT(t) {
  const d = new Date(`${t.transaction_date}T00:00:00`);
  const ds = Number.isNaN(d.getTime()) ? t.transaction_date : d.toLocaleDateString(locale(), { day: '2-digit', month: 'short', year: '2-digit' });
  return `${ds} · ${t.transaction_time.slice(0, 5)}`;
}
