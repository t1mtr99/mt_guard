// MEGU — the assistant of MTGUARD, on every signed-in interface (staff app and customer portal).
// A launcher (the mascot) and a compact chat panel. Answers come from the server (staff:
// POST /api/assistant, customers: POST /api/portal/assistant), which reads only the records the
// signed-in account may see; nothing here invents or filters data.
// No framework: the same h() builder, tokens and badges as the rest of the interface.
import { h, icon, mount } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { t } from '../lib/i18n.js';
import { dzd, num, dateTime } from '../lib/format.js';
import { riskBadge, txStatus, lifecycleBadge, typeTag } from './ui.js';

const NS = 'http://www.w3.org/2000/svg';
const STATES = ['idle', 'thinking', 'responding', 'alert', 'success'];
let uid = 0;

function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined) el.setAttribute(k, String(v));
  kids.flat().forEach((k) => k && el.appendChild(k));
  return el;
}

/**
 * The mascot. One drawing for every state: only the light of the eyes, the antenna and the chest
 * changes (and the eyes' motion), so MEGU is always recognisably the same character.
 * head: true = head only (avatars). still: true = no motion (repeated small avatars).
 */
export function meguMascot({ state = 'idle', size = 64, head = false, still = false, label = 'MEGU' } = {}) {
  const id = `mg${++uid}`;
  const vb = head ? '10 0 100 80' : '0 0 120 136';
  const [vw, vh] = head ? [100, 80] : [120, 136];
  const svg = s('svg', { viewBox: vb, width: size, height: Math.round(size * vh / vw), role: 'img', 'aria-label': label,
    class: `megu-figure megu-s-${STATES.includes(state) ? state : 'idle'}${head ? ' megu-head-only' : ''}${still ? ' megu-still' : ''}` });
  svg.appendChild(s('defs', {},
    s('radialGradient', { id: `${id}sh`, cx: '0.34', cy: '0.22', r: '0.85' },
      s('stop', { offset: '0', 'stop-color': '#ffffff' }), s('stop', { offset: '0.55', 'stop-color': '#e7ecf4' }),
      s('stop', { offset: '1', 'stop-color': '#b8c3d5' })),
    s('linearGradient', { id: `${id}vi`, x1: '0', y1: '0', x2: '0', y2: '1' },
      s('stop', { offset: '0', 'stop-color': '#1c2b4f' }), s('stop', { offset: '1', 'stop-color': '#0a1326' }))));
  const shell = `url(#${id}sh)`;
  if (!head) svg.appendChild(s('ellipse', { class: 'megu-shadow', cx: 60, cy: 130, rx: 25, ry: 3.4 }));
  const body = s('g', { class: 'megu-float' });
  if (!head) {
    body.append(
      s('rect', { x: 16, y: 87, width: 11, height: 27, rx: 5.5, fill: shell, class: 'megu-edge' }),
      s('rect', { x: 93, y: 87, width: 11, height: 27, rx: 5.5, fill: shell, class: 'megu-edge' }),
      s('rect', { x: 51, y: 68, width: 18, height: 12, rx: 3, class: 'megu-dark' }),
      s('path', { d: 'M60 77c21 0 34 9 34 25v6c0 11-9 17-22 17H48c-13 0-22-6-22-17v-6c0-16 13-25 34-25z', fill: shell, class: 'megu-edge' }),
      // chest plate: a shield, the platform's emblem shape (not the logo itself)
      s('path', { d: 'M48 89h24a3 3 0 0 1 3 3v8c0 6.5-5.5 10.5-15 13.5-9.5-3-15-7-15-13.5v-8a3 3 0 0 1 3-3z', class: 'megu-dark' }),
      s('circle', { cx: 60, cy: 99.5, r: 3.2, class: 'megu-light' }));
  }
  body.append(
    s('line', { x1: 60, y1: 15, x2: 60, y2: 6, class: 'megu-antenna' }),
    s('circle', { cx: 60, cy: 5, r: 3.3, class: 'megu-light' }),
    s('circle', { cx: 17, cy: 45, r: 7, fill: shell, class: 'megu-edge' }),
    s('circle', { cx: 103, cy: 45, r: 7, fill: shell, class: 'megu-edge' }),
    s('circle', { cx: 16, cy: 45, r: 2.6, class: 'megu-ear' }),
    s('circle', { cx: 104, cy: 45, r: 2.6, class: 'megu-ear' }),
    s('rect', { x: 20, y: 15, width: 80, height: 59, rx: 24, fill: shell, class: 'megu-edge' }),
    s('rect', { x: 28, y: 26, width: 64, height: 38, rx: 16, fill: `url(#${id}vi)` }),
    s('path', { d: 'M37 31.5h46', class: 'megu-visor-hl' }),
    s('g', { class: 'megu-eyes' },
      s('rect', { x: 44, y: 37, width: 9, height: 15, rx: 4.5, class: 'megu-light megu-eye' }),
      s('rect', { x: 67, y: 37, width: 9, height: 15, rx: 4.5, class: 'megu-light megu-eye' })),
    s('path', { d: 'M55 58q5 2.6 10 0', class: 'megu-mouth' }),
    s('ellipse', { cx: 44, cy: 20, rx: 14, ry: 3.2, transform: 'rotate(-8 44 20)', class: 'megu-spec' }));
  svg.appendChild(body);
  return svg;
}

export function setMeguState(svg, state) {
  if (!svg) return;
  STATES.forEach((st) => svg.classList.remove(`megu-s-${st}`));
  svg.classList.add(`megu-s-${STATES.includes(state) ? state : 'idle'}`);
}

// ------------------------------------------------------------------ answer rendering
const tr = (b) => t(b.text, Object.fromEntries(Object.entries(b.vars || {}).map(([k, v]) => [k, String(v)])));

function value(row) {
  const v = row.value;
  if (row.note) return h('span.megu-val', valueOnly(row), h('span.megu-note-row', { dir: 'ltr', dataset: { noI18n: '' } }, row.note));
  return valueOnly(row);
}

function valueOnly(row) {
  const v = row.value;
  switch (row.kind) {
    case 'money': return h('span.megu-num', { dataset: { noI18n: '' } }, dzd(v));
    case 'number': case 'count': return h('span.megu-num', num(v));
    case 'count-alert': return h(`span.megu-num${v ? '.megu-warn' : ''}`, num(v));
    case 'score': return h('span.megu-num', `${num(v)} / 100`);
    case 'risk': return v ? h('span.megu-inline', riskBadge(v), row.score !== null && row.score !== undefined ? h('span.megu-num.megu-muted', ` ${row.score}/100`) : null) : riskBadge(null);
    case 'txstatus': return txStatus(v);
    case 'lifecycle': return lifecycleBadge(v);
    case 'ttype': return typeTag(v);
    default: return h('span', { dataset: { noI18n: '' } }, v ?? '—');
  }
}

function block(b, go) {
  if (b.type === 'answer') return h('p.megu-p.megu-answer', { dataset: { noI18n: '' } }, b.text);
  if (b.type === 'text') return h('p.megu-p', tr(b));
  if (b.type === 'facts') {
    return h('dl.megu-facts', b.rows.map((r) => [h('dt', r.level ? riskBadge(r.level) : (r.note ? h('span.mono', { dataset: { noI18n: '' } }, r.label) : r.label)), h('dd', value(r))]));
  }
  if (b.type === 'list') return h('ul.megu-list', b.items.map((i) => h('li', tr(i))));
  if (b.type === 'rules') {
    return h('ol.megu-rules', b.items.map((r) => h('li',
      h('div.megu-rule-head', h('span.megu-rule-title', r.title), h('span.megu-rule-w', `+${r.weight}`)),
      r.reason ? h('div.megu-rule-why', { dataset: { noI18n: '' } }, r.reason) : null)));
  }
  if (b.type === 'alerts') {
    return h('ul.megu-alerts', b.items.map((a) => h('li',
      h('a', { href: `#/alerts/${a.alert_id}`, on: { click: go } },
        h('span.megu-alert-l', riskBadge(a.level), h('span.mono', a.transaction_id)),
        h('span.megu-alert-r', h('span.megu-num', dzd(a.amount)), h('span.megu-muted', dateTime(a.detected_at)))))));
  }
  if (b.type === 'actions') {
    return h('div.megu-actions', b.items.map((a) => h('a.megu-act', { href: a.href, on: { click: go } }, a.label, icon('chevron', 12))));
  }
  return null;
}

// ------------------------------------------------------------------ the widget
const STAFF = {
  endpoint: '/api/assistant',
  subtitle: 'Assistant · answers from your platform data',
  placeholder: 'Ask about a transaction, user or alert',
  intro: 'Ask about a transaction, a customer, the open alerts or how a score is built. Answers come from the records you are allowed to see.',
  suggestions: [
    ['Open alerts', 'Show the open alerts'],
    ['Detection rules', 'Explain the detection rules'],
    ['Check an amount', 'Is 1 000 000 DZD a large amount?'],
    ['What can you do?', 'Help'],
  ],
};

/** Customer portal flavour: own account only (persons; companies also get payment requests). */
export function customerMegu(isCompany) {
  return {
    endpoint: '/api/portal/assistant',
    subtitle: 'Assistant · answers from your own account',
    placeholder: 'Ask about your payments or limits',
    intro: 'Ask about your payments, a payment reference or your limits. I only see your own account and never make a payment.',
    suggestions: [
      ['My last payments', 'Show my last payments'],
      ['Payments on hold', 'Do I have payments on hold?'],
      ['My limits', 'What are my limits today?'],
      isCompany ? ['Payment requests', 'Show my payment requests'] : ['Summary', 'Summary of my account'],
    ],
  };
}

let root = null;

export function unmountMegu() {
  root?.destroy();
  root = null;
}

/**
 * opts: the flavour (STAFF by default) plus `owner`, an identifier of the signed-in account.
 * A different owner (another account signs in on this tab) gets a fresh, empty conversation.
 */
export function mountMegu(opts = {}) {
  const cfg = { ...STAFF, ...opts };
  if (root && root.owner === (cfg.owner ?? null)) return root;
  unmountMegu();
  const history = [];   // in memory only: cleared on sign-out, never stored in the browser
  let open = false;
  let busy = false;
  let settle = null;

  const launcherFig = meguMascot({ size: 56, label: 'MEGU' });
  const headFig = meguMascot({ size: 34, head: true, label: '' });
  const setState = (st, ms) => {
    clearTimeout(settle);
    setMeguState(launcherFig, st);
    setMeguState(headFig, st);
    if (ms) settle = setTimeout(() => { setMeguState(launcherFig, 'idle'); setMeguState(headFig, 'idle'); }, ms);
  };

  const list = h('div.megu-log', { role: 'log', 'aria-live': 'polite', 'aria-relevant': 'additions' });
  const input = h('textarea.megu-text', { rows: 1, maxlength: 500, id: 'megu-input', placeholder: cfg.placeholder, autocomplete: 'off',
    on: { keydown: (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(input.value); } }, input: () => { grow(); sendBtn.disabled = !input.value.trim() || busy; } } });
  const sendBtn = h('button.megu-send', { type: 'submit', disabled: true, 'aria-label': 'Send', title: 'Send' }, icon('send', 16));
  const grow = () => { input.style.height = 'auto'; input.style.height = `${Math.min(input.scrollHeight, 96)}px`; };
  const closeBtn = h('button.megu-x', { type: 'button', 'aria-label': 'Close MEGU', title: 'Close', on: { click: () => toggle(false) } }, icon('close', 16));
  const panel = h('section.megu-panel', { role: 'dialog', 'aria-modal': 'false', 'aria-labelledby': 'megu-title', hidden: true,
    on: { keydown: (e) => { if (e.key === 'Escape') { e.stopPropagation(); toggle(false); } } } },
    h('header.megu-head', h('span.megu-avatar', headFig),
      h('div.megu-id', h('strong#megu-title', 'MEGU'), h('span.megu-sub', cfg.subtitle)), closeBtn),
    list,
    h('form.megu-compose', { on: { submit: (e) => { e.preventDefault(); send(input.value); } } },
      h('label.sr', { for: 'megu-input' }, 'Ask MEGU'), input, sendBtn),
    h('p.megu-note', 'Read-only · decisions stay with you'));
  const launcher = h('button.megu-launcher', { type: 'button', 'aria-label': 'Open MEGU, the assistant', 'aria-expanded': 'false', 'aria-controls': 'megu-panel',
    on: { click: () => toggle() } }, launcherFig);
  panel.id = 'megu-panel';
  const el = h('div.megu', panel, launcher);
  document.body.appendChild(el);
  document.body.classList.add('has-megu');

  function emptyState() {
    return h('div.megu-empty',
      h('p.megu-p', cfg.intro),
      h('div.megu-sugg', cfg.suggestions.map(([label, q]) => h('button.megu-chip', { type: 'button', on: { click: () => send(t(q)) } }, label))));
  }

  function render(focusNode) {
    mount(list, history.length ? history.map((m) => m.node) : emptyState());
    // a new answer is read from its first line, not scrolled past
    if (focusNode && focusNode.offsetHeight > list.clientHeight - 60) list.scrollTop = Math.max(0, focusNode.offsetTop - list.offsetTop - 12);
    else list.scrollTop = list.scrollHeight;
  }

  const go = () => { if (window.matchMedia('(max-width: 560px)').matches) toggle(false); };

  function botMessage(out) {
    const tag = out.status === 'alert' ? h('span.megu-tag.megu-tag-alert', icon('alert', 12), 'Needs attention')
      : out.status === 'success' ? h('span.megu-tag.megu-tag-ok', icon('check', 12), 'Nothing to review') : null;
    const how = out.mode === 'llm' ? h('p.megu-how', 'Worded by Nemotron (AI) · figures from the records shown')
      : out.notice === 'llm_unverified' ? h('p.megu-how', 'The AI wording could not be checked against the records, so the rule engine answered.')
        : out.notice === 'llm_unavailable' ? h('p.megu-how', 'The AI model is unavailable; the rule engine answered.') : null;
    return h(`div.megu-msg.megu-bot${out.status ? `.megu-${out.status}` : ''}`, tag, out.blocks.map((b) => block(b, go)), how);
  }

  // plain-text summary of an answer, sent back as context for follow-up questions (this tab only)
  const plain = (out) => {
    const a = out.blocks.find((b) => b.type === 'answer');
    if (a) return a.text;
    return out.blocks.filter((b) => b.type === 'text').map((b) => tr(b)).join(' ').slice(0, 1500);
  };
  const context = () => history.filter((m) => m.text).slice(-8).map((m) => ({ role: m.role, text: m.text }));

  async function send(raw) {
    const q = (raw || '').trim();
    if (!q || busy) return;
    busy = true;
    input.value = ''; grow(); sendBtn.disabled = true;
    const ctx = context();
    history.push({ node: h('div.megu-msg.megu-user', { dataset: { noI18n: '' } }, q), role: 'user', text: q });
    const pending = h('div.megu-msg.megu-bot.megu-pending', { role: 'status' }, h('span.megu-spin', { 'aria-hidden': 'true' }), 'Looking it up…');
    history.push({ node: pending });
    render();
    setState('thinking');
    let answerNode = null;
    try {
      const out = await api.post(cfg.endpoint, { message: q, history: ctx });
      answerNode = botMessage(out);
      history.splice(history.length - 1, 1, { node: answerNode, role: 'assistant', text: plain(out) });
      setState(out.status === 'alert' ? 'alert' : out.status === 'success' ? 'success' : 'responding', out.status === 'alert' ? 4000 : 2200);
    } catch (e) {
      const retry = h('button.megu-retry', { type: 'button', on: { click: () => { history.splice(history.indexOf(item), 1); const u = history.findLastIndex((m) => m.role === 'user' && m.text === q); if (u >= 0) history.splice(u, 1); render(); send(q); } } }, icon('refresh', 12), 'Try again');
      const item = { node: h('div.megu-msg.megu-bot.megu-error', { role: 'alert' }, h('p.megu-p', e?.status === 429 ? e.message : t('The answer could not be loaded: {m}', { m: e?.message || t('network error') })), retry) };
      history.splice(history.length - 1, 1, item);
      setState('alert', 2500);
    } finally {
      busy = false;
      sendBtn.disabled = !input.value.trim();
      render(answerNode);
      if (open) input.focus();
    }
  }

  function toggle(force) {
    open = force ?? !open;
    panel.hidden = !open;
    el.classList.toggle('is-open', open);
    launcher.setAttribute('aria-expanded', String(open));
    launcher.setAttribute('aria-label', open ? t('Close MEGU') : t('Open MEGU, the assistant'));
    if (open) { render(); setTimeout(() => input.focus(), 30); } else launcher.focus();
  }

  root = {
    owner: cfg.owner ?? null,
    destroy() { clearTimeout(settle); el.remove(); document.body.classList.remove('has-megu'); history.length = 0; },
    open: () => toggle(true),
  };
  return root;
}
