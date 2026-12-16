// Internationalisation (English source, French, Arabic with RTL) for both apps.
//
// The interface is written in English. Every text node and the placeholder / title /
// aria-label attributes are translated in place by exact match against the dictionary of
// the active language (a MutationObserver keeps newly rendered views translated before they
// are painted). Server messages arrive in English and are translated the same way.
// Entries containing {name} are patterns: "{n} min ago" also matches "5 min ago".
// Data (names, IDs, amounts) is never in the dictionary, so it is left untouched.
import { FR } from './i18n-fr.js';
import { AR } from './i18n-ar.js';

export const LANGS = { en: 'English', fr: 'Français', ar: 'العربية' };
const DICTS = { en: null, fr: FR, ar: AR };
const ATTRS = ['placeholder', 'title', 'aria-label'];
const ORIGINAL = new WeakMap(); // node -> English text, so the language can be switched live
// dataset keys must be camelCase: placeholder -> i18nPlaceholder, aria-label -> i18nAriaLabel
const dkey = (a) => 'i18n' + a.split('-').map((w) => w[0].toUpperCase() + w.slice(1)).join('');

let lang = 'en';
let dict = null;
let patterns = [];

function compile(d) {
  if (!d) return [];
  return Object.keys(d).filter((k) => k.includes('{')).map((k) => {
    const names = [];
    const rx = k.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\{(\w+)\}/g, (_, n) => { names.push(n); return '(.+?)'; });
    return { rx: new RegExp(`^${rx}$`), names, out: d[k] };
  });
}

/** Translate one English string (exact match, then patterns). */
export function t(text, vars) {
  if (typeof text !== 'string') return text;
  let out = text;
  if (dict) {
    const key = text.trim();
    if (key && Object.prototype.hasOwnProperty.call(dict, key)) {
      out = text.replace(key, dict[key]);
    } else if (key) {
      let done = false;
      for (const p of patterns) {
        const m = key.match(p.rx);
        if (m) {
          let s = p.out;
          p.names.forEach((n, i) => { s = s.replace(`{${n}}`, t(m[i + 1])); });
          out = text.replace(key, s);
          done = true;
          break;
        }
      }
      // Lists joined by "; " or " · " (rule titles, metadata): translate the known parts.
      if (!done) {
        for (const sep of ['; ', ' · ']) {
          if (key.includes(sep)) {
            const parts = key.split(sep);
            const tr = parts.map((x) => t(x));
            if (tr.some((x, i) => x !== parts[i])) { out = text.replace(key, tr.join(sep)); break; }
          }
        }
      }
    }
  }
  if (vars) for (const [k, v] of Object.entries(vars)) out = out.replaceAll(`{${k}}`, v);
  return out;
}

function translateText(node) {
  if (node.parentElement?.closest('[data-no-i18n], script, style, code, .mono')) return;
  const en = ORIGINAL.has(node) ? ORIGINAL.get(node) : node.nodeValue;
  if (!/[A-Za-z]/.test(en)) return;
  const tr = t(en);
  if (tr !== en || ORIGINAL.has(node)) {
    ORIGINAL.set(node, en);
    if (node.nodeValue !== tr) node.nodeValue = tr;
  }
}

function translateAttrs(el) {
  for (const a of ATTRS) {
    if (!el.hasAttribute(a)) continue;
    const key = dkey(a);
    const en = el.dataset[key] ?? el.getAttribute(a);
    const tr = t(en);
    if (tr !== en) el.dataset[key] = en;
    if (el.getAttribute(a) !== tr) el.setAttribute(a, tr);
  }
}

export function translateTree(root) {
  if (!root) return;
  if (root.nodeType === Node.TEXT_NODE) { translateText(root); return; }
  if (root.nodeType !== Node.ELEMENT_NODE) return;
  if (root.closest?.('[data-no-i18n]')) return;
  translateAttrs(root);
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
  let n = walker.nextNode();
  while (n) {
    if (n.nodeType === Node.TEXT_NODE) translateText(n);
    else translateAttrs(n);
    n = walker.nextNode();
  }
}

let observer;
let busy = false;
function observe() {
  if (observer) return;
  observer = new MutationObserver((records) => {
    if (busy || !dict) return;
    busy = true;
    try {
      for (const r of records) {
        if (r.type === 'childList') r.addedNodes.forEach(translateTree);
        else if (r.type === 'characterData') {
          // the app replaced a text: forget the old original
          if (ORIGINAL.has(r.target) && r.target.nodeValue !== t(ORIGINAL.get(r.target))) ORIGINAL.delete(r.target);
          translateText(r.target);
        } else if (r.type === 'attributes' && !r.attributeName.startsWith('data-')) {
          if (r.target.getAttribute(r.attributeName) !== t(r.target.dataset[dkey(r.attributeName)] ?? '')) delete r.target.dataset[dkey(r.attributeName)];
          translateAttrs(r.target);
        }
      }
    } finally { busy = false; }
  });
  observer.observe(document.documentElement, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
}

export function getLang() { return lang; }

export function setLang(code) {
  lang = LANGS[code] ? code : 'en';
  dict = DICTS[lang];
  patterns = compile(dict);
  const html = document.documentElement;
  html.lang = lang;
  html.dir = lang === 'ar' ? 'rtl' : 'ltr';
  // Re-translate everything already on screen (restore English first when going back to it).
  busy = true;
  try {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    let n = walker.nextNode();
    while (n) {
      if (n.nodeType === Node.TEXT_NODE) {
        if (ORIGINAL.has(n)) n.nodeValue = ORIGINAL.get(n);
        if (dict) translateText(n);
      } else {
        for (const a of ATTRS) if (n.dataset?.[dkey(a)] !== undefined) n.setAttribute(a, n.dataset[dkey(a)]);
        if (dict) translateAttrs(n);
      }
      n = walker.nextNode();
    }
  } finally { busy = false; }
  document.title = t(document.title.split(' · ')[0]) + (document.title.includes(' · ') ? ` · ${document.title.split(' · ').slice(1).join(' · ')}` : '');
  observe();
  window.dispatchEvent(new CustomEvent('amlg:lang', { detail: lang }));
}

/** Locale used for numbers and dates. Latin digits are kept in every language (banking documents). */
export function locale() {
  return { en: 'en-GB', fr: 'fr-DZ', ar: 'ar-DZ-u-nu-latn' }[lang];
}
