// Language and theme preferences: stored per user on the server and in this browser.
import { h } from './dom.js';
import { LANGS, getLang, setLang } from './i18n.js';

const KEY = 'amlg-prefs';
let saveRemote = null;

function stored() {
  try { return JSON.parse(localStorage.getItem(KEY) || '{}'); } catch { return {}; }
}

function persist(p) {
  try { localStorage.setItem(KEY, JSON.stringify({ ...stored(), ...p })); } catch { /* private mode */ }
}

function browserLang() {
  const l = (navigator.language || 'en').slice(0, 2);
  return LANGS[l] ? l : 'en';
}

const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

export function applyTheme(theme) {
  const t = theme || 'system';
  const dark = t === 'dark' || (t === 'system' && media?.matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  document.documentElement.dataset.themePref = t;
  document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', dark ? 'dark' : 'light');
}
media?.addEventListener?.('change', () => applyTheme(document.documentElement.dataset.themePref));

/** Apply before the first render (local choice, then browser defaults). */
export function initPrefs() {
  const p = stored();
  applyTheme(p.theme || 'system');
  setLang(p.language || browserLang());
}

/** After sign-in: the account's saved choice wins; `save` stores later changes on the server. */
export function adoptAccountPrefs(prefs, save) {
  saveRemote = save;
  if (prefs?.language && prefs.language !== getLang()) { setLang(prefs.language); persist({ language: prefs.language }); }
  if (prefs?.theme) { applyTheme(prefs.theme); persist({ theme: prefs.theme }); }
}

export function changeLang(code) {
  setLang(code);
  persist({ language: code });
  saveRemote?.({ language: code }).catch(() => {});
}

export function changeTheme(theme) {
  applyTheme(theme);
  persist({ theme });
  saveRemote?.({ theme }).catch(() => {});
}

/** Compact control: language select + theme toggle. */
export function prefsControl() {
  const sel = h('select.pref-lang', { 'aria-label': 'Language', on: { change: (e) => changeLang(e.target.value) } },
    Object.entries(LANGS).map(([k, label]) => h('option', { value: k, selected: k === getLang(), lang: k }, label)));
  sel.dataset.noI18n = '';
  const themes = [['light', 'Light'], ['dark', 'Dark'], ['system', 'System']];
  const current = () => document.documentElement.dataset.themePref || 'system';
  const btn = h('button.pref-theme', { type: 'button', 'aria-label': 'Theme', title: 'Theme', on: { click: () => {
    const i = themes.findIndex(([k]) => k === current());
    const next = themes[(i + 1) % themes.length][0];
    changeTheme(next);
    paint();
  } } });
  const paint = () => {
    const [, label] = themes.find(([k]) => k === current()) || themes[2];
    btn.replaceChildren(h('span.pref-theme-dot', { dataset: { t: current() } }), h('span', label));
  };
  paint();
  return h('div.prefs', sel, btn);
}
