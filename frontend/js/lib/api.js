// API client: same-origin, session cookie, CSRF header on writes, typed errors.
import { session } from './state.js';

export class ApiError extends Error {
  constructor(status, code, message, fields = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.fields = fields;
  }
}

// The business portal runs the same screens on its own API and session: /api/portal/seller/x and
// /api/portal/x become /api/seller/x. Screens use api.* or url() for images, never a raw address.
let mapUrl = (u) => u;
export function useSellerApi() {
  mapUrl = (u) => u.replace(/^\/api\/portal\/(seller\/)?/, '/api/seller/');
}
export const url = (u) => mapUrl(u);

let stepUpHandler = null;
/** Register the dialog that asks for a fresh 2FA code when the server answers step_up_required. */
export function onStepUp(fn) { stepUpHandler = fn; }

async function request(method, url, opts = {}) {
  try {
    return await send(method, url, opts);
  } catch (e) {
    if (e.code === 'step_up_required' && stepUpHandler && !opts.retried) {
      const ok = await stepUpHandler(e);
      if (ok) return send(method, url, { ...opts, retried: true });
    }
    throw e;
  }
}

async function send(method, path, { body, form, raw, headers: extra } = {}) {
  const url = mapUrl(path);
  const headers = { Accept: 'application/json', ...extra };
  if (method !== 'GET' && session.csrf) headers['X-CSRF-Token'] = session.csrf;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(url, { method, headers, body: payload, credentials: 'same-origin' });
  } catch {
    throw new ApiError(0, 'network', 'Cannot reach the server. Check your connection.');
  }
  if (raw && res.ok) return res;
  let data = null;
  const type = res.headers.get('Content-Type') || '';
  if (type.includes('application/json')) data = await res.json();
  if (!res.ok) {
    const err = data?.error || {};
    const e = new ApiError(res.status, err.code || 'error', err.message || `Request failed (${res.status})`, err.fields || {});
    if (res.status === 401 && !/\/auth\/(login|step-up)$/.test(url) && e.code !== 'otp_invalid') window.dispatchEvent(new CustomEvent('amlg:unauthenticated'));
    if (res.status === 403 && e.code === 'mfa_enrollment_required') window.dispatchEvent(new CustomEvent('amlg:enrol'));
    throw e;
  }
  return data;
}

export function qs(params = {}) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== '' && v !== null && v !== undefined && v !== false) p.set(k, v);
  const s = p.toString();
  return s ? `?${s}` : '';
}

export const api = {
  get: (url, params) => request('GET', url + qs(params)),
  post: (url, body, headers) => request('POST', url, { body, headers }),
  put: (url, body) => request('PUT', url, { body }),
  patch: (url, body) => request('PATCH', url, { body }),
  del: (url) => request('DELETE', url),
  upload: (url, form) => request('POST', url, { form }),
  async download(url, params, filename) {
    const res = await request('GET', url + qs(params), { raw: true });
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  },
};
