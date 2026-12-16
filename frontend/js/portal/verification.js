// Customer identity verification: KYC for persons, KYB for companies (own account only).
// The customer sees the workflow status and what is missing; internal checks (screening,
// identity matching, flags) stay on the bank's side.
import { h, icon, mount } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { button, emptyState, toast, withData, dl } from '../components/ui.js';
import { t } from '../lib/i18n.js';
import { date, dateTime } from '../lib/format.js';
import { DOC_LABEL, ROLE_LABEL, CONTROL_LABEL, UBO_BASIS, MISSING_LABEL } from '../lib/compliance-labels.js';
import { shell } from './main.js';
import { bankChooser } from './commerce.js';

const STATE = {
  none: { title: 'Verify your identity', text: 'Your bank must know who its customers are. Fill in your details, add your documents, then submit them for review.', cls: 'info' },
  PENDING: { title: 'Verification in progress', text: 'Complete the steps below and submit them for review.', cls: 'info' },
  IN_REVIEW: { title: 'Being reviewed by your bank', text: 'You will see the decision here. You do not need to do anything.', cls: 'hold' },
  NEEDS_REVIEW: { title: 'Being reviewed by your bank', text: 'You will see the decision here. You do not need to do anything.', cls: 'hold' },
  VERIFIED: { title: 'Identity verified', text: 'Your verification is valid until the date shown. Your bank may ask you to renew it earlier.', cls: 'ok' },
  REJECTED: { title: 'Verification not accepted', text: 'Read the reason below and contact your bank to find out what is needed.', cls: 'no' },
  EXPIRED: { title: 'Verification to renew', text: 'Your verification has expired. Update your details or documents, then submit them again.', cls: 'hold' },
};
const DOC_STATE = { unverified: 'Received', accepted: 'Accepted', rejected: 'Not accepted' };

export function verificationPage() {
  const c = shell({ title: 'Verification' });
  const load = () => withData(c, () => api.get('/api/portal/verification'), (v) => render(v));

  function render(v) {
    const cs = v.case;
    const st = STATE[cs ? cs.status : 'none'];
    const editable = !cs || cs.editable;
    const isKyb = v.case_type === 'KYB';
    mount(c,
      h(`section.p-card.v-state.v-${st.cls}`,
        h('div.v-state-head', icon(st.cls === 'ok' ? 'check' : st.cls === 'no' ? 'close' : 'idcard', 18), h('h2', st.title)),
        h('p', st.text),
        cs?.expires_at && cs.status === 'VERIFIED' ? h('p.muted', t('Valid until {d}', { d: date(cs.expires_at) })) : null,
        cs?.info_request ? h('div.v-request', icon('info', 14), h('div', h('b', 'Your bank asks:'), h('p', { dataset: { noI18n: '' } }, cs.info_request))) : null,
        cs?.status === 'REJECTED' && cs.decision_note ? h('div.v-request', icon('info', 14), h('div', h('b', 'Reason given by your bank:'), h('p', { dataset: { noI18n: '' } }, cs.decision_note))) : null),
      editable ? bankChooser(load) : null,
      h('ol.p-steps.v-steps', [isKyb ? 'Company details' : 'Your details', 'Documents', isKyb ? 'People' : null, 'Submit'].filter(Boolean).map((s, i) => h('li', h('b', String(i + 1)), h('span', s)))),
      detailsCard(v, editable, isKyb),
      documentsCard(v, editable),
      isKyb ? partiesCard(v, editable) : null,
      submitCard(v, editable),
      cs ? historyCard(v) : null);
  }

  function detailsCard(v, editable, isKyb) {
    const d = v.case?.declaration || {};
    const today = new Date().toISOString().slice(0, 10);
    const fields = isKyb ? [
      { name: 'legal_name', label: 'Legal name', required: true, max: 160 },
      { name: 'registration_number', label: 'Commercial register number (RC)', required: true, max: 40 },
      { name: 'tax_id_number', label: 'Tax ID (NIF)', required: true, max: 40 },
      { name: 'legal_form', label: 'Legal form', required: true, max: 20, placeholder: 'SARL, SPA, EURL…' },
      { name: 'activity', label: 'Business activity', required: true, max: 160 },
      { name: 'incorporation_date', label: 'Date of incorporation', type: 'date', required: true, max: today },
      { name: 'registered_address', label: 'Registered address', required: true, max: 200, span: 2 },
      { name: 'expected_monthly_volume_dzd', label: 'Expected monthly payments (DZD)', type: 'money' },
    ] : [
      { name: 'first_name', label: 'First name', required: true, max: 80, autocomplete: 'given-name' },
      { name: 'last_name', label: 'Last name', required: true, max: 80, autocomplete: 'family-name' },
      { name: 'birth_date', label: 'Date of birth', type: 'date', required: true, autocomplete: 'bday' },
      { name: 'birth_place', label: 'Place of birth', max: 80 },
      { name: 'nationality', label: 'Nationality', required: true, max: 60 },
      { name: 'occupation', label: 'Occupation', max: 80 },
      { name: 'address', label: 'Home address', required: true, max: 200, span: 2, autocomplete: 'street-address' },
      { name: 'document_type', label: 'Identity document', type: 'select', required: true, placeholder: 'Choose…',
        options: [['national_id', t(DOC_LABEL.national_id)], ['passport', t(DOC_LABEL.passport)], ['driving_licence', t(DOC_LABEL.driving_licence)]] },
      { name: 'document_number', label: 'Document number', required: true, max: 32 },
      { name: 'document_expiry', label: 'Document expiry date', type: 'date', required: true },
      { name: 'source_of_funds', label: 'Main source of funds', max: 200, placeholder: 'Salary, pension, business income…' },
      { name: 'pep', label: 'I hold, or a close relative holds, an important public function (politically exposed person)', type: 'checkbox', span: 2 },
      { name: 'pep_details', label: 'Which function?', max: 200, span: 2 },
    ];
    const form = createForm(fields, d);
    form.el.querySelectorAll('input,select,textarea').forEach((x) => { if (!editable) x.disabled = true; });
    const banner = formBanner();
    const save = editable ? button('Save details', { variant: 'primary', onClick: async () => {
      try {
        await submitWith(form, save, banner, (vals) => api.put('/api/portal/verification/declaration', vals));
        toast('Details saved'); load();
      } catch { /* shown */ }
    } }) : null;
    return h('section.p-card', h('h2', isKyb ? 'Company details' : 'Your details'),
      h('p.muted.small', 'Used only to verify your identity, as required by anti-money-laundering rules. Stored encrypted.'),
      banner, form.el, save ? h('div.p-actions', save) : null);
  }

  function documentsCard(v, editable) {
    const docs = v.documents || [];
    const types = v.doc_types || [];
    const required = (v.required_documents || []).map((g) => g.map((x) => t(DOC_LABEL[x] || x)).join(t(' or ')));
    let up = null;
    if (editable) {
      const sel = h('select.input', { 'aria-label': 'Document type' }, types.map((k) => h('option', { value: k }, t(DOC_LABEL[k] || k))));
      const file = h('input', { type: 'file', accept: 'application/pdf,image/jpeg,image/png', 'aria-label': 'File' });
      const exp = h('input.input', { type: 'date', 'aria-label': 'Expiry date (identity documents)' });
      const btn = button('Add', { variant: 'primary', iconName: 'upload', onClick: async () => {
        if (!file.files[0]) { toast(t('Choose a file.'), 'error'); return; }
        const fd = new FormData();
        fd.append('doc_type', sel.value); fd.append('file', file.files[0]); if (exp.value) fd.append('document_expiry', exp.value);
        btn.disabled = true;
        try { await api.upload('/api/portal/verification/documents', fd); toast('Document added'); load(); } catch (e) { toast(e.message + (e.fields?.file ? ` — ${e.fields.file}` : ''), 'error'); } finally { btn.disabled = false; }
      } });
      up = h('div.v-upload',
        h('label.field-label', { for: 'v-doc-type' }, 'Document'), sel,
        h('label.file', icon('upload'), h('span', 'Choose a file'), file),
        h('label.field-label', 'Expiry date (identity documents)'), exp, btn,
        h('p.muted.small.v-hint', 'PDF, JPEG or PNG, 5 MB maximum. Make sure every corner is visible and the text is readable.'));
      sel.id = 'v-doc-type';
    }
    return h('section.p-card', h('h2', 'Documents'),
      required.length ? h('p.small', t('Required: {l}', { l: required.join(' · ') })) : null,
      docs.length ? h('ul.v-docs', docs.map((d) => h('li',
        icon('file', 16), h('div', h('b', t(DOC_LABEL[d.doc_type] || d.doc_type)), h('div.muted.small', { dataset: { noI18n: '' } }, `${d.original_name} · ${dateTime(d.uploaded_at)}`)),
        h(`span.v-doc-st.v-doc-${d.verification}`, t(DOC_STATE[d.verification] || d.verification)),
        d.purged ? null : button('Download', { size: 'sm', onClick: () => api.download(`/api/portal/verification/documents/${d.document_id}`, {}, `${d.doc_type}`).catch((e) => toast(e.message, 'error')) }))))
        : emptyState({ compact: true, iconName: 'file', title: 'No document yet' }),
      up);
  }

  function partiesCard(v, editable) {
    const p = v.parties || { items: [], threshold_pct: 20 };
    let add = null;
    if (editable) {
      const form = createForm([
        { name: 'full_name', label: 'Full name', required: true, max: 160 },
        { name: 'nationality', label: 'Nationality', max: 60 },
        { name: 'birth_date', label: 'Date of birth', type: 'date' },
        { name: 'id_number', label: 'ID or passport number', max: 32 },
        { name: 'ownership_pct', label: 'Share of capital (%)', type: 'number', min: 0, max: 100, step: 'any' },
        { name: 'control_basis', label: 'Other control', type: 'select', placeholder: 'None', options: Object.entries(CONTROL_LABEL).map(([k, l]) => [k, t(l)]) },
        { name: 'is_pep', label: 'Politically exposed person', type: 'checkbox' },
      ]);
      const roleBoxes = Object.entries(ROLE_LABEL).map(([k, l]) => {
        const cb = h('input', { type: 'checkbox', value: k, id: `v-role-${k}` });
        return [cb, h('label.v-role', { for: `v-role-${k}` }, cb, h('span', t(l)))];
      });
      const banner = formBanner();
      const btn = button('Add this person', { variant: 'primary', iconName: 'plus', onClick: async () => {
        const roles = roleBoxes.filter(([cb]) => cb.checked).map(([cb]) => cb.value);
        try {
          await submitWith(form, btn, banner, (vals) => api.post('/api/portal/verification/parties', { ...vals, roles }));
          toast('Person added'); load();
        } catch { /* shown */ }
      } });
      add = h('details.v-add', h('summary', icon('plus', 14), 'Add a director, representative or shareholder'),
        banner, h('fieldset.v-roles', h('legend.field-label', 'Roles'), roleBoxes.map(([, l]) => l)), form.el, h('div.p-actions', btn));
    }
    return h('section.p-card', h('h2', 'People'),
      h('p.muted.small', t('List the legal representative, the directors and every person who owns at least {p}% of the capital or controls the company otherwise.', { p: p.threshold_pct })),
      p.items.length ? h('ul.v-parties', p.items.map((x) => h('li',
        h('div', h('b', { dataset: { noI18n: '' } }, x.full_name), h('div.muted.small', x.roles.map((r) => t(ROLE_LABEL[r] || r)).join(', ') +
          (x.ownership_pct !== null ? ` · ${x.ownership_pct}%` : ''))),
        x.is_ubo ? h('span.v-ubo', { title: t(UBO_BASIS[x.ubo_basis]) }, icon('check', 12), 'Beneficial owner') : null,
        editable ? button('Remove', { size: 'sm', onClick: async () => { try { await api.del(`/api/portal/verification/parties/${x.party_id}`); load(); } catch (e) { toast(e.message, 'error'); } } }) : null)))
        : emptyState({ compact: true, iconName: 'users', title: 'Nobody listed yet' }),
      p.ubo_fallback_senior_manager ? h('p.small.muted', 'Nobody reaches the ownership threshold: your directors and representatives are reported as beneficial owners.') : null,
      add);
  }

  function submitCard(v, editable) {
    const cs = v.case;
    if (!editable) return null;
    const missing = cs ? cs.missing : ['declaration'];
    const btn = button('Submit for review', { variant: 'primary', iconName: 'send', disabled: !!missing.length, onClick: async () => {
      btn.disabled = true;
      try { await api.post('/api/portal/verification/submit'); toast('Submitted. Your bank will review it.'); load(); } catch (e) { toast(e.message, 'error'); btn.disabled = false; }
    } });
    return h('section.p-card', h('h2', 'Submit'),
      missing.length ? h('div', h('p.small', 'Still missing:'), h('ul.v-missing', missing.map((m) => h('li', icon('info', 12), t(MISSING_LABEL[m] || m)))))
        : h('p.small', 'Everything is ready. Once submitted, your details are locked until your bank has reviewed them.'),
      h('div.p-actions', btn));
  }

  function historyCard(v) {
    const ev = { opened: 'Verification opened', declaration_saved: 'Details saved', document_added: 'Document added', status: 'Status changed' };
    const st = { PENDING: 'Pending', IN_REVIEW: 'In review', NEEDS_REVIEW: 'In review', VERIFIED: 'Verified', REJECTED: 'Not accepted', EXPIRED: 'Expired' };
    return h('section.p-card', h('h2', 'History'),
      dl(v.history.slice(0, 12).map((e) => [dateTime(e.at), `${t(ev[e.event] || e.event)}${e.event === 'status' && e.to ? ` · ${t(st[e.to] || e.to)}` : ''}`])));
  }

  load();
}
