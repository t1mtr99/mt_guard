// Compliance: KYC/KYB review, screening, AML monitoring findings, customer risk.
// Every figure comes from /api/compliance (scoped to the user's bank); nothing is computed here.
import { h, icon, mount, append } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { can, session } from '../lib/state.js';
import { navigate, setQuery } from '../lib/router.js';
import { page } from '../components/shell.js';
import { filterBar } from '../components/filters.js';
import { dataTable, pager } from '../components/table.js';
import { proportion, hbars } from '../components/charts.js';
import { createForm, formBanner, submitWith } from '../components/form.js';
import { button, dialog, drawer, emptyState, riskBadge, withData, dl, tabs, toast, section } from '../components/ui.js';
import { num, dzd, date, dateTime, relative } from '../lib/format.js';
import { t } from '../lib/i18n.js';
import {
  VS_LABEL, verificationBadge, SCREEN_LABEL, CHECK_LABEL, checkChip, DOC_LABEL, ROLE_LABEL, CONTROL_LABEL, UBO_BASIS,
  PATTERN_LABEL, FINDING_STATUS, GROUP_LABEL, DECL_LABEL,
} from '../lib/compliance-labels.js';

const SECTIONS = [['overview', 'Overview', '/compliance'], ['cases', 'Verifications', '/compliance/cases'],
  ['findings', 'AML findings', '/compliance/findings'], ['screening', 'Screening lists', '/compliance/screening']];
const platform = () => !session.account?.bank;
const lvl = (L) => riskBadge(L ? L.toLowerCase() : null);

function frame(section, { actions = [] } = {}) {
  const content = page({ title: 'Compliance', wide: true, subtitle: 'Identity verification, screening, AML monitoring and customer risk', actions });
  content.appendChild(tabs(SECTIONS.map(([k, l]) => [k, l]), section, (k) => navigate(SECTIONS.find((s) => s[0] === k)[2])));
  const body = h('div.cmp-body');
  content.appendChild(body);
  return body;
}

function kpi(label, value, sub, href, tone = '') {
  const inner = [h('div.kpi-label', label), h('div.kpi-value', value), h('div.kpi-sub', sub)];
  return href ? h(`a.kpi${tone ? '.kpi-' + tone : ''}`, { href }, inner, h('span.kpi-go', icon('chevron', 14))) : h('div.kpi', inner);
}

// ------------------------------------------------------------------ overview
export function complianceOverviewPage() {
  const body = frame('overview', {
    actions: [can('export') ? button('Export customer risk', { iconName: 'download', onClick: () => api.download('/api/compliance/risk.csv', {}, 'customer-risk.csv').catch((e) => toast(e.message, 'error')) }) : null],
  });
  withData(body, () => api.get('/api/compliance/overview'), (o) => {
    const bt = o.verification.by_type;
    const sum = (k) => Object.values(bt).reduce((a, x) => a + (x[k] || 0), 0);
    const toReview = sum('IN_REVIEW') + sum('NEEDS_REVIEW');
    const hits = Object.entries(o.screening.hits).filter(([k]) => k.endsWith(':potential')).reduce((a, [, n]) => a + n, 0);
    const openF = Object.values(o.aml.open_by_severity).reduce((a, b) => a + b, 0);
    const highRisk = (o.customer_risk.HIGH || 0) + (o.customer_risk.CRITICAL || 0);
    body.appendChild(h('section.kpis.kpis-4', { 'aria-label': 'Key figures' },
      kpi('Verifications to review', num(toReview), t('{n} flagged', { n: num(sum('NEEDS_REVIEW')) }), '#/compliance/cases?status=open', toReview ? 'accent' : ''),
      kpi('Screening matches to review', num(hits), o.screening.active_lists.length ? t(o.screening.active_lists.length === 1 ? 'One active list' : '{n} active lists', { n: num(o.screening.active_lists.length) }) : t('No sanctions list loaded'), '#/compliance/cases?screening=potential_match', hits ? 'accent' : ''),
      kpi('Open AML findings', num(openF), t('{n} high', { n: num(o.aml.open_by_severity.high || 0) }), '#/compliance/findings', o.aml.open_by_severity.high ? 'accent' : ''),
      kpi('Customers at high risk', num(highRisk), t('{n} critical', { n: num(o.customer_risk.CRITICAL || 0) }))));

    const statusSeg = (x) => [
      { label: VS_LABEL.VERIFIED, value: x.VERIFIED || 0, cls: 'c-ok' }, { label: VS_LABEL.IN_REVIEW, value: x.IN_REVIEW || 0, cls: 'c-base2' },
      { label: VS_LABEL.NEEDS_REVIEW, value: x.NEEDS_REVIEW || 0, cls: 'r-medium' }, { label: VS_LABEL.PENDING, value: x.PENDING || 0, cls: 'r-unscored' },
      { label: VS_LABEL.REJECTED, value: x.REJECTED || 0, cls: 'r-high' }, { label: VS_LABEL.EXPIRED, value: x.EXPIRED || 0, cls: 'c-faint' }];
    const notStarted = (k) => Math.max(0, (o.verification.customers_by_type[k] || 0) - Object.values(bt[k] || {}).reduce((a, b) => a + b, 0));
    const ver = h('section.panel.span-6',
      h('header.panel-head', h('h2', 'Verification status'), h('a.panel-link', { href: '#/compliance/cases' }, 'All verifications')),
      ['KYC', 'KYB'].map((k) => h('div.cmp-prop', h('div.cmp-prop-head', h('b', k === 'KYC' ? t('Persons (KYC)') : t('Companies (KYB)')),
        h('span.muted.small', t('{n} customers without a case', { n: num(notStarted(k)) }))), proportion(statusSeg(bt[k] || {})))),
      dl([['Decided in 30 days', `${num(o.verification.decided_30d.verified)} ${t('verified')} · ${num(o.verification.decided_30d.rejected)} ${t('rejected')}`],
        ['Average time to decision', o.verification.decided_30d.avg_hours_to_decision === null ? '—' : `${num(o.verification.decided_30d.avg_hours_to_decision)} h`]]));
    const risk = h('section.panel.span-6',
      h('header.panel-head', h('h2', 'Customer risk (automated)'), h('span.muted.small', 'Latest assessment per customer')),
      proportion([{ label: 'Low', value: o.customer_risk.LOW, cls: 'r-low' }, { label: 'Medium', value: o.customer_risk.MEDIUM, cls: 'r-medium' },
        { label: 'High', value: o.customer_risk.HIGH, cls: 'r-high' }, { label: 'Critical', value: o.customer_risk.CRITICAL, cls: 'r-critical' }]),
      h('p.muted.small.cmp-note', 'The reviewer’s own classification is recorded separately on each verification.'));
    const pat = Object.entries(o.aml.by_pattern).map(([p, st]) => ({ label: t(PATTERN_LABEL[p] || p), value: Object.values(st).reduce((a, b) => a + b, 0),
      sub: t('{n} open', { n: num((st.open || 0) + (st.investigating || 0) + (st.escalated || 0)) }), cls: 'c-base1' }));
    const aml = h('section.panel.span-6',
      h('header.panel-head', h('h2', 'AML findings by pattern'), h('span.muted.small', t('{c} in the last 30 days · {p} the 30 days before', { c: num(o.aml.detected.current_30d), p: num(o.aml.detected.previous_30d) }))),
      pat.length ? hbars(pat, { onClick: () => navigate('/compliance/findings') }) : emptyState({ compact: true, iconName: 'check', title: 'No finding yet', text: 'AML monitoring runs every hour.' }));
    const perf = o.detection_performance;
    const txr = ['critical', 'high', 'medium', 'low'].map((k) => [k, o.transaction_risk[k] || { current_30d: 0, previous_30d: 0 }]);
    const det = h('section.panel.span-6',
      h('header.panel-head', h('h2', 'Detection and investigations')),
      dl([['Alerts confirmed as fraud', num(perf.confirmed_fraud)], ['Alerts closed as false positives', num(perf.false_positive)],
        ['Precision of reviewed alerts', perf.precision === null ? h('span.muted', t('Not available until alerts are reviewed')) : `${(perf.precision * 100).toFixed(1)}%`],
        ['Alerts detected', t('{c} in the last 30 days · {p} the 30 days before', { c: num(o.investigations.detected.current_30d), p: num(o.investigations.detected.previous_30d) })]]),
      h('table.table.table-dense.cmp-mini', h('thead', h('tr', h('th', 'Transaction risk'), h('th.num', 'Last 30 days'), h('th.num', '30 days before'))),
        h('tbody', txr.map(([k, v]) => h('tr', h('td', riskBadge(k)), h('td.num', num(v.current_30d)), h('td.num', num(v.previous_30d)))))));
    body.appendChild(h('div.grid-12', ver, risk, aml, det));
  });
}

// ------------------------------------------------------------------ verification cases
const CASE_TABS = [['open', 'To review'], ['NEEDS_REVIEW', 'Needs review'], ['IN_REVIEW', 'In review'], ['PENDING', 'Pending'],
  ['VERIFIED', 'Verified'], ['REJECTED', 'Rejected'], ['EXPIRED', 'Expired'], ['all', 'All']];

export function complianceCasesPage({ query }) {
  const body = frame('cases');
  const values = { q: query.q || '', type: query.type || '', screening: query.screening || '' };
  let status = query.status || (values.screening ? 'all' : 'open');
  let pageNo = Number(query.page || 1);
  const tabsHost = h('div');
  const list = h('div');
  append(body, filterBar({
    primary: [{ name: 'q', label: 'Search', type: 'search', placeholder: 'Customer name or ID' },
      { name: 'type', label: 'Type', type: 'select', options: [['', 'KYC and KYB'], ['KYC', 'Persons (KYC)'], ['KYB', 'Companies (KYB)']] },
      { name: 'screening', label: 'Screening', type: 'select', options: [['', 'Any screening'], ...Object.entries(SCREEN_LABEL)] }],
    values, onChange: (v, reset) => { Object.assign(values, v); pageNo = 1; if (reset) navigate('/compliance/cases'); else load(); },
  }), tabsHost, list);
  function load() {
    setQuery({ ...values, status: status === 'open' ? '' : status, page: pageNo > 1 ? pageNo : '' });
    withData(list, () => api.get('/api/compliance/cases', { ...values, status: status === 'all' ? '' : status, page: pageNo, page_size: 25 }), (r) => {
      const c = r.status_counts;
      mount(tabsHost, tabs(CASE_TABS.map(([k, l]) => [k, l, k === 'open' ? (c.IN_REVIEW || 0) + (c.NEEDS_REVIEW || 0) : k === 'all' ? Object.values(c).reduce((a, b) => a + b, 0) : (c[k] || 0)]),
        status, (k) => { status = k; pageNo = 1; load(); }));
      list.appendChild(dataTable({
        caption: 'Verification cases',
        columns: [
          { key: 'name', label: 'Customer', primary: true, render: (x) => h('div', x.private ? h('div.muted', 'Private individual') : h('div', { dataset: { noI18n: '' } }, x.name || '—'), h('div.mono.muted.small', x.user_id)) },
          { key: 'case_type', label: 'Type', render: (x) => h('span.utype', x.case_type) },
          { key: 'status', label: 'Status', render: (x) => verificationBadge(x.status) },
          { key: 'identity_check', label: 'Identity', hideMobile: true, render: (x) => checkChip(x.identity_check) },
          { key: 'document_check', label: 'Documents', hideMobile: true, render: (x) => checkChip(x.document_check) },
          { key: 'screening_status', label: 'Screening', render: (x) => checkChip(x.screening_status, SCREEN_LABEL) },
          { key: 'reviewer_risk_level', label: 'Reviewer’s risk', hideTablet: true, render: (x) => (x.reviewer_risk_level ? lvl(x.reviewer_risk_level) : '—') },
          { key: 'updated_at', label: 'Updated', hideMobile: true, render: (x) => relative(x.updated_at) },
        ],
        rows: r.items, page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); },
        onRowClick: (x) => (x.private ? toast('The identity file of an individual opens only while a submission waits for a decision.', 'info') : navigate(`/compliance/cases/${encodeURIComponent(x.user_id)}`)),
        empty: emptyState({ iconName: 'check', title: status === 'open' ? 'Nothing to review' : 'No verification here', text: 'Customers start their verification from the portal; staff can also open one from a user page.' }),
      }));
    });
  }
  load();
}

// ------------------------------------------------------------------ one verification case
export function complianceCasePage({ params }) {
  const uid = params.id;
  const content = page({ title: 'Verification', crumbs: [['Compliance', '#/compliance'], ['Verifications', '#/compliance/cases']], wide: true });
  const load = () => withData(content, () => api.get(`/api/compliance/cases/${encodeURIComponent(uid)}`), (d) => render(d), { skeletonRows: 10 });
  const work = can('alerts:work');

  function render(d) {
    const c = d.case;
    const head = h('div.cmp-case-head', h('div', h('div.mono.muted', uid), uid.startsWith('AC-') ? null : h('a.small', { href: `#/users/${encodeURIComponent(uid)}` }, 'Open the customer profile')));
    if (!c) {
      mount(content, head, emptyState({ iconName: 'info', title: 'No verification yet', text: d.case_type ? 'The customer has not started a verification. You can open one, for example after an in-branch visit.' : 'This customer has no person or organisation details.',
        action: work && d.case_type ? button('Open a verification', { variant: 'primary', onClick: async () => { try { await api.post(`/api/compliance/cases/${encodeURIComponent(uid)}/open`); load(); } catch (e) { toast(e.message, 'error'); } } }) : null }));
      return;
    }
    const actions = h('div.cmp-actions');
    if (work) {
      if (['IN_REVIEW', 'NEEDS_REVIEW'].includes(c.status)) {
        actions.append(button('Verify', { variant: 'primary', iconName: 'check', onClick: () => decide('VERIFIED', d) }),
          button('Request information', { onClick: () => decide('REQUEST_INFO', d) }),
          button('Reject', { variant: 'danger', onClick: () => decide('REJECTED', d) }));
      } else if (['VERIFIED', 'REJECTED', 'EXPIRED'].includes(c.status)) {
        actions.append(button('Reopen', { onClick: () => decide('REOPEN', d) }));
      } else if (c.status === 'PENDING') {
        actions.append(button('Submit for review', { onClick: async () => { try { await api.post(`/api/compliance/cases/${encodeURIComponent(uid)}/submit`); toast('Submitted'); load(); } catch (e) { toast(e.message + (e.fields?.missing ? ` — ${e.fields.missing}` : ''), 'error'); } } }));
      }
      actions.append(button('Screen again', { iconName: 'refresh', onClick: async () => { try { const r = await api.post(`/api/compliance/cases/${encodeURIComponent(uid)}/screen`); toast(t('Screening: {s}', { s: t(SCREEN_LABEL[r.status]) })); load(); } catch (e) { toast(e.message, 'error'); } } }));
    }
    mount(content,
      h('div.cmp-case-top', h('div', h('div.cmp-case-title', verificationBadge(c.status), h('span.utype', c.case_type)), head), actions),
      c.info_request ? h('div.cmp-banner', icon('info', 14), t('Information requested from the customer: {m}', { m: c.info_request })) : null,
      h('div.grid-12', checksPanel(d), riskPanel(d), declarationPanel(d), documentsPanel(d),
        c.case_type === 'KYB' ? partiesPanel(d) : null, screeningPanel(d), historyPanel(d)));
  }

  function checksPanel(d) {
    const c = d.case;
    const m = d.identity_matching;
    return h('section.panel.span-8',
      h('header.panel-head', h('h2', 'Checks'), h('span.muted.small', 'Each dimension is recorded separately')),
      h('div.cmp-checks',
        h('div', h('div.cmp-check-label', 'Identity matching'), checkChip(c.identity_check),
          m ? h('ul.cmp-fields', m.fields.map((f) => h('li', icon(f.match ? 'check' : 'close', 12), h('span', f.field.replace(/_/g, ' '))))) : null,
          m?.duplicate_documents ? h('p.cmp-warn', icon('alert', 12), t('A document was also submitted by another customer')) : null),
        h('div', h('div.cmp-check-label', 'Documents'), checkChip(c.document_check), h('p.muted.small', 'Authenticity is decided by a reviewer; no automatic provider is connected.')),
        h('div', h('div.cmp-check-label', 'Address'), checkChip(c.address_check), work ? h('div.cmp-inline',
          ['required', 'accepted', 'rejected', 'not_required'].filter((v) => v !== c.address_check)
            .map((v) => h('button.linkbtn', { type: 'button', on: { click: () => addressCheck(v) } }, t(CHECK_LABEL[v])))) : null),
        h('div', h('div.cmp-check-label', 'Screening'), checkChip(c.screening_status, SCREEN_LABEL),
          h('p.muted.small', d.screening.lists.length ? t('Lists: {l}', { l: d.screening.lists.join(', ') }) : t('No sanctions list loaded')),
          c.pep_declared ? h('p.cmp-warn', icon('alert', 12), t('Declared as politically exposed')) : null,
          c.pep_confirmed ? h('p.cmp-warn', icon('alert', 12), t('PEP confirmed by screening')) : null)),
      c.missing?.length ? h('p.muted.small', t('Missing: {m}', { m: c.missing.join(', ') })) : null);
  }

  function riskPanel(d) {
    const r = d.customer_risk;
    const c = d.case;
    return h('section.panel.span-4',
      h('header.panel-head', h('h2', 'Risk'), work ? h('button.linkbtn', { type: 'button', on: { click: reassess } }, 'Reassess') : null),
      h('div.cmp-risk-pair',
        h('div', h('div.cmp-check-label', 'Automated assessment'), r ? h('div.cmp-risk-val', lvl(r.level), h('b', `${r.score}/100`)) : h('span.muted', 'Not assessed yet'),
          r ? h('div.muted.small', `${r.policy_version} · ${dateTime(r.assessed_at)}`) : null),
        h('div', h('div.cmp-check-label', 'Reviewer’s decision'), c.reviewer_risk_level ? lvl(c.reviewer_risk_level) : h('span.muted', 'None yet'),
          c.decided_by ? h('div.muted.small', `${c.decided_by} · ${dateTime(c.decided_at)}`) : null)),
      r?.hard_rule ? h('p.cmp-warn', icon('alert', 12), t('Hard rule: {r}', { r: t(r.hard_rule) })) : null,
      r?.contributions?.length ? h('ul.cmp-contrib', r.contributions.map((x) => h('li',
        h('div.cmp-contrib-top', h('span', t(GROUP_LABEL[x.group] || x.group)), h('b', `+${x.points}`)),
        h('div.small', t(x.indicator) + (x.count > 1 ? ` (${x.count})` : '')),
        x.also_present?.length ? h('div.muted.small', t('Also present, not added: {l}', { l: x.also_present.map((a) => t(a)).join(', ') })) : null))) : null,
      h('a.small', { href: '#/compliance/policy', on: { click: (e) => { e.preventDefault(); showPolicy(); } } }, 'How the score is built'));
  }

  function declarationPanel(d) {
    const dec = d.case.declaration || {};
    const keys = Object.keys(dec);
    return h('section.panel.span-8',
      h('header.panel-head', h('h2', d.case.case_type === 'KYC' ? 'Declared identity' : 'Declared company details'),
        d.case.revealed ? h('span.muted.small', 'Viewing is recorded in the audit log') : h('span.muted.small', 'Masked: your role cannot see identity data')),
      keys.length ? dl(keys.filter((k) => dec[k] !== null && dec[k] !== '').map((k) => [t(DECL_LABEL[k] || k.replace(/_/g, ' ')),
        k === 'document_type' ? t(DOC_LABEL[dec[k]] || dec[k]) : typeof dec[k] === 'boolean' ? (dec[k] ? t('Yes') : t('No'))
          : h('span', { dataset: { noI18n: '' } }, k === 'expected_monthly_volume_dzd' ? dzd(dec[k]) : String(dec[k]))]), 'dl-2')
        : emptyState({ compact: true, title: 'Nothing declared yet' }));
  }

  function documentsPanel(d) {
    const canDl = can('sensitive:read');
    const rows = d.documents;
    const up = work && !['VERIFIED', 'REJECTED'].includes(d.case.status) ? uploadForm(d) : null;
    return h('section.panel.span-8',
      h('header.panel-head', h('h2', 'Documents'), h('span.muted.small', 'Encrypted at rest · PDF, JPEG, PNG')),
      rows.length ? dataTable({
        dense: true, caption: 'Documents',
        columns: [
          { key: 'doc_type', label: 'Type', primary: true, render: (x) => h('div', t(DOC_LABEL[x.doc_type] || x.doc_type), h('div.muted.small', { dataset: { noI18n: '' } }, x.original_name)) },
          { key: 'uploaded_at', label: 'Received', hideMobile: true, render: (x) => h('div', dateTime(x.uploaded_at), h('div.muted.small', x.uploaded_by)) },
          { key: 'document_expiry', label: 'Expires', hideTablet: true, render: (x) => (x.document_expiry ? date(x.document_expiry) : '—') },
          { key: 'verification', label: 'Review', render: (x) => (x.purged ? h('span.muted', 'Purged (retention)') : h('div', checkChip(x.verification), x.verification_note ? h('div.muted.small', x.verification_note) : null)) },
          { key: 'a', label: '', render: (x) => (x.purged ? null : h('div.cmp-row-actions',
            canDl ? button('Download', { size: 'sm', iconName: 'download', onClick: () => api.download(`/api/compliance/documents/${x.document_id}`, {}, `${x.doc_type}-${x.document_id}`).catch((e) => toast(e.message, 'error')) }) : null,
            work && x.verification === 'unverified' ? button('Accept', { size: 'sm', onClick: () => reviewDoc(x, 'accepted') }) : null,
            work && x.verification === 'unverified' ? button('Reject', { size: 'sm', onClick: () => reviewDoc(x, 'rejected') }) : null)) },
        ],
        rows,
      }) : emptyState({ compact: true, title: 'No document yet' }), up);
  }

  function uploadForm(d) {
    const sel = h('select.input.input-sm', { 'aria-label': 'Document type' }, Object.keys(DOC_LABEL).filter((k) => (d.case.case_type === 'KYC'
      ? ['national_id', 'passport', 'driving_licence', 'proof_of_address', 'other'] : ['commercial_register', 'statutes', 'tax_certificate', 'representative_id', 'ubo_declaration', 'proof_of_address', 'other']).includes(k))
      .map((k) => h('option', { value: k }, t(DOC_LABEL[k]))));
    const file = h('input', { type: 'file', accept: 'application/pdf,image/jpeg,image/png', 'aria-label': 'File' });
    const exp = h('input.input.input-sm', { type: 'date', 'aria-label': 'Document expiry (optional)', title: 'Document expiry (optional)' });
    const btn = button('Add document', { size: 'sm', iconName: 'upload', onClick: async () => {
      if (!file.files[0]) { toast(t('Choose a file.'), 'error'); return; }
      const fd = new FormData();
      fd.append('doc_type', sel.value); fd.append('file', file.files[0]); if (exp.value) fd.append('document_expiry', exp.value);
      btn.disabled = true;
      try { await api.upload(`/api/compliance/cases/${encodeURIComponent(uid)}/documents`, fd); toast('Document added'); load(); } catch (e) { toast(e.message + (e.fields?.file ? ` — ${e.fields.file}` : ''), 'error'); } finally { btn.disabled = false; }
    } });
    return h('div.cmp-upload', sel, h('label.file', icon('upload'), h('span', 'File'), file), exp, btn);
  }

  function partiesPanel(d) {
    const p = d.parties;
    return h('section.panel.span-8',
      h('header.panel-head', h('h2', 'Ownership and control'),
        h('span.muted.small', t('Beneficial owner threshold: {p}% · declared ownership {d}%', { p: p.threshold_pct, d: p.ownership_declared_pct }))),
      p.ubo_fallback_senior_manager ? h('p.cmp-warn', icon('alert', 12), t('No owner reaches the threshold: the senior managing officials are reported as beneficial owners.')) : null,
      p.items.length ? dataTable({
        dense: true, caption: 'Parties',
        columns: [
          { key: 'full_name', label: 'Person', primary: true, render: (x) => h('div', h('span', { dataset: { noI18n: '' } }, x.full_name), h('div.muted.small', [x.nationality, x.birth_date, x.id_number].filter(Boolean).join(' · '))) },
          { key: 'roles', label: 'Roles', render: (x) => x.roles.map((r) => t(ROLE_LABEL[r] || r)).join(', ') },
          { key: 'ownership_pct', label: 'Ownership', align: 'right', render: (x) => (x.ownership_pct === null ? '—' : `${num(x.ownership_pct)}%`) },
          { key: 'control_basis', label: 'Control', hideMobile: true, render: (x) => (x.control_basis ? t(CONTROL_LABEL[x.control_basis]) : '—') },
          { key: 'is_ubo', label: 'Beneficial owner', render: (x) => (x.is_ubo ? h('span.chk.chk-ok', icon('check', 12), t(UBO_BASIS[x.ubo_basis])) : '—') },
          { key: 'is_pep_declared', label: 'PEP', hideMobile: true, render: (x) => (x.is_pep_declared ? h('span.chk.chk-warn', icon('alert', 12), 'Declared') : '—') },
        ],
        rows: p.items,
      }) : emptyState({ compact: true, title: 'No party declared yet' }));
  }

  function screeningPanel(d) {
    const hits = d.screening.hits;
    return h('section.panel.span-8',
      h('header.panel-head', h('h2', 'Screening matches'), h('span.muted.small', 'A match stays potential until a reviewer decides')),
      hits.length ? h('ul.cmp-hits', hits.map((x) => h(`li.cmp-hit.cmp-hit-${x.status}`,
        h('div.cmp-hit-top', h('b', { dataset: { noI18n: '' } }, x.entry_name), h('span.utype', x.list_type === 'sanctions' ? t('Sanctions') : 'PEP'),
          h('span.cmp-score', `${x.score}/100`), h('span.muted.small', x.matched_on)),
        h('div.muted.small', { dataset: { noI18n: '' } }, [t('Subject: {s}', { s: x.subject_name }), `${x.list_name}${x.version_label ? ' · ' + x.version_label : ''}`,
          x.entry_birth_date, x.entry_nationality, x.entry_reference].filter(Boolean).join(' · ')),
        x.status === 'potential'
          ? (work ? h('div.cmp-row-actions', button('Confirm match', { size: 'sm', variant: 'danger', onClick: () => reviewHit(x, 'confirmed') }),
            button('False positive', { size: 'sm', onClick: () => reviewHit(x, 'false_positive') })) : h('span.chk.chk-warn', icon('alert', 12), 'To review'))
          : h('div.small', checkChip(x.status === 'confirmed' ? 'confirmed_match' : 'clear', { confirmed_match: 'Confirmed', clear: 'False positive' }),
            h('span.muted', ` ${x.reviewed_by || ''} · ${dateTime(x.reviewed_at)} — `), h('span', { dataset: { noI18n: '' } }, x.review_note || ''))))) :
        emptyState({ compact: true, iconName: d.case.screening_status === 'not_screened' ? 'info' : 'check',
          title: d.case.screening_status === 'not_screened' ? 'Not screened' : 'No match', text: d.screening.lists.length ? null : 'Load a sanctions list in Screening lists; until then results are “not screened”, never “clear”.' }));
  }

  function historyPanel(d) {
    return h('section.panel.span-4', h('header.panel-head', h('h2', 'History')),
      h('ol.cmp-history', d.history.slice(0, 40).map((e) => h('li',
        h('div.small', h('b', e.event.replace(/_/g, ' ')), e.to_value ? h('span', ` → ${e.to_value}`) : null),
        h('div.muted.small', `${e.actor_type}${e.actor ? ' · ' + e.actor : ''} · ${dateTime(e.created_at)}`),
        e.note ? h('div.small.cmp-note', { dataset: { noI18n: '' } }, e.note.length > 220 ? e.note.slice(0, 220) + '…' : e.note) : null))));
  }

  async function addressCheck(value) {
    try { await api.post(`/api/compliance/cases/${encodeURIComponent(uid)}/address-check`, { value }); load(); } catch (e) { toast(e.message, 'error'); }
  }
  async function reassess() {
    try { const r = await api.post(`/api/compliance/risk/${encodeURIComponent(uid)}/assess`); toast(t('Risk: {l} ({s}/100)', { l: r.level, s: r.score })); load(); } catch (e) { toast(e.message, 'error'); }
  }
  function noteDialog(title, label, required, onOk, confirmLabel = 'Save') {
    const form = createForm([{ name: 'note', label, type: 'textarea', required, max: 1000, span: 2 }], {}, { columns: 1 });
    const banner = formBanner();
    const ok = button(confirmLabel, { variant: 'primary', onClick: async () => { try { await submitWith(form, ok, banner, onOk); dlg.close(); load(); } catch { /* shown */ } } });
    const dlg = dialog({ title, body: [banner, form.el], footer: [button('Cancel', { onClick: () => dlg.close() }), ok] });
  }
  function reviewDoc(x, verification) {
    if (verification === 'accepted') {
      api.post(`/api/compliance/documents/${x.document_id}/review`, { verification }).then(() => { toast('Document accepted'); load(); }).catch((e) => toast(e.message, 'error'));
      return;
    }
    noteDialog('Reject the document', 'Reason (shown in the history)', true, (v) => api.post(`/api/compliance/documents/${x.document_id}/review`, { verification, note: v.note }), 'Reject');
  }
  function reviewHit(x, decision) {
    noteDialog(decision === 'confirmed' ? 'Confirm the match' : 'Mark as false positive',
      'What did you compare? (identity number, date of birth, nationality…)', true,
      (v) => api.post(`/api/compliance/hits/${x.hit_id}/review`, { decision, note: v.note }), decision === 'confirmed' ? 'Confirm' : 'Save');
  }
  function decide(decision, d) {
    const notScreened = d.case.screening_status === 'not_screened';
    const levels = [['LOW', 'Low'], ['MEDIUM', 'Medium'], ['HIGH', 'High'], ['CRITICAL', 'Critical']];
    const fields = {
      VERIFIED: [{ name: 'reviewer_risk_level', label: 'Your risk classification', type: 'select', required: true, placeholder: 'Choose…', options: levels },
        notScreened ? { name: 'screening_ack', label: 'No sanctions list is loaded: describe the manual screening you performed', type: 'textarea', required: true, max: 500 } : null,
        { name: 'note', label: 'Note (optional)', type: 'textarea', max: 1000 }],
      REJECTED: [{ name: 'note', label: 'Reason', type: 'textarea', required: true, max: 1000 },
        { name: 'reviewer_risk_level', label: 'Your risk classification (optional)', type: 'select', placeholder: '—', options: levels }],
      REQUEST_INFO: [{ name: 'message', label: 'Message to the customer', type: 'textarea', required: true, max: 500 }],
      REOPEN: [{ name: 'note', label: 'Why is the case reopened?', type: 'textarea', required: true, max: 1000 }],
    }[decision].filter(Boolean);
    const title = { VERIFIED: 'Verify the customer', REJECTED: 'Reject the verification', REQUEST_INFO: 'Request information', REOPEN: 'Reopen the verification' }[decision];
    const form = createForm(fields, {}, { columns: 1 });
    const banner = formBanner();
    const ok = button(title, { variant: decision === 'REJECTED' ? 'danger' : 'primary', onClick: async () => {
      try {
        await submitWith(form, ok, banner, (v) => api.post(`/api/compliance/cases/${encodeURIComponent(uid)}/decision`, { decision, ...v }));
        dlg.close(); toast('Decision recorded'); load();
      } catch { /* shown */ }
    } });
    const dlg = dialog({ title, body: [
      decision === 'VERIFIED' ? h('p.muted.small', 'A verified identity does not mean a low risk: your classification is recorded separately from the automated assessment.') : null,
      banner, form.el], footer: [button('Cancel', { onClick: () => dlg.close() }), ok] });
  }
  load();
}

function showPolicy() {
  api.get('/api/compliance/risk/policy').then((p) => {
    dialog({ title: t('Customer risk policy {v}', { v: p.version }), width: 620, body: [
      h('p.small', t(p.rule)),
      ...Object.entries(p.groups).map(([g, x]) => h('div.cmp-policy', h('div.cmp-contrib-top', h('b', t(GROUP_LABEL[g] || g)), h('span.muted.small', t('cap {n}', { n: x.cap }))),
        h('ul.small', Object.entries(x.indicators).map(([k, v]) => h('li', `${t(k)} · +${v}`))))),
      h('p.small.muted', Object.entries(p.levels).map(([k, v]) => `${t(k)} ${v}`).join(' · '))] });
  }).catch((e) => toast(e.message, 'error'));
}

// ------------------------------------------------------------------ AML findings
const F_TABS = [['open', 'Open'], ['escalated', 'Escalated'], ['investigating', 'Investigating'], ['dismissed', 'Dismissed'], ['closed', 'Closed'], ['all', 'All']];

export function complianceFindingsPage({ query }) {
  const body = frame('findings', {
    actions: [can('detection:run') && platform() ? button('Run AML monitoring', { iconName: 'play', onClick: async (e) => {
      e.currentTarget.disabled = true;
      try { const r = await api.post('/api/compliance/aml/scan'); toast(t('{n} new findings from {t} transactions', { n: r.new_findings, t: r.scanned_transactions })); load(); } catch (err) { toast(err.message, 'error'); }
    } }) : null],
  });
  const values = { pattern: query.pattern || '', severity: query.severity || '', user_id: query.user_id || '' };
  let status = query.status || 'open';
  let pageNo = 1;
  const tabsHost = h('div');
  const list = h('div');
  append(body,
    h('p.cmp-disclaimer', icon('info', 14), 'A finding is a lead for an investigator, not proof of money laundering. Each one keeps the transactions that support it.'),
    filterBar({
      primary: [{ name: 'pattern', label: 'Pattern', type: 'select', options: [['', 'Any pattern'], ...Object.entries(PATTERN_LABEL)] },
        { name: 'severity', label: 'Severity', type: 'select', options: [['', 'Any severity'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']] },
        { name: 'user_id', label: 'Customer', type: 'search', placeholder: 'User ID' }],
      values, onChange: (v) => { Object.assign(values, v); pageNo = 1; load(); },
    }), tabsHost, list, can('settings:manage') && platform() ? policyPanel() : null);
  function load() {
    setQuery({ ...values, status: status === 'open' ? '' : status });
    mount(tabsHost, tabs(F_TABS, status, (k) => { status = k; pageNo = 1; load(); }));
    withData(list, () => api.get('/api/compliance/findings', { ...values, status: status === 'all' ? '' : status, page: pageNo, page_size: 20 }), (r) => {
      if (!r.items.length) { list.appendChild(emptyState({ iconName: 'check', title: 'No finding here', text: 'Monitoring runs every hour over the last 30 days of transactions.' })); return; }
      list.appendChild(h('ul.cmp-findings', r.items.map((f) => h('li', { tabindex: '0', on: { click: () => openFinding(f, load), keydown: (e) => { if (e.key === 'Enter') openFinding(f, load); } } },
        h('div.cmp-f-top', riskBadge(f.severity), h('b', t(PATTERN_LABEL[f.pattern] || f.pattern)), h('span.mono.small', f.user_id),
          h('span.muted.small', relative(f.detected_at)), h('span.cmp-f-status', t(FINDING_STATUS[f.status]))),
        h('div.small', { dataset: { noI18n: '' } }, f.summary),
        h('div.muted.small', t('{n} linked transactions', { n: num(f.evidence.private?.transactions ?? (f.evidence.transactions || []).length) }))))));
      list.appendChild(pager({ page: r.page, pageSize: r.page_size, total: r.total, onPage: (p) => { pageNo = p; load(); } }));
    });
  }
  load();
}

function openFinding(f, reload) {
  const ev = f.evidence;
  const work = can('alerts:work');
  const next = { open: ['investigating', 'escalated', 'dismissed'], investigating: ['escalated', 'dismissed', 'closed'], escalated: ['investigating', 'closed'],
    dismissed: ['open'], closed: ['open'] }[f.status];
  const statusBtns = work ? next.map((s) => button(t(FINDING_STATUS[s]), { size: 'sm', variant: s === 'escalated' ? 'danger' : 'secondary', onClick: () => change(s) })) : [];
  const dr = drawer({ title: t(PATTERN_LABEL[f.pattern] || f.pattern), subtitle: `#${f.finding_id} · ${f.user_id}`, wide: true, body: [
    h('div.cmp-f-top', riskBadge(f.severity), h('span', t(FINDING_STATUS[f.status])), h('span.muted.small', `${f.engine_version} · ${dateTime(f.detected_at)}`)),
    h('p', { dataset: { noI18n: '' } }, f.summary),
    h('p.cmp-disclaimer', icon('info', 14), 'A finding is a lead for an investigator, not proof of money laundering.'),
    dl([...Object.entries(ev.metrics || {}).map(([k, v]) => [k.replace(/_/g, ' '), h('span', { dataset: { noI18n: '' } }, typeof v === 'number' && k.endsWith('_dzd') ? dzd(v) : String(v))]),
      ev.window ? ['Window', `${dateTime(ev.window.from)} → ${dateTime(ev.window.to)}`] : null,
      ev.chain ? ['Chain', h('span.mono', ev.chain.join(' → '))] : null]),
    h('h3.cmp-h3', 'Linked transactions'),
    h('div.cmp-links', (ev.transactions || []).map((id) => h('a.mono', { href: `#/transactions/${encodeURIComponent(id)}` }, id))),
    ev.counterparties?.length ? [h('h3.cmp-h3', 'Counterparties'), h('div.cmp-links', ev.counterparties.map((id) => h('a.mono', { href: `#/users/${encodeURIComponent(id)}` }, id)))] : null,
    h('h3.cmp-h3', 'Customer'), f.private ? h('p.muted', 'Private individual') : h('div.cmp-links', h('a', { href: `#/compliance/cases/${encodeURIComponent(f.user_id)}` }, 'Verification and risk'), h('a', { href: `#/users/${encodeURIComponent(f.user_id)}` }, 'Profile')),
    f.review_note ? [h('h3.cmp-h3', 'Review note'), h('p.small', { dataset: { noI18n: '' } }, `${f.review_note}${f.reviewed_by_name ? ' — ' + f.reviewed_by_name : ''}`)] : null,
    statusBtns.length ? h('div.cmp-row-actions.cmp-f-actions', statusBtns) : null] });
  function change(s) {
    const needs = ['dismissed', 'closed'].includes(s);
    const form = createForm([{ name: 'note', label: needs ? 'Outcome (required)' : 'Note (optional)', type: 'textarea', required: needs, max: 1000 }], {}, { columns: 1 });
    const banner = formBanner();
    const ok = button(t(FINDING_STATUS[s]), { variant: 'primary', onClick: async () => {
      try { await submitWith(form, ok, banner, (v) => api.post(`/api/compliance/findings/${f.finding_id}/status`, { status: s, note: v.note })); dlg.close(); dr.close(); toast('Finding updated'); reload(); } catch { /* shown */ }
    } });
    const dlg = dialog({ title: t('Finding: {s}', { s: t(FINDING_STATUS[s]) }), body: [banner, form.el], footer: [button('Cancel', { onClick: () => dlg.close() }), ok] });
  }
}

function policyPanel() {
  const box = h('details.panel.cmp-policy-panel', h('summary', h('b', 'Monitoring thresholds'), h('span.muted.small', ' · administrators')));
  box.addEventListener('toggle', () => {
    if (!box.open || box.dataset.loaded) return;
    box.dataset.loaded = '1';
    api.get('/api/compliance/aml/policy').then((p) => {
      const labels = { window_days: 'Look-back window (days)', fan_window_hours: 'Fan-in / fan-out window (hours)', fan_min_counterparties: 'Fan-in / fan-out: distinct accounts',
        fan_min_total_dzd: 'Fan-in / fan-out: minimum total (DZD)', pass_window_hours: 'Pass-through window (hours)', pass_ratio: 'Pass-through: share sent on (0-1)',
        pass_min_amount_dzd: 'Pass-through: minimum received (DZD)', struct_days: 'Structuring window (days)', struct_min_count: 'Structuring: payments',
        profile_multiplier: 'Profile: times the reference', profile_min_volume_dzd: 'Profile: minimum volume (DZD)' };
      const form = createForm(Object.keys(p.values).map((k) => ({ name: k, label: labels[k] || k, type: 'number', step: 'any' })), p.values, { columns: 3 });
      const banner = formBanner();
      const save = button('Save thresholds', { variant: 'primary', onClick: async () => {
        try { await submitWith(form, save, banner, (v) => api.put('/api/compliance/aml/policy', v)); toast('Thresholds saved'); } catch { /* shown */ }
      } });
      box.append(h('p.muted.small', t('Engine {v}. Changes apply to the next run; existing findings are kept.', { v: p.engine_version })), banner, form.el, h('div.cmp-row-actions', save));
    }).catch((e) => toast(e.message, 'error'));
  });
  return box;
}

// ------------------------------------------------------------------ screening lists
export function complianceScreeningPage() {
  const body = frame('screening');
  const load = () => withData(body, () => api.get('/api/compliance/screening/lists'), (r) => {
    const active = r.items.filter((x) => x.is_active);
    if (!active.some((x) => x.list_type === 'sanctions')) {
      body.appendChild(h('div.cmp-banner', icon('alert', 14), 'No sanctions list is loaded: every screening reads “Not screened”, never “No match”.'));
    }
    body.appendChild(h('section.panel',
      h('header.panel-head', h('h2', 'Lists'), h('span.muted.small', t('Potential match from a name similarity of {n}/100', { n: r.threshold }))),
      dataTable({
        dense: true, caption: 'Screening lists',
        columns: [
          { key: 'name', label: 'List', primary: true, render: (x) => h('div', h('b', { dataset: { noI18n: '' } }, x.name), h('div.muted.small', { dataset: { noI18n: '' } }, x.source)) },
          { key: 'list_type', label: 'Type', render: (x) => h('span.utype', x.list_type === 'sanctions' ? t('Sanctions') : 'PEP') },
          { key: 'version_label', label: 'Version', render: (x) => x.version_label || '—' },
          { key: 'entry_count', label: 'Entries', align: 'right', render: (x) => num(x.entry_count) },
          { key: 'loaded_at', label: 'Loaded', hideMobile: true, render: (x) => h('div', dateTime(x.loaded_at), h('div.muted.small', x.loaded_by || '')) },
          { key: 'file_sha256', label: 'File SHA-256', hideTablet: true, render: (x) => h('span.mono.small', { title: x.file_sha256 }, x.file_sha256.slice(0, 12) + '…') },
          { key: 'is_active', label: 'State', render: (x) => (x.is_active ? h('span.chk.chk-ok', icon('check', 12), 'Active') : h('span.muted', 'Replaced')) },
          { key: 'a', label: '', render: (x) => (x.is_active && can('data:import') && platform() ? button('Deactivate', { size: 'sm', onClick: async () => {
            try { await api.post(`/api/compliance/screening/lists/${x.list_id}/deactivate`); toast('List deactivated'); load(); } catch (e) { toast(e.message, 'error'); }
          } }) : null) },
        ],
        rows: r.items, empty: emptyState({ compact: true, title: 'No list loaded yet' }),
      })));
    if (can('data:import') && platform()) body.appendChild(loadForm(load));
  });
  load();
}

function loadForm(reload) {
  const form = createForm([
    { name: 'name', label: 'List name', required: true, max: 120, placeholder: 'UN Security Council consolidated list' },
    { name: 'list_type', label: 'Type', type: 'select', required: true, options: [['sanctions', 'Sanctions'], ['pep', 'Politically exposed persons (PEP)']] },
    { name: 'source', label: 'Source', required: true, max: 200, placeholder: 'Publisher and download URL' },
    { name: 'version_label', label: 'Version or date', max: 60 },
  ], { list_type: 'sanctions' });
  const file = h('input', { type: 'file', accept: '.csv,.xml,text/csv,application/xml,text/xml', 'aria-label': 'List file' });
  const banner = formBanner();
  const btn = button('Load the list', { variant: 'primary', iconName: 'upload', onClick: async () => {
    if (!file.files[0]) { toast(t('Choose a file.'), 'error'); return; }
    try {
      const r = await submitWith(form, btn, banner, (v) => {
        const fd = new FormData();
        Object.entries(v).forEach(([k, x]) => fd.append(k, x ?? ''));
        fd.append('file', file.files[0]);
        return api.upload('/api/compliance/screening/lists', fd);
      });
      toast(t('{n} entries loaded · {c} verifications screened again', { n: r.entries, c: r.rescreened_cases }));
      reload();
    } catch { /* shown */ }
  } });
  return h('section.panel.cmp-load',
    h('header.panel-head', h('h2', 'Load a list'), h('span.muted.small', 'A new version replaces the active list of the same name; the old one is kept as evidence.')),
    banner, form.el,
    h('p.muted.small', 'CSV with the columns name, aliases (separated by ;), birth_date, nationality, reference — or the UN consolidated list XML. Every verification is screened again.'),
    h('div.cmp-upload', h('label.file', icon('upload'), h('span', 'CSV or XML file'), file), btn));
}

// ------------------------------------------------------------------ user page panel
export function userCompliancePanel(uid) {
  const box = h('div');
  api.get(`/api/compliance/users/${encodeURIComponent(uid)}/summary`).then((s) => {
    const inv = can('investigation:read');
    mount(box, section('Compliance', dl([
      [s.case_type ? `${t('Verification')} (${s.case_type})` : t('Verification'), h('span', verificationBadge(s.verification_status), s.expires_at ? h('span.muted.small', ` · ${t('until {d}', { d: date(s.expires_at) })}`) : null)],
      inv ? ['Screening', s.screening_status ? checkChip(s.screening_status, SCREEN_LABEL) : '—'] : null,
      inv ? ['Automated customer risk', s.customer_risk ? h('span', lvl(s.customer_risk.level), h('span.muted.small', ` ${s.customer_risk.score}/100 · ${dateTime(s.customer_risk.assessed_at)}`)) : h('span.muted', 'Not assessed yet')] : null,
      inv ? ['Reviewer’s risk', s.reviewer_risk_level ? lvl(s.reviewer_risk_level) : '—'] : null,
      inv ? ['Open AML findings', s.open_findings ? h('a', { href: `#/compliance/findings?user_id=${encodeURIComponent(uid)}` }, num(s.open_findings)) : '0'] : null,
    ]), { aside: inv ? h('a.panel-link', { href: `#/compliance/cases/${encodeURIComponent(uid)}` }, 'Open the verification') : null }));
  }).catch(() => box.remove());
  return box;
}
