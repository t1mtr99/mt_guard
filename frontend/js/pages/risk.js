import { h, icon } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { can } from '../lib/state.js';
import { navigate } from '../lib/router.js';
import { page } from '../components/shell.js';
import { dataTable } from '../components/table.js';
import { proportion } from '../components/charts.js';
import { button, withData, section, toast, confirmDialog, emptyState } from '../components/ui.js';
import { num, dateTime } from '../lib/format.js';

// Detection quality: precision per rule from analysts' verdicts and drift of the score distribution.
function qualitySection(q) {
  const labelled = q.rules.filter((r) => r.labelled);
  const drift = q.drift;
  const driftCls = drift.psi === null ? '' : drift.psi < 0.1 ? '.q-ok' : drift.psi < 0.25 ? '.q-warn' : '.q-bad';
  return section('Detection quality & drift', h('div',
    h(`div.q-drift${driftCls}`, h('div.engine-label', 'Score drift (PSI, last 30 days vs. the 90 before)'),
      h('div.q-psi', drift.psi === null ? '—' : drift.psi.toFixed(3)), h('div.muted.small', drift.interpretation)),
    labelled.length ? dataTable({ dense: true, rows: labelled, columns: [
      { label: 'Rule', primary: true, render: (r) => r.title },
      { label: 'Confirmed fraud', align: 'right', render: (r) => num(r.confirmed_fraud) },
      { label: 'False positive', align: 'right', render: (r) => num(r.false_positive) },
      { label: 'Precision', align: 'right', render: (r) => (r.precision === null ? '—' : `${Math.round(r.precision * 100)}%`) },
    ] }) : h('p.muted.small', 'No alert has been closed as confirmed fraud or false positive yet, so rule precision cannot be measured.'),
    h('p.muted.small.mt', q.note)));
}

const CATEGORY = { amount: 'Amount', frequency: 'Frequency', behaviour: 'Behaviour', device: 'Device & IP', qr: 'QR code' };

export function riskPage() {
  const content = page({
    title: 'Fraud & risk', subtitle: 'How transactions are scored, which signals fire, and what the data model cannot detect yet',
    actions: [
      can('settings:manage') ? button('Thresholds', { iconName: 'settings', onClick: () => navigate('/settings/detection') }) : null,
      can('detection:run') ? button('Run detection', { variant: 'primary', iconName: 'play', onClick: runScan }) : null,
    ],
  });
  const load = () => withData(content, () => api.get('/api/detection/overview'), render, { skeletonRows: 10 });

  async function runScan() {
    const ok = await confirmDialog({ title: 'Re-score all transactions?', confirmLabel: 'Run detection',
      text: 'Every transaction is scored again in chronological order with the current thresholds. Alerts already under investigation keep their status.' });
    if (!ok) return;
    toast('Detection running…', 'info');
    try {
      const r = await api.post('/api/detection/scan', {});
      toast(`Scored ${num(r.scanned)} transactions · ${num(r.with_alert)} with an alert`);
      load();
    } catch (e) { toast(e.message, 'error'); }
  }

  function render(d) {
    const model = d.model;
    const engine = h('section.engine',
      h('div.engine-main',
        h('div.engine-label', 'Active detector'),
        h('div.engine-name', d.active_detector === 'model' ? `Trained model · ${model.version}` : 'Rule-based baseline · rules-1.0.0'),
        h('p.engine-text', d.active_detector === 'model'
          ? 'Scores come from the configured model. Rule explanations are still attached to each result.'
          : 'Each fired rule adds its weight to a 0–100 score. Results are explainable and are not predictions from a trained model.')),
      h('div.engine-side',
        h('div.engine-stat', h('b', num(d.scored)), h('span', `of ${num(d.transactions)} transactions scored`)),
        h('div.engine-levels', `Medium ≥ ${d.levels.medium} · High ≥ ${d.levels.high} · Critical ≥ ${d.levels.critical}`),
        h('div.engine-model', icon(model.integrity === 'mismatch' ? 'alert' : 'info', 14), model.configured ? `Model file: ${model.path_name} · SHA-256 verified` : model.message)));

    const levels = section('Risk distribution', d.scored ? proportion([
      { label: 'Low', value: d.level_counts.low, cls: 'r-low' }, { label: 'Medium', value: d.level_counts.medium, cls: 'r-medium' },
      { label: 'High', value: d.level_counts.high, cls: 'r-high' }, { label: 'Critical', value: d.level_counts.critical, cls: 'r-critical' },
    ]) : emptyState({ compact: true, title: 'Nothing scored yet', text: d.transactions ? 'Run detection to score existing transactions.' : 'No transactions recorded.' }));

    const maxFired = Math.max(1, ...d.rules.map((r) => r.fired));
    const rules = section('Detection rules', dataTable({
      rows: d.rules,
      columns: [
        { label: 'Rule', primary: true, render: (r) => h('div', h('strong', r.title), h('div.muted.small', r.description)) },
        { label: 'Signal', render: (r) => h('span.cat', CATEGORY[r.category]) },
        { label: 'Weight', align: 'right', render: (r) => (r.weight ? `+${r.weight}` : h('span.muted', 'off')) },
        { label: 'Fired', render: (r) => h('div.fired', h('span.fired-bar', h('span', { style: { width: `${(r.fired / maxFired) * 100}%` } })), h('span', num(r.fired))) },
      ],
      onRowClick: (r) => { if (r.fired) navigate('/alerts', { status: 'all', rule: r.code }); else toast('This rule has not fired yet.', 'info'); },
    }));

    const missing = section('Not detectable with the current model', h('ul.gaps', d.unavailable.map((u) => h('li', h('strong', u.indicator), h('span', u.reason)))),
      { aside: h('span.muted.small', 'Pending schema decisions') });

    const runs = d.runs.length ? section('Scoring runs', h('ul.plain-list', d.runs.map((r) => h('li', h('span', `${r.detector} · ${r.detector_version}`), h('span.muted', `${num(r.c)} transactions · last ${dateTime(r.last)}`))))) : null;

    const quality = h('div');
    content.append(engine, h('div.detail-grid', h('div', rules, quality), h('div', levels, missing, runs)));
    api.get('/api/detection/quality').then((q) => quality.append(qualitySection(q))).catch(() => {});
  }
  load();
}
