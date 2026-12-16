// Labels and badges shared by the staff Compliance pages and the customer Verification page.
import { h, icon } from './dom.js';

export const VS_LABEL = {
  PENDING: 'Pending', IN_REVIEW: 'In review', NEEDS_REVIEW: 'Needs review', VERIFIED: 'Verified', REJECTED: 'Rejected', EXPIRED: 'Expired',
};
export const verificationBadge = (s) => (s
  ? h(`span.vs.vs-${s}`, h('i'), VS_LABEL[s] || s)
  : h('span.vs.vs-none', h('i'), 'Not started'));

export const SCREEN_LABEL = {
  not_screened: 'Not screened', clear: 'No match', potential_match: 'Potential match', confirmed_match: 'Confirmed match',
};
export const CHECK_LABEL = {
  not_checked: 'Not checked', match: 'Matches the record', mismatch: 'Does not match', accepted: 'Accepted', rejected: 'Rejected',
  not_required: 'Not required', required: 'Proof required', unverified: 'To review',
};
const TONE = {
  match: 'ok', accepted: 'ok', clear: 'ok', not_required: 'none', mismatch: 'bad', rejected: 'bad', confirmed_match: 'bad',
  potential_match: 'warn', required: 'warn', not_checked: 'none', not_screened: 'warn', unverified: 'none',
};
export function checkChip(value, labels = CHECK_LABEL) {
  const tone = TONE[value] || 'none';
  const ic = { ok: 'check', bad: 'close', warn: 'alert', none: 'info' }[tone];
  return h(`span.chk.chk-${tone}`, icon(ic, 12), labels[value] || value);
}

export const DOC_LABEL = {
  national_id: 'National ID card', passport: 'Passport', driving_licence: 'Driving licence', proof_of_address: 'Proof of address',
  other: 'Other document', commercial_register: 'Commercial register extract', statutes: 'Articles of association',
  tax_certificate: 'Tax ID certificate (NIF)', representative_id: 'ID of the legal representative', ubo_declaration: 'Beneficial owners declaration',
};
export const ROLE_LABEL = { director: 'Director', representative: 'Legal representative', shareholder: 'Shareholder', other_controller: 'Other controller' };
export const CONTROL_LABEL = { ownership: 'Ownership', voting_rights: 'Voting rights', other_control: 'Control by other means', senior_manager: 'Senior managing official' };
export const UBO_BASIS = {
  ownership: 'Ownership at or above the threshold', voting_rights: 'Voting rights', other_control: 'Control by other means',
  senior_manager: 'Senior managing official (no owner above the threshold)',
};
export const PATTERN_LABEL = {
  fan_in: 'Many senders (fan-in)', fan_out: 'Many recipients (fan-out)', pass_through: 'Pass-through of funds',
  layering_chain: 'Layering chain', structuring_multi_day: 'Structuring over several days', high_risk_counterparty: 'High-risk counterparty',
  profile_inconsistency: 'Activity above profile',
};
export const FINDING_STATUS = { open: 'Open', investigating: 'Investigating', escalated: 'Escalated', dismissed: 'Dismissed', closed: 'Closed' };
export const GROUP_LABEL = { identity: 'Identity', screening: 'Screening', transactions: 'Transactions', aml: 'AML monitoring', profile: 'Profile' };
export const MISSING_LABEL = {
  declaration: 'Your details', 'document:national_id|passport|driving_licence': 'An identity document', 'document:commercial_register': 'Commercial register extract',
  'document:representative_id': 'ID of the legal representative', 'document:proof_of_address': 'Proof of address',
  'party:representative': 'A legal representative', 'party:beneficial_owner': 'The beneficial owners',
};
export const DECL_LABEL = {
  first_name: 'First name', last_name: 'Last name', birth_date: 'Date of birth', birth_place: 'Place of birth', nationality: 'Nationality',
  address: 'Home address', occupation: 'Occupation', source_of_funds: 'Main source of funds', document_type: 'Identity document',
  document_number: 'Document number', document_expiry: 'Document expiry date', pep: 'Politically exposed person', pep_details: 'Which function?',
  legal_name: 'Legal name', registration_number: 'Commercial register number (RC)', tax_id_number: 'Tax ID (NIF)', legal_form: 'Legal form',
  activity: 'Business activity', registered_address: 'Registered address', incorporation_date: 'Date of incorporation',
  expected_monthly_volume_dzd: 'Expected monthly payments (DZD)',
};
