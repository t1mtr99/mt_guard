// Session state of the signed-in staff member. Authorization is enforced by the server;
// the UI only hides controls the role cannot use.
export const session = {
  account: null,
  csrf: null,
  permissions: new Set(),
  reference: { transaction_types: [], legal_forms: [] },
  mode: 'simulation',
};

export function setSession(me) {
  session.account = me ? { account_id: me.account_id, username: me.username, full_name: me.full_name, role: me.role,
    two_factor: !!me.two_factor, two_factor_required: !!me.two_factor_required, bank: me.bank || null,
    mfa_enrollment_required: !!me.mfa_enrollment_required, auth_method: me.auth_method, preferences: me.preferences || {} } : null;
  session.mode = me?.mode || 'simulation';
  session.privacy = me?.bank_privacy !== false;  // individual buyers are private (the server enforces it)
  session.csrf = me?.csrf_token || null;
  session.permissions = new Set(me?.permissions || []);
}

export const can = (perm) => session.permissions.has(perm);
