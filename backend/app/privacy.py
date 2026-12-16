"""Bank privacy boundary (AMLG_BANK_PRIVACY, on by default, mandatory in real mode).

Bank staff administer accounts, review submitted identity files and work on security alerts. They do not
browse buyers. One place decides what that means, for every staff role and every channel (JSON, CSV, MEGU):

* A BUYER is a person (P_USER). Businesses stay visible: they are the bank's business accounts.
* Lists and records never contain a buyer's name, contact, account number, identity number, device, IP address,
  place, purchase or product. A buyer is "Private buyer"; in account administration, an opaque reference AC-....
* A buyer's transaction can be opened only while security needs it (an alert, a hold, a refusal), without saying
  who the buyer is or what was bought. Two flagged transactions of one buyer cannot be linked to each other.
* Identity files of a person open only while the person's own submission is waiting for a decision.

Every staff endpoint must be classified in POLICY. An endpoint that is not listed is refused, so a new one
cannot leak by being forgotten (tests/test_bank_privacy.py also checks every one with planted data).
"""
from __future__ import annotations

from flask import current_app, g, has_app_context, request

from .errors import ApiError, not_found

OPEN = "open"            # nothing about buyers
AGGREGATE = "aggregate"  # totals only
REDACTED = "redacted"    # the service removes every buyer detail (functions below)
SUBJECT = "subject"      # addresses one account: businesses, or a person within the rules of the view
CLOSED = "closed"        # would expose buyers whatever is removed: not available to bank staff

_AUTH = ("change_password device_revoke devices_revoke_all login logout logout_all me preferences security_center session_revoke "
         "sessions_revoke_others step_up totp_disable totp_enable totp_recovery totp_setup totp_status")
_ADMIN = ("api_clients_create api_clients_list api_clients_revoke api_clients_rotate audit_export_now audit_verify backup_now "
          "banks_create banks_list banks_update banks_webhook get_thresholds "
          "legal_form_create legal_form_delete legal_form_update legal_forms pending_decide pending_list proxy_check put_thresholds "
          "staff_create staff_list staff_reset_2fa staff_update system threshold_versions")
_DOMAIN_OPEN = "products_get products_list reference tx_delete tx_authorize tx_simulate_execution tx_reverse"
POLICY: dict[str, str] = {
    **{f"auth.{e}": OPEN for e in _AUTH.split()},
    **{f"admin.{e}": OPEN for e in _ADMIN.split()},
    **{f"domain.{e}": OPEN for e in _DOMAIN_OPEN.split()},
    "admin.audit_list": REDACTED,
    "admin.customer_access": SUBJECT, "admin.customer_activation": SUBJECT, "admin.customer_reset_2fa": SUBJECT,
    "domain.users_list": REDACTED, "domain.users_create": REDACTED, "domain.users_lookup": REDACTED,
    "domain.users_get": SUBJECT, "domain.users_update": SUBJECT, "domain.users_delete": SUBJECT,
    "domain.tx_list": REDACTED, "domain.tx_export": REDACTED, "domain.tx_get": REDACTED,
    "domain.tx_rescore": REDACTED, "domain.tx_status": REDACTED,
    "fraud.dashboard": REDACTED, "fraud.analytics_view": REDACTED, "fraud.analytics_export": AGGREGATE,
    "fraud.detection_overview": AGGREGATE, "fraud.detection_quality": AGGREGATE, "fraud.detection_scan": AGGREGATE,
    "fraud.detection_user": SUBJECT,
    "fraud.alerts_list": REDACTED, "fraud.alerts_export": REDACTED, "fraud.alerts_get": REDACTED, "fraud.alerts_update": REDACTED,
    "fraud.assignees": OPEN, "fraud.assistant_ask": REDACTED,
    **{f"fraud.{e}": CLOSED for e in ("device_changes device_detail devices_create devices_delete devices_get devices_list "
                                      "devices_register_ref devices_unregistered devices_update ip_detail ips_list").split()},
    "bank_console.overview": AGGREGATE, "bank_console.customers": REDACTED, "bank_console.account_status": SUBJECT,
    "bank_console.locations": OPEN, "bank_console.location_decide": OPEN,
    **{f"compliance.{e}": OPEN for e in "aml_policy_get aml_policy_put lists_deactivate lists_get lists_load risk_policy".split()},
    "compliance.overview": AGGREGATE, "compliance.aml_scan": AGGREGATE, "compliance.risk_csv": REDACTED,
    "compliance.cases": REDACTED, "compliance.findings": REDACTED, "compliance.finding_get": REDACTED, "compliance.finding_status": REDACTED,
    **{f"compliance.{e}": SUBJECT for e in ("case_address case_decision case_declaration case_document case_get case_open case_screen "
                                            "case_submit document_download document_review hit_review party_add party_remove "
                                            "risk_assess risk_get user_summary").split()},
}
STAFF_BLUEPRINTS = {"auth", "domain", "fraud", "admin", "compliance", "bank_console"}

PRIVATE_NAME = "Private buyer"
PRIVATE_PARTY = {"user_id": None, "name": PRIVATE_NAME, "user_type": "P", "external": True, "private": True}
# Rules whose explanation quotes the buyer's habits or position: the reason becomes the rule's general description.
PERSONAL_RULES = {"unusual_location", "unusual_time", "seller_distance", "impossible_travel", "suspicious_coordinates",
                  "amount_deviation", "above_historical_max", "new_recipient_high_amount", "structuring", "high_daily_frequency",
                  "rapid_succession", "new_sender_high_amount", "device_change"}
IS_PERSON = "EXISTS (SELECT 1 FROM p_user pv WHERE pv.user_id = {col})"
OPEN_CASE = ("IN_REVIEW", "NEEDS_REVIEW")


def on() -> bool:
    """Outside a request (scheduled jobs, command line) the engines work on complete data."""
    return has_app_context() and bool(current_app.config["AMLG"].bank_privacy)


def guard() -> None:
    """Before every staff endpoint: refuse what is closed or not classified."""
    if not on() or getattr(g, "account", None) is None or request.blueprint not in STAFF_BLUEPRINTS:
        return
    if POLICY.get(request.endpoint, CLOSED) == CLOSED:
        raise private_error()


def private_error() -> ApiError:
    return ApiError(403, "buyer_private", "Individual buyers and their purchases are private. The bank sees totals only.")


# ------------------------------------------------------------------ accounts

def is_person(conn, user_id: str | None) -> bool:
    return bool(user_id) and conn.execute("SELECT 1 FROM p_user WHERE user_id = ?", (user_id,)).fetchone() is not None


def ref_of(conn, user_id: str) -> str:
    return conn.execute("SELECT ref FROM account_ref WHERE user_id = ?", (user_id,)).fetchone()[0]


def resolve(conn, value: str) -> str:
    """An account reference AC-... -> user_id. Any other value is returned unchanged."""
    if isinstance(value, str) and value.startswith("AC-"):
        r = conn.execute("SELECT user_id FROM account_ref WHERE ref = ?", (value,)).fetchone()
        if r:
            return r[0]
    return value


def label(conn, user_id: str) -> str:
    """How bank staff see an account identifier."""
    return ref_of(conn, user_id) if on() and is_person(conn, user_id) else user_id


def business_only(conn, user_id: str) -> None:
    if on() and is_person(conn, user_id):
        raise private_error()


def case_open(conn, user_id: str) -> bool:
    """A person's identity file is open to reviewers only while the person waits for a decision on it."""
    r = conn.execute("SELECT status FROM kyc_case WHERE user_id = ?", (user_id,)).fetchone()
    return bool(r and r["status"] in OPEN_CASE)


def review_only(conn, user_id: str) -> None:
    if on() and is_person(conn, user_id) and not case_open(conn, user_id):
        raise ApiError(403, "buyer_private", "This person has no submission waiting for a decision. Identity files open only during a review.")


# ------------------------------------------------------------------ transactions and alerts

# A buyer's transaction concerns security when detection or a person held, refused or flagged it.
FLAGGED_SQL = ("(NOT EXISTS (SELECT 1 FROM p_user pv WHERE pv.user_id IN (t.sender_id, t.receiver_id)) "
               "OR t.transaction_status <> 'APPROVED' OR EXISTS (SELECT 1 FROM alert fa WHERE fa.transaction_id = t.transaction_id) "
               "OR t.execution_status = 'reversal_requested')")
# Filters that would let somebody ask "does this buyer / product / place appear?".
PROBING_FILTERS = ("sender_id", "receiver_id", "user_id", "device_id", "ip", "qr_code_id", "product_id", "location")


def tx_visible(conn, tid: str) -> bool:
    return conn.execute(f'SELECT 1 FROM "transaction" t WHERE t.transaction_id = ? AND {FLAGGED_SQL}', (tid,)).fetchone() is not None  # noqa: S608


def rules(items: list) -> list:
    from .detection.rules import RULES
    general = {r.code: r.description for r in RULES}
    return [({"rule": x["rule"], "title": x["title"], "weight": x["weight"], "reason": general.get(x["rule"], x["title"]), "indicators": {}}
             if x.get("rule") in PERSONAL_RULES else x) for x in items]


def redact_tx(d: dict) -> dict:
    """One serialized transaction (list item or full record) as bank staff may see it."""
    private = False
    for side in ("sender", "receiver"):
        if d[side].get("user_type") == "P":
            d[side] = dict(PRIVATE_PARTY) | ({"profile": None} if "profile" in d[side] else {})
            private = True
    if private:
        for k in ("device_id", "ip", "device", "device_ref", "transaction_location", "qr_code_id", "product"):
            d[k] = None
        for k in ("qr_code", "portal", "risk_signal"):
            if k in d:
                d[k] = None
        risk = d.get("risk")
        if risk and "triggered_rules" in risk:
            risk["triggered_rules"], risk["indicators"] = rules(risk["triggered_rules"]), {}
    return d


def redact_alert(conn, d: dict) -> dict:
    private = False
    for k in ("sender_id", "receiver_id"):
        if is_person(conn, d.get(k)):
            d[k] = None
            private = True
    if private:
        for k in ("device_id", "ip", "qr_code_id"):
            if k in d:
                d[k] = None
        if "triggered_rules" in d:
            d["triggered_rules"] = rules(d["triggered_rules"])
        d["private"] = True
    return d


# ------------------------------------------------------------------ AML findings and automated customer risk

def redact_finding(conn, f: dict) -> dict:
    """The pattern and its figures stay; whose payments they were does not."""
    ev = f["evidence"]
    people = [c for c in ev.get("counterparties") or [] if is_person(conn, c)]
    own = is_person(conn, f["user_id"])
    if own or people:
        f["summary"] = _pattern_text(f["pattern"], ev.get("metrics") or {})
        f["evidence"] = {"transactions": [], "counterparties": [], "window": ev.get("window"),
                         "metrics": {k: v for k, v in (ev.get("metrics") or {}).items() if isinstance(v, (int, float))},
                         "private": {"transactions": len(ev.get("transactions") or []), "counterparties": len(ev.get("counterparties") or [])}}
        f.pop("fingerprint", None)
    if own:
        f["user_id"] = ref_of(conn, f["user_id"])
        f["private"] = True
    f.pop("fingerprint", None)  # built from identifiers
    return f


def _pattern_text(pattern: str, m: dict) -> str:
    total = next((m[k] for k in ("total_dzd", "volume_dzd", "received_dzd") if k in m), None)
    return pattern.replace("_", " ").capitalize() + (f" · {total:,.2f} DZD" if total is not None else "") + " · parties are private"


def redact_risk(conn, user_id: str, r: dict | None) -> dict | None:
    if r is None:
        return None
    if is_person(conn, user_id):
        return None
    if isinstance(r.get("evidence"), dict):
        r["evidence"] = r["evidence"] | {"transactions": []}
    return r


# ------------------------------------------------------------------ audit log

def redact_audit(conn, r: dict) -> dict:
    """Administrative trail: what customers do in their own portal is not shown; buyers named in staff actions become references."""
    if r.get("entity") == "user" and is_person(conn, r.get("entity_id")):
        r["entity_id"] = ref_of(conn, r["entity_id"])
    d = r.get("details")
    if d and ('"user_id"' in d or '"filters"' in d):
        import json
        try:
            x = json.loads(d)
            if isinstance(x, dict) and isinstance(x.get("filters"), dict):  # what somebody typed in a search may name a buyer
                x["filters"] = {k: v for k, v in x["filters"].items() if k != "q" and k not in PROBING_FILTERS}
                r["details"] = json.dumps(x, ensure_ascii=False)
            if isinstance(x, dict) and is_person(conn, x.get("user_id")):
                x["user_id"] = ref_of(conn, x["user_id"])
                r["details"] = json.dumps(x, ensure_ascii=False)
        except ValueError:
            r["details"] = None
    return r


def account_path(conn, value: str) -> str:
    """Path parameter of an account endpoint: accepts user_id or reference, 404 for an unknown reference."""
    uid = resolve(conn, value)
    if uid == value and value.startswith("AC-") and not conn.execute('SELECT 1 FROM "user" WHERE user_id = ?', (value,)).fetchone():
        raise not_found("Account")
    return uid
