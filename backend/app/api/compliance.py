"""Compliance API for staff (/api/compliance/*): KYC/KYB review, screening, AML findings,
customer risk, reporting.

Existing permissions only (security.PERMISSIONS), no new role or permission:
  investigation:read  (admin, analyst)  read cases, screening, findings, customer risk, reports
  sensitive:read      (admin, analyst)  unmasked identity data, document download
  alerts:work         (admin, analyst)  compliance work: documents review, decisions, matches, findings
  data:import         (admin, platform) load screening lists
  detection:run       (admin, platform) run AML monitoring on demand
  settings:manage     (admin, platform) AML monitoring thresholds
  export              (admin, analyst)  CSV export
  data:read           (all staff)       verification status + risk level only (user page summary)
Bank staff only see customers of their bank (same isolation as the rest of the API).
"""
from __future__ import annotations

from flask import Blueprint, Response, current_app, g, jsonify, request

from .. import privacy
from ..db import atomic, get_db
from ..errors import bad_request, not_found
from ..security import audit, bank_scope, can, rate_limit, require
from ..services import aml_monitor, compliance_analytics, customer_risk, kyc, screening, tenancy
from .common import body, csv_response

bp = Blueprint("compliance", __name__, url_prefix="/api/compliance")


def _cfg():
    return current_app.config["AMLG"]


def _actor() -> dict:
    return {"type": "staff", "name": g.account["username"]}


def _user(uid: str, *, review: bool = True) -> str:
    """The account addressed by a compliance endpoint (user_id, or a person's reference AC-...).
    A person's file opens only while the person waits for a decision; `review=False` for views that redact by themselves."""
    db = get_db()
    uid = privacy.account_path(db, uid)
    if not db.execute('SELECT 1 FROM "user" WHERE user_id = ?', (uid,)).fetchone():
        raise not_found("User")
    tenancy.user_visible(db, uid, bank_scope())
    if review:
        privacy.review_only(db, uid)
    return uid


def _case_user(case_id: int) -> str:
    r = get_db().execute("SELECT user_id FROM kyc_case WHERE case_id = ?", (case_id,)).fetchone()
    if r is None:
        raise not_found("Verification case")
    return _user(r["user_id"])


def _reassess(uid: str, trigger: str) -> None:
    customer_risk.assess(get_db(), uid, _cfg(), trigger, only_if_changed=True)


# ------------------------------------------------------------------ cases
@bp.get("/cases")
@require("investigation:read")
def cases():
    return jsonify(kyc.list_cases(get_db(), request.args, bank_scope()))


@bp.get("/cases/<uid>")
@require("investigation:read")
def case_get(uid):
    uid = _user(uid)
    reveal = can("sensitive:read")
    out = kyc.staff_view(get_db(), uid, _cfg(), reveal=reveal)
    out["customer_risk"] = customer_risk.latest(get_db(), uid)
    if privacy.on():  # what is needed to verify the account holder: never the holder's payments
        out["customer_risk"] = privacy.redact_risk(get_db(), uid, out["customer_risk"])
    if reveal and out["case"]:
        audit("kyc.case_viewed", "user", uid, None)
    return jsonify(out)


@bp.post("/cases/<uid>/open")
@require("alerts:work")
def case_open(uid):
    uid = _user(uid)
    db = get_db()
    with atomic(db):
        c = kyc.get_or_create(db, uid, _actor())
    audit("kyc.case_opened", "user", uid, {"case_type": c["case_type"]})
    return jsonify({"case_id": c["case_id"], "status": c["status"]}), 201


@bp.put("/cases/<uid>/declaration")
@require("alerts:work", "sensitive:read")
def case_declaration(uid):
    uid = _user(uid)
    db = get_db()
    with atomic(db):
        kyc.save_declaration(db, uid, body(), _actor(), by_customer=False)
    audit("kyc.declaration_saved", "user", uid, {"by": "staff"})
    return jsonify({"saved": True})


@bp.post("/cases/<uid>/documents")
@require("alerts:work")
def case_document(uid):
    uid = _user(uid)
    rate_limit(f"kycdoc:s:{g.account['account_id']}", 60, 600, "Too many uploads. Wait a few minutes.")
    f = request.files.get("file")
    if f is None:
        raise bad_request("Choose a file.", {"file": "Required."})
    db = get_db()
    with atomic(db):
        r = kyc.add_document(db, uid, request.form.get("doc_type", ""), f.filename, f.read(_cfg().kyc_doc_max_bytes + 1),
                             request.form.get("document_expiry") or None, _actor(), _cfg(), by_customer=False)
    audit("kyc.document_added", "kyc_document", r["document_id"], {"user_id": uid, "sha256": r["sha256"]})
    return jsonify(r), 201


@bp.get("/documents/<int:doc_id>")
@require("investigation:read", "sensitive:read")
def document_download(doc_id):
    db = get_db()
    d, data = kyc.read_document(db, doc_id, _cfg())
    _user(d["user_id"])
    audit("kyc.document_downloaded", "kyc_document", doc_id, {"user_id": d["user_id"]})
    ext = {"application/pdf": "pdf", "image/jpeg": "jpg", "image/png": "png"}[d["mime_type"]]
    return Response(data, mimetype=d["mime_type"], headers={
        "Content-Disposition": f'attachment; filename="document-{doc_id}.{ext}"', "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox; default-src 'none'"})


@bp.post("/documents/<int:doc_id>/review")
@require("alerts:work")
def document_review(doc_id):
    db = get_db()
    r = db.execute("SELECT c.user_id FROM kyc_document d JOIN kyc_case c ON c.case_id = d.case_id WHERE d.document_id = ?", (doc_id,)).fetchone()
    if r is None:
        raise not_found("Document")
    _user(r["user_id"])
    data = body()
    with atomic(db):
        out = kyc.review_document(db, doc_id, data.get("verification"), data.get("note"), _actor(), g.account["account_id"])
    audit("kyc.document_reviewed", "kyc_document", doc_id, {"verification": out["verification"]})
    return jsonify(out)


@bp.post("/cases/<uid>/parties")
@require("alerts:work", "sensitive:read")
def party_add(uid):
    uid = _user(uid)
    db = get_db()
    with atomic(db):
        r = kyc.add_party(db, uid, body(), _actor(), by_customer=False)
    audit("kyb.party_added", "user", uid, {"party_id": r["party_id"]})
    return jsonify(r), 201


@bp.delete("/cases/<uid>/parties/<int:pid>")
@require("alerts:work")
def party_remove(uid, pid):
    uid = _user(uid)
    db = get_db()
    with atomic(db):
        kyc.remove_party(db, uid, pid, _actor(), by_customer=False)
    audit("kyb.party_removed", "user", uid, {"party_id": pid})
    return jsonify({"removed": True})


@bp.post("/cases/<uid>/submit")
@require("alerts:work")
def case_submit(uid):
    uid = _user(uid)
    db = get_db()
    with atomic(db):
        out = kyc.submit(db, uid, _actor(), _cfg(), by_customer=False)
        _reassess(uid, "verification submitted")
    audit("kyc.submitted", "user", uid, {"status": out["status"], "by": "staff"})
    return jsonify(out)


@bp.post("/cases/<uid>/screen")
@require("alerts:work")
def case_screen(uid):
    uid = _user(uid)
    db = get_db()
    case = kyc.get_case(db, uid)
    if case is None:
        raise not_found("Verification case")
    with atomic(db):
        out = screening.screen_case(db, case, _cfg().screening_threshold)
        kyc._event(db, case["case_id"], _actor(), "screening", case["screening_status"], out["status"],
                   "lists: " + (", ".join(out["lists"]) or "none loaded"))
        if out["status"] in ("potential_match", "confirmed_match"):
            kyc.flag_for_review(db, case["case_id"], "Screening match")
        _reassess(uid, "screening")
    audit("kyc.screened", "user", uid, {"status": out["status"], "new_hits": out["new_hits"]})
    return jsonify(out)


@bp.post("/cases/<uid>/address-check")
@require("alerts:work")
def case_address(uid):
    uid = _user(uid)
    data = body()
    db = get_db()
    with atomic(db):
        kyc.set_address_check(db, uid, data.get("value"), data.get("note"), _actor())
    audit("kyc.address_check", "user", uid, {"value": data.get("value")})
    return jsonify({"saved": True})


@bp.post("/cases/<uid>/decision")
@require("alerts:work")
def case_decision(uid):
    uid = _user(uid)
    data = body()
    db = get_db()
    with atomic(db):
        out = kyc.decide(db, uid, data, _actor(), g.account["account_id"], _cfg())
        _reassess(uid, f"verification {out['status'].lower()}")
    audit("kyc.decision", "user", uid, {"decision": data.get("decision"), "status": out["status"],
                                        "reviewer_risk_level": data.get("reviewer_risk_level")})
    return jsonify(out)


# ------------------------------------------------------------------ screening
@bp.post("/hits/<int:hit_id>/review")
@require("alerts:work")
def hit_review(hit_id):
    db = get_db()
    r = db.execute("SELECT c.user_id FROM screening_hit h JOIN kyc_case c ON c.case_id = h.case_id WHERE h.hit_id = ?", (hit_id,)).fetchone()
    if r is None:
        raise not_found("Screening match")
    uid = _user(r["user_id"])
    data = body()
    with atomic(db):
        out = screening.review_hit(db, hit_id, data.get("decision"), data.get("note"), g.account["account_id"])
        if data.get("decision") == "confirmed":
            kyc.flag_for_review(db, out["case_id"], f"{out['list_type'].capitalize()} match confirmed")
        _reassess(uid, "screening review")
    audit("screening.hit_reviewed", "screening_hit", hit_id, {"decision": data.get("decision"), "user_id": uid})
    return jsonify(out)


@bp.get("/screening/lists")
@require("investigation:read")
def lists_get():
    return jsonify({"items": screening.lists(get_db()), "threshold": _cfg().screening_threshold})


@bp.post("/screening/lists")
@require("data:import", stepup=True)
def lists_load():
    tenancy.platform_only(bank_scope())
    f = request.files.get("file")
    if f is None:
        raise bad_request("Choose a file.", {"file": "Required."})
    db = get_db()
    data = f.read(screening.MAX_LIST_BYTES + 1)
    with atomic(db):
        out = screening.load_list(db, name=request.form.get("name", ""), list_type=request.form.get("list_type", ""),
                                  source=request.form.get("source", ""), version_label=request.form.get("version_label"),
                                  filename=f.filename or "", data=data, account_id=g.account["account_id"])
    # every case is screened again against the new version
    rescreened = 0
    for case in db.execute("SELECT * FROM kyc_case WHERE submitted_at IS NOT NULL").fetchall():
        with atomic(db):
            r = screening.screen_case(db, case, _cfg().screening_threshold)
            if r["new_hits"]:
                kyc._event(db, case["case_id"], {"type": "system"}, "screening", case["screening_status"], r["status"], "new list version")
                kyc.flag_for_review(db, case["case_id"], "Screening match after list update")
                customer_risk.assess(db, case["user_id"], _cfg(), "screening list update", only_if_changed=True)
        rescreened += 1
    audit("screening.list_loaded", "screening_list", out["list_id"], {"entries": out["entries"], "sha256": out["sha256"],
                                                                      "rescreened_cases": rescreened})
    return jsonify(out | {"rescreened_cases": rescreened}), 201


@bp.post("/screening/lists/<int:list_id>/deactivate")
@require("data:import", stepup=True)
def lists_deactivate(list_id):
    tenancy.platform_only(bank_scope())
    db = get_db()
    with atomic(db):
        screening.deactivate(db, list_id)
    audit("screening.list_deactivated", "screening_list", list_id, None)
    return jsonify({"deactivated": True})


# ------------------------------------------------------------------ AML findings
@bp.get("/findings")
@require("investigation:read")
def findings():
    return jsonify(aml_monitor.list_findings(get_db(), request.args, bank_scope()))


@bp.get("/findings/<int:fid>")
@require("investigation:read")
def finding_get(fid):
    db = get_db()
    f = aml_monitor.get_finding(db, fid)
    if f is None:
        raise not_found("Finding")
    _user(f["user_id"], review=False)
    return jsonify(aml_monitor.view(db, f))


@bp.post("/findings/<int:fid>/status")
@require("alerts:work")
def finding_status(fid):
    db = get_db()
    f = aml_monitor.get_finding(db, fid)
    if f is None:
        raise not_found("Finding")
    _user(f["user_id"], review=False)
    data = body()
    with atomic(db):
        out = aml_monitor.set_status(db, fid, data.get("status"), data.get("note"), g.account["account_id"])
        _reassess(f["user_id"], "finding reviewed")
    audit("aml.finding_status", "aml_finding", fid, {"from": f["status"], "to": out["status"]})
    return jsonify(privacy.redact_finding(db, out) if privacy.on() and isinstance(out.get("evidence"), dict) else
                   {"finding_id": fid, "status": out["status"]} if privacy.on() else out)


@bp.post("/aml/scan")
@require("detection:run")
def aml_scan():
    tenancy.platform_only(bank_scope())
    db = get_db()
    with atomic(db):
        out = aml_monitor.scan(db)
        risk = customer_risk.assess_all(db, _cfg(), "aml scan")
    audit("aml.scan", None, None, out | {"risk": risk})
    return jsonify(out | {"risk": risk})


@bp.get("/aml/policy")
@require("investigation:read")
def aml_policy_get():
    return jsonify({"values": aml_monitor.policy(get_db()), "defaults": aml_monitor.DEFAULTS, "engine_version": aml_monitor.ENGINE})


@bp.put("/aml/policy")
@require("settings:manage", stepup=True)
def aml_policy_put():
    tenancy.platform_only(bank_scope())
    db = get_db()
    with atomic(db):
        out = aml_monitor.save_policy(db, body(), g.account["account_id"])
    audit("aml.policy_updated", "app_setting", "aml_policy", out)
    return jsonify({"values": out})


# ------------------------------------------------------------------ customer risk
@bp.get("/risk/policy")
@require("investigation:read")
def risk_policy():
    return jsonify(customer_risk.POLICY_DOC)


@bp.get("/risk/<uid>")
@require("investigation:read")
def risk_get(uid):
    uid = _user(uid)
    db = get_db()
    privacy.business_only(db, uid)
    latest, preview = customer_risk.latest(db, uid), customer_risk.compute(db, uid, _cfg())
    if privacy.on():
        latest, preview = privacy.redact_risk(db, uid, latest), privacy.redact_risk(db, uid, preview)
    return jsonify({"latest": latest, "history": customer_risk.history(db, uid), "preview": preview})


@bp.post("/risk/<uid>/assess")
@require("alerts:work")
def risk_assess(uid):
    uid = _user(uid)
    db = get_db()
    privacy.business_only(db, uid)
    rate_limit(f"cra:{g.account['account_id']}", 60, 60, "Too many assessments in a minute.")
    with atomic(db):
        out = customer_risk.assess(db, uid, _cfg(), f"manual:{g.account['username']}")
    audit("risk.customer_assessed", "user", uid, {"level": out["level"], "score": out["score"]})
    return jsonify(privacy.redact_risk(db, uid, out) if privacy.on() else out)


@bp.get("/users/<uid>/summary")
@require("data:read")
def user_summary(uid):
    """For the user page: everyone with data:read sees the verification status; the automated
    risk level and the reviewer's classification need investigation:read."""
    uid = _user(uid)
    db = get_db()
    c = kyc.get_case(db, uid)
    out = {"case_type": c["case_type"] if c else None, "verification_status": c["status"] if c else None,
           "expires_at": c["expires_at"] if c else None}
    if can("investigation:read"):
        latest = customer_risk.latest(db, uid)
        out |= {"screening_status": c["screening_status"] if c else None,
                "reviewer_risk_level": c["reviewer_risk_level"] if c else None,
                "customer_risk": {k: latest[k] for k in ("level", "score", "assessed_at", "policy_version")} if latest else None,
                "open_findings": db.execute("SELECT COUNT(*) FROM aml_finding WHERE user_id = ? AND status IN ('open','investigating','escalated')",
                                            (uid,)).fetchone()[0]}
    return jsonify(out)


# ------------------------------------------------------------------ reporting
@bp.get("/overview")
@require("investigation:read")
def overview():
    return jsonify(compliance_analytics.overview(get_db(), bank_scope()))


@bp.get("/risk.csv")
@require("export")
def risk_csv():
    rows = compliance_analytics.risk_rows(get_db(), bank_scope())
    audit("risk.exported", None, None, {"rows": len(rows)})
    return csv_response("customer-risk.csv", ["user_id", "name", "automated_level", "score", "policy", "assessed_at", "verification",
                                              "reviewer_level"],
                        [[r["user_id"], r["name"], r["level"], r["score"], r["policy_version"], r["assessed_at"], r["verification"],
                          r["reviewer_risk_level"]] for r in rows])
