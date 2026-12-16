"""KYC / KYB, screening, identity gate on payments, AML monitoring, customer risk, compliance
authorization. Every scenario goes through the real API (staff and portal) unless it tests a
service directly; nothing is mocked except time-independent seed rows for the AML patterns."""
import io
import json
from datetime import timedelta

import pytest

from app import db
from app.security import now_utc
from app.services import aml_monitor, customer_risk, kyc
from test_bank_api import env, login  # noqa: F401 - fixtures
from test_payment_requests import _merchant, _pay, _payer, _request, world  # noqa: F401 - fixtures
from test_portal import shop  # noqa: F401 - fixture

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 200
PDF = b"%PDF-1.4\n1 0 obj << >> endobj\n%%EOF"
FUTURE = (now_utc() + timedelta(days=900)).date().isoformat()


def upload(client, url, data, doc_type, name="doc.png", expiry=None):
    form = {"doc_type": doc_type, "file": (io.BytesIO(data), name)}
    if expiry:
        form["document_expiry"] = expiry
    return client.c.post(url, data=form, headers={"X-CSRF-Token": client.csrf}, content_type="multipart/form-data")


def person_decl(**over):
    d = {"first_name": "Amina", "last_name": "Benali", "birth_date": "1990-04-02", "nationality": "Algerian",
         "address": "12 rue des Palmiers, Biskra", "document_type": "national_id", "document_number": "109955550001",
         "document_expiry": FUTURE, "occupation": "Teacher", "source_of_funds": "Salary"}
    return d | over


def company_decl(**over):
    d = {"legal_name": "Boutique Amel SARL", "registration_number": "07/00-1234567B21", "tax_id_number": "NIF7777001",
         "legal_form": "SARL", "activity": "Retail of books", "registered_address": "Rue Larbi Ben M'hidi, Biskra",
         "incorporation_date": "2015-03-01", "expected_monthly_volume_dzd": 900000}
    return d | over


def verified_person(c, analyst):
    assert c.c.put("/api/portal/verification/declaration", json=person_decl(), headers={"X-CSRF-Token": c.csrf}).status_code == 200
    assert upload(c, "/api/portal/verification/documents", PNG, "national_id", expiry=FUTURE).status_code == 201
    r = c.post("/api/portal/verification/submit")
    assert r.status_code == 200, r.get_json()
    uid = c.get("/api/portal/auth/me").get_json()["user_id"]
    case = analyst.get(f"/api/compliance/cases/{uid}").get_json()
    return uid, case


# ------------------------------------------------------------------ KYC (person)

def test_kyc_person_full_flow(world, analyst):  # noqa: F811
    app, m, c = world
    v = c.get("/api/portal/verification").get_json()
    assert v["case"] is None and v["case_type"] == "KYC"
    assert c.post("/api/portal/verification/submit").status_code == 409  # nothing declared
    uid, case = verified_person(c, analyst)
    assert case["case"]["status"] == "IN_REVIEW" and case["case"]["identity_check"] == "match"
    assert case["case"]["screening_status"] == "not_screened"  # no list loaded: never "clear"
    assert c.get("/api/portal/verification").get_json()["case"]["editable"] is False
    assert upload(c, "/api/portal/verification/documents", PNG, "passport").status_code == 409  # frozen while in review
    doc = case["documents"][0]
    # cannot verify before the document is accepted, nor without describing the manual screening
    r = analyst.post(f"/api/compliance/cases/{uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "LOW"})
    assert r.status_code == 409 and {"document_check", "screening_ack"} <= set(r.get_json()["error"]["fields"])
    assert analyst.post(f"/api/compliance/documents/{doc['document_id']}/review", json={"verification": "accepted"}).status_code == 200
    r = analyst.post(f"/api/compliance/cases/{uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "LOW",
                                                                     "screening_ack": "Checked UN list manually on 2026-12-15"})
    assert r.status_code == 200 and r.get_json()["status"] == "VERIFIED"
    case = analyst.get(f"/api/compliance/cases/{uid}").get_json()
    assert case["case"]["reviewer_risk_level"] == "LOW" and case["case"]["expires_at"]
    assert "Manual screening" in case["case"]["decision_note"]
    assert case["documents"][0]["retention_until"]
    assert [h["to_value"] for h in case["history"] if h["event"] == "status"][:2] == ["VERIFIED", "IN_REVIEW"]
    # the automated customer risk is separate from the reviewer's classification
    risk = analyst.get(f"/api/compliance/risk/{uid}").get_json()
    assert risk["latest"]["policy_version"] == "crp-1.0.0" and risk["preview"]["reviewer_risk_level"] == "LOW"
    assert c.get("/api/portal/verification").get_json()["case"]["status"] == "VERIFIED"


def test_identity_mismatch_needs_review_and_cannot_be_verified(world, analyst):  # noqa: F811
    app, m, c = world
    c.c.put("/api/portal/verification/declaration", json=person_decl(last_name="Haddad"), headers={"X-CSRF-Token": c.csrf})
    upload(c, "/api/portal/verification/documents", PNG, "national_id")
    assert c.post("/api/portal/verification/submit").get_json()["status"] == "IN_REVIEW"  # customer does not see the flags
    uid = c.get("/api/portal/auth/me").get_json()["user_id"]
    case = analyst.get(f"/api/compliance/cases/{uid}").get_json()
    assert case["case"]["status"] == "NEEDS_REVIEW" and case["case"]["identity_check"] == "mismatch"
    assert {f["field"]: f["match"] for f in case["identity_matching"]["fields"]}["last_name"] is False
    analyst.post(f"/api/compliance/documents/{case['documents'][0]['document_id']}/review", json={"verification": "accepted"})
    r = analyst.post(f"/api/compliance/cases/{uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "LOW", "screening_ack": "x"})
    assert r.status_code == 409 and "identity_check" in r.get_json()["error"]["fields"]
    r = analyst.post(f"/api/compliance/cases/{uid}/decision", json={"decision": "REQUEST_INFO", "message": "Your last name differs from your account."})
    assert r.get_json()["status"] == "PENDING"
    assert c.get("/api/portal/verification").get_json()["case"]["info_request"].startswith("Your last name")


def test_document_upload_validation(world):  # noqa: F811
    app, m, c = world
    url = "/api/portal/verification/documents"
    assert upload(c, url, b"MZ\x90\x00" + b"\x00" * 100, "national_id", "id.png").status_code == 422          # not an image
    assert upload(c, url, PDF.replace(b"<< >>", b"<< /JavaScript (x) >>"), "national_id", "a.pdf").status_code == 422
    assert upload(c, url, b"\x89PNG\r\n\x1a\n" + b"0" * (6 * 1024 * 1024), "national_id").status_code == 422  # > 5 MB
    assert upload(c, url, PNG, "selfie").status_code == 422                                                     # unknown type
    r = upload(c, url, PDF, "national_id", "../../etc/passwd")
    assert r.status_code == 201
    docs = c.get("/api/portal/verification").get_json()["documents"]
    assert docs[0]["original_name"] == "passwd" and docs[0]["mime_type"] == "application/pdf"


def test_documents_are_encrypted_and_isolated(world, app, analyst, viewer):  # noqa: F811
    _, m, c = world
    upload(c, "/api/portal/verification/documents", PNG, "national_id")
    uid = c.get("/api/portal/auth/me").get_json()["user_id"]
    doc_id = c.get("/api/portal/verification").get_json()["documents"][0]["document_id"]
    cfg = app.config["AMLG"]
    conn = db.connect(cfg.database_path)
    stored = (kyc.documents_dir(cfg) / conn.execute("SELECT storage_name FROM kyc_document").fetchone()[0]).read_bytes()
    conn.close()
    assert PNG not in stored and stored.startswith(b"AMLGF1")                       # encrypted at rest
    own = c.get(f"/api/portal/verification/documents/{doc_id}")
    assert own.status_code == 200 and own.data == PNG and own.headers["Content-Disposition"].startswith("attachment")
    other = _payer(app, email="other@example.dz", account="0123400000077", idn="109955550077")
    assert other.get(f"/api/portal/verification/documents/{doc_id}").status_code == 404   # IDOR
    assert viewer.get(f"/api/compliance/documents/{doc_id}").status_code == 403         # no sensitive:read
    r = analyst.get(f"/api/compliance/documents/{doc_id}")
    assert r.status_code == 200 and r.headers["X-Content-Type-Options"] == "nosniff" and "sandbox" in r.headers["Content-Security-Policy"]
    assert viewer.get(f"/api/compliance/cases/{uid}").status_code == 403
    s = viewer.get(f"/api/compliance/users/{uid}/summary").get_json()
    assert s["verification_status"] == "PENDING" and "customer_risk" not in s and "screening_status" not in s
    assert c.get(f"/api/compliance/cases/{uid}").status_code in (401, 403)                # customers never reach staff APIs


# ------------------------------------------------------------------ KYB (company) and beneficial owners

def test_kyb_flow_and_beneficial_owners(world, analyst):  # noqa: F811
    app, m, c = world
    h = {"X-CSRF-Token": m.csrf}
    assert m.c.put("/api/portal/verification/declaration", json=company_decl(), headers=h).status_code == 200
    m.post("/api/portal/verification/parties", json={"full_name": "Amel Saidi", "roles": ["director", "representative"], "ownership_pct": 10})
    m.post("/api/portal/verification/parties", json={"full_name": "Karim Saidi", "roles": ["shareholder"], "ownership_pct": 60,
                                                    "birth_date": "1970-01-01", "id_number": "109900001111"})
    assert m.post("/api/portal/verification/parties", json={"full_name": "X", "roles": ["shareholder"], "ownership_pct": 40}).status_code == 422
    r = m.post("/api/portal/verification/submit")
    assert r.status_code == 409 and "commercial_register" in r.get_json()["error"]["fields"]["missing"]
    upload(m, "/api/portal/verification/documents", PDF, "commercial_register", "rc.pdf")
    upload(m, "/api/portal/verification/documents", PNG, "representative_id")
    assert m.post("/api/portal/verification/submit").status_code == 200
    uid = m.get("/api/portal/auth/me").get_json()["user_id"]
    case = analyst.get(f"/api/compliance/cases/{uid}").get_json()
    assert case["case"]["case_type"] == "KYB" and case["case"]["identity_check"] == "match"
    ubo = {p["full_name"]: (p["is_ubo"], p["ubo_basis"]) for p in case["parties"]["items"]}
    assert ubo == {"Amel Saidi": (False, None), "Karim Saidi": (True, "ownership")} and case["parties"]["threshold_pct"] == 20.0
    assert case["case"]["address_check"] == "required"
    for d in case["documents"]:
        analyst.post(f"/api/compliance/documents/{d['document_id']}/review", json={"verification": "accepted"})
    r = analyst.post(f"/api/compliance/cases/{uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "MEDIUM", "screening_ack": "x"})
    assert r.status_code == 409 and "address_check" in r.get_json()["error"]["fields"]
    analyst.post(f"/api/compliance/cases/{uid}/address-check", json={"value": "accepted", "note": "RC extract shows the address"})
    r = analyst.post(f"/api/compliance/cases/{uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "MEDIUM", "screening_ack": "x"})
    assert r.get_json()["status"] == "VERIFIED"


def test_kyb_without_owner_above_threshold_reports_senior_managers(world, analyst):  # noqa: F811
    app, m, c = world
    m.c.put("/api/portal/verification/declaration", json=company_decl(), headers={"X-CSRF-Token": m.csrf})
    for n in ("A One", "B Two", "C Three", "D Four", "E Five"):
        m.post("/api/portal/verification/parties", json={"full_name": n, "roles": ["shareholder"], "ownership_pct": 15})
    m.post("/api/portal/verification/parties", json={"full_name": "Manager", "roles": ["director", "representative"]})
    p = m.get("/api/portal/verification").get_json()["parties"]
    assert p["ubo_fallback_senior_manager"] is True
    assert [x["full_name"] for x in p["items"] if x["is_ubo"]] == ["Manager"]


# ------------------------------------------------------------------ screening and the payment gate

def _load_list(admin, csv_text, list_type="sanctions", name="UN consolidated (test)"):
    return admin.c.post("/api/compliance/screening/lists", headers={"X-CSRF-Token": admin.csrf}, content_type="multipart/form-data",
                        data={"name": name, "list_type": list_type, "source": "test fixture", "version_label": "2026-12",
                              "file": (io.BytesIO(csv_text.encode()), "list.csv")})


def test_screening_match_holds_then_blocks_payments(world, admin, analyst):  # noqa: F811
    app, m, c = world
    r = _load_list(admin, "name,aliases,birth_date,nationality,reference\nBENALI Amina,Amina Ben Ali,1990-04-02,DZ,QDi.999\nSomeone Else,,,,\n")
    assert r.status_code == 201 and r.get_json()["entries"] == 2
    uid, case = verified_person(c, analyst)
    assert case["case"]["status"] == "NEEDS_REVIEW" and case["case"]["screening_status"] == "potential_match"
    hit = case["screening"]["hits"][0]
    assert hit["score"] >= 85 and "birth date" in hit["matched_on"] and hit["entry_reference"] == "QDi.999"
    # possible match awaiting review: the payment is held for a person, not executed
    res = _pay(c, _request(m, amount="1500.00")["payload"]).get_json()
    assert res["status"] == "REVIEW" and res["execution_status"] is None
    # confirmed: blocked at the gate, and execution refused even after a manual approval
    assert analyst.post(f"/api/compliance/hits/{hit['hit_id']}/review", json={"decision": "confirmed"}).status_code == 422  # note required
    assert analyst.post(f"/api/compliance/hits/{hit['hit_id']}/review", json={"decision": "confirmed", "note": "Same DOB and ID"}).status_code == 200
    res2 = _pay(c, _request(m, amount="1200.00")["payload"]).get_json()
    assert res2["status"] == "BLOCKED"
    conn = db.connect(app.config["AMLG"].database_path)
    reason = conn.execute('SELECT status_reason FROM "transaction" WHERE transaction_id = ?', (res2["reference"],)).fetchone()[0]
    conn.close()
    assert "Sanctions screening: confirmed match on the sender" in reason
    with app.app_context():
        from app.services import transaction_status as ts
        conn = db.connect(app.config["AMLG"].database_path)
        conn.execute("""UPDATE "transaction" SET transaction_status = 'APPROVED', status_source = 'manual' WHERE transaction_id = ?""",
                     (res["reference"],))
        with pytest.raises(Exception) as e:
            ts.authorize_processing(conn, res["reference"])
        conn.close()
    assert getattr(e.value, "code", "") == "sanctions_hold"
    # cannot be verified with a confirmed sanctions match; risk is CRITICAL by hard rule
    r = analyst.post(f"/api/compliance/cases/{uid}/decision", json={"decision": "VERIFIED", "reviewer_risk_level": "LOW"})
    assert "screening" in r.get_json()["error"]["fields"]
    risk = analyst.post(f"/api/compliance/risk/{uid}/assess").get_json()
    assert risk["level"] == "CRITICAL" and risk["hard_rule"] == "confirmed sanctions match"


def test_sanctions_gate_on_the_receiver_too(world, admin, analyst):  # noqa: F811
    app, m, c = world
    _load_list(admin, "name\nBoutique Amel\n")
    m.c.put("/api/portal/verification/declaration", json=company_decl(), headers={"X-CSRF-Token": m.csrf})
    m.post("/api/portal/verification/parties", json={"full_name": "Amel Saidi", "roles": ["director", "representative"], "ownership_pct": 100})
    upload(m, "/api/portal/verification/documents", PDF, "commercial_register", "rc.pdf")
    upload(m, "/api/portal/verification/documents", PNG, "representative_id")
    m.post("/api/portal/verification/submit")
    uid = m.get("/api/portal/auth/me").get_json()["user_id"]
    hit = analyst.get(f"/api/compliance/cases/{uid}").get_json()["screening"]["hits"][0]
    analyst.post(f"/api/compliance/hits/{hit['hit_id']}/review", json={"decision": "confirmed", "note": "listed entity"})
    assert _pay(c, _request(m, amount="900.00")["payload"]).get_json()["status"] == "BLOCKED"


def test_false_positive_releases_and_lists_need_admin(world, admin, analyst):  # noqa: F811
    app, m, c = world
    assert _load_list(analyst, "name\nX\n").status_code == 403   # data:import is admin only
    _load_list(admin, "name,birth_date\nAmina Benali,1990-04-02\n")
    uid, case = verified_person(c, analyst)
    hit = case["screening"]["hits"][0]
    analyst.post(f"/api/compliance/hits/{hit['hit_id']}/review", json={"decision": "false_positive", "note": "Different person, ID compared"})
    case = analyst.get(f"/api/compliance/cases/{uid}").get_json()
    assert case["case"]["screening_status"] == "clear"
    assert _pay(c, _request(m, amount="700.00")["payload"]).get_json()["status"] != "BLOCKED"


def test_identity_gate_verified_mode(world, app):  # noqa: F811
    import dataclasses
    _, m, c = world
    app.config["AMLG"] = dataclasses.replace(app.config["AMLG"], identity_gate="verified")
    res = _pay(c, _request(m, amount="300.00")["payload"]).get_json()
    assert res["status"] == "REVIEW"  # unverified sender: held for review


def test_un_xml_list_and_unsafe_xml(admin):
    xml = b"""<CONSOLIDATED_LIST><INDIVIDUALS><INDIVIDUAL><DATAID>1</DATAID><FIRST_NAME>JOHN</FIRST_NAME><SECOND_NAME>DOE</SECOND_NAME>
    <REFERENCE_NUMBER>QDi.001</REFERENCE_NUMBER><NATIONALITY><VALUE>X</VALUE></NATIONALITY><INDIVIDUAL_ALIAS><ALIAS_NAME>J. DOE</ALIAS_NAME>
    </INDIVIDUAL_ALIAS><INDIVIDUAL_DATE_OF_BIRTH><DATE>1960-01-01</DATE></INDIVIDUAL_DATE_OF_BIRTH></INDIVIDUAL></INDIVIDUALS>
    <ENTITIES><ENTITY><FIRST_NAME>ACME TRADING</FIRST_NAME><REFERENCE_NUMBER>QDe.002</REFERENCE_NUMBER></ENTITY></ENTITIES></CONSOLIDATED_LIST>"""
    r = admin.c.post("/api/compliance/screening/lists", headers={"X-CSRF-Token": admin.csrf}, content_type="multipart/form-data",
                     data={"name": "UN", "list_type": "sanctions", "source": "UN SC", "file": (io.BytesIO(xml), "un.xml")})
    assert r.status_code == 201 and r.get_json()["entries"] == 2
    bomb = b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><CONSOLIDATED_LIST/>'
    r = admin.c.post("/api/compliance/screening/lists", headers={"X-CSRF-Token": admin.csrf}, content_type="multipart/form-data",
                     data={"name": "UN", "list_type": "sanctions", "source": "UN SC", "file": (io.BytesIO(bomb), "un.xml")})
    assert r.status_code == 422
    lists = admin.get("/api/compliance/screening/lists").get_json()["items"]
    assert sum(1 for x in lists if x["is_active"]) == 1


# ------------------------------------------------------------------ AML monitoring

def _seed_users(app, n):
    conn = db.connect(app.config["AMLG"].database_path)
    for i in range(n):
        uid = f"AU{i:02d}"
        conn.execute('INSERT INTO "user"(user_id, bank_account_number, created_at) VALUES (?,?,?)', (uid, f"99900000{i:04d}", "2026-01-01T00:00:00Z"))
        conn.execute("INSERT INTO p_user(user_id, first_name, last_name, id_number, residence) VALUES (?,?,?,?,?)",
                     (uid, "F", f"L{i}", f"ID{i:06d}", "Alger"))
    return conn


def _tx(conn, tid, s, r, dzd, when):
    conn.execute("""INSERT INTO "transaction"(transaction_id, transaction_type, transaction_date, transaction_time, transaction_amount,
                    sender_id, receiver_id, transaction_status, status_source, origin) VALUES (?,?,?,?,?,?,?,'APPROVED','manual','staff')""",
                 (tid, "P2P", when.date().isoformat(), when.strftime("%H:%M:%S"), int(dzd * 100), s, r))


def test_aml_patterns_with_evidence(app):
    conn = _seed_users(app, 14)
    t0 = (now_utc() - timedelta(days=2)).replace(hour=8, minute=0, second=0, microsecond=0)
    for i in range(1, 7):  # fan-in: 6 senders -> AU00 within 6 hours, 600 000 DZD
        _tx(conn, f"FI{i}", f"AU{i:02d}", "AU00", 100_000, t0 + timedelta(hours=i))
    _tx(conn, "L1", "AU07", "AU08", 300_000, t0)                      # layering: AU07 -> AU08 -> AU09 -> AU10
    _tx(conn, "L2", "AU08", "AU09", 290_000, t0 + timedelta(hours=2))
    _tx(conn, "L3", "AU09", "AU10", 285_000, t0 + timedelta(hours=4))
    for k, d in enumerate((0, 1, 2)):  # structuring over 3 days, each just under 1 000 000 DZD
        _tx(conn, f"S{k}", "AU11", "AU12", 950_000, t0 - timedelta(days=d))
    conn.execute('UPDATE "user" SET avg_transaction_amount_ref = 100000, transaction_rate_per_day_ref = 0.01 WHERE user_id = "AU13"')
    _tx(conn, "P1", "AU13", "AU12", 400_000, t0)                      # 400 000 DZD vs expected 300 DZD a month
    out = aml_monitor.scan(conn)
    found = {(r["pattern"], r["user_id"]): r for r in conn.execute("SELECT * FROM aml_finding")}
    assert ("fan_in", "AU00") in found and json.loads(found[("fan_in", "AU00")]["evidence"])["metrics"]["counterparties"] == 6
    assert ("pass_through", "AU08") in found and ("pass_through", "AU09") in found
    chain = json.loads(found[("layering_chain", "AU08")]["evidence"])
    assert chain["chain"] == ["AU07", "AU08", "AU09"] and set(chain["transactions"]) >= {"L1", "L2", "L3"}
    assert ("structuring_multi_day", "AU11") in found and ("profile_inconsistency", "AU13") in found
    assert out["new_findings"] == len(found)
    assert aml_monitor.scan(conn)["new_findings"] == 0  # idempotent: same evidence, same finding
    conn.close()


def test_findings_workflow_and_risk_without_double_counting(app, admin, analyst, viewer):
    conn = _seed_users(app, 8)
    t0 = (now_utc() - timedelta(days=1)).replace(hour=9, minute=0, second=0, microsecond=0)
    for i in range(1, 7):
        _tx(conn, f"FI{i}", f"AU{i:02d}", "AU00", 100_000, t0 + timedelta(minutes=10 * i))
    conn.close()
    assert analyst.post("/api/compliance/aml/scan").status_code == 403       # detection:run is admin only
    out = admin.post("/api/compliance/aml/scan").get_json()
    assert out["new_findings"] >= 1
    f = analyst.get("/api/compliance/findings?status=open&user_id=AU00").get_json()["items"][0]
    assert f["pattern"] == "fan_in" and len(f["evidence"]["transactions"]) == 6
    assert viewer.get("/api/compliance/findings").status_code == 403
    assert analyst.post(f"/api/compliance/findings/{f['finding_id']}/status", json={"status": "dismissed"}).status_code == 422
    risk = analyst.get("/api/compliance/risk/AU00").get_json()["preview"]
    groups = {c["group"]: c for c in risk["contributions"]}
    assert groups["aml"]["indicator"] == "open medium finding" and groups["identity"]["indicator"] == "no verification on file"
    assert risk["score"] == sum(c["points"] for c in risk["contributions"])
    assert analyst.post(f"/api/compliance/findings/{f['finding_id']}/status", json={"status": "dismissed", "note": "Payroll of a family business"}).status_code == 200
    after = analyst.get("/api/compliance/risk/AU00").get_json()["preview"]
    assert "aml" not in {c["group"] for c in after["contributions"]}


def test_identity_indicators_are_not_double_counted(world, analyst):  # noqa: F811
    app, m, c = world
    c.c.put("/api/portal/verification/declaration", json=person_decl(last_name="Other"), headers={"X-CSRF-Token": c.csrf})
    upload(c, "/api/portal/verification/documents", PNG, "national_id")
    c.post("/api/portal/verification/submit")
    uid = c.get("/api/portal/auth/me").get_json()["user_id"]
    doc = analyst.get(f"/api/compliance/cases/{uid}").get_json()["documents"][0]
    analyst.post(f"/api/compliance/documents/{doc['document_id']}/review", json={"verification": "rejected", "note": "Blurred"})
    risk = analyst.get(f"/api/compliance/risk/{uid}").get_json()["preview"]
    ident = next(x for x in risk["contributions"] if x["group"] == "identity")
    assert ident["points"] == 20 and set(ident["also_present"]) >= {"document rejected", "verification needs review"}


# ------------------------------------------------------------------ tenancy and reporting

def test_bank_isolation_for_compliance(env):  # noqa: F811
    cfg, app, root = env
    a = login(app, "a_analyst")
    assert a.post("/api/compliance/cases/PB1/open").status_code == 404
    assert a.get("/api/compliance/cases/PB1").status_code == 404
    assert a.get("/api/compliance/risk/PB1").status_code == 404
    root.post("/api/compliance/cases/PB1/open")
    root.post("/api/compliance/cases/PA1/open")
    assert {x["user_id"] for x in a.get("/api/compliance/cases").get_json()["items"]} == {"PA1"}
    assert a.post("/api/compliance/aml/scan").status_code == 403
    ov = a.get("/api/compliance/overview").get_json()
    assert ov["verification"]["by_type"] == {"KYC": {"PENDING": 1}}


def test_overview_counts_are_real(world, analyst):  # noqa: F811
    app, m, c = world
    verified_person(c, analyst)
    ov = analyst.get("/api/compliance/overview").get_json()
    assert ov["verification"]["by_type"]["KYC"] == {"IN_REVIEW": 1}
    assert ov["screening"]["case_status"] == {"not_screened": 1} and ov["screening"]["active_lists"] == []
    assert ov["detection_performance"]["precision"] is None   # no closed alert yet: undefined, not invented
    csv = analyst.get("/api/compliance/risk.csv")
    assert csv.status_code == 200 and b"automated_level" in csv.data


def test_expiry_and_retention(world, app, analyst):  # noqa: F811
    _, m, c = world
    uid, case = verified_person(c, analyst)
    analyst.post(f"/api/compliance/documents/{case['documents'][0]['document_id']}/review", json={"verification": "rejected", "note": "x"})
    analyst.post(f"/api/compliance/cases/{uid}/decision", json={"decision": "REJECTED", "note": "Unreadable document"})
    conn = db.connect(app.config["AMLG"].database_path)
    assert kyc.purge_candidates(conn) == []                       # within retention: kept
    conn.execute("UPDATE kyc_document SET retention_until = '2000-01-01'")
    rows = kyc.purge_candidates(conn)
    assert len(rows) == 1
    with app.app_context():
        assert kyc.purge(conn, app.config["AMLG"], rows) == 1
    assert tuple(conn.execute("SELECT purged_at IS NOT NULL, sha256 IS NOT NULL FROM kyc_document").fetchone()) == (1, 1)
    conn.execute("UPDATE kyc_case SET status = 'VERIFIED', expires_at = '2000-01-01T00:00:00Z'")
    assert kyc.expire_due(conn)["expired"] == 1
    conn.close()
    assert c.get("/api/portal/verification").get_json()["case"]["status"] == "EXPIRED"
    assert c.c.put("/api/portal/verification/declaration", json=person_decl(), headers={"X-CSRF-Token": c.csrf}).status_code == 200
    assert c.get("/api/portal/verification").get_json()["case"]["status"] == "PENDING"  # renewal


def test_customer_risk_policy_is_documented(analyst):
    p = analyst.get("/api/compliance/risk/policy").get_json()
    assert p["version"] == "crp-1.0.0" and "strongest indicator" in p["rule"]
    assert customer_risk.CAPS["identity"] == p["groups"]["identity"]["cap"]


# ------------------------------------------------------------------ MEGU on compliance data

def test_megu_compliance_answers_follow_permissions(world, analyst, viewer):  # noqa: F811
    from app.services import megu_tools
    app, m, c = world
    uid, _ = verified_person(c, analyst)
    out = analyst.post("/api/assistant", json={"message": f"KYC status of {uid}?"}).get_json()
    assert out["intent"] == "compliance" and out["ref"] == uid
    rows = {r["label"]: r["value"] for b in out["blocks"] if b["type"] == "facts" for r in b["rows"]}
    assert rows["Verification"] == "KYC · IN_REVIEW" and rows["Screening"] == "not_screened"
    assert analyst.post("/api/assistant", json={"message": "compliance overview"}).get_json()["intent"] == "compliance_overview"
    assert viewer.post("/api/assistant", json={"message": f"KYC status of {uid}?"}).get_json()["intent"] != "compliance"
    mine = c.post("/api/portal/assistant", json={"message": "where is my identity verification?"}).get_json()
    assert mine["intent"] == "my_verification" and "IN_REVIEW" in json.dumps(mine)
    assert "NEEDS_REVIEW" not in json.dumps(mine) and "screening" not in json.dumps(mine).lower()
    cust = megu_tools.Principal("customer", user_id=uid, user_type="P")
    with pytest.raises(PermissionError):
        megu_tools.run(None, cust, "customer_compliance", {"user_id": uid}, None)
    v = megu_tools.staff_principal({"account_id": 3, "role": "viewer", "bank_id": None})
    assert "customer_compliance" not in {t.name for t in megu_tools.available(v)}
