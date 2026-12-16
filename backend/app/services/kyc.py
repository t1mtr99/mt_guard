"""KYC (persons) and KYB (organisations): declaration, documents, parties, checks, review.

One verification case per customer (USER). Separate dimensions are kept apart on purpose:

    status            workflow: PENDING -> IN_REVIEW / NEEDS_REVIEW -> VERIFIED / REJECTED; EXPIRED
    identity_check    automated: does the declaration match the customer record (names, ID, tax ID)
    document_check    human: were the documents accepted (authenticity is decided by a person;
                      no external authenticity provider is configured, nothing is auto-"authentic")
    address_check     human, when required
    screening_status  sanctions / PEP screening (see screening.py)
    reviewer_risk_level  the reviewer's own risk decision - never written by the automated risk engine

VERIFIED identity does not mean low risk: customer risk is assessed separately (customer_risk.py).
Identity data and documents are encrypted (AES-256-GCM, platform key); documents are never served
inline and are kept for the configured retention period after a decision.
"""
from __future__ import annotations

import calendar
import json
import re
import secrets
from datetime import date, datetime
from pathlib import Path

from .. import crypto, fileperm, privacy
from ..errors import ApiError, bad_request, not_found
from ..security import iso, now_utc
from . import screening
from . import users as users_svc

STATUSES = ("PENDING", "IN_REVIEW", "NEEDS_REVIEW", "VERIFIED", "REJECTED", "EXPIRED")
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
KYC_ID_DOCS = ("national_id", "passport", "driving_licence")
DOC_TYPES = {
    "KYC": KYC_ID_DOCS + ("proof_of_address", "other"),
    "KYB": ("commercial_register", "statutes", "tax_certificate", "representative_id", "ubo_declaration",
            "proof_of_address", "other"),
}
REQUIRED_DOCS = {"KYC": [KYC_ID_DOCS], "KYB": [("commercial_register",), ("representative_id",)]}
ROLES = ("director", "representative", "shareholder", "other_controller")
CONTROL = ("ownership", "voting_rights", "other_control", "senior_manager")
EXPIRY_MONTHS = {"LOW": 36, "MEDIUM": 24, "HIGH": 12, "CRITICAL": 6}
SIGNATURES = {"application/pdf": (b"%PDF-",), "image/jpeg": (b"\xff\xd8\xff",), "image/png": (b"\x89PNG\r\n\x1a\n",)}
EXT = {"application/pdf": "pdf", "image/jpeg": "jpg", "image/png": "png"}


# ------------------------------------------------------------------ helpers

def _now() -> str:
    return iso(now_utc())


def _norm(s) -> str:
    return screening.normalize(str(s or ""))


def _date(v, field: str, errors: dict, *, past: bool | None = None, required: bool = False) -> str | None:
    if v in (None, ""):
        if required:
            errors[field] = "Required."
        return None
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        errors[field] = "Date YYYY-MM-DD."
        return None
    try:
        d = date.fromisoformat(v)
    except ValueError:
        errors[field] = "Not a valid date."
        return None
    today = now_utc().date()
    if past is True and d >= today:
        errors[field] = "Must be in the past."
    if past is False and d <= today:
        errors[field] = "Must be in the future."
    return v


def _text(data: dict, field: str, errors: dict, n: int, required: bool = False, pattern: str | None = None) -> str | None:
    v = data.get(field)
    if v in (None, ""):
        if required:
            errors[field] = "Required."
        return None
    if not isinstance(v, str) or len(v.strip()) > n:
        errors[field] = f"Text of at most {n} characters."
        return None
    v = v.strip()
    if pattern and not re.fullmatch(pattern, v):
        errors[field] = "Invalid format."
        return None
    return v


def _add_months(d: datetime, months: int) -> datetime:
    y, m = divmod(d.month - 1 + months, 12)
    y, m = d.year + y, m + 1
    return d.replace(year=y, month=m, day=min(d.day, calendar.monthrange(y, m)[1]))


def declared(case) -> dict:
    if not case or not case["declared_data"]:
        return {}
    return json.loads(crypto.decrypt(case["declared_data"], "kyc", str(case["case_id"])))


def _event(conn, case_id: int, actor: dict, event: str, frm=None, to=None, note=None) -> None:
    conn.execute("INSERT INTO kyc_event(case_id, actor_type, actor, event, from_value, to_value, note, created_at) VALUES (?,?,?,?,?,?,?,?)",
                 (case_id, actor["type"], actor.get("name"), event, frm, to, (note or None) and str(note)[:1000], _now()))


def _set_status(conn, case, to: str, actor: dict, note=None, **cols) -> None:
    sets = ", ".join(f"{k} = ?" for k in cols)
    conn.execute(f"UPDATE kyc_case SET status = ?, updated_at = ?, version = version + 1{', ' + sets if sets else ''} WHERE case_id = ?",  # noqa: S608 - fixed names
                 (to, _now(), *cols.values(), case["case_id"]))
    _event(conn, case["case_id"], actor, "status", case["status"], to, note)


# ------------------------------------------------------------------ case access

def get_case(conn, user_id: str):
    return conn.execute("SELECT * FROM kyc_case WHERE user_id = ?", (user_id,)).fetchone()


def get_or_create(conn, user_id: str, actor: dict):
    case = get_case(conn, user_id)
    if case:
        return case
    t = users_svc.type_of(conn, user_id)
    if t not in ("P", "ORG"):
        raise ApiError(409, "details_missing", "This customer has no person or organisation details yet.")
    case_type = "KYC" if t == "P" else "KYB"
    now = _now()
    cur = conn.execute("""INSERT INTO kyc_case(user_id, case_type, address_check, created_at, updated_at) VALUES (?,?,?,?,?)""",
                       (user_id, case_type, "required" if case_type == "KYB" else "not_required", now, now))
    _event(conn, cur.lastrowid, actor, "opened", None, "PENDING")
    return get_case(conn, user_id)


def _editable_by_customer(case) -> None:
    if case["status"] not in ("PENDING", "EXPIRED"):
        raise ApiError(409, "not_editable", "Your verification is being reviewed. You cannot change it now.")


def _reopen_if_expired(conn, case, actor) -> None:
    if case["status"] == "EXPIRED":
        _set_status(conn, case, "PENDING", actor, "Renewal started")


# ------------------------------------------------------------------ declaration

def validate_declaration(conn, case_type: str, data: dict) -> dict:
    if not isinstance(data, dict):
        raise bad_request("Invalid body.")
    e: dict = {}
    if case_type == "KYC":
        out = {
            "first_name": _text(data, "first_name", e, 80, True),
            "last_name": _text(data, "last_name", e, 80, True),
            "birth_date": _date(data.get("birth_date"), "birth_date", e, past=True, required=True),
            "birth_place": _text(data, "birth_place", e, 80),
            "nationality": _text(data, "nationality", e, 60, True),
            "address": _text(data, "address", e, 200, True),
            "occupation": _text(data, "occupation", e, 80),
            "source_of_funds": _text(data, "source_of_funds", e, 200),
            "document_type": data.get("document_type"),
            "document_number": _text(data, "document_number", e, 32, True, r"[A-Za-z0-9\- ]{4,32}"),
            "document_expiry": _date(data.get("document_expiry"), "document_expiry", e, past=False, required=True),
            "pep": bool(data.get("pep")),
            "pep_details": _text(data, "pep_details", e, 200),
        }
        if out["document_type"] not in KYC_ID_DOCS:
            e["document_type"] = "national_id, passport or driving_licence."
        if out["pep"] and not out["pep_details"]:
            e["pep_details"] = "Describe the public function (yours or a close relative's)."
    else:
        out = {
            "legal_name": _text(data, "legal_name", e, 160, True),
            "registration_number": _text(data, "registration_number", e, 40, True, r"[A-Za-z0-9/\- ]{4,40}"),
            "tax_id_number": _text(data, "tax_id_number", e, 40, True, r"[A-Za-z0-9\- ]{4,40}"),
            "legal_form": _text(data, "legal_form", e, 20, True),
            "activity": _text(data, "activity", e, 160, True),
            "registered_address": _text(data, "registered_address", e, 200, True),
            "incorporation_date": _date(data.get("incorporation_date"), "incorporation_date", e, past=True, required=True),
            "expected_monthly_volume_dzd": data.get("expected_monthly_volume_dzd"),
        }
        if out["legal_form"] and not conn.execute("SELECT 1 FROM legal_form WHERE code = ?", (out["legal_form"],)).fetchone():
            e["legal_form"] = "Unknown legal form."
        v = out["expected_monthly_volume_dzd"]
        if v not in (None, ""):
            try:
                out["expected_monthly_volume_dzd"] = round(float(v), 2)
                if out["expected_monthly_volume_dzd"] < 0:
                    raise ValueError
            except (TypeError, ValueError):
                e["expected_monthly_volume_dzd"] = "A positive amount."
        else:
            out["expected_monthly_volume_dzd"] = None
    if e:
        raise bad_request("Check the highlighted fields.", e)
    return out


def save_declaration(conn, user_id: str, data: dict, actor: dict, *, by_customer: bool) -> dict:
    case = get_or_create(conn, user_id, actor)
    if by_customer:
        _editable_by_customer(case)
    elif case["status"] in ("VERIFIED", "REJECTED"):
        raise ApiError(409, "not_editable", "Reopen the case before changing the declaration.")
    out = validate_declaration(conn, case["case_type"], data)
    token = crypto.encrypt(json.dumps(out, ensure_ascii=False), "kyc", str(case["case_id"]))
    conn.execute("UPDATE kyc_case SET declared_data = ?, pep_declared = ?, updated_at = ?, version = version + 1 WHERE case_id = ?",
                 (token, 1 if out.get("pep") else 0, _now(), case["case_id"]))
    _event(conn, case["case_id"], actor, "declaration_saved")
    _reopen_if_expired(conn, get_case(conn, user_id), actor)
    return {"saved": True}


# ------------------------------------------------------------------ documents

def documents_dir(cfg) -> Path:
    d = Path(cfg.database_path).resolve().parent / "kyc-documents"
    d.mkdir(parents=True, exist_ok=True)
    fileperm.restrict_dir(d)
    return d


def _sniff(data: bytes) -> str | None:
    for mime, sigs in SIGNATURES.items():
        if any(data.startswith(s) for s in sigs):
            return mime
    return None


def add_document(conn, user_id: str, doc_type: str, filename: str, data: bytes, expiry: str | None, actor: dict, cfg,
                 *, by_customer: bool) -> dict:
    case = get_or_create(conn, user_id, actor)
    if by_customer:
        _editable_by_customer(case)
    elif case["status"] in ("VERIFIED", "REJECTED"):
        raise ApiError(409, "not_editable", "Reopen the case before adding documents.")
    if doc_type not in DOC_TYPES[case["case_type"]]:
        raise bad_request("Unknown document type.", {"doc_type": ", ".join(DOC_TYPES[case["case_type"]])})
    if not data:
        raise bad_request("The file is empty.", {"file": "Choose a file."})
    if len(data) > cfg.kyc_doc_max_bytes:
        raise bad_request("The file is too large.", {"file": f"{cfg.kyc_doc_max_bytes // (1024 * 1024)} MB maximum."})
    mime = _sniff(data)
    if mime is None:  # the content decides, never the extension or the browser's Content-Type
        raise bad_request("Only PDF, JPEG and PNG files are accepted.", {"file": "PDF, JPEG or PNG."})
    if mime == "application/pdf" and (b"/JavaScript" in data or b"/JS " in data or b"/Launch" in data or b"/EmbeddedFile" in data):
        raise bad_request("PDF files with scripts, launch actions or embedded files are refused.", {"file": "Export a plain PDF."})
    e: dict = {}
    exp = _date(expiry, "document_expiry", e, past=False)
    if e:
        raise bad_request("Check the expiry date.", e)
    import hashlib
    sha = hashlib.sha256(data).hexdigest()
    name = re.sub(r"[^\w.\- ]", "_", Path(filename or "document").name)[:100] or "document"
    storage = secrets.token_hex(16) + ".bin"
    path = documents_dir(cfg) / storage
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(crypto.encrypt_bytes(data, "kyc-doc", storage))
    fileperm.restrict_file(tmp)
    tmp.replace(path)
    cur = conn.execute("""INSERT INTO kyc_document(case_id, doc_type, original_name, mime_type, size_bytes, sha256, storage_name,
                          uploaded_by, uploaded_at, document_expiry) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                       (case["case_id"], doc_type, name, mime, len(data), sha, storage, f"{actor['type']}:{actor.get('name') or ''}",
                        _now(), exp))
    _event(conn, case["case_id"], actor, "document_added", None, doc_type, name)
    if conn.execute("""SELECT 1 FROM kyc_document d JOIN kyc_case c ON c.case_id = d.case_id
                       WHERE d.sha256 = ? AND d.case_id != ? LIMIT 1""", (sha, case["case_id"])).fetchone():
        _event(conn, case["case_id"], {"type": "system"}, "duplicate_document", None, doc_type,
               "The same file was submitted for another customer.")
    _reopen_if_expired(conn, get_case(conn, user_id), actor)
    return {"document_id": cur.lastrowid, "mime_type": mime, "size_bytes": len(data), "sha256": sha}


def read_document(conn, document_id: int, cfg, *, case_id: int | None = None):
    q = "SELECT d.*, c.user_id FROM kyc_document d JOIN kyc_case c ON c.case_id = d.case_id WHERE d.document_id = ?"
    args: list = [document_id]
    if case_id is not None:
        q += " AND d.case_id = ?"
        args.append(case_id)
    d = conn.execute(q, args).fetchone()
    if d is None or d["purged_at"]:
        raise not_found("Document")
    blob = (documents_dir(cfg) / d["storage_name"]).read_bytes()
    return d, crypto.decrypt_bytes(blob, "kyc-doc", d["storage_name"])


def review_document(conn, document_id: int, verification: str, note: str | None, actor: dict, account_id: int) -> dict:
    if verification not in ("accepted", "rejected"):
        raise bad_request("accepted or rejected.")
    if verification == "rejected" and not (note or "").strip():
        raise bad_request("Say why the document is rejected.", {"note": "Required."})
    d = conn.execute("SELECT * FROM kyc_document WHERE document_id = ?", (document_id,)).fetchone()
    if d is None or d["purged_at"]:
        raise not_found("Document")
    conn.execute("UPDATE kyc_document SET verification = ?, verified_by = ?, verified_at = ?, verification_note = ? WHERE document_id = ?",
                 (verification, account_id, _now(), (note or "").strip()[:500] or None, document_id))
    _event(conn, d["case_id"], actor, "document_reviewed", d["verification"], verification, f"{d['doc_type']}: {note or ''}".strip())
    _refresh_document_check(conn, d["case_id"])
    return {"document_id": document_id, "verification": verification}


def _refresh_document_check(conn, case_id: int) -> str:
    case = conn.execute("SELECT * FROM kyc_case WHERE case_id = ?", (case_id,)).fetchone()
    docs = conn.execute("SELECT doc_type, verification FROM kyc_document WHERE case_id = ? AND purged_at IS NULL", (case_id,)).fetchall()
    accepted = {d["doc_type"] for d in docs if d["verification"] == "accepted"}
    if any(d["verification"] == "rejected" for d in docs) and not all(any(t in accepted for t in g) for g in REQUIRED_DOCS[case["case_type"]]):
        val = "rejected"
    elif all(any(t in accepted for t in g) for g in REQUIRED_DOCS[case["case_type"]]):
        val = "accepted"
    else:
        val = "not_checked"
    conn.execute("UPDATE kyc_case SET document_check = ?, updated_at = ? WHERE case_id = ?", (val, _now(), case_id))
    return val


# ------------------------------------------------------------------ KYB parties and beneficial owners

def add_party(conn, user_id: str, data: dict, actor: dict, *, by_customer: bool) -> dict:
    case = get_or_create(conn, user_id, actor)
    if case["case_type"] != "KYB":
        raise bad_request("Parties are only declared for companies.")
    if by_customer:
        _editable_by_customer(case)
    elif case["status"] in ("VERIFIED", "REJECTED"):
        raise ApiError(409, "not_editable", "Reopen the case before changing the parties.")
    e: dict = {}
    name = _text(data, "full_name", e, 160, True)
    roles = data.get("roles")
    if not isinstance(roles, list) or not roles or any(r not in ROLES for r in roles):
        e["roles"] = "One or more of: " + ", ".join(ROLES) + "."
    pct = data.get("ownership_pct")
    if pct not in (None, ""):
        try:
            pct = round(float(pct), 2)
            if not 0 <= pct <= 100:
                raise ValueError
        except (TypeError, ValueError):
            e["ownership_pct"] = "0 to 100."
    else:
        pct = None
    control = data.get("control_basis") or None
    if control is not None and control not in CONTROL:
        e["control_basis"] = ", ".join(CONTROL)
    birth = _date(data.get("birth_date"), "birth_date", e, past=True)
    nat = _text(data, "nationality", e, 60)
    idn = _text(data, "id_number", e, 32, False, r"[A-Za-z0-9\- ]{4,32}")
    if e:
        raise bad_request("Check the highlighted fields.", e)
    total = conn.execute("SELECT COALESCE(SUM(ownership_pct), 0) FROM kyb_party WHERE case_id = ? AND removed_at IS NULL",
                         (case["case_id"],)).fetchone()[0]
    if pct and total + pct > 100.0001:
        raise bad_request("Declared ownership would exceed 100%.", {"ownership_pct": f"{100 - total:.2f}% left."})
    cur = conn.execute("""INSERT INTO kyb_party(case_id, full_name, roles, ownership_pct, control_basis, birth_date, nationality, id_data,
                          is_pep_declared, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                       (case["case_id"], name, ",".join(sorted(set(roles))), pct, control, birth, nat,
                        crypto.encrypt(idn, "kyb-party", str(case["case_id"])) if idn else None,
                        1 if data.get("is_pep") else 0, _now()))
    _event(conn, case["case_id"], actor, "party_added", None, ",".join(roles), name)
    _reopen_if_expired(conn, get_case(conn, user_id), actor)
    return {"party_id": cur.lastrowid}


def remove_party(conn, user_id: str, party_id: int, actor: dict, *, by_customer: bool) -> None:
    case = get_case(conn, user_id)
    if case is None:
        raise not_found("Party")
    if by_customer:
        _editable_by_customer(case)
    p = conn.execute("SELECT * FROM kyb_party WHERE party_id = ? AND case_id = ? AND removed_at IS NULL",
                     (party_id, case["case_id"])).fetchone()
    if p is None:
        raise not_found("Party")
    conn.execute("UPDATE kyb_party SET removed_at = ? WHERE party_id = ?", (_now(), party_id))  # kept for the history
    _event(conn, case["case_id"], actor, "party_removed", p["roles"], None, p["full_name"])


def parties(conn, case, threshold: float, *, reveal: bool) -> dict:
    rows = conn.execute("SELECT * FROM kyb_party WHERE case_id = ? AND removed_at IS NULL ORDER BY party_id", (case["case_id"],)).fetchall()
    items = []
    for r in rows:
        roles = r["roles"].split(",")
        basis = None
        if (r["ownership_pct"] or 0) >= threshold:
            basis = "ownership"
        elif r["control_basis"] in ("voting_rights", "other_control"):
            basis = r["control_basis"]
        idn = crypto.decrypt(r["id_data"], "kyb-party", str(case["case_id"])) if r["id_data"] else None
        items.append({"party_id": r["party_id"], "full_name": r["full_name"], "roles": roles, "ownership_pct": r["ownership_pct"],
                      "control_basis": r["control_basis"], "birth_date": r["birth_date"] if reveal else None,
                      "nationality": r["nationality"], "id_number": (idn if reveal else ("•••" + idn[-3:] if idn else None)),
                      "is_pep_declared": bool(r["is_pep_declared"]), "is_ubo": basis is not None, "ubo_basis": basis})
    ubos = [p for p in items if p["is_ubo"]]
    fallback = False
    if not ubos:  # nobody reaches the threshold or controls otherwise: the senior managing officials are reported
        for p in items:
            if "director" in p["roles"] or "representative" in p["roles"]:
                p["is_ubo"], p["ubo_basis"] = True, "senior_manager"
                fallback = True
        ubos = [p for p in items if p["is_ubo"]]
    return {"items": items, "ubo_count": len(ubos), "ubo_fallback_senior_manager": fallback,
            "threshold_pct": threshold, "has_representative": any("representative" in p["roles"] for p in items),
            "ownership_declared_pct": round(sum(p["ownership_pct"] or 0 for p in items), 2)}


# ------------------------------------------------------------------ identity matching (automated, explainable)

def identity_matching(conn, case) -> dict:
    d = declared(case)
    fields = []
    if case["case_type"] == "KYC":
        p = conn.execute("SELECT * FROM p_user WHERE user_id = ?", (case["user_id"],)).fetchone()
        fields.append({"field": "first_name", "match": _norm(d.get("first_name")) == _norm(p["first_name"])})
        fields.append({"field": "last_name", "match": _norm(d.get("last_name")) == _norm(p["last_name"])})
        if d.get("document_type") == "national_id":
            fields.append({"field": "document_number",
                           "match": re.sub(r"\W", "", d.get("document_number") or "").upper() == re.sub(r"\W", "", p["id_number"] or "").upper()})
    else:
        o = conn.execute("SELECT * FROM org_user WHERE user_id = ?", (case["user_id"],)).fetchone()
        ln, cn = _norm(d.get("legal_name")), _norm(o["commercial_name"])
        fields.append({"field": "legal_name", "match": bool(ln and cn and (ln == cn or cn in ln or ln in cn))})
        fields.append({"field": "tax_id_number",
                       "match": re.sub(r"\W", "", d.get("tax_id_number") or "").upper() == re.sub(r"\W", "", o["tax_id_number"] or "").upper()})
        fields.append({"field": "legal_form", "match": (d.get("legal_form") or "") == (o["legal_form"] or "")})
    dup = conn.execute("""SELECT COUNT(*) FROM kyc_document d WHERE d.case_id = ? AND EXISTS (
                            SELECT 1 FROM kyc_document o WHERE o.sha256 = d.sha256 AND o.case_id != d.case_id)""",
                       (case["case_id"],)).fetchone()[0]
    result = "match" if all(f["match"] for f in fields) else "mismatch"
    return {"result": result, "fields": fields, "duplicate_documents": dup}


# ------------------------------------------------------------------ submission and decisions

def missing(conn, case, cfg) -> list[str]:
    out = []
    if not case["declared_data"]:
        out.append("declaration")
    types = {r[0] for r in conn.execute("SELECT doc_type FROM kyc_document WHERE case_id = ? AND purged_at IS NULL AND verification != 'rejected'",
                                        (case["case_id"],))}
    for group in REQUIRED_DOCS[case["case_type"]]:
        if not any(t in types for t in group):
            out.append("document:" + "|".join(group))
    if case["address_check"] == "required" and "proof_of_address" not in types and case["case_type"] == "KYC":
        out.append("document:proof_of_address")
    if case["case_type"] == "KYB":
        p = parties(conn, case, cfg.ubo_threshold_pct, reveal=False)
        if not p["has_representative"]:
            out.append("party:representative")
        if not p["ubo_count"]:
            out.append("party:beneficial_owner")
    return out


def submit(conn, user_id: str, actor: dict, cfg, *, by_customer: bool) -> dict:
    case = get_case(conn, user_id)
    if case is None:
        raise ApiError(409, "incomplete", "Fill in your details first.")
    if by_customer:
        _editable_by_customer(case)
    elif case["status"] not in ("PENDING", "EXPIRED"):
        raise ApiError(409, "not_pending", "Only a pending case can be submitted.")
    gaps = missing(conn, case, cfg)
    if gaps:
        raise ApiError(409, "incomplete", "Some information or documents are missing.", {"missing": ", ".join(gaps)})
    m = identity_matching(conn, case)
    conn.execute("UPDATE kyc_case SET identity_check = ?, submitted_at = ?, info_request = NULL WHERE case_id = ?",
                 (m["result"], _now(), case["case_id"]))
    _event(conn, case["case_id"], {"type": "system"}, "identity_matching", None, m["result"],
           "; ".join(f"{f['field'].replace('_', ' ')}: {'match' if f['match'] else 'MISMATCH'}" for f in m["fields"])
           + (f" · {m['duplicate_documents']} document(s) also used by another customer" if m["duplicate_documents"] else ""))
    sc = screening.screen_case(conn, get_case(conn, user_id), cfg.screening_threshold)
    _event(conn, case["case_id"], {"type": "system"}, "screening", None, sc["status"],
           "lists: " + (", ".join(sc["lists"]) or "none loaded"))
    flags = []
    if m["result"] != "match":
        flags.append("identity mismatch")
    if m["duplicate_documents"]:
        flags.append("document also used by another customer")
    if sc["status"] in ("potential_match", "confirmed_match"):
        flags.append("screening match")
    if case["pep_declared"]:
        flags.append("PEP declared")
    to = "NEEDS_REVIEW" if flags else "IN_REVIEW"
    _set_status(conn, get_case(conn, user_id), to, actor, "; ".join(flags) or "Submitted")
    return {"status": to, "flags": flags, "identity_check": m["result"], "screening_status": sc["status"]}


def set_address_check(conn, user_id: str, value: str, note: str | None, actor: dict) -> None:
    if value not in ("not_required", "required", "accepted", "rejected"):
        raise bad_request("not_required, required, accepted or rejected.")
    case = get_case(conn, user_id)
    if case is None:
        raise not_found("Verification case")
    conn.execute("UPDATE kyc_case SET address_check = ?, updated_at = ? WHERE case_id = ?", (value, _now(), case["case_id"]))
    _event(conn, case["case_id"], actor, "address_check", case["address_check"], value, note)


def decide(conn, user_id: str, data: dict, actor: dict, account_id: int, cfg) -> dict:
    out = _decide(conn, user_id, data, actor, account_id, cfg)
    case = get_case(conn, user_id)
    bank = conn.execute("SELECT bank_id FROM staff_account WHERE account_id = ?", (account_id,)).fetchone()
    if data.get("decision") in ("VERIFIED", "REJECTED"):  # which bank decided (NULL = platform staff)
        conn.execute("UPDATE kyc_case SET decided_bank_id = ? WHERE case_id = ?", (bank["bank_id"] if bank else None, case["case_id"]))
    from . import notify
    word = "KYB" if case["case_type"] == "KYB" else "identity"
    if out["status"] == "VERIFIED":
        notify.notify(conn, user_id, "verification", f"Your {word} verification is approved",
                      "Your account is active. " + ("You can now sell your products and services." if case["case_type"] == "KYB"
                                                    else "You can now make payments."), ref_type="kyc", ref_id=str(case["case_id"]), cfg=cfg)
    elif out["status"] == "REJECTED":
        notify.notify(conn, user_id, "verification", f"Your {word} verification was not approved",
                      "Reason: " + (case["decision_note"] or "-"), ref_type="kyc", ref_id=str(case["case_id"]), cfg=cfg)
    elif data.get("decision") == "REQUEST_INFO":
        notify.notify(conn, user_id, "verification", "Your bank needs more information",
                      case["info_request"] or "", ref_type="kyc", ref_id=str(case["case_id"]), cfg=cfg)
    return out


def _decide(conn, user_id: str, data: dict, actor: dict, account_id: int, cfg) -> dict:
    case = get_case(conn, user_id)
    if case is None:
        raise not_found("Verification case")
    decision = data.get("decision")
    note = (data.get("note") or "").strip()[:1000]
    if decision == "VERIFIED":
        if case["status"] not in ("IN_REVIEW", "NEEDS_REVIEW"):
            raise ApiError(409, "not_in_review", "Only a submitted case can be verified.")
        problems = {}
        if case["identity_check"] != "match":
            problems["identity_check"] = "The declaration does not match the customer record."
        if case["document_check"] != "accepted":
            problems["document_check"] = "Accept the required documents first."
        if case["address_check"] in ("required", "rejected"):
            problems["address_check"] = "The address has not been verified."
        sc = screening.case_status(conn, case["case_id"])
        if sc == "confirmed_match":
            problems["screening"] = "A sanctions match is confirmed: the case cannot be verified."
        elif sc == "potential_match":
            problems["screening"] = "Review the potential screening matches first."
        elif sc == "not_screened" and not (data.get("screening_ack") or "").strip():
            problems["screening_ack"] = "No sanctions list is loaded: describe the manual screening you performed."
        if case["case_type"] == "KYB":
            p = parties(conn, case, cfg.ubo_threshold_pct, reveal=False)
            if not p["ubo_count"] or not p["has_representative"]:
                problems["parties"] = "Beneficial owners and a legal representative must be identified."
        level = data.get("reviewer_risk_level")
        if level not in RISK_LEVELS:
            problems["reviewer_risk_level"] = "Your risk classification: LOW, MEDIUM, HIGH or CRITICAL."
        if problems:
            raise ApiError(409, "cannot_verify", "The case cannot be verified yet.", problems)
        now = now_utc()
        expires = _add_months(now, EXPIRY_MONTHS[level])
        d = declared(case)
        if d.get("document_expiry") and d["document_expiry"] < expires.date().isoformat():
            expires = datetime.fromisoformat(d["document_expiry"] + "T00:00:00")
        full_note = note + (f" · Manual screening: {data['screening_ack'].strip()[:500]}" if sc == "not_screened" else "")
        _set_status(conn, case, "VERIFIED", actor, full_note or "Verified", decided_at=iso(now), decided_by=account_id,
                    decision_note=full_note or None, reviewer_risk_level=level, expires_at=iso(expires))
        _retention(conn, case["case_id"], now, cfg)
        if case["case_type"] == "KYB":  # the location declared at registration was part of what the reviewer approved
            from . import geo
            geo.accept_pending_for(conn, user_id, f"staff:{account_id}")
    elif decision == "REJECTED":
        if case["status"] not in ("IN_REVIEW", "NEEDS_REVIEW", "PENDING"):
            raise ApiError(409, "not_in_review", "This case cannot be rejected in its current state.")
        if not note:
            raise bad_request("Give the reason for the rejection.", {"note": "Required."})
        now = now_utc()
        _set_status(conn, case, "REJECTED", actor, note, decided_at=iso(now), decided_by=account_id, decision_note=note,
                    reviewer_risk_level=data.get("reviewer_risk_level") if data.get("reviewer_risk_level") in RISK_LEVELS else None)
        _retention(conn, case["case_id"], now, cfg)
    elif decision == "REQUEST_INFO":
        if case["status"] not in ("IN_REVIEW", "NEEDS_REVIEW"):
            raise ApiError(409, "not_in_review", "Information can only be requested on a submitted case.")
        msg = (data.get("message") or "").strip()[:500]
        if not msg:
            raise bad_request("Tell the customer what is needed.", {"message": "Required."})
        _set_status(conn, case, "PENDING", actor, msg, info_request=msg)
    elif decision == "REOPEN":
        if case["status"] not in ("VERIFIED", "REJECTED", "EXPIRED"):
            raise ApiError(409, "not_closed", "Only a verified, rejected or expired case can be reopened.")
        if not note:
            raise bad_request("Say why the case is reopened.", {"note": "Required."})
        _set_status(conn, case, "PENDING", actor, note, identity_check="not_checked")
    else:
        raise bad_request("Unknown decision.", {"decision": "VERIFIED, REJECTED, REQUEST_INFO or REOPEN"})
    return {"status": get_case(conn, user_id)["status"]}


def _retention(conn, case_id: int, when: datetime, cfg) -> None:
    until = _add_months(when, 12 * cfg.kyc_retention_years).date().isoformat()
    conn.execute("UPDATE kyc_document SET retention_until = ? WHERE case_id = ? AND purged_at IS NULL", (until, case_id))


def flag_for_review(conn, case_id: int, reason: str) -> None:
    """System escalation (e.g. a sanctions match confirmed after verification)."""
    case = conn.execute("SELECT * FROM kyc_case WHERE case_id = ?", (case_id,)).fetchone()
    if case and case["status"] in ("IN_REVIEW", "VERIFIED", "PENDING"):
        _set_status(conn, case, "NEEDS_REVIEW", {"type": "system"}, reason)


def expire_due(conn) -> dict:
    """Scheduler: verifications past their expiry date (or whose identity document expired)."""
    today = now_utc().date().isoformat()
    n = 0
    for case in conn.execute("SELECT * FROM kyc_case WHERE status = 'VERIFIED'").fetchall():
        reason = None
        if case["expires_at"] and case["expires_at"][:10] <= today:
            reason = "Periodic review due"
        elif declared(case).get("document_expiry") and declared(case)["document_expiry"] <= today:
            reason = "Identity document expired"
        if reason:
            _set_status(conn, case, "EXPIRED", {"type": "system"}, reason)
            n += 1
    return {"expired": n}


def purge_candidates(conn) -> list:
    """Documents past retention that are no longer needed: case rejected / expired, document
    rejected, or superseded by a newer accepted document of the same type."""
    today = now_utc().date().isoformat()
    return conn.execute(
        """SELECT d.* FROM kyc_document d JOIN kyc_case c ON c.case_id = d.case_id
           WHERE d.purged_at IS NULL AND d.retention_until IS NOT NULL AND d.retention_until < ?
             AND (c.status IN ('REJECTED', 'EXPIRED') OR d.verification = 'rejected'
                  OR EXISTS (SELECT 1 FROM kyc_document n WHERE n.case_id = d.case_id AND n.doc_type = d.doc_type
                             AND n.verification = 'accepted' AND n.document_id > d.document_id AND n.purged_at IS NULL))""",
        (today,)).fetchall()


def purge(conn, cfg, rows) -> int:
    n = 0
    for d in rows:
        p = documents_dir(cfg) / d["storage_name"]
        if p.exists():
            p.unlink()
        conn.execute("UPDATE kyc_document SET purged_at = ? WHERE document_id = ?", (_now(), d["document_id"]))
        _event(conn, d["case_id"], {"type": "system"}, "document_purged", d["doc_type"], None, "Retention period over")
        n += 1
    return n


# ------------------------------------------------------------------ views

def _docs(conn, case_id: int, *, staff: bool) -> list[dict]:
    rows = conn.execute("""SELECT d.*, s.username AS verified_by_name FROM kyc_document d LEFT JOIN staff_account s ON s.account_id = d.verified_by
                           WHERE d.case_id = ? ORDER BY d.document_id DESC""", (case_id,)).fetchall()
    out = []
    for r in rows:
        item = {"document_id": r["document_id"], "doc_type": r["doc_type"], "original_name": r["original_name"],
                "mime_type": r["mime_type"], "size_bytes": r["size_bytes"], "uploaded_at": r["uploaded_at"],
                "verification": r["verification"], "document_expiry": r["document_expiry"], "purged": bool(r["purged_at"])}
        if staff:
            item.update(sha256=r["sha256"], uploaded_by=r["uploaded_by"].split(":")[0], verified_by=r["verified_by_name"],
                        verified_at=r["verified_at"], verification_note=r["verification_note"], retention_until=r["retention_until"])
        out.append(item)
    return out


def _mask_declaration(d: dict) -> dict:
    out = {}
    for k, v in d.items():
        if k in ("document_number", "registration_number", "tax_id_number") and v:
            out[k] = "•••" + str(v)[-3:]
        elif k in ("birth_date", "address", "birth_place", "source_of_funds") and v:
            out[k] = "•••"
        else:
            out[k] = v
    return out


def customer_view(conn, user_id: str, cfg) -> dict:
    case = get_case(conn, user_id)
    t = users_svc.type_of(conn, user_id)
    case_type = "KYC" if t == "P" else "KYB"
    if case is None:
        return {"case": None, "case_type": case_type, "doc_types": list(DOC_TYPES[case_type]),
                "required_documents": [list(g) for g in REQUIRED_DOCS[case_type]]}
    d = declared(case)
    out = {"case": {"status": case["status"], "case_type": case["case_type"], "submitted_at": case["submitted_at"],
                    "decided_at": case["decided_at"], "expires_at": case["expires_at"], "info_request": case["info_request"],
                    "decision_note": case["decision_note"] if case["status"] == "REJECTED" else None,  # the reason, for the applicant
                    "address_proof_required": case["address_check"] == "required" and case["case_type"] == "KYC",
                    "declaration": d, "editable": case["status"] in ("PENDING", "EXPIRED"),
                    "missing": missing(conn, case, cfg) if case["status"] in ("PENDING", "EXPIRED") else []},
           "case_type": case["case_type"], "doc_types": list(DOC_TYPES[case["case_type"]]),
           "required_documents": [list(g) for g in REQUIRED_DOCS[case["case_type"]]],
           "documents": _docs(conn, case["case_id"], staff=False),
           "history": [{"event": r["event"], "to": r["to_value"], "at": r["created_at"]} for r in conn.execute(
               "SELECT event, to_value, created_at FROM kyc_event WHERE case_id = ? AND event IN ('opened', 'status', 'document_added', 'declaration_saved') "
               "ORDER BY event_id DESC LIMIT 30", (case["case_id"],))]}
    if case["case_type"] == "KYB":
        out["parties"] = parties(conn, case, cfg.ubo_threshold_pct, reveal=True)
    return out


def staff_view(conn, user_id: str, cfg, *, reveal: bool) -> dict:
    case = get_case(conn, user_id)
    t = users_svc.type_of(conn, user_id)
    if case is None:
        return {"case": None, "case_type": "KYC" if t == "P" else ("KYB" if t == "ORG" else None)}
    d = declared(case)
    sc = screening.hits(conn, case["case_id"])
    decided_by = conn.execute("SELECT username FROM staff_account WHERE account_id = ?", (case["decided_by"],)).fetchone() if case["decided_by"] else None
    out = {"case": {k: case[k] for k in ("case_id", "user_id", "case_type", "status", "identity_check", "document_check", "address_check",
                                         "screening_status", "screened_at", "submitted_at", "decided_at", "decision_note",
                                         "reviewer_risk_level", "info_request", "expires_at", "created_at", "updated_at", "version")}
           | {"pep_declared": bool(case["pep_declared"]), "pep_confirmed": screening.pep_confirmed(conn, case["case_id"]),
              "decided_by": decided_by["username"] if decided_by else None,
              "declaration": d if reveal else _mask_declaration(d), "revealed": reveal,
              "missing": missing(conn, case, cfg)},
           "documents": _docs(conn, case["case_id"], staff=True),
           "screening": {"hits": sc, "lists": sorted(screening.active_types(conn))},
           "identity_matching": identity_matching(conn, case) if case["declared_data"] else None,
           "history": [dict(r) for r in conn.execute(
               "SELECT event, actor_type, actor, from_value, to_value, note, created_at FROM kyc_event WHERE case_id = ? ORDER BY event_id DESC",
               (case["case_id"],))]}
    if case["case_type"] == "KYB":
        out["parties"] = parties(conn, case, cfg.ubo_threshold_pct, reveal=reveal)
        from . import geo
        out["location"] = geo.seller_view(conn, user_id)
    return out


def list_cases(conn, args, bank: str | None) -> dict:
    from ..validation import page_params
    page, size = page_params(args)
    where, params = [], []
    if bank:
        where.append('u.bank_id = ?')
        params.append(bank)
    if args.get("status") in STATUSES:
        where.append("c.status = ?")
        params.append(args["status"])
    elif args.get("status") == "open":
        where.append("c.status IN ('IN_REVIEW', 'NEEDS_REVIEW')")
    if args.get("type") in ("KYC", "KYB"):
        where.append("c.case_type = ?")
        params.append(args["type"])
    if args.get("screening") in ("not_screened", "clear", "potential_match", "confirmed_match"):
        where.append("c.screening_status = ?")
        params.append(args["screening"])
    if args.get("q"):
        person = "(p.first_name || ' ' || p.last_name LIKE ? AND c.status IN ('IN_REVIEW', 'NEEDS_REVIEW'))" if privacy.on() \
            else "p.first_name || ' ' || p.last_name LIKE ?"
        uid = "(o.user_id IS NOT NULL AND c.user_id LIKE ?)" if privacy.on() else "c.user_id LIKE ?"
        where.append(f"({uid} OR {person} OR o.commercial_name LIKE ?)")
        params += [f"%{args['q'].strip()[:60]}%"] * 3
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    base = f"""FROM kyc_case c JOIN "user" u ON u.user_id = c.user_id LEFT JOIN p_user p ON p.user_id = c.user_id
               LEFT JOIN org_user o ON o.user_id = c.user_id {clause}"""
    total = conn.execute(f"SELECT COUNT(*) {base}", params).fetchone()[0]  # noqa: S608 - fixed clauses
    rows = conn.execute(f"""SELECT c.case_id, c.user_id, c.case_type, c.status, c.identity_check, c.document_check, c.screening_status,
                                   c.pep_declared, c.submitted_at, c.decided_at, c.expires_at, c.reviewer_risk_level, c.updated_at,
                                   COALESCE(o.commercial_name, p.first_name || ' ' || p.last_name) AS name
                            {base} ORDER BY CASE c.status WHEN 'NEEDS_REVIEW' THEN 0 WHEN 'IN_REVIEW' THEN 1 ELSE 2 END,
                                     c.updated_at DESC LIMIT ? OFFSET ?""", params + [size, (page - 1) * size]).fetchall()  # noqa: S608
    counts = {r["status"]: r["n"] for r in conn.execute(
        f"""SELECT c.status, COUNT(*) n FROM kyc_case c JOIN "user" u ON u.user_id = c.user_id {"WHERE u.bank_id = ?" if bank else ""}
            GROUP BY c.status""", [bank] if bank else [])}  # noqa: S608
    items = [dict(r) | {"pep_declared": bool(r["pep_declared"])} for r in rows]
    if privacy.on():
        for it in items:
            if it["case_type"] == "KYC":
                if it["status"] not in privacy.OPEN_CASE:  # decided or not submitted: the fact, not the person
                    it |= {"name": None, "private": True, "pep_declared": None, "screening_status": None, "reviewer_risk_level": None}
                it["user_id"] = privacy.ref_of(conn, it["user_id"])
    return {"items": items, "total": total, "page": page, "page_size": size, "status_counts": counts}
