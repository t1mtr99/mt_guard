"""Bulk CSV import of the seven entities of the official schema:
USER, ORG_USER, P_USER, PRODUCT, QR_CODE, DEVICE, TRANSACTION.

Templates use the official column names. The database keeps its own column names; each official
name (and the older name used by previous templates) is mapped explicitly below, so nothing is
renamed in the database. Every row goes through the same validation as the API; a file is
imported all-or-nothing; dry_run validates and returns a preview without writing."""
from __future__ import annotations

import csv
import difflib
import hashlib
import io
import json

from ..errors import ApiError, bad_request
from ..security import iso, now_utc
from . import catalog, devices, transactions, users

# For each entity:
#   template  - official columns, in order (the CSV template)
#   required  - official columns that must be present as headers
#   aliases   - other accepted header -> official column (older templates / database names)
#   extra     - columns of the database that are not in the official list but are accepted
#               (they carry AML information); listed in the spec so they are never silently dropped
ENTITIES = {
    "users": {
        "label": "USER", "key": "bank_acount_nuber",
        "template": ["bank_acount_nuber", "phone_number", "email", "avg_transaction_amount", "transaction_rate_per_day", "usual_locations"],
        "required": ["bank_acount_nuber"],
        "aliases": {"bank_account_number": "bank_acount_nuber", "bank_account_nuber": "bank_acount_nuber"},
        "extra": ["user_id", "first_name", "last_name", "id_number", "residence", "tax_id_number", "commercial_name", "legal_form", "location"],
        "note": "The bank account number becomes the user's identifier. Whether the user is a person or an organization "
                "is decided by the next files: a row in P_USER makes it a person, a row in ORG_USER an organization "
                "(never both). usual_locations: a user has one usual location; when the file lists several "
                "(separated by |), the first one is kept. "
                "avg_transaction_amount in DZD and transaction_rate_per_day are kept as reference values; the platform computes "
                "its own from the transactions. Then import ORG_USER / P_USER.",
    },
    "org_users": {
        "label": "ORG_USER", "key": "NIF",
        "template": ["NIF", "commercial_name", "legal_form", "location", "user_id"],
        "required": ["NIF", "commercial_name", "legal_form", "user_id"],
        "aliases": {"tax_id_number": "NIF", "nif": "NIF"},
        "extra": [],
        "note": "user_id: the bank_acount_nuber of a USER imported first; this row makes it an organization. legal_form: a code defined in Settings (e.g. SARL).",
    },
    "p_users": {
        "label": "P_USER", "key": "NIN",
        "template": ["NIN", "first_name", "last_name", "residence", "user_id"],
        "required": ["NIN", "first_name", "last_name", "user_id"],
        "aliases": {"id_number": "NIN", "nin": "NIN"},
        "extra": [],
        "note": "user_id: the bank_acount_nuber of a USER imported first; this row makes it a person.",
    },
    "products": {
        "label": "PRODUCT", "key": "product_id",
        "template": ["product_id", "type", "name", "max_price", "stock_quantity", "expires_at"],
        "required": ["name"],
        "aliases": {"price": "max_price"},
        "extra": ["category", "payment_purpose", "is_recurring"],
        "note": "max_price in DZD (e.g. 1500.00). product_id optional (generated when empty). stock_quantity: units available, "
                "empty = not tracked. expires_at: YYYY-MM-DDTHH:MM, empty = no expiry. Each available product gets its QR code automatically.",
    },
    "qr_codes": {
        "label": "QR_CODE", "key": "qr_code_id",
        "template": ["qr_code_id", "qr_status", "qr_exipiration", "qr_reuse_count"],
        "required": ["qr_status"],
        "aliases": {"qr_expiration": "qr_exipiration"},
        "extra": [],
        "note": "qr_exipiration: YYYY-MM-DDTHH:MM[:SS]. qr_reuse_count: whole number >= 0, kept as a reference value; the platform counts "
                "the payments made with each code itself.",
    },
    "devices": {
        "label": "DEVICE", "key": "device_id",
        "template": ["device_id", "device_IP", "device_location"],
        "required": ["device_id", "device_IP", "device_location"],
        "aliases": {},
        "extra": [],
        "note": "device_id: positive whole number, unique. device_IP: IPv4 or IPv6 address. device_location: city / wilaya. "
                "Existing devices are never overwritten: a device_id that already exists is reported as an error.",
    },
    "transactions": {
        "label": "TRANSACTION", "key": "transaction_ID",
        "template": ["transaction_ID", "transaction_type", "transaction_date", "transaction_time", "transaction_amount",
                     "device_id", "pr_code_id", "sender_id", "receiver_id", "product_id"],
        "required": ["transaction_date", "transaction_time", "transaction_amount", "sender_id", "receiver_id"],
        "aliases": {"transaction_id": "transaction_ID", "qr_code_id": "pr_code_id"},
        "extra": ["ip", "transaction_location", "transaction_status", "status_reason"],
        "note": "Import USER, ORG_USER / P_USER, PRODUCT, QR_CODE and DEVICE first: every reference must already exist. "
                "sender_id / receiver_id: bank_acount_nuber (or user_id) of a USER. device_id: a registered DEVICE. pr_code_id: a QR_CODE. "
                "product_id, device_id and pr_code_id are optional (a transaction need not concern a product). "
                "transaction_date YYYY-MM-DD, transaction_time HH:MM[:SS], transaction_amount in DZD. "
                "Also accepted: ip, transaction_location, transaction_status (REVIEW, REJECTED or BLOCKED; never APPROVED), status_reason.",
    },
}
ORDER = ["users", "org_users", "p_users", "products", "qr_codes", "devices", "transactions"]

# Seller import (portal, verified business accounts only). Same parser, same validation as PRODUCT;
# the server sets the owner and the identifier, so a seller can never write another seller's product.
SELLER_ENTITY = "seller_products"
ENTITIES[SELLER_ENTITY] = {
    "label": "PRODUCT", "key": "name",
    "template": ["name", "type", "price", "stock_quantity", "expires_at", "category", "description"],
    "required": ["name", "type", "price"],
    "aliases": {"max_price": "price", "unit_price": "price", "quantity": "stock_quantity"},
    "extra": [],
    "note": "type: product or service. price: unit price in DZD (e.g. 1500.00). stock_quantity: units available, empty = not tracked "
            "(usual for services). expires_at: YYYY-MM-DDTHH:MM, empty = no expiry. description: up to 1000 characters. "
            "A name you already sell (or given twice in the file) is reported as a duplicate.",
}
MAX_ERRORS = 50
PREVIEW_ROWS = 10


def template(entity: str) -> str:
    spec = ENTITIES.get(entity)
    if not spec:
        raise bad_request("Unknown entity.")
    return ",".join(spec["template"]) + "\n"


def spec_public() -> dict:
    return {k: {"label": v["label"], "columns": v["template"], "required": v["required"], "also_accepted": v["extra"],
                "aliases": v["aliases"], "note": v["note"]} for k, v in ((k, ENTITIES[k]) for k in ORDER)}


def _known(spec) -> dict:
    """lower-case header -> official/extra column name"""
    m = {c.lower(): c for c in spec["template"] + spec["extra"]}
    m.update({a.lower(): t for a, t in spec["aliases"].items()})
    return m


def _payload(entity: str, r: dict, conn) -> dict:
    """Official row -> the payload of the existing service functions (database names)."""
    g = r.get
    if entity == "users":
        base = {"user_id": g("user_id"), "bank_account_number": g("bank_acount_nuber"), "phone_number": g("phone_number"),
                "email": g("email"), "usual_locations": [x for x in (g("usual_locations") or "").split("|") if x.strip()][:1],
                "avg_transaction_amount": g("avg_transaction_amount"), "transaction_rate_per_day": g("transaction_rate_per_day")}
        return base
    if entity == "org_users":
        return {"user_id": g("user_id"), "tax_id_number": g("NIF"), "commercial_name": g("commercial_name"),
                "legal_form": g("legal_form"), "location": g("location")}
    if entity == "p_users":
        return {"user_id": g("user_id"), "id_number": g("NIN"), "first_name": g("first_name"), "last_name": g("last_name"),
                "residence": g("residence")}
    if entity == SELLER_ENTITY:
        return {"type": (g("type") or "").lower() or None, "name": g("name"), "max_price": g("price"),
                "stock_quantity": g("stock_quantity"), "expires_at": g("expires_at"), "category": g("category"),
                "description": g("description")}
    if entity == "products":
        out = {"product_id": g("product_id"), "type": g("type"), "name": g("name"), "max_price": g("max_price"),
               "stock_quantity": g("stock_quantity"), "expires_at": g("expires_at")}
        for k in ("category", "payment_purpose", "is_recurring"):  # older files: kept, not dropped
            if k in r:
                out[k] = g(k)
        return out
    if entity == "qr_codes":
        return {"qr_code_id": g("qr_code_id"), "qr_status": g("qr_status"), "qr_expiration": g("qr_exipiration"),
                "qr_reuse_count": g("qr_reuse_count")}
    if entity == "devices":
        return {k: g(k) for k in ("device_id", "device_IP", "device_location")}
    # transactions: users may be referenced by bank account number (official key) or user_id
    sender = users.resolve_user(conn, g("sender_id")) or g("sender_id")
    receiver = users.resolve_user(conn, g("receiver_id")) or g("receiver_id")
    out = {"transaction_id": g("transaction_ID"), "transaction_type": g("transaction_type"), "transaction_date": g("transaction_date"),
           "transaction_time": g("transaction_time"), "transaction_amount": g("transaction_amount"), "device_id": g("device_id"),
           "qr_code_id": g("pr_code_id"), "sender_id": sender, "receiver_id": receiver, "product_id": g("product_id")}
    for k in ("ip", "transaction_location", "transaction_status", "status_reason"):
        out[k] = g(k)
    return out


def _create(conn, entity: str, payload: dict, *, actor_id, bank, seller_id=None) -> None:
    if entity == SELLER_ENTITY:
        pid = catalog.create_product(conn, payload, seller_id=seller_id)
        conn.execute("""INSERT INTO product_ownership_event(product_id, seller_id, event, actor_type, actor)
                        VALUES (?,?,?,?,?)""", (pid, seller_id, "imported_by_seller", "customer", seller_id))
    elif entity == "users":
        users.create_user_record(conn, payload, bank)
    elif entity == "org_users":
        users.add_subtype(conn, "ORG", payload)
    elif entity == "p_users":
        users.add_subtype(conn, "P", payload)
    elif entity == "products":
        catalog.create_product(conn, payload, actor_id=actor_id)
    elif entity == "qr_codes":
        qid = catalog.create_qr(conn, payload)
        ref = payload.get("qr_reuse_count")
        if ref not in (None, ""):
            conn.execute("UPDATE qr_code SET qr_reuse_count_ref = ? WHERE qr_code_id = ?", (int(ref), qid))
    elif entity == "devices":
        devices.create_device(conn, payload)
    else:
        transactions.create_transaction(conn, payload, score=False, actor_id=actor_id, origin="import")


def _precheck(entity: str, r: dict) -> dict:
    """Type checks that the service functions do not do in the import's terms."""
    errs = {}
    if entity == "qr_codes" and r.get("qr_reuse_count") not in (None, ""):
        v = str(r["qr_reuse_count"]).strip()
        if not v.isdigit() or int(v) > 10**9:
            errs["qr_reuse_count"] = "A whole number, 0 or more."
    if entity == SELLER_ENTITY:
        if (r.get("type") or "").lower() not in ("product", "service"):
            errs["type"] = "product or service."
        try:
            if r.get("price") in (None, "") or float(str(r["price"]).replace(" ", "")) <= 0:
                errs["price"] = "Required: the unit price in DZD, above 0."
        except ValueError:
            errs["price"] = "A number in DZD, e.g. 1500.00."
        if r.get("description") and len(r["description"]) > 1000:
            errs["description"] = "1000 characters at most."
    return errs


MAX_ROWS = 200_000
MAX_FIELD = 4096


def run(conn, entity: str, raw: bytes, *, dry_run: bool, actor_id: int | None = None, filename: str | None = None,
        bank: str | None = None, seller_id: str | None = None) -> dict:
    """Validate (dry run) or import a CSV in one all-or-nothing transaction, and log the attempt."""
    spec = ENTITIES.get(entity)
    if not spec or (entity == SELLER_ENTITY) != bool(seller_id):  # sellers import their products only, staff never this one
        raise bad_request("Unknown entity.", {"entity": f"Use one of: {', '.join(ORDER)}."})
    if b"\x00" in raw[:8192]:
        raise bad_request("This is not a text CSV file.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise bad_request("The file must be UTF-8 encoded CSV.") from None
    csv.field_size_limit(MAX_FIELD)
    # The same file cannot be imported twice (rows without an id, e.g. transactions, would be duplicated).
    sha = hashlib.sha256(raw).hexdigest()
    previous = conn.execute("SELECT created_at FROM import_log WHERE entity = ? AND file_sha256 = ? AND committed = 1 "
                            "AND seller_id IS ? ORDER BY import_id DESC LIMIT 1", (entity, sha, seller_id)).fetchone()
    if previous and not dry_run:
        raise ApiError(409, "already_imported", "This exact file was already imported. Nothing was changed.",
                       {"file": f"Imported on {previous['created_at']}."})
    result = _run(conn, entity, spec, text, dry_run=dry_run, actor_id=actor_id, bank=bank, seller_id=seller_id)
    if previous:
        result["already_imported_at"] = previous["created_at"]
    analysis = None
    if result["committed"] and entity == "transactions":
        from ..detection import engine
        analysis = engine.scan_all(conn, only_unscored=True)  # imported rows are analysed immediately
        result["analysis"] = analysis
    conn.execute(
        "INSERT INTO import_log(entity, filename, file_sha256, file_bytes, rows_total, rows_valid, rows_rejected, dry_run, committed,"
        " errors, analysis, account_id, created_at, seller_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (entity, (filename or "")[:200] or None, hashlib.sha256(raw).hexdigest(), len(raw), result["rows_total"], result["rows_valid"],
         len(result["errors"]), int(dry_run), int(result["committed"]), json.dumps(result["errors"][:20], ensure_ascii=False),
         json.dumps(analysis) if analysis else None, actor_id, iso(now_utc()), seller_id))
    return result


def _run(conn, entity: str, spec: dict, text: str, *, dry_run: bool, actor_id, bank, seller_id=None) -> dict:
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    known = _known(spec)
    raw_header = [h.strip() for h in (reader.fieldnames or [])]
    header, mapping, unknown = [], {}, []
    for h in raw_header:
        target = known.get(h.lower())
        if target:
            mapping[h] = target
            header.append(target)
        else:
            close = difflib.get_close_matches(h.lower(), list(known), n=1, cutoff=0.75)
            unknown.append({"column": h, "suggestion": known[close[0]] if close else None,
                            "action": (f"Rename the column to {known[close[0]]}" if close else
                                       "Not part of the schema: its values are NOT imported. Remove the column or tell us where it belongs.")})
            header.append(f"__unknown__{h}")
    dupes = sorted({h for h in header if header.count(h) > 1 and not h.startswith("__unknown__")})
    if dupes:
        raise bad_request(f"Column(s) given twice: {', '.join(dupes)}.", {"columns": "Each column once (an official name and its alias count as the same column)."})
    reader.fieldnames = header
    missing = [c for c in spec["required"] if c not in header]
    if missing:
        raise bad_request(f"Missing required column(s): {', '.join(missing)}.",
                          {"columns": f"Template: {', '.join(spec['template'])}"})
    legacy_users = entity == "users" and any(c in header for c in ("first_name", "commercial_name"))

    errors, created, total, preview = [], 0, 0, []
    seen: dict[str, int] = {}
    key = spec["key"]
    conn.execute("BEGIN IMMEDIATE")
    try:
        for i, row in enumerate(reader, start=2):  # line 1 is the header
            total += 1
            if total > MAX_ROWS:
                errors.append({"line": i, "message": f"Too many rows (max {MAX_ROWS}). Split the file.", "fields": {}})
                break
            r = {k: (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k and not k.startswith("__unknown__")}
            r = {k: (None if v == "" else v) for k, v in r.items()}
            if None in row:  # more values than headers
                errors.append({"line": i, "message": "This line has more values than the header has columns.", "fields": {}})
                continue
            if len(preview) < PREVIEW_ROWS:
                preview.append({c: r.get(c) for c in spec["template"] + [x for x in spec["extra"] if x in header]})
            if r.get(key):
                k = str(r[key]).strip().lower()
                if k in seen:
                    errors.append({"line": i, "message": f"Duplicate {key} in this file (first on line {seen[k]}).", "fields": {key: "Duplicate."}})
                    continue
                seen[k] = i
                if entity == SELLER_ENTITY and conn.execute(
                        "SELECT 1 FROM product_service WHERE seller_id = ? AND removed_at IS NULL AND lower(trim(name)) = ?", (seller_id, k)).fetchone():
                    errors.append({"line": i, "message": "You already sell a product or service with this name.",
                                   "fields": {"name": "Duplicate of an existing product."}})
                    continue
            pre = _precheck(entity, r)
            if pre:
                errors.append({"line": i, "message": "Some fields are invalid.", "fields": pre})
                continue
            try:
                if legacy_users:  # older combined template: USER + its P_USER / ORG_USER in one row
                    p = _payload("users", r, conn)
                    p["bank_account_number"] = r.get("bank_acount_nuber")
                    # the details present on the row decide person / organization
                    if r.get("first_name") or r.get("id_number"):
                        p["person"] = {k: r.get(k) for k in ("first_name", "last_name", "id_number", "residence")}
                    elif r.get("commercial_name") or r.get("tax_id_number"):
                        p["organization"] = {k: r.get(k) for k in ("tax_id_number", "commercial_name", "legal_form", "location")}
                    if "person" in p or "organization" in p:
                        users.create_user(conn, p, bank)
                    else:
                        users.create_user_record(conn, p, bank)
                else:
                    _create(conn, entity, _payload(entity, r, conn), actor_id=actor_id, bank=bank, seller_id=seller_id)
                created += 1
            except ApiError as e:
                errors.append({"line": i, "message": e.message, "fields": _official_fields(entity, e.fields)})
            except Exception as e:  # noqa: BLE001 - integrity errors per row
                from ..errors import translate_integrity
                err = translate_integrity(e) if hasattr(e, "args") else bad_request(str(e))
                errors.append({"line": i, "message": err.message, "fields": _official_fields(entity, err.fields)})
            if len(errors) >= MAX_ERRORS:
                break
        if errors or dry_run:
            conn.execute("ROLLBACK")
        else:
            conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return {"entity": entity, "label": spec["label"], "rows_total": total, "rows_valid": created, "rows_invalid": total - created,
            "errors": errors, "unknown_columns": unknown, "mapping": mapping, "preview": preview,
            "committed": not errors and not dry_run, "dry_run": dry_run, "truncated_errors": len(errors) >= MAX_ERRORS}


_DB_TO_OFFICIAL = {"bank_account_number": "bank_acount_nuber", "tax_id_number": "NIF", "id_number": "NIN", "price": "max_price",
                   "qr_expiration": "qr_exipiration", "qr_code_id": "pr_code_id", "transaction_id": "transaction_ID"}


def _official_fields(entity: str, fields) -> dict:
    """Error field names in the terms of the template the user filled in."""
    out = {}
    for k, v in (fields or {}).items():
        base = k.split(".")[-1]
        name = _DB_TO_OFFICIAL.get(base, base)
        if entity == "qr_codes" and base == "qr_code_id":
            name = "qr_code_id"
        out[name] = v
    return out
