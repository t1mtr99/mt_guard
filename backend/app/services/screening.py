"""PEP and sanctions screening against lists loaded by an administrator.

There is no external screening provider in this deployment. An administrator loads the lists the
bank is required to use (for example the UN Security Council consolidated list, the national
list, a licensed PEP list) as CSV or in the UN consolidated XML format. Screening then compares
customer names (and, for companies, every declared director, representative, shareholder and
beneficial owner) with the active entries.

Honesty rules:
* no sanctions list loaded  -> status 'not_screened' (never "clear")
* a match is only ever "potential" until a person confirms it or marks it a false positive
* the similarity score and the fields that matched are stored with every hit (explainable)
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import unicodedata
from difflib import SequenceMatcher

from ..errors import ApiError, bad_request, not_found
from ..security import iso, now_utc

MAX_LIST_BYTES = 30 * 1024 * 1024
MAX_ENTRIES = 200_000
LIST_TYPES = ("sanctions", "pep")


# ------------------------------------------------------------------ names

def normalize(name: str) -> str:
    t = unicodedata.normalize("NFKD", name or "")
    t = "".join(c for c in t if not unicodedata.combining(c)).lower()
    t = re.sub(r"[^\w\s]", " ", t)
    t = re.sub(r"[\d_]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def name_key(name: str) -> str:
    return " ".join(sorted(normalize(name).split()))


def similarity(a: str, b: str) -> tuple[int, str]:
    """0-100 and how: token-sorted sequence ratio, or full containment of the shorter name's
    tokens (names written in a different order or with a middle name)."""
    ka, kb = name_key(a), name_key(b)
    if not ka or not kb:
        return 0, "none"
    if ka == kb:
        return 100, "exact name"
    ratio = SequenceMatcher(None, ka, kb).ratio()
    ta, tb = set(ka.split()), set(kb.split())
    small, big = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    contain = len(small & big) / len(small) if len(small) >= 2 else 0.0
    if contain >= 1.0:
        return 92, "all name parts"
    return int(round(ratio * 100)), "similar name"


# ------------------------------------------------------------------ list import

def _csv_entries(text: str) -> list[dict]:
    reader = csv.DictReader(io.StringIO(text))
    cols = {c.strip().lower(): c for c in (reader.fieldnames or [])}
    if "name" not in cols:
        raise bad_request("The CSV needs a 'name' column.", {"file": "Columns: name, aliases, birth_date, nationality, reference."})
    out = []
    for row in reader:
        name = (row.get(cols["name"]) or "").strip()
        if not name:
            continue
        get = lambda k: (row.get(cols[k]) or "").strip() if k in cols else ""  # noqa: E731
        out.append({"full_name": name[:200], "aliases": [a.strip()[:200] for a in get("aliases").split(";") if a.strip()][:20],
                    "birth_date": get("birth_date")[:10] or None, "nationality": get("nationality")[:60] or None,
                    "reference": get("reference")[:60] or None})
    return out


def _xml_entries(data: bytes) -> list[dict]:
    """UN Security Council consolidated list format (INDIVIDUALS/INDIVIDUAL, ENTITIES/ENTITY)."""
    if b"<!DOCTYPE" in data[:4096].upper() or b"<!ENTITY" in data.upper():
        raise bad_request("XML with a DOCTYPE or entities is refused.")
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise bad_request("The XML file cannot be read.") from None
    out = []
    for node in list(root.iter("INDIVIDUAL")) + list(root.iter("ENTITY")):
        parts = [(node.findtext(t) or "").strip() for t in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")]
        name = " ".join(p for p in parts if p)
        if not name:
            continue
        aliases = [(a.findtext("ALIAS_NAME") or "").strip() for a in node.iter("INDIVIDUAL_ALIAS")] + \
                  [(a.findtext("ALIAS_NAME") or "").strip() for a in node.iter("ENTITY_ALIAS")]
        dob = None
        for d in node.iter("INDIVIDUAL_DATE_OF_BIRTH"):
            dob = (d.findtext("DATE") or d.findtext("YEAR") or "").strip()[:10] or None
            if dob:
                break
        nat = node.find("NATIONALITY")
        out.append({"full_name": name[:200], "aliases": [a[:200] for a in aliases if a][:20], "birth_date": dob,
                    "nationality": ((nat.findtext("VALUE") or "").strip()[:60] or None) if nat is not None else None,
                    "reference": (node.findtext("REFERENCE_NUMBER") or node.findtext("DATAID") or "").strip()[:60] or None})
    return out


def load_list(conn, *, name: str, list_type: str, source: str, version_label: str | None, filename: str,
              data: bytes, account_id: int | None) -> dict:
    if list_type not in LIST_TYPES:
        raise bad_request("Unknown list type.", {"list_type": "sanctions or pep"})
    if not (name or "").strip() or not (source or "").strip():
        raise bad_request("Name and source are required.", {"name": "Required.", "source": "Required."})
    if not data or len(data) > MAX_LIST_BYTES:
        raise bad_request("The file is empty or too large (30 MB maximum).")
    if filename.lower().endswith(".xml"):
        entries = _xml_entries(data)
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise bad_request("The CSV must be UTF-8.") from None
        entries = _csv_entries(text)
    if not entries:
        raise bad_request("No entry with a name was found in the file.")
    if len(entries) > MAX_ENTRIES:
        raise bad_request(f"Too many entries (maximum {MAX_ENTRIES}).")
    sha = hashlib.sha256(data).hexdigest()
    now = iso(now_utc())
    # the new version replaces the active list of the same name and type (kept for evidence)
    conn.execute("UPDATE screening_list SET is_active = 0 WHERE name = ? AND list_type = ? AND is_active = 1", (name.strip(), list_type))
    cur = conn.execute("""INSERT INTO screening_list(name, list_type, source, version_label, entry_count, file_sha256, is_active,
                          loaded_at, loaded_by) VALUES (?,?,?,?,?,?,1,?,?)""",
                       (name.strip()[:120], list_type, source.strip()[:200], (version_label or "").strip()[:60] or None,
                        len(entries), sha, now, account_id))
    lid = cur.lastrowid
    conn.executemany("""INSERT INTO screening_entry(list_id, full_name, name_key, aliases, birth_date, nationality, reference)
                        VALUES (?,?,?,?,?,?,?)""",
                     [(lid, e["full_name"], name_key(e["full_name"]), json.dumps(e["aliases"], ensure_ascii=False) if e["aliases"] else None,
                       e["birth_date"], e["nationality"], e["reference"]) for e in entries])
    _cache.clear()
    return {"list_id": lid, "entries": len(entries), "sha256": sha}


def lists(conn) -> list[dict]:
    return [dict(r) for r in conn.execute(
        """SELECT l.list_id, l.name, l.list_type, l.source, l.version_label, l.entry_count, l.file_sha256, l.is_active, l.loaded_at,
                  s.username AS loaded_by FROM screening_list l LEFT JOIN staff_account s ON s.account_id = l.loaded_by
           ORDER BY l.is_active DESC, l.loaded_at DESC""")]


def deactivate(conn, list_id: int) -> None:
    if conn.execute("UPDATE screening_list SET is_active = 0 WHERE list_id = ? AND is_active = 1", (list_id,)).rowcount != 1:
        raise not_found("Active list")
    _cache.clear()


def active_types(conn) -> set[str]:
    return {r[0] for r in conn.execute("SELECT DISTINCT list_type FROM screening_list WHERE is_active = 1")}


# ------------------------------------------------------------------ screening

_cache: dict = {}


def _entries(conn) -> list[dict]:
    key = tuple(r[0] for r in conn.execute("SELECT list_id FROM screening_list WHERE is_active = 1 ORDER BY list_id"))
    if key not in _cache:
        _cache.clear()
        rows = conn.execute("""SELECT e.entry_id, e.full_name, e.aliases, e.birth_date, e.list_id, l.list_type, l.name AS list_name
                               FROM screening_entry e JOIN screening_list l ON l.list_id = e.list_id WHERE l.is_active = 1""").fetchall()
        _cache[key] = [{**dict(r), "names": [r["full_name"]] + (json.loads(r["aliases"]) if r["aliases"] else [])} for r in rows]
    return _cache[key]


def match(conn, name: str, birth_date: str | None, threshold: int) -> list[dict]:
    out = []
    for e in _entries(conn):
        best, how = 0, ""
        for n in e["names"]:
            s, h = similarity(name, n)
            if s > best:
                best, how = s, h
        if best < threshold - 20:
            continue
        on = how
        if birth_date and e["birth_date"]:
            if e["birth_date"][:len(birth_date)] == birth_date[:len(e["birth_date"])]:
                best, on = min(100, best + 5), how + " + birth date"
            else:
                best, on = best - 20, how + " (birth date differs)"
        if best >= threshold:
            out.append({"entry_id": e["entry_id"], "list_type": e["list_type"], "list_name": e["list_name"],
                        "score": best, "matched_on": on, "entry_name": e["full_name"]})
    return out


def subjects(conn, case) -> list[dict]:
    """Who is screened for a case: the customer, and for a company every active declared party."""
    from . import kyc
    out = []
    if case["case_type"] == "KYC":
        p = conn.execute("SELECT first_name, last_name FROM p_user WHERE user_id = ?", (case["user_id"],)).fetchone()
        decl = kyc.declared(case)
        if p:
            out.append({"party_id": None, "name": f"{p['first_name']} {p['last_name']}", "birth_date": decl.get("birth_date")})
    else:
        o = conn.execute("SELECT commercial_name FROM org_user WHERE user_id = ?", (case["user_id"],)).fetchone()
        decl = kyc.declared(case)
        names = {n for n in ((o["commercial_name"] if o else None), decl.get("legal_name")) if n}
        out += [{"party_id": None, "name": n, "birth_date": None} for n in sorted(names)]
        for pr in conn.execute("SELECT party_id, full_name, birth_date FROM kyb_party WHERE case_id = ? AND removed_at IS NULL",
                               (case["case_id"],)):
            out.append({"party_id": pr["party_id"], "name": pr["full_name"], "birth_date": pr["birth_date"]})
    return out


def screen_case(conn, case, threshold: int) -> dict:
    """Screen one case against the active lists. Existing reviewed hits keep their decision."""
    types = active_types(conn)
    now = iso(now_utc())
    found = 0
    if types:
        for sub in subjects(conn, case):
            for m in match(conn, sub["name"], sub["birth_date"], threshold):
                cur = conn.execute("""INSERT OR IGNORE INTO screening_hit(case_id, party_id, subject_name, entry_id, list_type, score,
                                      matched_on, screened_at) VALUES (?,?,?,?,?,?,?,?)""",
                                   (case["case_id"], sub["party_id"], sub["name"], m["entry_id"], m["list_type"], m["score"],
                                    m["matched_on"], now))
                found += cur.rowcount
    status = case_status(conn, case["case_id"], types)
    conn.execute("UPDATE kyc_case SET screening_status = ?, screened_at = ?, updated_at = ? WHERE case_id = ?",
                 (status, now if types else case["screened_at"], now, case["case_id"]))
    return {"status": status, "new_hits": found, "lists": sorted(types)}


def case_status(conn, case_id: int, types: set[str] | None = None) -> str:
    types = active_types(conn) if types is None else types
    hits = {(r["list_type"], r["status"]) for r in conn.execute("SELECT list_type, status FROM screening_hit WHERE case_id = ?", (case_id,))}
    if ("sanctions", "confirmed") in hits:
        return "confirmed_match"
    if any(st == "potential" for _, st in hits):
        return "potential_match"
    if "sanctions" not in types:
        return "not_screened"  # without a sanctions list nobody can say "clear"
    return "clear"


def hits(conn, case_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        """SELECT h.hit_id, h.party_id, h.subject_name, h.list_type, h.score, h.matched_on, h.status, h.screened_at, h.reviewed_at,
                  h.review_note, s.username AS reviewed_by, e.full_name AS entry_name, e.birth_date AS entry_birth_date,
                  e.nationality AS entry_nationality, e.reference AS entry_reference, l.name AS list_name, l.version_label
           FROM screening_hit h JOIN screening_entry e ON e.entry_id = h.entry_id JOIN screening_list l ON l.list_id = e.list_id
           LEFT JOIN staff_account s ON s.account_id = h.reviewed_by WHERE h.case_id = ? ORDER BY h.status = 'potential' DESC, h.score DESC""",
        (case_id,))]


def review_hit(conn, hit_id: int, decision: str, note: str, account_id: int) -> dict:
    if decision not in ("confirmed", "false_positive"):
        raise bad_request("Decision must be confirmed or false_positive.")
    if not (note or "").strip():
        raise bad_request("A note is required.", {"note": "Explain the decision (documents compared, dates of birth...)."})
    h = conn.execute("SELECT * FROM screening_hit WHERE hit_id = ?", (hit_id,)).fetchone()
    if h is None:
        raise not_found("Screening match")
    if h["status"] != "potential":
        raise ApiError(409, "already_reviewed", "This match has already been reviewed.")
    conn.execute("UPDATE screening_hit SET status = ?, reviewed_by = ?, reviewed_at = ?, review_note = ? WHERE hit_id = ?",
                 (decision, account_id, iso(now_utc()), note.strip()[:1000], hit_id))
    status = case_status(conn, h["case_id"])
    conn.execute("UPDATE kyc_case SET screening_status = ?, updated_at = ? WHERE case_id = ?", (status, iso(now_utc()), h["case_id"]))
    return {"case_id": h["case_id"], "screening_status": status, "list_type": h["list_type"]}


def confirmed_sanctions(conn, user_id: str) -> bool:
    return conn.execute("""SELECT 1 FROM screening_hit h JOIN kyc_case c ON c.case_id = h.case_id
                           WHERE c.user_id = ? AND h.list_type = 'sanctions' AND h.status = 'confirmed' LIMIT 1""", (user_id,)).fetchone() is not None


def potential_sanctions(conn, user_id: str) -> bool:
    return conn.execute("""SELECT 1 FROM screening_hit h JOIN kyc_case c ON c.case_id = h.case_id
                           WHERE c.user_id = ? AND h.list_type = 'sanctions' AND h.status = 'potential' LIMIT 1""", (user_id,)).fetchone() is not None


def pep_confirmed(conn, case_id: int) -> bool:
    return conn.execute("SELECT 1 FROM screening_hit WHERE case_id = ? AND list_type = 'pep' AND status = 'confirmed' LIMIT 1",
                        (case_id,)).fetchone() is not None
