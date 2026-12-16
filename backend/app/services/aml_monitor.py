"""Account-level AML monitoring (multi-transaction patterns), separate from the per-transaction
fraud score. Findings are leads for an investigator, never a conclusion: an unusual pattern is
not proof of money laundering. Each finding keeps its evidence (the linked transactions, the
counterparties, the window and the figures that crossed the threshold).

Patterns (engine aml-1.0.0, thresholds in the 'aml_policy' setting):
  fan_in                many distinct senders to one account in a short window (collection / smurfing)
  fan_out               one account paying many distinct recipients in a short window (distribution)
  pass_through          money received and sent on again quickly (rapid movement of funds)
  layering_chain        pass-through repeated across accounts: A -> B -> C -> ... within the window
  structuring_multi_day payments just under the large-amount threshold spread over several days
  high_risk_counterparty  transactions with a customer whose sanctions match is confirmed or whose
                        verification was rejected
  profile_inconsistency activity far above the customer's declared / reference profile

The monitoring layer does not change transaction scores or statuses (the fraud engine does);
it feeds the unified customer risk assessment.
"""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta

from .. import privacy
from ..errors import bad_request
from ..security import iso, now_utc
from . import settings as settings_svc

ENGINE = "aml-1.0.0"
PATTERNS = ("fan_in", "fan_out", "pass_through", "layering_chain", "structuring_multi_day", "high_risk_counterparty",
            "profile_inconsistency")
DEFAULTS = {
    "window_days": 30,
    "fan_window_hours": 48, "fan_min_counterparties": 5, "fan_min_total_dzd": 500_000,
    "pass_window_hours": 24, "pass_ratio": 0.8, "pass_min_amount_dzd": 100_000,
    "struct_days": 7, "struct_min_count": 3,
    "profile_multiplier": 5.0, "profile_min_volume_dzd": 200_000,
}
LIMITS = {"window_days": (1, 365), "fan_window_hours": (1, 720), "fan_min_counterparties": (2, 1000),
          "fan_min_total_dzd": (0, 10**11), "pass_window_hours": (1, 720), "pass_ratio": (0.1, 1.0),
          "pass_min_amount_dzd": (0, 10**11), "struct_days": (2, 90), "struct_min_count": (2, 1000),
          "profile_multiplier": (1.5, 1000), "profile_min_volume_dzd": (0, 10**11)}
OPEN = ("open", "investigating", "escalated")
STATUSES = ("open", "investigating", "escalated", "dismissed", "closed")


def policy(conn) -> dict:
    r = conn.execute("SELECT value FROM app_setting WHERE key = 'aml_policy'").fetchone()
    out = dict(DEFAULTS)
    if r:
        out.update({k: v for k, v in json.loads(r["value"]).items() if k in DEFAULTS})
    return out


def save_policy(conn, data: dict, account_id: int) -> dict:
    if not isinstance(data, dict):
        raise bad_request("Invalid body.")
    out, errors = policy(conn), {}
    for k, v in data.items():
        if k not in DEFAULTS:
            errors[k] = "Unknown setting."
            continue
        try:
            v = float(v)
        except (TypeError, ValueError):
            errors[k] = "A number."
            continue
        lo, hi = LIMITS[k]
        if not lo <= v <= hi:
            errors[k] = f"Between {lo} and {hi}."
            continue
        out[k] = int(v) if isinstance(DEFAULTS[k], int) else v
    if errors:
        raise bad_request("Check the AML monitoring settings.", errors)
    now = iso(now_utc())
    conn.execute("INSERT INTO app_setting(key, value, updated_at, updated_by) VALUES ('aml_policy', ?, ?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                 (json.dumps(out), now, account_id))
    return out


# ------------------------------------------------------------------ scan

def _load(conn, since: str) -> list[dict]:
    rows = conn.execute(
        """SELECT transaction_id, sender_id, receiver_id, transaction_amount, transaction_date, transaction_time, transaction_status
           FROM "transaction" WHERE transaction_date >= ? AND transaction_status IN ('APPROVED', 'REVIEW')
           ORDER BY transaction_date, transaction_time, transaction_id""", (since,)).fetchall()
    return [{"id": r["transaction_id"], "s": r["sender_id"], "r": r["receiver_id"], "a": r["transaction_amount"],
             "t": datetime.fromisoformat(f"{r['transaction_date']}T{r['transaction_time']}"), "st": r["transaction_status"]} for r in rows]


def _dzd(cents: int) -> float:
    return round(cents / 100, 2)


def _fan(txs, key, other, pol, pattern, out):
    by = defaultdict(list)
    for t in txs:
        by[t[key]].append(t)
    span = timedelta(hours=pol["fan_window_hours"])
    need, min_total = pol["fan_min_counterparties"], pol["fan_min_total_dzd"] * 100
    for user, items in by.items():
        best = None
        j = 0
        for i in range(len(items)):
            while items[i]["t"] - items[j]["t"] > span:
                j += 1
            win = items[j:i + 1]
            parties = {t[other] for t in win}
            total = sum(t["a"] for t in win)
            if len(parties) >= need and total >= min_total and (best is None or len(parties) > best[0]):
                best = (len(parties), total, win)
        if best:
            n, total, win = best
            sev = "high" if n >= 2 * need or total >= 3 * min_total else "medium"
            verb = "received from" if pattern == "fan_in" else "sent to"
            out.append({"user_id": user, "pattern": pattern, "severity": sev, "fingerprint": f"{pattern}|{user}|{win[0]['id']}",
                        "summary": f"{len(win)} payments {verb} {n} different accounts within {pol['fan_window_hours']} h, "
                                   f"{_dzd(total):,.2f} DZD in total.",
                        "evidence": {"transactions": [t["id"] for t in win][:60], "counterparties": sorted(parties)[:60],
                                     "window": {"from": iso(win[0]["t"]), "to": iso(win[-1]["t"])},
                                     "metrics": {"counterparties": n, "total_dzd": _dzd(total), "threshold_counterparties": need,
                                                 "threshold_total_dzd": pol["fan_min_total_dzd"]}}})


def _pass_through(txs, pol, out) -> dict:
    span = timedelta(hours=pol["pass_window_hours"])
    outgoing = defaultdict(list)
    for t in txs:
        if t["st"] == "APPROVED":
            outgoing[t["s"]].append(t)
    found = {}
    for t in txs:
        if t["st"] != "APPROVED" or t["a"] < pol["pass_min_amount_dzd"] * 100:
            continue
        user = t["r"]
        outs = [o for o in outgoing.get(user, []) if t["t"] <= o["t"] <= t["t"] + span]
        moved = sum(o["a"] for o in outs)
        if outs and moved >= pol["pass_ratio"] * t["a"]:
            found[t["id"]] = (user, outs)
            hours = (outs[-1]["t"] - t["t"]).total_seconds() / 3600
            out.append({"user_id": user, "pattern": "pass_through", "severity": "high" if moved >= 0.95 * t["a"] and hours <= 6 else "medium",
                        "fingerprint": f"pass_through|{user}|{t['id']}",
                        "summary": f"Received {_dzd(t['a']):,.2f} DZD and sent {_dzd(moved):,.2f} DZD on within {hours:.1f} h.",
                        "evidence": {"transactions": [t["id"]] + [o["id"] for o in outs][:60], "incoming": t["id"],
                                     "outgoing": [o["id"] for o in outs][:60], "counterparties": sorted({t["s"]} | {o["r"] for o in outs})[:60],
                                     "window": {"from": iso(t["t"]), "to": iso(outs[-1]["t"])},
                                     "metrics": {"received_dzd": _dzd(t["a"]), "sent_on_dzd": _dzd(moved), "hours": round(hours, 1),
                                                 "ratio": round(moved / t["a"], 3), "threshold_ratio": pol["pass_ratio"]}}})
    return found


def _layering(txs, passes: dict, out) -> None:
    by_id = {t["id"]: t for t in txs}
    nxt = {}  # incoming tx id -> next pass-through incoming tx ids reached through its outgoing payments
    for in_id, (_user, outs) in passes.items():
        nxt[in_id] = [o["id"] for o in outs if o["id"] in passes]
    heads = set(passes) - {x for v in nxt.values() for x in v}
    for head in heads:
        chain, cur, seen = [head], head, {head}
        while nxt.get(cur):
            cur = nxt[cur][0]
            if cur in seen:
                break
            chain.append(cur)
            seen.add(cur)
        if len(chain) >= 2:  # origin -> A -> B (-> C): at least two accounts passing the money on
            accounts = [by_id[chain[0]]["s"]] + [passes[c][0] for c in chain]
            first = passes[chain[0]][0]
            out.append({"user_id": first, "pattern": "layering_chain", "severity": "high", "fingerprint": f"layering_chain|{first}|{head}",
                        "summary": f"Funds passed on through {len(chain)} accounts in a row ({' → '.join(accounts)}).",
                        "evidence": {"transactions": chain + [o["id"] for c in chain for o in passes[c][1]][:60],
                                     "counterparties": accounts, "chain": accounts,
                                     "window": {"from": iso(by_id[chain[0]]["t"]), "to": iso(passes[chain[-1]][1][-1]["t"])},
                                     "metrics": {"accounts": len(accounts), "hops": len(chain)}}})


def _structuring(txs, pol, det, out) -> None:
    large = int(round(det["large_amount_dzd"] * 100))
    low = int(round(large * det["structuring_band"]))
    span = timedelta(days=pol["struct_days"])
    by = defaultdict(list)
    for t in txs:
        if low <= t["a"] < large:
            by[t["s"]].append(t)
    for user, items in by.items():
        j, best = 0, None
        for i in range(len(items)):
            while items[i]["t"] - items[j]["t"] > span:
                j += 1
            win = items[j:i + 1]
            days = {t["t"].date() for t in win}
            total = sum(t["a"] for t in win)
            if len(win) >= pol["struct_min_count"] and len(days) >= 2 and total >= large and (best is None or len(win) > len(best)):
                best = win
        if best:
            total = sum(t["a"] for t in best)
            out.append({"user_id": user, "pattern": "structuring_multi_day", "severity": "high" if total >= 2 * large else "medium",
                        "fingerprint": f"structuring_multi_day|{user}|{best[0]['id']}",
                        "summary": f"{len(best)} payments just under {_dzd(large):,.0f} DZD over {len({t['t'].date() for t in best})} days, "
                                   f"{_dzd(total):,.2f} DZD in total.",
                        "evidence": {"transactions": [t["id"] for t in best][:60], "counterparties": sorted({t["r"] for t in best})[:60],
                                     "window": {"from": iso(best[0]["t"]), "to": iso(best[-1]["t"])},
                                     "metrics": {"payments": len(best), "total_dzd": _dzd(total), "band_from_dzd": _dzd(low),
                                                 "large_amount_dzd": _dzd(large)}}})


def _high_risk_counterparty(conn, txs, out) -> None:
    risky = {r[0]: r[1] for r in conn.execute(
        """SELECT c.user_id, CASE WHEN EXISTS (SELECT 1 FROM screening_hit h WHERE h.case_id = c.case_id AND h.list_type = 'sanctions'
                                               AND h.status = 'confirmed') THEN 'confirmed sanctions match' ELSE 'verification rejected' END
           FROM kyc_case c WHERE c.status = 'REJECTED' OR EXISTS (SELECT 1 FROM screening_hit h WHERE h.case_id = c.case_id
                                                                   AND h.list_type = 'sanctions' AND h.status = 'confirmed')""")}
    if not risky:
        return
    pairs = defaultdict(list)
    for t in txs:
        for me, other in ((t["s"], t["r"]), (t["r"], t["s"])):
            if other in risky and me not in risky:
                pairs[(me, other)].append(t)
    for (me, other), items in pairs.items():
        total = sum(t["a"] for t in items)
        out.append({"user_id": me, "pattern": "high_risk_counterparty",
                    "severity": "high" if risky[other] == "confirmed sanctions match" else "medium",
                    "fingerprint": f"high_risk_counterparty|{me}|{other}",
                    "summary": f"{len(items)} payment{'s' if len(items) != 1 else ''} with {other} ({risky[other]}), {_dzd(total):,.2f} DZD.",
                    "evidence": {"transactions": [t["id"] for t in items][:60], "counterparties": [other],
                                 "window": {"from": iso(items[0]["t"]), "to": iso(items[-1]["t"])},
                                 "metrics": {"payments": len(items), "total_dzd": _dzd(total), "reason": risky[other]}}})


def _profile(conn, txs, pol, out) -> None:
    vol = defaultdict(int)
    ids = defaultdict(list)
    for t in txs:
        if t["st"] == "APPROVED":
            for u in (t["s"], t["r"]):
                vol[u] += t["a"]
                ids[u].append(t["id"])
    month = now_utc().strftime("%Y-%m")
    for u, total in vol.items():
        r = conn.execute('SELECT avg_transaction_amount_ref a, transaction_rate_per_day_ref f FROM "user" WHERE user_id = ?', (u,)).fetchone()
        if not r or not r["a"] or not r["f"]:
            continue  # no declared / reference profile: nothing to compare with (not an anomaly)
        expected = int(r["a"]) * float(r["f"]) * pol["window_days"]
        if expected <= 0 or total < pol["profile_min_volume_dzd"] * 100 or total < pol["profile_multiplier"] * expected:
            continue
        ratio = total / expected
        out.append({"user_id": u, "pattern": "profile_inconsistency",
                    "severity": "high" if ratio >= 2 * pol["profile_multiplier"] else "medium",
                    "fingerprint": f"profile_inconsistency|{u}|{month}",
                    "summary": f"{_dzd(total):,.2f} DZD moved in {pol['window_days']} days, {ratio:.1f}× the reference profile "
                               f"({_dzd(int(expected)):,.2f} DZD).",
                    "evidence": {"transactions": ids[u][-60:], "counterparties": [],
                                 "metrics": {"volume_dzd": _dzd(total), "expected_dzd": _dzd(int(expected)), "ratio": round(ratio, 2),
                                             "threshold_multiplier": pol["profile_multiplier"]}}})


def scan(conn, *, user_id: str | None = None) -> dict:
    pol = policy(conn)
    det = settings_svc.get_detection(conn)
    since = (now_utc() - timedelta(days=pol["window_days"])).date().isoformat()
    txs = _load(conn, since)
    found: list[dict] = []
    _fan(txs, "r", "s", pol, "fan_in", found)
    _fan(txs, "s", "r", pol, "fan_out", found)
    passes = _pass_through(txs, pol, found)
    _layering(txs, passes, found)
    _structuring(txs, pol, det, found)
    _high_risk_counterparty(conn, txs, found)
    _profile(conn, txs, pol, found)
    if user_id:
        found = [f for f in found if f["user_id"] == user_id]
    now = iso(now_utc())
    new = 0
    for f in found:
        cur = conn.execute("""INSERT OR IGNORE INTO aml_finding(user_id, pattern, severity, summary, evidence, fingerprint, engine_version,
                              detected_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                           (f["user_id"], f["pattern"], f["severity"], f["summary"], json.dumps(f["evidence"], ensure_ascii=False),
                            f["fingerprint"], ENGINE, now, now))
        new += cur.rowcount
    return {"scanned_transactions": len(txs), "patterns_found": len(found), "new_findings": new, "since": since,
            "engine_version": ENGINE}


# ------------------------------------------------------------------ findings

def _ser(r) -> dict:
    d = dict(r)
    d["evidence"] = json.loads(d["evidence"])
    return d


def list_findings(conn, args, bank: str | None) -> dict:
    from ..validation import page_params
    page, size = page_params(args)
    where, params = [], []
    if bank:
        where.append('u.bank_id = ?')
        params.append(bank)
    st = args.get("status")
    if st == "open":
        where.append("f.status IN ('open', 'investigating', 'escalated')")
    elif st in STATUSES:
        where.append("f.status = ?")
        params.append(st)
    if args.get("pattern") in PATTERNS:
        where.append("f.pattern = ?")
        params.append(args["pattern"])
    if args.get("severity") in ("low", "medium", "high"):
        where.append("f.severity = ?")
        params.append(args["severity"])
    if args.get("user_id"):
        where.append("f.user_id = ?")
        params.append(str(args["user_id"])[:64])
        if privacy.on():  # no probing of a person
            where.append("NOT " + privacy.IS_PERSON.format(col="f.user_id"))
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    base = f'FROM aml_finding f JOIN "user" u ON u.user_id = f.user_id LEFT JOIN staff_account s ON s.account_id = f.reviewed_by {clause}'
    total = conn.execute(f"SELECT COUNT(*) {base}", params).fetchone()[0]  # noqa: S608 - fixed clauses
    rows = conn.execute(f"""SELECT f.*, s.username AS reviewed_by_name {base}
                            ORDER BY CASE f.status WHEN 'escalated' THEN 0 WHEN 'open' THEN 1 WHEN 'investigating' THEN 2 ELSE 3 END,
                                     CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, f.detected_at DESC
                            LIMIT ? OFFSET ?""", params + [size, (page - 1) * size]).fetchall()  # noqa: S608
    return {"items": [view(conn, r) for r in rows], "total": total, "page": page, "page_size": size}


def view(conn, r) -> dict:
    d = _ser(r)
    return privacy.redact_finding(conn, d) if privacy.on() else d


def get_finding(conn, finding_id: int):
    return conn.execute("SELECT * FROM aml_finding WHERE finding_id = ?", (finding_id,)).fetchone()


def set_status(conn, finding_id: int, status: str, note: str | None, account_id: int) -> dict:
    if status not in STATUSES:
        raise bad_request("Unknown status.", {"status": ", ".join(STATUSES)})
    if status in ("dismissed", "closed") and not (note or "").strip():
        raise bad_request("Explain the outcome.", {"note": "Required to dismiss or close."})
    conn.execute("UPDATE aml_finding SET status = ?, review_note = COALESCE(?, review_note), reviewed_by = ?, updated_at = ? WHERE finding_id = ?",
                 (status, (note or "").strip()[:1000] or None, account_id, iso(now_utc()), finding_id))
    return _ser(get_finding(conn, finding_id))
