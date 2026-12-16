"""MEGU assistant: answers only from platform data, with the caller's permissions and bank."""
import json

from test_bank_api import env, login  # noqa: F401 - fixtures
from conftest import person


def ask(api, message):
    return api.post("/api/assistant", json={"message": message})


def texts(out):
    return " | ".join(b.get("text", "") for b in out["blocks"] if b["type"] == "text")


def test_transaction_lookup_uses_real_record_and_is_audited(env):  # noqa: F811
    cfg, app, root = env
    r = ask(root, "Can you check TA please?")
    assert r.status_code == 200, r.get_json()
    out = r.get_json()
    assert out["intent"] == "transaction" and out["ref"] == "TA"
    facts = {row["label"]: row for b in out["blocks"] if b["type"] == "facts" for row in b["rows"]}
    assert facts["Amount"]["value"] == 100.0 and facts["Decision"]["kind"] == "txstatus"
    assert any(a["href"] == "#/transactions/TA" for b in out["blocks"] if b["type"] == "actions" for a in b["items"])
    audit = root.get("/api/admin/audit?action=assistant").get_json()["items"][0]
    assert audit["entity_id"] == "TA" and "please" not in json.dumps(audit)  # what was looked up, not the question


def test_other_banks_records_are_not_revealed(env):  # noqa: F811
    cfg, app, root = env
    a = login(app, "a_admin")
    assert ask(a, "TA").get_json()["intent"] == "transaction"
    for q in ("TB", "PB1"):  # bank B's transaction and customer
        out = ask(a, q).get_json()
        assert out["intent"] == "unknown" and "ref" not in out or out.get("ref") is None
        assert "TB" not in json.dumps(out["blocks"]) and "PB1" not in json.dumps(out["blocks"])


def test_user_lookup(env):  # noqa: F811
    cfg, app, root = env
    out = ask(root, "user PA1").get_json()
    assert out["intent"] == "user" and out["ref"] == "PA1"
    rows = {row["label"]: row["value"] for b in out["blocks"] if b["type"] == "facts" for row in b["rows"]}
    assert rows["Payments sent"] == 2 and rows["Type"] == "Person"


def test_open_alerts_are_real_counts(env):  # noqa: F811
    cfg, app, root = env
    out = ask(root, "Any open alerts?").get_json()
    open_n = root.get("/api/alerts?status=open").get_json()["total"]
    if open_n == 0:
        assert out["status"] == "success" and "no open alerts" in texts(out)
    root.post("/api/users", json=person("PA9", "1000000099", "IDA9", bank_id="BANK-A"))
    root.post("/api/_t/transactions", json={"transaction_id": "TBIG", "sender_id": "PA9", "receiver_id": "PA2",
                                         "transaction_amount": 2500000, "transaction_date": "2026-11-02", "transaction_time": "03:00:00"})
    total = root.get("/api/alerts?status=open").get_json()["total"]
    out = ask(root, "تنبيهات مشبوهة").get_json()  # Arabic keywords
    assert out["intent"] == "alerts" and total > 0
    counts = {row["level"]: row["value"] for b in out["blocks"] if b["type"] == "facts" for row in b["rows"]}
    assert sum(counts.values()) == total
    assert any(i["transaction_id"] == "TBIG" for b in out["blocks"] if b["type"] == "alerts" for i in b["items"])


def test_rules_come_from_current_settings(env):  # noqa: F811
    cfg, app, root = env
    out = ask(root, "Explique les règles de détection").get_json()
    assert out["intent"] == "rules"
    weights = root.get("/api/admin/detection-settings").get_json()["values"]["weights"]
    items = [i for b in out["blocks"] if b["type"] == "rules" for i in b["items"]]
    assert {i["code"]: i["weight"] for i in items} == {k: v for k, v in weights.items() if v > 0}
    one = ask(root, "what is possible structuring?").get_json()
    assert one["intent"] == "rule" and one["ref"] == "structuring"


def test_amount_against_thresholds(env):  # noqa: F811
    cfg, app, root = env
    big = ask(root, "is 1 500 000 DZD risky").get_json()
    assert big["intent"] == "amount" and big["status"] == "alert"
    notes = [i["text"] for b in big["blocks"] if b["type"] == "list" for i in b["items"]]
    assert any("large-amount threshold" in n for n in notes)
    small = ask(root, "and 2000 DZD?").get_json()
    assert small["intent"] == "amount" and small["status"] is None


def test_unknown_question_is_answered_honestly(env):  # noqa: F811
    cfg, app, root = env
    out = ask(root, "what's the weather tomorrow").get_json()
    assert out["intent"] == "unknown" and "could not match" in texts(out) and "not a trained AI" in texts(out)


def test_access_and_validation(env):  # noqa: F811
    cfg, app, root = env
    from conftest import Api
    anon = Api(app.test_client())
    assert anon.c.post("/api/assistant", json={"message": "TA"}).status_code == 401
    assert ask(root, "").status_code == 422 and ask(root, "x" * 501).status_code == 422
    no_csrf = root.c.post("/api/assistant", json={"message": "TA"})
    assert no_csrf.status_code in (400, 403)
