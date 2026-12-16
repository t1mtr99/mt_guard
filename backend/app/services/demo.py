"""Fictional demonstration data (simulation mode only, run explicitly with `manage.py seed-demo`).

Every name, account and identifier here is invented and prefixed DEMO; no real person,
bank or account is represented. Refuses to run when the database already has transactions.
"""
from __future__ import annotations

import random
from datetime import date, timedelta

from ..db import atomic
from ..detection import engine
from . import banks, catalog, devices, transactions, users

FIRST = ["Amina", "Yacine", "Sara", "Karim", "Lina", "Walid", "Nour", "Samir", "Imane", "Rachid", "Meriem", "Anis"]
LAST = ["Demo-Bensalem", "Demo-Haddad", "Demo-Meziane", "Demo-Kaci", "Demo-Rahmani", "Demo-Saidi"]
CITIES = ["Biskra", "Alger", "Oran", "Constantine", "Sétif", "Annaba", "Batna", "Blida"]


def seed(conn, n_people: int = 24, days: int = 60, seed_value: int = 7) -> dict:
    if conn.execute('SELECT COUNT(*) FROM "transaction"').fetchone()[0]:
        raise RuntimeError("The database already has transactions; demo data is only for an empty database.")
    rnd = random.Random(seed_value)  # noqa: S311 — fictional demo data, not security
    with atomic(conn):
        for bid, name in (("DEMO-NORD", "Banque Démonstration Nord"), ("DEMO-SUD", "Banque Démonstration Sud")):
            if not conn.execute("SELECT 1 FROM bank WHERE bank_id = ?", (bid,)).fetchone():
                banks.create_bank(conn, {"bank_id": bid, "name": name})
        if not conn.execute("SELECT 1 FROM legal_form WHERE code = 'SARL'").fetchone():
            conn.execute("INSERT INTO legal_form(code, label) VALUES ('SARL', 'Société à responsabilité limitée')")
        people, shops = [], []
        for i in range(n_people):
            uid = f"DEMO-P{i:03d}"
            users.create_user(conn, {
                "user_id": uid, "bank_account_number": f"99900000{i:05d}", "phone_number": f"+21355500{i:04d}",
                "email": f"demo.p{i}@example.invalid", "usual_locations": rnd.sample(CITIES, 2)[:1],
                "person": {"first_name": rnd.choice(FIRST), "last_name": rnd.choice(LAST), "id_number": f"DEMOID{i:05d}",
                           "residence": rnd.choice(CITIES)}}, "DEMO-NORD" if i % 3 else "DEMO-SUD")
            people.append(uid)
        for i in range(6):
            uid = f"DEMO-M{i:02d}"
            users.create_user(conn, {
                "user_id": uid, "bank_account_number": f"99910000{i:05d}",
                "organization": {"tax_id_number": f"DEMONIF{i:05d}", "commercial_name": f"Commerce Démo {i + 1}",
                                 "legal_form": "SARL", "location": rnd.choice(CITIES)}}, "DEMO-NORD" if i % 2 else "DEMO-SUD")
            shops.append(uid)
        catalog.create_product(conn, {"product_id": "DEMO-PR1", "name": "Facture électricité (démo)", "category": "Énergie",
                                      "price": "2500.00", "is_recurring": True})
        catalog.create_qr(conn, {"qr_code_id": "DEMO-QR1", "qr_status": "active", "qr_expiration": "2030-01-01T00:00"})
        # one registered DEVICE per demo person (documentation IP range 192.0.2.0/24)
        base_id = (conn.execute("SELECT COALESCE(MAX(device_id), 0) FROM device").fetchone()[0] or 0) + 1
        dev_of = {}
        for k, p in enumerate(people):
            dev_of[p] = devices.create_device(conn, {"device_id": base_id + k, "device_IP": f"192.0.2.{k + 1}",
                                                     "device_location": rnd.choice(CITIES)})
        start = date.today() - timedelta(days=days)
        count = 0
        for d in range(days):
            day = (start + timedelta(days=d)).isoformat()
            for _ in range(rnd.randint(4, 9)):
                s = rnd.choice(people)
                to_shop = rnd.random() < 0.6
                r = rnd.choice(shops) if to_shop else rnd.choice([p for p in people if p != s])
                amt = rnd.choice([800, 1500, 2500, 4200, 7000, 12000]) * (1 + rnd.random())
                transactions.create_transaction(conn, {
                    "transaction_date": day, "transaction_time": f"{rnd.randint(8, 21):02d}:{rnd.randint(0, 59):02d}:{rnd.randint(0, 59):02d}",
                    "transaction_amount": f"{amt:.2f}", "sender_id": s, "receiver_id": r,
                    "device_id": dev_of[s], "ip": f"192.0.2.{people.index(s) + 1}",
                    "transaction_location": rnd.choice(CITIES), "product_id": "DEMO-PR1" if to_shop and rnd.random() < 0.2 else None,
                }, score=False)
                count += 1
        # a few suspicious patterns: structuring, burst, very large amount
        last = (start + timedelta(days=days - 1)).isoformat()
        for t, a in (("10:00:00", "880000"), ("12:10:00", "910000"), ("15:20:00", "930000")):
            transactions.create_transaction(conn, {"transaction_date": last, "transaction_time": t, "transaction_amount": a,
                                                   "sender_id": people[1], "receiver_id": people[2], "transaction_location": "Alger"},
                                            score=False)
        transactions.create_transaction(conn, {"transaction_date": last, "transaction_time": "03:12:00", "transaction_amount": "4500000",
                                               "sender_id": people[4], "receiver_id": shops[0], "transaction_location": "Tamanrasset"},
                                        score=False)
        count += 4
    scan = engine.scan_all(conn)
    return {"banks": 2, "people": len(people), "merchants": len(shops), "transactions": count, "detection": scan,
            "note": "Fictional data for demonstration only."}
