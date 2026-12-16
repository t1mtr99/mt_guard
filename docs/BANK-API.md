# Bank API — integration guide

Machine-to-machine only. No cookies, no human one-time codes. Every bank has its own client(s),
created by an administrator (Settings → API clients) and approved by a second administrator.
The client id and two secrets are shown **once** to the approving administrator.

## 1. Access token (OAuth 2.0 client credentials)

```
POST /api/bank/oauth/token
Content-Type: application/x-www-form-urlencoded
grant_type=client_credentials&client_id=amlgc_…&client_secret=…&scope=transactions:submit transactions:read
```
→ `{"access_token": "…", "token_type": "Bearer", "expires_in": 900, "scope": "…"}`.
HTTP Basic authentication is accepted too. A client bound to a certificate (mTLS) must present it
to the reverse proxy, which forwards `X-SSL-Client-Verify: SUCCESS` and `X-SSL-Client-Fingerprint`.

Scopes: `transactions:submit`, `transactions:read`, `transactions:authorize`, `execution:report`.
Ask only for what the system needs.

## 2. Signing every request

```
Authorization: Bearer <access_token>
X-AMLG-Timestamp: <unix seconds>                 (±300 s)
X-AMLG-Nonce: <16–64 chars [A-Za-z0-9_-], never reused>
X-AMLG-Signature: v1=<hex HMAC-SHA256(signing_secret, "<ts>.<nonce>.<METHOD>.<path>.<sha256hex(body)>")>
Idempotency-Key: <8–100 chars>                   (POST only)
```

Python example:
```python
import hashlib, hmac, json, secrets, time, requests
body = json.dumps(tx).encode()
ts, nonce = str(int(time.time())), secrets.token_hex(16)
msg = f"{ts}.{nonce}.POST./api/bank/v1/transactions.{hashlib.sha256(body).hexdigest()}".encode()
sig = hmac.new(SIGNING_SECRET.encode(), msg, hashlib.sha256).hexdigest()
requests.post(URL, data=body, headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json",
    "X-AMLG-Timestamp": ts, "X-AMLG-Nonce": nonce, "X-AMLG-Signature": "v1=" + sig, "Idempotency-Key": order_id})
```
A replayed nonce → 409 `replay_detected`. The same Idempotency-Key with the same body returns the
stored response (`Idempotent-Replay: true`); with another body → 422 `idempotency_conflict`.

## 3. Lifecycle

| Call | Scope | Result |
|---|---|---|
| `POST /api/bank/v1/transactions` | submit | Detection runs; `{decision, lifecycle, risk, reasons, can_be_authorized}`. The sender must be the bank's customer. A `transaction_status` in the body is ignored. |
| `GET /api/bank/v1/transactions/<id>` | read | Current decision and execution state |
| `POST /api/bank/v1/transactions/<id>/authorize` | authorize | Processing gate: only APPROVED with a valid approval signature, once. 409 `transaction_under_review` / `transaction_rejected` / `transaction_blocked` / `integrity_check_failed` / `already_in_execution` |
| `POST /api/bank/v1/transactions/<id>/execution` | execution:report | `{outcome: executed\|failed\|reversed, reference}` |

**APPROVED is not EXECUTED.** The bank executes the payment in its own systems after the gate
returned `processing`, then reports the outcome. Decisions from detection alone never move money.

## 4. Webhooks

Set per bank (Settings → Banks → Webhook, public HTTPS only). Events `transaction.decided` and
`transaction.execution_updated`, delivered by `manage.py deliver-webhooks` with
`X-AMLG-Signature: t=<unix>,v1=<hex HMAC-SHA256(webhook_secret, "<t>." + body)>` and
`X-AMLG-Event-Id`. Verify the signature and reject timestamps older than 5 minutes.

## 5. Secret rotation

Settings → API clients → Rotate (second administrator approves). New client and signing secrets are
issued; the previous ones remain valid for 24 hours. Revocation is immediate.
