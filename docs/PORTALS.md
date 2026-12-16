# Three portals: roles, privacy, checkout, location

## Addresses and sessions

| Portal | Page | API | Session cookie | Accounts |
|---|---|---|---|---|
| Customers | `/portal` | `/api/portal/*` | `amlg_customer` | persons (P_USER) |
| Businesses | `/seller` | `/api/seller/*` (explicit list in `api/seller.py`) | `amlg_seller` | organizations (ORG_USER) |
| Bank | `/bank` | `/api/*` staff endpoints | `amlg_session` | staff accounts |

The portal decides the account type at registration. A business is refused in the buyer portal and the reverse, at sign-in, on
every request (`security.check_portal`) and again in the purchase code (`accounts.require_buyer`). Someone who needs both
creates two accounts with two email addresses; nothing is combined silently.

## What the bank sees (`app/privacy.py`)

| Allowed | Not available |
|---|---|
| Totals: customers, businesses, sellers, payments, alerts | Buyers' names, contacts, account and identity numbers |
| Account administration by reference `AC-…`: create, activation code, suspend, reactivate | Buyers' purchase history, products bought, devices, IP addresses, places |
| Identity file of a person **while that person's submission waits for a decision** | The same file before submission or after the decision |
| Payments held, refused or flagged, with an anonymous buyer | Ordinary purchases; filters that reveal whether a buyer appears |

Every staff endpoint is classified in `privacy.POLICY`; an unlisted one is refused. Flagged payments stay decidable (amount, time,
seller, fired rules) because the fraud process needs a person for them. Devices & IP is closed: it only contains buyer data.
The fraud engine itself still uses complete data.

## Confirming a payment

| Account | Ordinary payment | Risky payment |
|---|---|---|
| with a passkey or 2FA | passkey or code | passkey or code |
| without | the "Confirm and pay" button (bound, single-use challenge) | e-mailed code if SMTP is configured, otherwise the password |

Risky = amount from `AMLG_PORTAL_STEPUP_AMOUNT_DZD`, engine score at medium or above, new browser, or repeated wrong attempts. With the
password only, the payment is **held for review**, except when the new browser is the only reason. The risk is computed
again when the payment is sent: a challenge obtained with better conditions does not help.

## Locations (`services/geo.py`)

* Business: declared at registration, accepted by the bank with the KYB or in Bank console → Business locations. A change is a new
  version, needs a reason, a fresh check and the bank's decision; history cannot be edited.
* Buyer: the browser asks at payment time. A refusal is stored as a refusal. Coordinates are rounded to about 100 m.
* Rules: far from the seller (+15 from 300 km), impossible travel (+40), suspicious coordinates (+25), not available (+10). Settings →
  Detection thresholds. A position can be falsified: it can only raise the risk, never lower it.
* A business verified before this round uses the wilaya named in its verified record (±80 km) until a precise location is accepted.
