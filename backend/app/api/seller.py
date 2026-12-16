"""Business portal API (/api/seller/*): an explicit list of what a business account can do.

The functions are the ones of api/portal.py; this file is the permission boundary. Anything not listed here
does not exist for a business: no catalogue, no QR scan, no checkout, no payment, no recipient lookup.
Sessions use their own cookie (security.SELLER_COOKIE) and every function refuses a personal account.
"""
from __future__ import annotations

from flask import Blueprint

from . import portal as p

bp = Blueprint("seller", __name__, url_prefix="/api/seller")

ROUTES = [
    # sign-in, security, optional 2FA, passkeys
    ("POST", "/auth/register", p.register), ("POST", "/auth/activate", p.activate), ("POST", "/auth/login", p.login),
    ("POST", "/auth/logout", p.logout), ("GET", "/auth/me", p.me), ("PUT", "/auth/preferences", p.preferences),
    ("GET", "/auth/2fa", p.tfa_status), ("POST", "/auth/2fa/setup", p.tfa_setup), ("POST", "/auth/2fa/enable", p.tfa_enable),
    ("POST", "/auth/2fa/disable", p.tfa_disable), ("POST", "/auth/2fa/recovery-codes", p.tfa_recovery),
    ("POST", "/auth/step-up", p.step_up), ("GET", "/security", p.security_center),
    ("POST", "/security/sessions/<session_id>/revoke", p.session_revoke),
    ("POST", "/security/sessions/revoke-others", p.sessions_revoke_others), ("POST", "/security/logout-all", p.logout_all),
    ("POST", "/security/devices/<int:device_id>/revoke", p.device_revoke), ("POST", "/security/devices/revoke-all", p.devices_revoke_all),
    ("GET", "/passkeys", p.passkeys), ("POST", "/passkeys/options", p.passkey_options), ("POST", "/passkeys", p.passkey_register),
    ("POST", "/passkeys/<path:cred_id>/revoke", p.passkey_revoke),
    # business profile, bank, verification (KYB), registered location
    ("GET", "/profile", p.profile), ("PUT", "/profile", p.profile_update), ("POST", "/profile/password", p.password),
    ("GET", "/banks", p.banks_list), ("PUT", "/account/bank", p.account_bank), ("GET", "/account/status", p.account_status),
    ("GET", "/verification", p.verification_get), ("PUT", "/verification/declaration", p.verification_declaration),
    ("POST", "/verification/documents", p.verification_document), ("GET", "/verification/documents/<int:doc_id>", p.verification_document_get),
    ("POST", "/verification/parties", p.verification_party_add), ("DELETE", "/verification/parties/<int:pid>", p.verification_party_remove),
    ("POST", "/verification/submit", p.verification_submit),
    ("GET", "/location", p.seller_location), ("POST", "/location", p.seller_location_request),
    # products, stock, QR codes, CSV
    ("GET", "/dashboard", p.seller_dashboard), ("GET", "/products", p.seller_products), ("POST", "/products", p.seller_product_create),
    ("GET", "/products/<pid>", p.seller_product_get), ("PUT", "/products/<pid>", p.seller_product_update),
    ("DELETE", "/products/<pid>", p.seller_product_delete), ("GET", "/products/<pid>/qr", p.seller_product_qr),
    ("GET", "/products/<pid>/qr/live", p.seller_product_qr_live), ("GET", "/products/<pid>/qr.png", p.seller_product_qr_png), ("GET", "/products/<pid>/label.pdf", p.seller_product_label),
    ("POST", "/products/<pid>/qr/replace", p.seller_product_qr_replace),
    ("POST", "/products/<pid>/images", p.seller_image_add), ("DELETE", "/products/<pid>/images/<int:image_id>", p.seller_image_remove),
    ("GET", "/images/<int:image_id>", p.seller_image_get),
    ("GET", "/import/template.csv", p.seller_import_template), ("POST", "/import", p.seller_import),
    ("GET", "/import/history", p.seller_import_history),
    # selling: payment requests, sales, receipts, notices
    ("POST", "/merchant/requests", p.merchant_request_create), ("GET", "/merchant/requests", p.merchant_request_list),
    ("GET", "/merchant/requests/<ref>", p.merchant_request_get), ("GET", "/merchant/requests/<ref>/qr.png", p.merchant_request_png),
    ("POST", "/merchant/requests/<ref>/cancel", p.merchant_request_cancel),
    ("POST", "/merchant/requests/<ref>/regenerate", p.merchant_request_regenerate),
    ("GET", "/sales", p.seller_sales), ("GET", "/sales.csv", p.seller_sales_csv),
    ("GET", "/transactions", p.history), ("GET", "/transactions/<tid>", p.transaction), ("GET", "/transactions/<tid>/receipt", p.transaction_receipt),
    ("GET", "/receipts", p.receipt_list), ("GET", "/receipts/<rid>", p.receipt_get),
    ("GET", "/notifications", p.notifications), ("POST", "/notifications/read", p.notifications_read),
    ("GET", "/account-qr", p.account_qr), ("GET", "/account-qr.png", p.account_qr_png), ("POST", "/account-qr/rotate", p.account_qr_rotate),
    ("POST", "/assistant", p.assistant_ask),
]
for method, rule, view in ROUTES:
    bp.add_url_rule(rule, endpoint=f"{view.__name__}", view_func=view, methods=[method])
