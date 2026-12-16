"""Server-side input validation helpers. Every write goes through these."""
from __future__ import annotations

import ipaddress
import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

from .errors import bad_request

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,63}$")
_EMAIL_RE = re.compile(r"^[^@\s<>\"']{1,64}@[^@\s<>\"']{1,190}\.[A-Za-z]{2,24}$")
_PHONE_RE = re.compile(r"^\+?[0-9][0-9 \-]{5,18}$")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class Validator:
    """Collects field errors and raises one 422 with all of them."""

    def __init__(self, data: dict | None):
        if data is not None and not isinstance(data, dict):
            raise bad_request("Request body must be a JSON object.")
        self.data = data or {}
        self.errors: dict[str, str] = {}
        self.out: dict = {}

    def _raw(self, name):
        return self.data.get(name)

    def present(self, name) -> bool:
        return name in self.data

    def text(self, name, *, required=False, min_len=1, max_len=200, pattern=None, label=None):
        val = self._raw(name)
        if val is None or (isinstance(val, str) and val.strip() == ""):
            if required:
                self.errors[name] = "Required."
            else:
                self.out[name] = None
            return self
        if not isinstance(val, (str, int)):
            self.errors[name] = "Must be text."
            return self
        val = clean_text(str(val))
        if len(val) < min_len or len(val) > max_len:
            self.errors[name] = f"Must be {min_len}–{max_len} characters."
            return self
        if pattern is not None and not pattern.match(val):
            self.errors[name] = f"Invalid {label or 'format'}."
            return self
        self.out[name] = val
        return self

    def identifier(self, name, *, required=False):
        return self.text(name, required=required, max_len=64, pattern=_ID_RE, label="identifier (letters, digits, _ . : -)")

    def email(self, name, *, required=False):
        return self.text(name, required=required, max_len=254, pattern=_EMAIL_RE, label="email")

    def phone(self, name, *, required=False):
        return self.text(name, required=required, min_len=6, max_len=20, pattern=_PHONE_RE, label="phone number")

    def choice(self, name, options, *, required=False):
        val = self._raw(name)
        if val in (None, ""):
            if required:
                self.errors[name] = "Required."
            else:
                self.out[name] = None
            return self
        if val not in options:
            self.errors[name] = f"Must be one of: {', '.join(options)}."
            return self
        self.out[name] = val
        return self

    def boolean(self, name, *, default=False):
        val = self._raw(name)
        if val is None:
            self.out[name] = default
        elif isinstance(val, bool):
            self.out[name] = val
        elif isinstance(val, (int, str)) and str(val).strip().lower() in {"1", "0", "true", "false", "yes", "no"}:
            self.out[name] = str(val).strip().lower() in {"1", "true", "yes"}
        else:
            self.errors[name] = "Must be true or false."
        return self

    def money(self, name, *, required=False, allow_zero=False):
        """Accepts a DZD amount (number or string, max 2 decimals); outputs centimes (int)."""
        val = self._raw(name)
        if val is None or val == "":
            if required:
                self.errors[name] = "Required."
            else:
                self.out[name] = None
            return self
        cents = parse_money(val)
        if cents is None:
            self.errors[name] = "Must be an amount with at most 2 decimals."
        elif cents < 0 or (cents == 0 and not allow_zero):
            self.errors[name] = "Must be greater than zero." if not allow_zero else "Must not be negative."
        elif cents > 10**15:
            self.errors[name] = "Amount is too large."
        else:
            self.out[name] = cents
        return self

    def date(self, name, *, required=False):
        val = self._raw(name)
        if val in (None, ""):
            if required:
                self.errors[name] = "Required."
            else:
                self.out[name] = None
            return self
        try:
            self.out[name] = date.fromisoformat(str(val)).isoformat()
        except ValueError:
            self.errors[name] = "Must be a date (YYYY-MM-DD)."
        return self

    def time(self, name, *, required=False):
        val = self._raw(name)
        if val in (None, ""):
            if required:
                self.errors[name] = "Required."
            else:
                self.out[name] = None
            return self
        s = str(val)
        if re.fullmatch(r"\d{2}:\d{2}", s):
            s += ":00"
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d:[0-5]\d", s):
            self.errors[name] = "Must be a time (HH:MM or HH:MM:SS)."
        else:
            self.out[name] = s
        return self

    def datetime(self, name, *, required=False):
        val = self._raw(name)
        if val in (None, ""):
            if required:
                self.errors[name] = "Required."
            else:
                self.out[name] = None
            return self
        try:
            dt = datetime.fromisoformat(str(val).replace("Z", "+00:00"))
            self.out[name] = dt.replace(tzinfo=None).isoformat(timespec="seconds")
        except ValueError:
            self.errors[name] = "Must be a date-time (YYYY-MM-DDTHH:MM)."
        return self

    def ip(self, name, *, required=False):
        val = self._raw(name)
        if val in (None, ""):
            if required:
                self.errors[name] = "Required."
            else:
                self.out[name] = None
            return self
        try:
            self.out[name] = str(ipaddress.ip_address(str(val).strip()))
        except ValueError:
            self.errors[name] = "Must be a valid IPv4 or IPv6 address."
        return self

    def string_list(self, name, *, max_items=20, max_len=120):
        """List<String>: rejects a single string; trims, drops blanks, de-duplicates."""
        val = self._raw(name)
        if val is None:
            self.out[name] = []
            return self
        if not isinstance(val, list):
            self.errors[name] = "Must be a list of strings."
            return self
        items, seen = [], set()
        for item in val:
            if not isinstance(item, str):
                self.errors[name] = "Every element must be a string."
                return self
            s = clean_text(item)
            if not s:
                continue
            if len(s) > max_len:
                self.errors[name] = f"Each location must be at most {max_len} characters."
                return self
            key = s.casefold()
            if key not in seen:
                seen.add(key)
                items.append(s)
        if len(items) > max_items:
            self.errors[name] = f"At most {max_items} entries."
            return self
        self.out[name] = items
        return self

    def usual_location(self, name="usual_locations", choices=None):
        """The user's single usual location. The model keeps a List<String>, so it stays a list of 0 or 1 place;
        `choices`: the only accepted names (the customer portals offer the wilayas, nothing is typed)."""
        self.string_list(name)
        places = self.out.get(name) or []
        if name in self.errors:
            return self
        if len(places) > 1:
            self.out.pop(name)
            self.errors[name] = "Only one usual location."
        elif places and choices is not None:
            match = next((c for c in choices if c.casefold() == places[0].casefold()), None)
            if match is None:
                self.out.pop(name)
                self.errors[name] = "Choose a wilaya from the list."
            else:
                self.out[name] = [match]
        return self

    def check(self):
        if self.errors:
            raise bad_request("Some fields are invalid.", self.errors)
        return self.out


def clean_text(s: str) -> str:
    return _CTRL_RE.sub("", s).strip()


def parse_money(val) -> int | None:
    try:
        if isinstance(val, bool):
            return None
        d = Decimal(str(val).replace(" ", "").replace(",", "."))
    except (InvalidOperation, ValueError):
        return None
    # Reject non-finite and absurd magnitudes before any arithmetic: Decimal.quantize raises on
    # values like 1e309, which used to surface as an HTTP 500 (security audit, Dec 2026).
    if not d.is_finite() or abs(d) >= Decimal("1e15"):
        return None
    try:
        if d != d.quantize(Decimal("0.01")):
            return None
        return int((d * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    except InvalidOperation:
        return None


def cents_to_amount(cents: int | None) -> float | None:
    return None if cents is None else round(cents / 100, 2)


def page_params(args, *, default_size=25, max_size=200) -> tuple[int, int]:
    try:
        page = max(1, int(args.get("page", 1)))
        size = min(max_size, max(1, int(args.get("page_size", default_size))))
    except (TypeError, ValueError):
        raise bad_request("page and page_size must be integers.") from None
    return page, size


def sort_param(args, allowed: dict[str, str], default: str) -> str:
    """Maps a client sort key to a whitelisted SQL expression (prevents SQL injection)."""
    raw = args.get("sort", default)
    desc = raw.startswith("-")
    key = raw.lstrip("-")
    if key not in allowed:
        key, desc = default.lstrip("-"), default.startswith("-")
    return f"{allowed[key]} {'DESC' if desc else 'ASC'}"
