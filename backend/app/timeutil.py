"""Local time that works on every operating system.

`zoneinfo` needs a time-zone database. Linux and macOS have one; Windows does not unless the
`tzdata` package is installed (it is now in requirements.txt). Without it, ZoneInfo("Africa/Algiers")
raised ZoneInfoNotFoundError and every page that needed local time answered HTTP 500 ("Could not
load this view") - the Products & Services page among them. This module never raises for that.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone, tzinfo
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

log = logging.getLogger("amlg")

# Fixed offsets of zones without daylight-saving time, usable when no tz database is installed.
# Algeria has used UTC+01:00 all year since 1981.
_FIXED = {"Africa/Algiers": 60, "UTC": 0, "Etc/UTC": 0}


@lru_cache(maxsize=16)
def zone(name: str) -> tzinfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        if name in _FIXED:
            log.warning("No time-zone database for %s: using fixed UTC%+03d:00 (install 'tzdata').", name, _FIXED[name] // 60)
            return timezone(timedelta(minutes=_FIXED[name]), name)
        log.error("Unknown time zone %r and no tz database: using UTC. Install 'tzdata' or fix AMLG_TIMEZONE.", name)
        return timezone.utc


def now(name: str) -> datetime:
    """Aware current time in the zone."""
    return datetime.now(zone(name))
