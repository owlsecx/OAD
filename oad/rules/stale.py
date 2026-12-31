from __future__ import annotations

from typing import Any, Dict, Optional

from ..config import CONFIG
from ..model import ADData
from ..util import days_since, fmt_ts, short_name
from .base import _enabled, _user_list, finding_for, rule

# ---------- STALE ----------
@rule("STALE-001", "stale", "low",
      "Inactive / stale user accounts",
      mitre=["T1078.002"],
      remediation="Disable and eventually delete accounts that have not logged on within the configured window (after confirming they are not service accounts).",
      refs=[])
def r_stale_users(ad: ADData) -> Optional[Dict[str, Any]]:
    maxd = int(CONFIG.get("stale_user_days", 90))
    hits, evi = [], []
    if not any(u.get("lastlogon") for u in ad.users.values()):
        return None         # logon dates were not collected
    for u in _user_list(ad):
        if short_name(u["name"]).upper() in ("KRBTGT", "GUEST", "DEFAULTACCOUNT"):
            continue
        if u.get("spns"):  # service accounts often never log on
            continue
        d = days_since(u.get("lastlogon"))
        if d is None or d >= maxd:
            hits.append(u["name"])
            evi.append(f"{u['name']}: lastLogon={fmt_ts(u.get('lastlogon'))} "
                       f"({d if d is not None else 'never'})")
    if not hits:
        return None
    return finding_for("STALE-001", hits,
                        f"{len(hits)} enabled user(s) have not logged on for ≥{maxd} days "
                        f"(or never).", evidence=evi[:40])

@rule("STALE-002", "stale", "low",
      "Inactive / stale computer accounts",
      mitre=["T1078.002"],
      remediation="Disable and remove computer objects that have not authenticated within the configured window.",
      refs=[])
def r_stale_computers(ad: ADData) -> Optional[Dict[str, Any]]:
    maxd = int(CONFIG.get("stale_computer_days", 90))
    hits, evi = [], []
    if not any(c.get("lastlogon") for c in ad.computers.values()):
        return None         # logon dates were not collected
    for c in ad.computers.values():
        if not _enabled(c):
            continue
        d = days_since(c.get("lastlogon"))
        if d is None or d >= maxd:
            hits.append(c["name"])
            evi.append(f"{c['name']}: lastLogon={fmt_ts(c.get('lastlogon'))} "
                       f"({d if d is not None else 'never'})")
    if not hits:
        return None
    return finding_for("STALE-002", hits,
                        f"{len(hits)} computer(s) have not authenticated for ≥{maxd} days.",
                        evidence=evi[:40])

