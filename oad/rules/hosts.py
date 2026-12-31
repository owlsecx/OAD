from __future__ import annotations

import re
from typing import Any, Dict, Optional

from ..config import CONFIG
from ..constants import LEGACY_OS_PATTERNS
from ..findings import _SEV_RANK
from ..model import ADData
from ..util import days_since, fmt_ts
from .base import _enabled, finding_for, rule

# ---------- HOSTS ----------
@rule("HOST-001", "hosts", "high",
      "Domain-joined computers without LAPS",
      mitre=["T1078.003"],
      remediation="Deploy Microsoft LAPS (legacy or Windows LAPS) to every workstation and member server; exclude only DCs.",
      refs=["https://docs.microsoft.com/en-us/windows-server/identity/laps/laps-overview"])
def r_laps(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = []
    for c in ad.computers.values():
        if c.get("is_dc") or not _enabled(c):
            continue
        if c.get("laps") is False or c.get("laps") is None:
            # treat unknown (None) as missing only when ANY computer in the data has LAPS
            hits.append(c["name"])
    # if nothing in the whole dataset has LAPS True, don't flag every host as missing —
    # it usually means LAPS was never collected. Flag only explicit False.
    any_true = any(c.get("laps") is True for c in ad.computers.values())
    if not any_true:
        hits = [c["name"] for c in ad.computers.values()
                if c.get("laps") is False and not c.get("is_dc") and _enabled(c)]
    if not hits:
        return None
    return finding_for("HOST-001", hits,
                        f"{len(hits)} computer(s) have no LAPS password managed.")

@rule("HOST-002", "hosts", "high",
      "Legacy / end-of-support operating systems",
      mitre=["T1203"],
      remediation="Upgrade or decommission hosts still running EOL Windows versions.",
      refs=["https://docs.microsoft.com/en-us/lifecycle/"])
def r_legacy_os(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    worst = "info"
    for c in ad.computers.values():
        if not _enabled(c) or not c.get("os"):
            continue
        for pat, sev, label in LEGACY_OS_PATTERNS:
            if re.search(pat, re.sub(r"[®™]|\((r|tm)\)", "", c["os"], flags=re.I), re.I):
                hits.append(c["name"])
                evi.append(f"{c['name']}: {c['os']} ({label})")
                if _SEV_RANK[sev] > _SEV_RANK[worst]:
                    worst = sev
                break
    if not hits:
        return None
    return finding_for("HOST-002", hits,
                        f"{len(hits)} computer(s) run a legacy / EOL OS.",
                        severity=worst, evidence=evi[:40])

@rule("HOST-003", "hosts", "medium",
      "Machine account password older than configured threshold",
      mitre=["T1550.002"],
      remediation="Ensure machine password rotation (default 30 days) is not disabled via GPO (Domain member: Disable machine account password changes).",
      refs=["https://docs.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age"])
def r_machine_pwd(ad: ADData) -> Optional[Dict[str, Any]]:
    maxd = int(CONFIG.get("machine_pwd_days", 60))
    hits, evi = [], []
    for c in ad.computers.values():
        if not _enabled(c):
            continue
        d = days_since(c.get("pwdlastset"))
        if d is not None and d >= maxd:
            hits.append(c["name"])
            evi.append(f"{c['name']}: {d} days (pwdLastSet={fmt_ts(c.get('pwdlastset'))})")
    if not hits:
        return None
    return finding_for("HOST-003", hits,
                        f"{len(hits)} computer(s) have machine passwords older than "
                        f"{maxd} days.", evidence=evi[:40])

@rule("HOST-004", "hosts", "info",
      "Domain Controllers inventory",
      mitre=[],
      remediation="Keep Domain Controllers fully patched and Tier-0 hardened.",
      refs=[])
def r_dc_inventory(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [c["name"] for c in ad.computers.values() if c.get("is_dc")]
    if not hits:
        return None
    return finding_for("HOST-004", hits,
                        f"{len(hits)} Domain Controller(s) identified.")

