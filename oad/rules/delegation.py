from __future__ import annotations

from typing import Any, Dict, Optional

from ..model import ADData
from .base import _enabled, _user_list, finding_for, rule

# ---------- DELEGATION ----------
@rule("DELG-001", "delegation", "critical",
      "Unconstrained Kerberos delegation on non-DC computers",
      mitre=["T1550.003"],
      remediation="Disable TRUSTED_FOR_DELEGATION on workstations/member servers. Prefer constrained or resource-based constrained delegation.",
      refs=["https://attack.mitre.org/techniques/T1550/003/",
            "https://adsecurity.org/?p=1667"])
def r_unconstrained(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [c["name"] for c in ad.computers.values()
            if c.get("unconstrained") and not c.get("is_dc") and _enabled(c)]
    if not hits:
        return None
    return finding_for("DELG-001", hits,
                        f"{len(hits)} non-DC computer(s) are trusted for unconstrained "
                        f"delegation and can receive any user's TGT.")

@rule("DELG-002", "delegation", "high",
      "Unconstrained Kerberos delegation on user accounts",
      mitre=["T1550.003"],
      remediation="Never enable unconstrained delegation on user accounts. Prefer RBCD.",
      refs=["https://attack.mitre.org/techniques/T1550/003/"])
def r_unconstrained_user(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [u["name"] for u in _user_list(ad) if u.get("unconstrained")]
    if not hits:
        return None
    return finding_for("DELG-002", hits,
                        f"{len(hits)} user account(s) are trusted for unconstrained "
                        f"delegation.")

@rule("DELG-003", "delegation", "high",
      "Constrained delegation with protocol transition (S4U2Self)",
      mitre=["T1550.003"],
      remediation="Review TRUSTED_TO_AUTH_FOR_DELEGATION. Where possible, switch to resource-based constrained delegation without protocol transition.",
      refs=["https://docs.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview"])
def r_constrained_tt(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for o in _user_list(ad, True):
        if o.get("trustedtoauth"):
            hits.append(o["name"])
            targets = o.get("allowedtodelegate") or ["(no targets listed)"]
            evi.append(f"{o['name']} → {', '.join(str(t) for t in targets[:4])}")
    if not hits:
        return None
    return finding_for("DELG-003", hits,
                        f"{len(hits)} account(s) may impersonate any user to their "
                        f"delegation targets (S4U2Self + S4U2Proxy).", evidence=evi[:40])

@rule("DELG-004", "delegation", "medium",
      "Resource-based constrained delegation (msDS-AllowedToActOnBehalfOfOtherIdentity)",
      mitre=["T1550.003"],
      remediation="Audit every computer with RBCD configured. Remove unexpected principals from msDS-AllowedToActOnBehalfOfOtherIdentity.",
      refs=["https://posts.specterops.io/understanding-resource-based-constrained-delegation-attacks-6a8f2b3d9a5"])
def r_rbcd(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for c in ad.computers.values():
        if not c.get("rbcd"):
            continue
        hits.append(c["name"])
        evi.append(f"{c['name']}: {', '.join(str(x) for x in c['rbcd'][:4])}")
    if not hits:
        return None
    return finding_for("DELG-004", hits,
                        f"{len(hits)} computer(s) have resource-based constrained "
                        f"delegation configured.", evidence=evi[:40])

@rule("DELG-005", "delegation", "high",
      "Privileged users without Account is sensitive and cannot be delegated",
      mitre=["T1550.003"],
      remediation="Enable 'Account is sensitive and cannot be delegated' (or add to Protected Users) on every Domain/Enterprise/Schema Admin.",
      refs=["https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group"])
def r_sensitive_priv(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = []
    for name, info in ad.privileged_users().items():
        if info["level"] != "critical":
            continue
        u = ad.resolve(name)
        if u is None or not _enabled(u):
            continue
        groups = ad.groups_of(u)
        if any("PROTECTED USERS" in g for g in groups):
            continue
        if not u.get("sensitive"):
            hits.append(name)
    if not hits:
        return None
    return finding_for("DELG-005", hits,
                        f"{len(hits)} Tier-0 user(s) can still be delegated "
                        f"(missing sensitive flag / Protected Users).")

