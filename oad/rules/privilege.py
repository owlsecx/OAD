from __future__ import annotations

from typing import Any, Dict, Optional

from ..config import CONFIG
from ..constants import (
    DANGEROUS_RIGHTS,
    EXPECTED_ACE_PRINCIPALS,
    EXPECTED_ACE_RIDS,
    EXPECTED_ACE_SIDS,
)
from ..model import ADData
from ..util import rid_of, short_name
from .base import _enabled, finding_for, rule

# ---------- PRIVILEGE ----------
@rule("PRIV-001", "privilege", "critical",
      "Oversized Domain / Enterprise / Schema Admins membership",
      mitre=["T1078.002"],
      remediation="Reduce Tier-0 membership to the absolute minimum of named break-glass accounts; use just-in-time elevation for day-to-day admin work.",
      refs=["https://docs.microsoft.com/en-us/windows-server/identity/securing-privileged-access/securing-privileged-access-reference-material"])
def r_oversized_da(ad: ADData) -> Optional[Dict[str, Any]]:
    limit = int(CONFIG.get("max_domain_admins", 5))
    hits, evi = [], []
    for g in ad.tier0_groups():
        members = ad.effective_members(g)
        users = [n for n, _ in members.items()
                 if (ad.resolve(n) or {}).get("kind", "user") == "user"
                 and _enabled(ad.resolve(n) or {"enabled": True})]
        if len(users) > limit:
            hits.extend(users)
            evi.append(f"{short_name(g['name'])}: {len(users)} users "
                       f"(limit {limit}) — {', '.join(users[:6])}"
                       + ("…" if len(users) > 6 else ""))
    if not hits:
        return None
    return finding_for("PRIV-001", sorted(set(hits)),
                        f"One or more Tier-0 groups exceed the configured limit of "
                        f"{limit} users.", evidence=evi)

@rule("PRIV-002", "privilege", "high",
      "Built-in operator groups with unexpected members",
      mitre=["T1078.002"],
      remediation="Empty Account/Server/Print/Backup Operators except for audited break-glass accounts. Prefer role-based least privilege.",
      refs=["https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory"])
def r_operators(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for g in ad.groups.values():
        lvl = ad.priv_level(g)
        if lvl != "high":
            continue
        members = [n for n in ad.effective_members(g)
                   if (ad.resolve(n) or {}).get("kind", "user") == "user"]
        if members:
            hits.extend(members)
            evi.append(f"{short_name(g['name'])}: {', '.join(members[:8])}")
    if not hits:
        return None
    return finding_for("PRIV-002", sorted(set(hits)),
                        f"{len(set(hits))} user(s) are members of high-privilege "
                        f"operator groups.", evidence=evi[:40])

@rule("PRIV-003", "privilege", "medium",
      "Disabled accounts still members of privileged groups",
      mitre=["T1078.002"],
      remediation="Remove disabled accounts from privileged groups; leave only the break-glass accounts that are deliberately disabled.",
      refs=[])
def r_disabled_priv(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for name, info in ad.privileged_users().items():
        u = ad.resolve(name)
        if u is None:
            continue
        if u.get("enabled", True):
            continue
        hits.append(name)
        evi.append(f"{name}: {', '.join(info['groups'][:4])}")
    if not hits:
        return None
    return finding_for("PRIV-003", hits,
                        f"{len(hits)} disabled account(s) remain in privileged groups.",
                        evidence=evi[:40])

@rule("PRIV-004", "privilege", "high",
      "Dangerous ACEs on Tier-0 objects granted to non-admin principals",
      mitre=["T1484.001", "T1222.001"],
      remediation="Remove GenericAll / WriteDacl / WriteOwner / ForceChangePassword / AddMember ACEs that are not held by Domain/Enterprise Admins or SYSTEM.",
      refs=["https://attack.mitre.org/techniques/T1484/001/"])
def r_dangerous_aces(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    tier0 = {n for n, i in ad.privileged_users().items() if i["level"] == "critical"}
    targets = (list(ad.domains.values()) + list(ad.tier0_groups())
               + [u for u in ad.users.values() if u["name"] in tier0])
    for t in targets:
        for ace in t.get("aces", []):
            right = ace.get("right", "")
            if right not in DANGEROUS_RIGHTS:
                continue
            prin = ad.label(ace.get("principal", ""))
            sid = str(ace.get("principal", "")).upper()
            if (short_name(prin).upper() in EXPECTED_ACE_PRINCIPALS or prin in tier0
                    or sid.endswith(EXPECTED_ACE_SIDS)
                    or ("S-1-5-21-" in sid and rid_of(sid) in EXPECTED_ACE_RIDS)):
                continue
            # also skip if principal itself is Tier-0
            po = ad.resolve(ace.get("principal", ""))
            if po is not None and po["kind"] == "group" and ad.priv_level(po) == "critical":
                continue
            key = f"{prin} → {t['name']} ({right})"
            hits.append(prin or ace.get("principal", "?"))
            evi.append(key)
    if not hits:
        return None
    return finding_for("PRIV-004", sorted(set(hits)),
                        f"{len(evi)} dangerous ACE(s) grant non-admin principals "
                        f"control of Tier-0 objects.", evidence=evi[:50])

@rule("PRIV-005", "privilege", "low",
      "Tier-0 users not members of Protected Users",
      mitre=["T1550.003"],
      remediation="Add Domain/Enterprise/Schema Admins to the Protected Users group (test carefully — it disables NTLM, CredSSP, DES, unconstrained).",
      refs=["https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group"])
def r_protected_users(ad: ADData) -> Optional[Dict[str, Any]]:
    pus = [g for g in ad.groups.values()
           if short_name(g["name"]).upper() == "PROTECTED USERS"]
    if not pus:
        return None  # group not present in dataset — skip rather than false-alarm
    pu_members = {n.upper() for g in pus for n in ad.effective_members(g)}
    hits = []
    for name, info in ad.privileged_users().items():
        if info["level"] != "critical":
            continue
        u = ad.resolve(name)
        if u is None or not _enabled(u):
            continue
        if name.upper() not in pu_members and short_name(name).upper() not in pu_members:
            hits.append(name)
    if not hits:
        return None
    return finding_for("PRIV-005", hits,
                        f"{len(hits)} Tier-0 user(s) are not in Protected Users.")

