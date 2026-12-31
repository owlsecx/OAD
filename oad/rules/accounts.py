from __future__ import annotations

import re
from typing import Any, Dict, Optional

from ..config import CONFIG
from ..constants import PRIV_GROUP_NAMES, UAC
from ..model import ADData
from ..util import days_since, short_name, to_int
from .base import _enabled, _is_krbtgt, _user_list, finding_for, rule

# ---------- ACCOUNT HYGIENE ----------
@rule("ACCT-001", "accounts", "critical",
      "Accounts with PASSWD_NOTREQD (password not required)",
      mitre=["T1078.002"],
      remediation="Clear the PASSWD_NOTREQD (UAC 0x20) flag and force a password reset.",
      refs=["https://attack.mitre.org/techniques/T1078/002/"])
def r_pwd_notreqd(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [u["name"] for u in _user_list(ad) if u.get("pwdnotreqd")]
    if not hits:
        return None
    return finding_for("ACCT-001", hits,
                        f"{len(hits)} enabled user(s) do not require a password.")

@rule("ACCT-002", "accounts", "medium",
      "Accounts with password never expires",
      mitre=["T1078.002"],
      remediation="Clear DONT_EXPIRE_PASSWORD except for audited service accounts with compensating controls (gMSA preferred).",
      refs=["https://docs.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/maximum-password-age"])
def r_pwd_never(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [u["name"] for u in _user_list(ad)
            if u.get("pwdneverexpires") and short_name(u["name"]).upper() != "KRBTGT"]
    if not hits:
        return None
    return finding_for("ACCT-002", hits,
                        f"{len(hits)} enabled user(s) have PasswordNeverExpires set.")

@rule("ACCT-003", "accounts", "high",
      "Accounts with reversible password encryption",
      mitre=["T1003"],
      remediation="Clear ENCRYPTED_TEXT_PWD_ALLOWED (UAC 0x80) and reset the password.",
      refs=["https://docs.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption"])
def r_reversible(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [u["name"] for u in _user_list(ad)
            if to_int(u.get("uac")) & UAC["ENCRYPTED_TEXT_PWD_ALLOWED"]]
    if not hits:
        return None
    return finding_for("ACCT-003", hits,
                        f"{len(hits)} user(s) store passwords with reversible encryption.")

@rule("ACCT-004", "accounts", "medium",
      "Password-like secrets in description / info attributes",
      mitre=["T1552.001"],
      remediation="Remove plaintext credentials from description/info/comment attributes and rotate any exposed secrets.",
      refs=["https://attack.mitre.org/techniques/T1552/001/"])
def r_desc_secrets(ad: ADData) -> Optional[Dict[str, Any]]:
    pat = re.compile(r"(?i)(password|passwd|pwd|secret|cred(ential)?s?|"
                     r"api[_-]?key|token)\s*[:=]\s*\S+")
    hits, evi = [], []
    for o in list(ad.users.values()) + list(ad.computers.values()):
        d = o.get("description") or ""
        if pat.search(d):
            hits.append(o["name"])
            evi.append(f"{o['name']}: {d[:80]}")
    if not hits:
        return None
    return finding_for("ACCT-004", hits,
                        f"{len(hits)} object(s) appear to store secrets in description.",
                        evidence=evi[:40])

@rule("ACCT-005", "accounts", "medium",
      "Accounts with SIDHistory populated",
      mitre=["T1134.005"],
      remediation="Clear SIDHistory on accounts that are no longer in a migration state. SIDHistory preserves privileges across domains.",
      refs=["https://attack.mitre.org/techniques/T1134/005/"])
def r_sidhistory(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for o in _user_list(ad, True):
        if o.get("sidhistory"):
            hits.append(o["name"])
            evi.append(f"{o['name']}: {', '.join(str(s) for s in o['sidhistory'][:3])}")
    if not hits:
        return None
    return finding_for("ACCT-005", hits,
                        f"{len(hits)} account(s) carry SIDHistory.", evidence=evi[:40])

@rule("ACCT-006", "accounts", "medium",
      "Orphaned adminCount=1 (not a member of any privileged group)",
      mitre=["T1078.002"],
      remediation="Clear adminCount and restore AdminSDHolder inheritance, or return the account to a privileged group if still required.",
      refs=["https://adsecurity.org/?p=1906"])
def r_admincount(ad: ADData) -> Optional[Dict[str, Any]]:
    priv = set(ad.privileged_users())
    hits = []
    for u in ad.users.values():
        if not u.get("admincount") or _is_krbtgt(u):    # krbtgt is protected by itself
            continue
        if not ad.groups and not u.get("memberof"):
            continue        # group data was not collected, cannot tell
        if u["name"] in priv:
            continue
        # also check by short name / transitive membership
        gset = ad.groups_of(u)
        if any(PRIV_GROUP_NAMES.get(short_name(g).upper()) for g in gset):
            continue
        hits.append(u["name"])
    if not hits:
        return None
    return finding_for("ACCT-006", hits,
                        f"{len(hits)} account(s) have adminCount=1 but are no longer in "
                        f"a protected group (AdminSDHolder orphan).")

@rule("ACCT-007", "accounts", "low",
      "Privileged users with password older than configured threshold",
      mitre=["T1078.002"],
      remediation="Enforce shorter password ages (or gMSA) for Tier-0 / privileged users.",
      refs=[])
def r_priv_pwd_age(ad: ADData) -> Optional[Dict[str, Any]]:
    maxd = int(CONFIG.get("admin_pwd_days", 365))
    hits, evi = [], []
    for name, info in ad.privileged_users().items():
        u = ad.resolve(name)
        if u is None or not _enabled(u):
            continue
        d = days_since(u.get("pwdlastset"))
        if d is None or d >= maxd:
            hits.append(name)
            evi.append(f"{name}: {d if d is not None else '?'} days "
                       f"(groups: {', '.join(info['groups'][:3])})")
    if not hits:
        return None
    return finding_for("ACCT-007", hits,
                        f"{len(hits)} privileged user(s) have passwords older than "
                        f"{maxd} days.", evidence=evi[:40])

