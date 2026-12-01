from __future__ import annotations

from typing import Any, Dict, Optional

from ..config import CONFIG
from ..constants import UAC
from ..model import ADData
from ..util import days_since, fmt_ts, short_name, to_int
from .base import _user_list, finding_for, rule

# ---------- KERBEROS ----------
@rule("KERB-001", "kerberos", "high",
      "Kerberoastable user accounts (servicePrincipalName set)",
      mitre=["T1558.003"],
      remediation="Remove unnecessary SPNs from user accounts; prefer gMSA/sMSA for services; enforce long (≥25) random passwords on remaining SPN users.",
      refs=["https://attack.mitre.org/techniques/T1558/003/",
            "https://adsecurity.org/?p=2011"])
def r_kerberoast(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for u in _user_list(ad):
        if u.get("gmsa"):
            continue
        spns = [s for s in u.get("spns", []) if s and not str(s).upper().startswith("KRBTCG")]
        if spns:
            hits.append(u["name"])
            evi.append(f"{u['name']}: {', '.join(spns[:4])}" + ("…" if len(spns) > 4 else ""))
    if not hits:
        return None
    return finding_for("KERB-001", hits,
                        f"{len(hits)} enabled user account(s) have SPNs and are "
                        f"Kerberoastable (offline TGS cracking).", evidence=evi[:40])

@rule("KERB-002", "kerberos", "high",
      "AS-REP roastable accounts (DoNotRequirePreAuth)",
      mitre=["T1558.004"],
      remediation="Clear the 'Do not require Kerberos preauthentication' flag (UAC DONT_REQ_PREAUTH) on every account that does not need it.",
      refs=["https://attack.mitre.org/techniques/T1558/004/"])
def r_asrep(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [u["name"] for u in _user_list(ad) if u.get("dontreqpreauth")]
    if not hits:
        return None
    return finding_for("KERB-002", hits,
                        f"{len(hits)} enabled account(s) do not require Kerberos "
                        f"pre-authentication and are AS-REP roastable.")

@rule("KERB-003", "kerberos", "medium",
      "Accounts configured for DES encryption only",
      mitre=["T1558.001"],
      remediation="Clear USE_DES_KEY_ONLY (UAC 0x200000). Prefer AES128/AES256.",
      refs=["https://docs.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-configure-encryption-types-allowed-for-kerberos"])
def r_des(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [o["name"] for o in _user_list(ad, True)
            if to_int(o.get("uac")) & UAC["USE_DES_KEY_ONLY"]]
    if not hits:
        return None
    return finding_for("KERB-003", hits,
                        f"{len(hits)} account(s) force DES-only Kerberos keys.")

@rule("KERB-004", "kerberos", "high",
      "krbtgt password older than configured threshold",
      mitre=["T1558.001"],
      remediation="Rotate the krbtgt password twice (with a forced replication between rotations) on a schedule shorter than the configured threshold.",
      refs=["https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-krbtgt-password"])
def r_krbtgt(ad: ADData) -> Optional[Dict[str, Any]]:
    maxd = int(CONFIG.get("krbtgt_max_days", 180))
    hits, evi = [], []
    for u in ad.users.values():
        if short_name(u["name"]).upper() != "KRBTGT" and u.get("sam", "").upper() != "KRBTGT":
            continue
        d = days_since(u.get("pwdlastset"))
        if d is None or d >= maxd:
            hits.append(u["name"])
            evi.append(f"{u['name']}: pwdLastSet={fmt_ts(u.get('pwdlastset'))} "
                       f"({d if d is not None else 'unknown'} days)")
    if not hits:
        return None
    return finding_for("KERB-004", hits,
                        f"krbtgt password age exceeds {maxd} days (or is unknown).",
                        evidence=evi)

