from __future__ import annotations

import re
from typing import Any, Dict, Optional

from ..model import ADData
from ..util import to_int
from .base import finding_for, rule

# ---------- DOMAIN / GPO / TRUSTS ----------
@rule("DOM-001", "domain", "high",
      "MachineAccountQuota allows non-admins to join computers",
      mitre=["T1136.002"],
      remediation="Set ms-DS-MachineAccountQuota to 0 (or a tightly controlled value) so only Domain Admins / Account Operators can join computers.",
      refs=["https://docs.microsoft.com/en-us/troubleshoot/windows-server/identity/default-workstation-numbers-join-domain"])
def r_maq(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for d in ad.domains.values():
        maq = d.get("extra", {}).get("machineaccountquota")
        if maq is None:
            continue
        n = to_int(maq, 0)
        if n > 0:
            hits.append(d["name"])
            evi.append(f"{d['name']}: MachineAccountQuota={n}")
    if not hits:
        return None
    return finding_for("DOM-001", hits,
                        "Domain(s) allow authenticated users to create computer accounts.",
                        evidence=evi)

@rule("DOM-002", "domain", "medium",
      "Low / legacy domain or forest functional level",
      mitre=[],
      remediation="Raise the domain/forest functional level to the highest supported (enables Protected Users, AES Kerberos, Authentication Policies, …).",
      refs=["https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/active-directory-functional-levels"])
def r_functional(ad: ADData) -> Optional[Dict[str, Any]]:
    # msDS-Behavior-Version: 3=2008, 4=2008R2, 5=2012, 6=2012R2, 7=2016, 10=2025
    hits, evi = [], []
    for d in ad.domains.values():
        fl = str(d.get("extra", {}).get("functionallevel") or "")
        if not fl:
            continue
        label = fl
        year = re.search(r"20\d\d", fl)
        if int(year.group()) < 2016 if year else 0 <= to_int(fl, 99) < 7:
            hits.append(d["name"])
            evi.append(f"{d['name']}: functionalLevel={label}")
    if not hits:
        return None
    return finding_for("DOM-002", hits,
                        "Domain functional level is below Windows Server 2016.",
                        evidence=evi)

@rule("DOM-003", "domain", "high",
      "Domain trusts without SID filtering",
      mitre=["T1134.005"],
      remediation="Enable SID filtering (quarantine) on every external / forest trust unless a documented migration requires SIDHistory.",
      refs=["https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc794757(v=ws.10)"])
def r_sid_filter(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for t in ad.trusts:
        sf = t.get("sidfiltering")
        # trusts inside one forest never filter SIDs, by design
        if sf is False and not t.get("withinforest"):
            hits.append(f"{t.get('source')}↔{t.get('target')}")
            evi.append(f"{t.get('source')} → {t.get('target')} "
                       f"({t.get('direction')}/{t.get('type')})")
    if not hits:
        return None
    return finding_for("DOM-003", hits,
                        f"{len(hits)} trust(s) have SID filtering disabled.",
                        evidence=evi)

@rule("DOM-004", "domain", "medium",
      "Weak domain password policy (min length / lockout)",
      mitre=["T1110"],
      remediation="Enforce minPwdLength ≥ 14 (prefer 15+ / passphrases) and a non-zero lockoutThreshold with a sensible lockoutDuration.",
      refs=["https://docs.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/password-policy"])
def r_pwd_policy(ad: ADData) -> Optional[Dict[str, Any]]:
    hits, evi = [], []
    for d in ad.domains.values():
        ex = d.get("extra", {})
        issues = []
        mpl = ex.get("minpwdlength")
        if mpl is not None and to_int(mpl, 14) < 12:
            issues.append(f"minPwdLength={mpl}")
        lt = ex.get("lockoutthreshold")
        if lt is not None and to_int(lt, 1) == 0:
            issues.append("lockoutThreshold=0 (never locks)")
        if issues:
            hits.append(d["name"])
            evi.append(f"{d['name']}: {', '.join(issues)}")
    if not hits:
        return None
    return finding_for("DOM-004", hits,
                        "Domain password / lockout policy is weaker than recommended.",
                        evidence=evi)

@rule("DOM-005", "domain", "medium",
      "Risky Group Policy objects (name / path heuristics)",
      mitre=["T1484.001"],
      remediation="Review GPOs whose names/paths suggest script execution, weak crypto, or privileged task deployment; tighten ACLs and remove unused GPOs.",
      refs=["https://attack.mitre.org/techniques/T1484/001/"])
def r_risky_gpo(ad: ADData) -> Optional[Dict[str, Any]]:
    bad = re.compile(r"(?i)(script|logon|startup|install|deploy|softw|password|"
                     r"whitelist|bypass|disable.?uac|unrestrict|trusted.?site|"
                     r"wdigest|llmnr|nbt.?ns|smbv1)")
    hits, evi = [], []
    for g in ad.gpos.values():
        # only the part after the policy folder: the domain name is in every path
        path = re.split(r"(?i)\\policies\\", g.get("extra", {}).get("gpcpath", ""))[-1]
        blob = " ".join([g.get("name", ""), path, g.get("description", "")])
        if bad.search(blob):
            hits.append(g["name"])
            evi.append(f"{g['name']}: {g.get('extra', {}).get('gpcpath', '')[:60]}")
    if not hits:
        return None
    return finding_for("DOM-005", hits,
                        f"{len(hits)} GPO(s) match risky name/path heuristics.",
                        evidence=evi[:40])

@rule("DOM-006", "domain", "info",
      "GPO inventory",
      mitre=[],
      remediation="Keep GPO count lean; remove unused / orphaned GPOs.",
      refs=[])
def r_gpo_inventory(ad: ADData) -> Optional[Dict[str, Any]]:
    hits = [g["name"] for g in ad.gpos.values()]
    if not hits:
        return None
    return finding_for("DOM-006", hits,
                        f"{len(hits)} Group Policy Object(s) present.")

