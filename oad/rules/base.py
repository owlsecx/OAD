from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from ..config import CONFIG
from ..constants import UAC
from ..findings import make_finding
from ..model import ADData
from ..util import short_name, to_int

# ═══════════════════════════════════════════════════════════════
# RULE ENGINE
# ═══════════════════════════════════════════════════════════════

class Rule:
    __slots__ = ("rid", "category", "severity", "title", "mitre",
                 "remediation", "refs", "fn")

    def __init__(self, rid: str, category: str, severity: str, title: str,
                 mitre: List[str], remediation: str, refs: List[str],
                 fn: Callable[["ADData"], Optional[Dict[str, Any]]]) -> None:
        self.rid = rid; self.category = category; self.severity = severity
        self.title = title; self.mitre = mitre; self.remediation = remediation
        self.refs = refs; self.fn = fn

RULES: List[Rule] = []

def rule(rid: str, category: str, severity: str, title: str,
         mitre: Optional[List[str]] = None, remediation: str = "",
         refs: Optional[List[str]] = None) -> Callable:
    def deco(fn: Callable[["ADData"], Optional[Dict[str, Any]]]) -> Callable:
        RULES.append(Rule(rid, category, severity, title, mitre or [],
                          remediation, refs or [], fn))
        return fn
    return deco

def _enabled(o: Dict[str, Any]) -> bool:
    if CONFIG.get("include_disabled"):
        return True
    return bool(o.get("enabled", True))

def _user_list(ad: ADData, include_computers: bool = False) -> List[Dict[str, Any]]:
    # trust objects (PARTNER$) are stored as users but are not accounts to audit
    out = [u for u in ad.users.values()
           if _enabled(u) and not to_int(u.get("uac")) & UAC["INTERDOMAIN_TRUST_ACCOUNT"]]
    if include_computers:
        out += [c for c in ad.computers.values() if _enabled(c)]
    return out

def _is_krbtgt(u: Dict[str, Any]) -> bool:
    return "KRBTGT" in (short_name(u["name"]).upper(), u.get("sam", "").upper())

def finding_for(rid: str, objects: List[str], detail: str,
                severity: Optional[str] = None,
                evidence: Optional[List[str]] = None) -> Dict[str, Any]:
    r = next(x for x in RULES if x.rid == rid)
    return make_finding(r, objects, detail, severity=severity, evidence=evidence)

