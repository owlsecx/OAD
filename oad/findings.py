from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from .ui import C, color

if TYPE_CHECKING:
    from .rules import Rule

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 9, "low": 3, "info": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note",
}

CATEGORIES: Dict[str, Tuple[str, int]] = {
    "kerberos":   ("Kerberos Attack Surface",   20),
    "delegation": ("Delegation",                15),
    "accounts":   ("Account Hygiene",           15),
    "privilege":  ("Privileged Groups",         20),
    "hosts":      ("Hosts / LAPS / OS",         12),
    "stale":      ("Stale Objects",              6),
    "domain":     ("Domain / GPO / Trusts",     12),
}

def sev_label(sev: str) -> str:
    return color(f"{sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, minimum: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(minimum, 0)

def make_finding(rule: "Rule", objects: List[str], detail: str,
                 severity: Optional[str] = None,
                 evidence: Optional[List[str]] = None) -> Dict[str, Any]:
    sev = severity or rule.severity
    return {
        "id":          rule.rid,
        "category":    rule.category,
        "severity":    sev,
        "title":       rule.title,
        "detail":      detail,
        "objects":     sorted(set(objects), key=str.lower),
        "count":       len(set(objects)),
        "evidence":    evidence or [],
        "mitre":       list(rule.mitre),
        "remediation": rule.remediation,
        "references":  list(rule.refs),
    }


