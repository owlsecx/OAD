from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .accept import apply_accepted
from .config import CONFIG
from .findings import CATEGORIES, _SEV_RANK, sev_at_least
from .grade import compute_grade
from .model import ADData
from .rules import RULES
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT RUNNER
# ═══════════════════════════════════════════════════════════════

def run_audit(ad: ADData, categories: Optional[List[str]] = None,
              min_severity: str = "info",
              rule_ids: Optional[List[str]] = None,
              progress: Optional[Callable[[int, int, str], None]] = None,
              accepted: Optional[List[Dict[str, str]]] = None
              ) -> Dict[str, Any]:
    cats = set(categories) if categories else set(CATEGORIES)
    want = set(r.upper() for r in rule_ids) if rule_ids else None
    findings: List[Dict[str, Any]] = []
    rules = [r for r in RULES if r.category in cats and (want is None or r.rid in want)]
    for i, r in enumerate(rules, 1):
        if progress:
            progress(i, len(rules), r.rid)
        try:
            f = r.fn(ad)
        except Exception as e:
            ad.warnings.append(f"rule {r.rid} crashed: {e.__class__.__name__}: {e}")
            continue
        if f is None:
            continue
        findings.append(f)
    findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["category"], f["id"]))
    in_scope = {r.rid for r in rules}
    findings, excused, notes = apply_accepted(
        findings, [e for e in accepted or [] if e["rule"] in in_scope])
    # the grade covers everything found, the filter only affects what is listed
    grade = compute_grade(findings, {r.category for r in rules})
    findings = [f for f in findings if sev_at_least(f["severity"], min_severity)]
    return {
        "tool": "OAD", "version": __version__, "generated": stamp(utc=True) + " UTC",
        "counts": ad.counts(),
        "sources": list(ad.sources),
        "warnings": list(ad.warnings) + notes,
        "findings": findings,
        "accepted": excused,
        "grade": grade,
        "config": {k: CONFIG[k] for k in ("stale_user_days", "stale_computer_days",
                                          "machine_pwd_days", "krbtgt_max_days",
                                          "admin_pwd_days", "max_domain_admins")},
    }


