from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from .findings import CATEGORIES, _SEV_PENALTY
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# GRADING
# ═══════════════════════════════════════════════════════════════

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 85: return "A"
    if score >= 72: return "B"
    if score >= 58: return "C"
    if score >= 45: return "D"
    if score >= 30: return "E"
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0.0, min(1.0, score / 100.0)))
    return color("█" * filled + "░" * (width - filled), C.CYAN)

def compute_grade(findings: List[Dict[str, Any]],
                  categories: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Per-category subscore (100 − penalties) + weighted overall + hard caps.

    Only the audited categories are scored."""
    cats = [c for c in CATEGORIES if categories is None or c in categories]
    subscores: Dict[str, int] = {}
    for cat in cats:
        pen = 0
        for f in findings:
            if f["category"] != cat or f["severity"] == "info":
                continue
            pen += _SEV_PENALTY.get(f["severity"], 0)
            # soft scale by object count
            if f["count"] > 5:
                pen += min(15, f["count"] // 5)
        subscores[cat] = max(0, 100 - pen)
    total_w = sum(CATEGORIES[c][1] for c in cats)
    overall = sum(subscores[c] * CATEGORIES[c][1] for c in cats) / max(total_w, 1)
    n = {s: sum(1 for f in findings if f["severity"] == s) for s in _SEV_PENALTY}
    # caps: one critical → D at best, more → E at best, four high → C at best
    if n["critical"] > 1:
        overall = min(overall, 44)
    elif n["critical"] == 1:
        overall = min(overall, 57)
    if n["high"] >= 4:
        overall = min(overall, 71)
    score = round(overall, 1)
    return {"score": score, "letter": _letter(score), "subscores": subscores, **n}

