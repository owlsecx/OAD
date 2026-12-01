from __future__ import annotations

from typing import Any, Dict, List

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

def compute_grade(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Per-category subscore (100 − penalties) + weighted overall + hard caps."""
    by_cat: Dict[str, List[Dict[str, Any]]] = {k: [] for k in CATEGORIES}
    for f in findings:
        by_cat.setdefault(f["category"], []).append(f)
    subscores: Dict[str, int] = {}
    for cat in CATEGORIES:
        pen = 0
        for f in by_cat.get(cat, []):
            if f["severity"] == "info" and f["id"].endswith("-INV") or f["id"] in ("HOST-004", "DOM-006"):
                continue
            pen += _SEV_PENALTY.get(f["severity"], 0)
            # soft scale by object count
            if f["count"] > 5:
                pen += min(15, f["count"] // 5)
        subscores[cat] = max(0, 100 - pen)
    total_w = sum(w for _, w in CATEGORIES.values())
    overall = sum(subscores[c] * CATEGORIES[c][1] for c in CATEGORIES) / max(total_w, 1)
    n_crit = sum(1 for f in findings if f["severity"] == "critical")
    n_high = sum(1 for f in findings if f["severity"] == "high")
    letter = _letter(overall)
    if n_crit >= 1 and letter in ("A+", "A", "B"):
        letter = "D" if n_crit == 1 else "E"
        overall = min(overall, 44 if n_crit == 1 else 29)
    if n_high >= 4 and letter in ("A+", "A", "B"):
        letter = "C"
        overall = min(overall, 57)
    return {"score": round(overall, 1), "letter": letter, "subscores": subscores,
            "critical": n_crit, "high": n_high, "medium":
            sum(1 for f in findings if f["severity"] == "medium"),
            "low": sum(1 for f in findings if f["severity"] == "low"),
            "info": sum(1 for f in findings if f["severity"] == "info")}

