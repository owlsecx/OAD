from __future__ import annotations

import json
from datetime import date
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .rules import RULES
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# ACCEPTED FINDINGS
# ═══════════════════════════════════════════════════════════════

# One JSON list; each entry accepts one rule for some objects:
#   {"rule": "KERB-001", "object": "SVC_BACKUP@CORP.LOCAL", "reason": "...", "expires": "2027-06-30"}
# "object" may use * and ?; "expires" is optional. Accepted objects leave the
# findings and the grade but stay listed in every report.

def load_accepted(path: str) -> List[Dict[str, str]]:
    """Read and check an accepted-findings file; raises ValueError / OSError."""
    text = Path(path).expanduser().read_text(encoding="utf-8-sig")
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})")
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a list of entries")
    known = {r.rid for r in RULES}
    for i, e in enumerate(data, 1):
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) and e[k].strip()
                                              for k in ("rule", "object", "reason")):
            raise ValueError(f"{path}: entry {i} needs rule, object and reason")
        e["rule"] = e["rule"].strip().upper()
        if e["rule"] not in known:
            raise ValueError(f"{path}: entry {i}: unknown rule {e['rule']}")
        if e.get("expires"):
            try:
                date.fromisoformat(str(e["expires"]))
            except ValueError:
                raise ValueError(f"{path}: entry {i}: expires must be YYYY-MM-DD")
    return data

def save_accepted(path: str, entries: List[Dict[str, str]]) -> None:
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def is_expired(entry: Dict[str, str]) -> bool:
    return bool(entry.get("expires")) and str(entry["expires"]) < stamp()[:10]

def apply_accepted(findings: List[Dict[str, Any]], entries: List[Dict[str, str]]
                   ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    """Split findings into (still open, accepted objects, notes)."""
    active = [e for e in entries if not is_expired(e)]
    notes  = [f"acceptance expired on {e['expires']}: {e['rule']} {e['object']}"
              for e in entries if is_expired(e)]
    used: set = set()
    still, accepted = [], []
    for f in findings:
        left = []
        for obj in f["objects"] or [""]:
            hit = next((e for e in active if e["rule"] == f["id"]
                        and fnmatchcase(obj.upper(), e["object"].strip().upper())), None)
            if hit is None:
                left.append(obj)
                continue
            used.add(id(hit))
            accepted.append({"id": f["id"], "severity": f["severity"], "title": f["title"],
                             "object": obj, "reason": hit["reason"], "expires": hit.get("expires", "")})
        gone = [o for o in f["objects"] if o not in left]
        if left and gone:
            f = dict(f, objects=left, count=len(left),
                     detail=f"{f['detail']} ({len(gone)} accepted, not counted.)",
                     evidence=[e for e in f["evidence"] if not any(o in str(e) for o in gone)])
        if left:
            still.append(f)
    notes += [f"acceptance matched nothing: {e['rule']} {e['object']}"
              for e in active if id(e) not in used]
    return still, accepted, notes
