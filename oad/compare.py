from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import __author__, __version__, __website__
from .htmlkit import html_chip, html_page, html_table, html_tiles
from .ui import C, color, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# COMPARISON OF TWO REPORTS
# ═══════════════════════════════════════════════════════════════

def load_report(path: str) -> Dict[str, Any]:
    """Read a saved JSON report; raises ValueError / OSError."""
    text = Path(path).expanduser().read_text(encoding="utf-8")
    try:
        doc = json.loads(text)
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})")
    if (not isinstance(doc, dict) or doc.get("tool") != "OAD"
            or not isinstance(doc.get("findings"), list) or "grade" not in doc):
        raise ValueError(f"{path}: not an OAD JSON report")
    return doc

def compare_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """New, resolved and changed findings between two audits."""
    a = {f["id"]: f for f in old["findings"]}
    b = {f["id"]: f for f in new["findings"]}
    excused = {(x["id"], x["object"]) for x in new.get("accepted") or []}
    diff: Dict[str, Any] = {
        "tool": "OAD", "version": __version__, "type": "comparison",
        "old": {"generated": old.get("generated", ""), "grade": old["grade"]["letter"], "score": old["grade"]["score"]},
        "new": {"generated": new.get("generated", ""), "grade": new["grade"]["letter"], "score": new["grade"]["score"]},
        "added": [], "resolved": []}
    for rid in sorted(set(a) | set(b)):
        f = b.get(rid) or a[rid]
        before = set(a[rid]["objects"]) if rid in a else set()
        after  = set(b[rid]["objects"]) if rid in b else set()
        base   = {"id": rid, "severity": f["severity"], "title": f["title"]}
        if after - before or (rid in b and rid not in a):
            diff["added"].append(dict(base, objects=sorted(after - before)))
        gone = {o for o in before - after if (rid, o) not in excused}
        if gone or (rid in a and rid not in b and not before):
            diff["resolved"].append(dict(base, objects=sorted(gone)))
    order = ["critical", "high", "medium", "low", "info"]
    for k in ("added", "resolved"):
        diff[k].sort(key=lambda f: (order.index(f["severity"]), f["id"]))
    return diff

_DIFF_PARTS: List[Tuple[str, str]] = [("added", "New since the old report"), ("resolved", "Resolved")]

def _diff_head(diff: Dict[str, Any]) -> List[str]:
    return [f"Old: {diff['old']['generated']}  grade {diff['old']['grade']} ({diff['old']['score']})",
            f"New: {diff['new']['generated']}  grade {diff['new']['grade']} ({diff['new']['score']})"]

def render_diff(diff: Dict[str, Any]) -> None:
    print_header("OAD Comparison")
    for line in _diff_head(diff):
        print("  " + line)
    if not diff["added"] and not diff["resolved"]:
        print(); ok("No differences.")
    for key, title in _DIFF_PARTS:
        if diff[key]:
            section(f"{title} ({len(diff[key])})")
        for f in diff[key]:
            print(f"  {color(f['severity'].upper().ljust(8), C.RED if key == 'added' else C.GREEN)} "
                  f"{color(f['id'], C.CYAN)}  {f['title']}")
            for o in f["objects"][:20]:
                print(f"      · {o}")
            if len(f["objects"]) > 20:
                print(f"      · … +{len(f['objects']) - 20} more")

def diff_to_txt(diff: Dict[str, Any]) -> str:
    lines = [f"OAD {__version__} — comparison"] + _diff_head(diff)
    for key, title in _DIFF_PARTS:
        lines += ["", f"{title.upper()} ({len(diff[key])})", "-" * 70]
        for f in diff[key]:
            lines.append(f"[{f['severity'].upper()}] {f['id']}  {f['title']}")
            lines += [f"    {o}" for o in f["objects"]]
    return "\n".join(lines) + "\n"

def diff_to_md(diff: Dict[str, Any]) -> str:
    lines = ["# OAD comparison", ""] + [f"- {x}" for x in _diff_head(diff)]
    for key, title in _DIFF_PARTS:
        lines += ["", f"## {title} ({len(diff[key])})", ""]
        lines += [f"- **[{f['severity'].upper()}] {f['id']}** {f['title']}"
                  + (": " + ", ".join(f"`{o}`" for o in f["objects"]) if f["objects"] else "")
                  for f in diff[key]]
    return "\n".join(lines) + "\n"

def diff_to_csv(diff: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["change", "id", "severity", "title", "object"])
    for key, _ in _DIFF_PARTS:
        for f in diff[key]:
            for o in f["objects"] or [""]:
                w.writerow([key, f["id"], f["severity"], f["title"], o])
    return buf.getvalue()

def diff_to_json(diff: Dict[str, Any]) -> str:
    return json.dumps(diff, indent=2)

def diff_to_html(diff: Dict[str, Any]) -> str:
    body = html_tiles([
        ("Old grade", diff["old"]["grade"], f"{diff['old']['score']}/100"),
        ("New grade", diff["new"]["grade"], f"{diff['new']['score']}/100"),
        ("New findings", len(diff["added"]), "rules with new objects"),
        ("Resolved", len(diff["resolved"]), "rules with objects gone")])
    for key, title in _DIFF_PARTS:
        if diff[key]:
            body += f"<h2>{title}</h2>" + html_table(["Severity", "Rule", "Finding", "Objects"], [
                [(html_chip(f["severity"], f["severity"]), "n"), f["id"], f["title"],
                 ("<br>".join(html.escape(o) for o in f["objects"]), "b")] for f in diff[key]])
    if not diff["added"] and not diff["resolved"]:
        body += "<h2>No differences</h2>"
    return html_page("OAD", __version__, f"{__author__} · {__website__}", "audit comparison",
                     [("Old", diff["old"]["generated"]), ("New", diff["new"]["generated"])], body)

DIFF_FORMATS = {"txt": diff_to_txt, "md": diff_to_md, "markdown": diff_to_md, "csv": diff_to_csv,
                "json": diff_to_json, "html": diff_to_html}
