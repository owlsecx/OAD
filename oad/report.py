from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __author__, __version__, __website__
from .findings import CATEGORIES, _SARIF_LEVEL, sev_label
from .grade import grade_color, score_bar
from .output import offer_clipboard, offer_save
from .paths import render_path
from .rules import RULES
from .ui import (
    C,
    ask,
    color,
    info,
    ok,
    print_header,
    section,
    stamp,
    table,
    warn,
    wrap_print,
)

# ═══════════════════════════════════════════════════════════════
# REPORT RENDERING & EXPORTS
# ═══════════════════════════════════════════════════════════════

def render_grade(report: Dict[str, Any]) -> None:
    g = report["grade"]
    print()
    print("  " + color("SECURITY GRADE", C.BOLD) + "  "
          + grade_color(g["letter"]) + "  " + score_bar(g["score"]) + "  "
          + color(str(g["score"]) + "/100", C.WHITE))
    print()
    rows = []
    for cat, (name, w) in CATEGORIES.items():
        sc = g["subscores"].get(cat, 100)
        rows.append([color(name, C.WHITE), score_bar(sc, 12),
                     color(f"{sc:>3}", C.CYAN), color(f"w={w}", C.DIM)])
    table(["Category", "Bar", "Score", "Weight"], rows)
    print()
    info(f"Findings — critical:{g['critical']}  high:{g['high']}  "
         f"medium:{g['medium']}  low:{g['low']}  info:{g['info']}")

def render_findings(report: Dict[str, Any], verbose: bool = True,
                    max_objects: int = 12) -> None:
    findings = report["findings"]
    if not findings:
        ok("No findings at the selected severity — nice.")
        return
    section(f"Findings ({len(findings)})")
    for f in findings:
        print()
        print(f"  {sev_label(f['severity'])} {color(f['id'], C.CYAN)}  "
              f"{color(f['title'], C.WHITE + C.BOLD)}")
        wrap_print(f["detail"], indent=4, clr=C.DIM)
        if f.get("mitre"):
            print(f"    {color('MITRE', C.DIM)}  {', '.join(f['mitre'])}")
        objs = f.get("objects") or []
        shown = objs[:max_objects]
        if shown:
            print(f"    {color('Objects', C.DIM)} ({f['count']}): "
                  + color(", ".join(shown), C.WHITE)
                  + (color(f"  +{len(objs)-len(shown)} more", C.DIM) if len(objs) > len(shown) else ""))
        if verbose and f.get("evidence"):
            for e in f["evidence"][:6]:
                print(f"      {color('·', C.DIM)} {e}")
            if len(f["evidence"]) > 6:
                print("      " + color("· … +" + str(len(f["evidence"]) - 6) + " more", C.DIM))
        if verbose and f.get("remediation"):
            wrap_print("Fix: " + f["remediation"], indent=4, clr=C.GREEN)

def render_sources(report: Dict[str, Any]) -> None:
    section("Ingested sources")
    rows = []
    for s in report.get("sources", []):
        status = color("ok", C.GREEN) if not s.get("error") else color("ERR", C.RED)
        rows.append([Path(str(s.get("file", "?"))).name[:40],
                     str(s.get("format", "?")), str(s.get("type", "?")),
                     str(s.get("objects", 0)), str(s.get("errors", 0)), status])
    if rows:
        table(["File", "Format", "Type", "Objs", "Err", "Status"], rows)
    else:
        warn("No sources loaded.")
    c = report.get("counts", {})
    info(f"Merged inventory — users:{c.get('users',0)}  computers:{c.get('computers',0)}  "
         f"groups:{c.get('groups',0)}  domains:{c.get('domains',0)}  "
         f"gpos:{c.get('gpos',0)}  ous:{c.get('ous',0)}  trusts:{c.get('trusts',0)}")
    for w in report.get("warnings", [])[:8]:
        warn(w)

def render_paths(paths: List[Dict[str, Any]]) -> None:
    section(f"Attack paths to Tier-0 ({len(paths)})")
    if not paths:
        ok("No path from the selected seeds to Domain/Enterprise/Schema Admins "
           "within the configured depth.")
        return
    for i, p in enumerate(paths, 1):
        print()
        print(f"  {color(f'Path #{i}', C.BOLD + C.CYAN)}  "
              f"{color(p['start'], C.WHITE)} → {color(p['end'], C.RED)}  "
              f"({p['hops']} hop{'s' if p['hops'] != 1 else ''})")
        print(render_path(p))

def render_report(report: Dict[str, Any], paths: Optional[List[Dict[str, Any]]] = None,
                  verbose: bool = True) -> None:
    print_header("OAD Audit Report")
    render_sources(report)
    render_grade(report)
    render_findings(report, verbose=verbose)
    if paths is not None:
        render_paths(paths)

def report_to_txt(report: Dict[str, Any], paths: Optional[List[Dict[str, Any]]] = None) -> str:
    lines = [
        "=" * 70,
        f"OAD — Active Directory Offline Auditor  v{__version__}",
        f"Generated: {report.get('generated', stamp())}",
        f"Author: {__author__}  |  {__website__}",
        "=" * 70, "",
        "INVENTORY",
    ]
    for k, v in report.get("counts", {}).items():
        lines.append(f"  {k:<12} {v}")
    g = report["grade"]
    lines += ["", f"GRADE: {g['letter']}  ({g['score']}/100)",
              f"  critical={g['critical']} high={g['high']} medium={g['medium']} "
              f"low={g['low']} info={g['info']}", ""]
    for cat, (name, _) in CATEGORIES.items():
        lines.append(f"  {name:<28} {g['subscores'].get(cat, 100)}")
    lines += ["", "FINDINGS", "-" * 70]
    for f in report["findings"]:
        lines.append(f"[{f['severity'].upper()}] {f['id']}  {f['title']}")
        lines.append(f"  {f['detail']}")
        if f.get("mitre"):
            lines.append(f"  MITRE: {', '.join(f['mitre'])}")
        if f.get("objects"):
            lines.append(f"  Objects ({f['count']}): {', '.join(f['objects'][:30])}")
        if f.get("remediation"):
            lines.append(f"  Fix: {f['remediation']}")
        lines.append("")
    if paths:
        lines += ["ATTACK PATHS", "-" * 70]
        for i, p in enumerate(paths, 1):
            chain = p["start"]
            for node, edge in p["steps"][1:]:
                chain += f" -[{edge}]-> {node}"
            lines.append(f"  #{i} ({p['hops']} hops): {chain}")
        lines.append("")
    lines.append(f"— end of report — owlsec.org —")
    return "\n".join(lines)

def report_to_md(report: Dict[str, Any], paths: Optional[List[Dict[str, Any]]] = None) -> str:
    g = report["grade"]
    lines = [
        f"# OAD Audit Report",
        f"",
        f"**Grade:** `{g['letter']}` ({g['score']}/100)  ",
        f"**Generated:** {report.get('generated', stamp())}  ",
        f"**Tool:** OAD {__version__} — {__website__}",
        "",
        "## Inventory",
        "",
        "| Type | Count |",
        "|---|---|",
    ]
    for k, v in report.get("counts", {}).items():
        lines.append(f"| {k} | {v} |")
    lines += ["", "## Subscores", "", "| Category | Score | Weight |", "|---|---|---|"]
    for cat, (name, w) in CATEGORIES.items():
        lines.append(f"| {name} | {g['subscores'].get(cat, 100)} | {w} |")
    lines += ["", "## Findings", ""]
    for f in report["findings"]:
        lines.append(f"### [{f['severity'].upper()}] {f['id']} — {f['title']}")
        lines.append("")
        lines.append(f["detail"])
        lines.append("")
        if f.get("mitre"):
            lines.append(f"- **MITRE:** {', '.join('`'+m+'`' for m in f['mitre'])}")
        if f.get("objects"):
            lines.append(f"- **Objects ({f['count']}):** "
                         + ", ".join(f"`{o}`" for o in f["objects"][:25]))
        if f.get("remediation"):
            lines.append(f"- **Remediation:** {f['remediation']}")
        lines.append("")
    if paths:
        lines += ["## Attack Paths", ""]
        for i, p in enumerate(paths, 1):
            chain = f"`{p['start']}`"
            for node, edge in p["steps"][1:]:
                chain += f" -[{edge}]-> `{node}`"
            lines.append(f"{i}. ({p['hops']} hops) {chain}")
        lines.append("")
    return "\n".join(lines)

def report_to_json(report: Dict[str, Any], paths: Optional[List[Dict[str, Any]]] = None) -> str:
    doc = dict(report)
    if paths is not None:
        doc["paths"] = paths
    return json.dumps(doc, indent=2, default=str)

def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "category", "severity", "title", "count", "objects",
                "mitre", "detail", "remediation"])
    for f in report["findings"]:
        w.writerow([f["id"], f["category"], f["severity"], f["title"], f["count"],
                    "; ".join(f.get("objects") or []),
                    "; ".join(f.get("mitre") or []),
                    f.get("detail", ""), f.get("remediation", "")])
    return buf.getvalue()

def report_to_sarif(report: Dict[str, Any]) -> str:
    """SARIF 2.1.0 — one result per finding (objects listed in message)."""
    rules_out = []
    seen = set()
    for f in report["findings"]:
        if f["id"] in seen:
            continue
        seen.add(f["id"])
        r = next((x for x in RULES if x.rid == f["id"]), None)
        rules_out.append({
            "id": f["id"],
            "name": f["title"],
            "shortDescription": {"text": f["title"]},
            "fullDescription": {"text": (r.remediation if r else f.get("detail", ""))[:1000]},
            "helpUri": (r.refs[0] if r and r.refs else f"https://{__website__}"),
            "properties": {"security-severity": f["severity"],
                           "tags": ["security", "active-directory"] + list(f.get("mitre") or [])},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(f["severity"], "note")},
        })
    results = []
    for f in report["findings"]:
        msg = f["detail"]
        if f.get("objects"):
            msg += " Objects: " + ", ".join(f["objects"][:30])
        results.append({
            "ruleId": f["id"],
            "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": msg},
            "properties": {"category": f["category"], "objectCount": f["count"],
                           "objects": f.get("objects", [])[:100],
                           "mitre": f.get("mitre", [])},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "OAD", "version": __version__,
                "informationUri": f"https://{__website__}",
                "rules": rules_out,
            }},
            "results": results,
            "properties": {"grade": report["grade"], "counts": report.get("counts", {})},
        }],
    }
    return json.dumps(doc, indent=2)

def offer_export(report: Dict[str, Any], paths: Optional[List[Dict[str, Any]]] = None,
                 label: str = "") -> None:
    print()
    print(color("  ┌─ Export format", C.YELLOW + C.BOLD))
    print(f"  {color('[1]', C.GREEN)} TXT")
    print(f"  {color('[2]', C.GREEN)} Markdown")
    print(f"  {color('[3]', C.GREEN)} JSON")
    print(f"  {color('[4]', C.GREEN)} CSV")
    print(f"  {color('[5]', C.GREEN)} SARIF 2.1.0")
    print(f"  {color('[0]', C.RED)} Cancel")
    print()
    ch = ask("Format", "1")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oad-report{('-' + label) if label else ''}-{ts}"
    if ch == "2":
        data, ext = report_to_md(report, paths), ".md"
    elif ch == "3":
        data, ext = report_to_json(report, paths), ".json"
    elif ch == "4":
        data, ext = report_to_csv(report), ".csv"
    elif ch == "5":
        data, ext = report_to_sarif(report), ".sarif.json"
    elif ch == "0":
        return
    else:
        data, ext = report_to_txt(report, paths), ".txt"
    offer_save(data, base + ext, ask_first=False)
    offer_clipboard(data)

