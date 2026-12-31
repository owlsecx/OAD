from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __author__, __version__, __website__
from .findings import CATEGORIES, _SARIF_LEVEL, sev_label
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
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
        if cat not in g["subscores"]:
            continue
        sc = g["subscores"][cat]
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

def render_accepted(report: Dict[str, Any]) -> None:
    rows = report.get("accepted") or []
    if not rows:
        return
    section(f"Accepted ({len(rows)}) — not in the grade")
    table(["Rule", "Object", "Reason", "Until"],
          [[a["id"], a["object"], a["reason"], a["expires"] or "-"] for a in rows[:40]])
    if len(rows) > 40:
        info(f"{len(rows) - 40} more in the exported report.")

def render_report(report: Dict[str, Any], paths: Optional[List[Dict[str, Any]]] = None,
                  verbose: bool = True) -> None:
    print_header("OAD Audit Report")
    render_sources(report)
    render_grade(report)
    render_findings(report, verbose=verbose)
    render_accepted(report)
    if paths is not None:
        render_paths(paths)

def _first_objects(f: Dict[str, Any], limit: int, quote: str = "") -> str:
    """Comma-separated object names, saying how many were left out."""
    objs = f["objects"]
    text = ", ".join(f"{quote}{o}{quote}" for o in objs[:limit])
    return text + (f" … +{len(objs) - limit} more" if len(objs) > limit else "")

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
    for cat, sc in g["subscores"].items():
        lines.append(f"  {CATEGORIES[cat][0]:<28} {sc}")
    lines += ["", "FINDINGS", "-" * 70]
    for f in report["findings"]:
        lines.append(f"[{f['severity'].upper()}] {f['id']}  {f['title']}")
        lines.append(f"  {f['detail']}")
        if f.get("mitre"):
            lines.append(f"  MITRE: {', '.join(f['mitre'])}")
        if f.get("objects"):
            lines.append(f"  Objects ({f['count']}): {_first_objects(f, 30)}")
        if f.get("remediation"):
            lines.append(f"  Fix: {f['remediation']}")
        lines.append("")
    if report.get("accepted"):
        lines += ["ACCEPTED (not in the grade)", "-" * 70]
        lines += [f"  {a['id']}  {a['object']}  —  {a['reason']}"
                  + (f"  (until {a['expires']})" if a["expires"] else "") for a in report["accepted"]]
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
    for cat, sc in g["subscores"].items():
        name, w = CATEGORIES[cat]
        lines.append(f"| {name} | {sc} | {w} |")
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
                         + _first_objects(f, 25, "`"))
        if f.get("remediation"):
            lines.append(f"- **Remediation:** {f['remediation']}")
        lines.append("")
    if report.get("accepted"):
        lines += ["## Accepted (not in the grade)", "", "| Rule | Object | Reason | Until |", "|---|---|---|---|"]
        lines += [f"| {a['id']} | `{a['object']}` | {a['reason'].replace('|', '/')} | {a['expires'] or '-'} |"
                  for a in report["accepted"]]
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

def report_to_html(report: Dict[str, Any], paths: Optional[List[Dict[str, Any]]] = None) -> str:
    """Self-contained page: grade, scores, findings, accepted items and paths."""
    e, g, c = html.escape, report["grade"], report.get("counts", {})
    body = html_tiles([
        ("Grade", g["letter"], f"{g['score']}/100"),
        ("Critical", g["critical"], "findings"), ("High", g["high"], "findings"),
        ("Medium", g["medium"], "findings"), ("Low", g["low"], "findings"),
        ("Accepted", len(report.get("accepted") or []), "objects, not in the grade"),
    ])
    body += html_bars("Score by area (100 = nothing found)",
                      [(CATEGORIES[k][0], v) for k, v in g["subscores"].items()], top=100)
    body += f"<h2>Findings ({len(report['findings'])})</h2>"
    if report["findings"]:
        body += html_search("Filter by rule, object, text…")
    for f in report["findings"]:
        fix = f"<p><b>Fix:</b> {e(f['remediation'])}</p>" if f.get("remediation") else ""
        refs = " · ".join(f'<a href="{e(r)}">{e(r)}</a>' for r in f.get("references") or []
                          if r.startswith("https://"))
        body += (f'<details class="find"{" open" if f["severity"] in ("critical", "high") else ""}>'
                 f"<summary>{html_chip(f['severity'], f['severity'])}{e(f['id'])} — {e(f['title'])} "
                 f"({f['count']})</summary><p>{e(f['detail'])}</p>{fix}"
                 + (f"<p><b>Objects:</b> {e(', '.join(f['objects']))}</p>" if f["objects"] else "")
                 + (f"<p><b>Evidence:</b><br>{'<br>'.join(e(str(x)) for x in f['evidence'][:200])}</p>"
                    if f.get("evidence") else "")
                 + (f"<p><b>MITRE ATT&amp;CK:</b> {e(', '.join(f['mitre']))}</p>" if f.get("mitre") else "")
                 + (f"<p>{refs}</p>" if refs else "") + "</details>\n")
    if paths:
        body += f"<h2>Attack paths to Tier-0 ({len(paths)})</h2>"
        for p in paths:
            chain = f"<b>{e(p['start'])}</b>" + "".join(
                f"<i>— {e(edge)} →</i><b>{e(node)}</b>" for node, edge in p["steps"][1:])
            body += f'<div class="card path">{chain}</div>'
    if report.get("accepted"):
        body += "<h2>Accepted, not in the grade</h2>" + html_table(
            ["Rule", "Object", "Reason", "Until"],
            [[a["id"], a["object"], a["reason"], a["expires"] or "-"] for a in report["accepted"]])
    body += "<h2>Data read</h2>" + html_table(["File", "Format", "Type", "Objects", "Result"], [
        [Path(str(s.get("file", "?"))).name, s.get("format", ""), s.get("type", ""), s.get("objects", 0),
         s.get("error") or "ok"] for s in report.get("sources", [])])
    if report.get("warnings"):
        body += "<h2>Notes</h2><div class='card'>" + "<br>".join(e(w) for w in report["warnings"]) + "</div>"
    meta = [("Generated", report.get("generated", stamp())),
            ("Inventory", " · ".join(f"{v} {k}" for k, v in c.items() if v))]
    return html_page("OAD", __version__, f"{__author__} · {__website__}",
                     "Active Directory audit", meta, body, "audit only data you are authorised to hold")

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

# SARIF readers expect a CVSS-like number as text
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}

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
            "properties": {"security-severity": _SARIF_SCORE[f["severity"]],
                           "tags": ["security", "active-directory"] + list(f.get("mitre") or [])},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(f["severity"], "note")},
        })
    results = []
    for f in report["findings"]:
        msg = f["detail"]
        if f.get("objects"):
            msg += " Objects: " + _first_objects(f, 30)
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
    print(f"  {color('[6]', C.GREEN)} HTML")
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
    elif ch == "6":
        data, ext = report_to_html(report, paths), ".html"
    elif ch == "0":
        return
    else:
        data, ext = report_to_txt(report, paths), ".txt"
    offer_save(data, base + ext, ask_first=False)
    offer_clipboard(data)

