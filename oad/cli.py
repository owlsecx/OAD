from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__, __website__, ui
from .audit import run_audit
from .config import CONFIG, _DEMO_DIR
from .demo import generate_demo_dataset
from .findings import CATEGORIES, _SEV_RANK, sev_at_least
from .ingest import INPUT_FORMATS, load_inputs
from .menu import main_menu
from .paths import find_attack_paths
from .report import (
    render_report,
    report_to_csv,
    report_to_json,
    report_to_md,
    report_to_sarif,
    report_to_txt,
)
from .rules import RULES
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OAD --path ./bh_loot/                     audit a SharpHound dump directory
  OAD --path users.json,groups.json -o out.json --format-out json
  OAD --path domain.ldif --format ldif --category kerberos,delegation
  OAD --demo --paths --fail-on high         self-test with sample AD
  OAD --list-rules
  OAD --path ./bh --min-severity medium --format-out sarif -o oad.sarif.json
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fmt_out(report: Dict[str, Any], paths: Optional[List[Dict[str, Any]]],
             fmt: str) -> str:
    fmt = fmt.lower()
    if fmt in ("md", "markdown"):
        return report_to_md(report, paths)
    if fmt == "json":
        return report_to_json(report, paths)
    if fmt == "csv":
        return report_to_csv(report)
    if fmt in ("sarif", "sarif.json"):
        return report_to_sarif(report)
    return report_to_txt(report, paths)

def cli_main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="OAD",
        description="OAD — Active Directory Offline Auditor (BloodHound / LDIF / CSV)",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version",
                   version=f"OAD {__version__} — Professional Edition ({__website__})")
    p.add_argument("--path", "-p", action="append", default=[],
                   help="input file, directory or .zip (repeatable / comma-separated)")
    p.add_argument("--format", choices=INPUT_FORMATS, default="auto",
                   help="input format (default: auto-detect)")
    p.add_argument("--format-out", "--export", dest="format_out",
                   choices=["txt", "md", "markdown", "json", "csv", "sarif"],
                   default="txt", help="output format (default: txt)")
    p.add_argument("-o", "--output", help="write report to this file")
    p.add_argument("--category", "-c", action="append", default=[],
                   help="limit to category(ies): " + ",".join(CATEGORIES))
    p.add_argument("--rule", action="append", default=[],
                   help="limit to rule id(s), e.g. KERB-001")
    p.add_argument("--min-severity", choices=list(_SEV_RANK),
                   default=CONFIG.get("min_severity", "info"),
                   help="drop findings below this severity")
    p.add_argument("--fail-on", choices=list(_SEV_RANK) + ["none"], default="none",
                   help="exit 2 if any finding at/above this severity")
    p.add_argument("--paths", action="store_true",
                   help="also compute attack paths to Tier-0")
    p.add_argument("--path-start", action="append", default=[],
                   help="seed principal(s) for attack-path search")
    p.add_argument("--list-rules", action="store_true", help="print rule catalogue and exit")
    p.add_argument("--demo", action="store_true",
                   help="generate sample insecure AD dataset and audit it")
    p.add_argument("--demo-dir", default=str(_DEMO_DIR),
                   help=f"where to write demo files (default: {_DEMO_DIR})")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("--quiet", "-q", action="store_true", help="suppress progress on stderr")
    p.add_argument("--stale-user-days", type=int)
    p.add_argument("--stale-computer-days", type=int)
    p.add_argument("--machine-pwd-days", type=int)
    p.add_argument("--krbtgt-max-days", type=int)
    p.add_argument("--max-domain-admins", type=int)
    p.add_argument("--include-disabled", action="store_true")
    p.add_argument("--reference-now", help="pin 'now' for reproducible audits (ISO/epoch)")

    args = p.parse_args(argv)

    if args.no_color or not sys.stdout.isatty():
        ui._NO_COLOR = True
    if args.stale_user_days is not None:
        CONFIG["stale_user_days"] = args.stale_user_days
    if args.stale_computer_days is not None:
        CONFIG["stale_computer_days"] = args.stale_computer_days
    if args.machine_pwd_days is not None:
        CONFIG["machine_pwd_days"] = args.machine_pwd_days
    if args.krbtgt_max_days is not None:
        CONFIG["krbtgt_max_days"] = args.krbtgt_max_days
    if args.max_domain_admins is not None:
        CONFIG["max_domain_admins"] = args.max_domain_admins
    if args.include_disabled:
        CONFIG["include_disabled"] = True
    if args.reference_now:
        CONFIG["reference_now"] = args.reference_now

    if args.list_rules:
        lines = ["ID          SEVERITY  CATEGORY     TITLE"]
        for r in RULES:
            lines.append(f"{r.rid:<11} {r.severity:<9} {r.category:<12} {r.title}")
        return _emit("\n".join(lines) + "\n", args.output)

    paths: List[str] = []
    for item in args.path:
        paths.extend(p.strip() for p in item.split(",") if p.strip())

    if args.demo:
        ddir = Path(args.demo_dir).expanduser()
        generate_demo_dataset(ddir)
        if not args.quiet:
            print(f"[*] demo dataset → {ddir}", file=sys.stderr)
        paths = [str(ddir)]

    if not paths:
        p.print_help()
        return 1

    cats: Optional[List[str]] = None
    if args.category:
        cats = []
        for c in args.category:
            cats.extend(x.strip().lower() for x in c.split(",") if x.strip())
        bad = [c for c in cats if c not in CATEGORIES]
        if bad:
            print(f"[ERROR] unknown category: {', '.join(bad)}", file=sys.stderr)
            print(f"        choose from: {', '.join(CATEGORIES)}", file=sys.stderr)
            return 1

    def progress(i: int, n: int, name: str) -> None:
        if not args.quiet:
            print(f"\r[*] ingest {i}/{n}: {name[:50]:<50}", end="", file=sys.stderr)

    ad = load_inputs(paths, fmt=args.format, progress=None if args.quiet else progress)
    if not args.quiet:
        print(file=sys.stderr)
        c = ad.counts()
        print(f"[*] inventory users={c['users']} computers={c['computers']} "
              f"groups={c['groups']} domains={c['domains']} gpos={c['gpos']} "
              f"trusts={c['trusts']}", file=sys.stderr)
        for s in ad.sources:
            if s.get("error"):
                print(f"[!] {s['file']}: {s['error']}", file=sys.stderr)

    if ad.is_empty():
        print("[ERROR] no AD objects ingested — check --path / --format", file=sys.stderr)
        return 1

    report = run_audit(ad, categories=cats, min_severity=args.min_severity,
                       rule_ids=args.rule or None)

    apaths: Optional[List[Dict[str, Any]]] = None
    if args.paths:
        starts = args.path_start or None
        apaths = find_attack_paths(ad, starts=starts)
        if not args.quiet:
            print(f"[*] attack paths found: {len(apaths)}", file=sys.stderr)

    # human-friendly summary on stderr when writing a machine format to a file,
    # or a coloured live report when stdout is a TTY and format is txt with no -o
    if args.output is None and args.format_out == "txt" and sys.stdout.isatty() and not args.no_color:
        render_report(report, apaths, verbose=True)
        text = report_to_txt(report, apaths)  # still available if user redirects later
        # already printed; don't double-print
        rc = 0
    else:
        text = _fmt_out(report, apaths, args.format_out)
        rc = _emit(text, args.output)

    if args.fail_on != "none":
        if any(sev_at_least(f["severity"], args.fail_on) for f in report["findings"]):
            if not args.quiet:
                print(f"[!] fail-on {args.fail_on}: findings present "
                      f"(grade {report['grade']['letter']})", file=sys.stderr)
            return 2
    return rc

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
