from __future__ import annotations

import signal
import threading
import atexit
import argparse
import os
import sys
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__, __website__, ui
from .accept import load_accepted
from .audit import run_audit
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .config import CONFIG, _DEMO_DIR
from .demo import generate_demo_dataset
from .findings import CATEGORIES, _SEV_RANK, sev_at_least
from .ingest import INPUT_FORMATS, load_inputs
from .menu import main_menu
from .paths import find_attack_paths
from .report import (
    render_report,
    report_to_csv,
    report_to_html,
    report_to_json,
    report_to_md,
    report_to_sarif,
    report_to_txt,
)
from .rules import RULES
from .ui import C, color
from .util import to_epoch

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
  OAD ./bh --paths -o report.html           format taken from the file name
  OAD ./bh --accept accepted.json           leave known exceptions out of the grade
  OAD ./bh --baseline last-month.json       what is new, what was resolved
  OAD --compare old.json new.json -o diff.html

accepted.json: [{"rule": "KERB-001", "object": "SVC_*@CORP.LOCAL",
                 "reason": "gMSA migration planned", "expires": "2027-06-30"}]

exit codes: 0 done · 1 error · 2 --fail-on reached or wrong options ·
            3 a comparison found something new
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
    if fmt == "html":
        return report_to_html(report, paths)
    return report_to_txt(report, paths)

def _finish_diff(diff: Dict[str, Any], args: argparse.Namespace) -> int:
    """Show or write a comparison; 3 = something new was found."""
    if args.output is None and args.format_out == "txt" and not ui._NO_COLOR:
        render_diff(diff)
    elif _emit(DIFF_FORMATS[args.format_out](diff), args.output):
        return 1
    return 3 if diff["added"] else 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="OAD",
        description="OAD — Active Directory Offline Auditor (BloodHound / LDIF / CSV)",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version",
                   version=f"OAD {__version__} — Professional Edition ({__website__})")
    p.add_argument("inputs", nargs="*", metavar="PATH", help="same as --path")
    p.add_argument("--path", "-p", action="append", default=[],
                   help="input file, directory or .zip (repeatable / comma-separated)")
    p.add_argument("--format", choices=INPUT_FORMATS, default="auto",
                   help="input format (default: auto-detect)")
    p.add_argument("--format-out", "--export", dest="format_out",
                   choices=["txt", "md", "markdown", "json", "csv", "sarif", "html"],
                   help="output format (default: from the -o name, else txt)")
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
    p.add_argument("--accept", metavar="FILE",
                   help="JSON list of accepted findings (rule, object, reason, expires)")
    p.add_argument("--baseline", metavar="OLD.json",
                   help="compare this audit with an earlier JSON report")
    p.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"),
                   help="compare two JSON reports and exit")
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

    if args.format_out is None:
        name = (args.output or "").lower()
        ext  = {"htm": "html", "markdown": "md"}.get(name.rsplit(".", 1)[-1], name.rsplit(".", 1)[-1])
        args.format_out = "sarif" if ".sarif" in name else \
            ext if ext in ("md", "json", "csv", "html") else "txt"
    if (args.compare or args.baseline) and args.format_out == "sarif":
        p.error("a comparison can be txt, md, json, csv or html")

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
        if not to_epoch(args.reference_now):
            p.error(f"--reference-now: date not understood: {args.reference_now}")
        CONFIG["reference_now"] = args.reference_now

    if args.list_rules:
        lines = ["ID          SEVERITY  CATEGORY     TITLE"]
        for r in RULES:
            lines.append(f"{r.rid:<11} {r.severity:<9} {r.category:<12} {r.title}")
        return _emit("\n".join(lines) + "\n", args.output)

    try:
        entries  = load_accepted(args.accept) if args.accept else []
        baseline = load_report(args.baseline) if args.baseline else None
        if args.compare:
            return _finish_diff(compare_reports(*(load_report(x) for x in args.compare)), args)
    except (OSError, ValueError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    paths: List[str] = []
    for item in args.path + args.inputs:
        if Path(item).expanduser().exists():
            paths.append(item)      # a real path may itself contain a comma
        else:
            paths.extend(p.strip() for p in item.split(",") if p.strip())

    if args.demo:
        ddir = Path(args.demo_dir).expanduser()
        try:
            paths = [str(f) for f in generate_demo_dataset(ddir)]
        except OSError as e:
            print(f"[ERROR] cannot write demo files: {e}", file=sys.stderr)
            return 1
        if not args.quiet:
            print(f"[*] demo dataset → {ddir}", file=sys.stderr)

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

    rule_ids = [x.strip().upper() for r in args.rule for x in r.split(",") if x.strip()]
    unknown = [r for r in rule_ids if r not in {x.rid for x in RULES}]
    if unknown:
        print(f"[ERROR] unknown rule: {', '.join(unknown)} (see --list-rules)", file=sys.stderr)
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
                       rule_ids=rule_ids or None, accepted=entries)
    for w in report["warnings"][:8]:
        print(f"[!] {w}", file=sys.stderr)

    apaths: Optional[List[Dict[str, Any]]] = None
    if args.paths or args.path_start:
        starts = args.path_start or None
        for s in starts or []:
            if ad.resolve(s) is None:
                print(f"[!] start principal not found in the data: {s}", file=sys.stderr)
        apaths = find_attack_paths(ad, starts=starts)
        if not args.quiet:
            print(f"[*] attack paths found: {len(apaths)}", file=sys.stderr)

    if baseline:
        return _finish_diff(compare_reports(baseline, report), args)

    # human-friendly summary on stderr when writing a machine format to a file,
    # or a coloured live report when stdout is a TTY and format is txt with no -o
    if args.output is None and args.format_out == "txt" and sys.stdout.isatty() and not args.no_color:
        render_report(report, apaths, verbose=True)
        rc = 0
    else:
        text = _fmt_out(report, apaths, args.format_out)
        rc = _emit(text, args.output)

    if args.fail_on != "none":
        # use the grade counters: --min-severity must not hide a failure
        if any(report["grade"][s] for s in _SEV_RANK if sev_at_least(s, args.fail_on)):
            if not args.quiet:
                print(f"[!] fail-on {args.fail_on}: findings present "
                      f"(grade {report['grade']['letter']})", file=sys.stderr)
            return 2
    return rc

def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            rc = cli_main()
            sys.stdout.flush()
            sys.exit(rc)
        except BrokenPipeError:     # output piped to a program that closed early
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            sys.exit(0)
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except (KeyboardInterrupt, EOFError):
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
