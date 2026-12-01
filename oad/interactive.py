from __future__ import annotations

import concurrent.futures as cf
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __author__, __version__, __website__, ui
from .audit import run_audit
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _DEMO_DIR, save_config
from .demo import generate_demo_dataset
from .findings import CATEGORIES, _SEV_RANK, sev_label
from .ingest import load_inputs
from .model import ADData
from .output import offer_save
from .paths import find_attack_paths
from .report import offer_export, render_paths, render_report
from .rules import RULES
from .ui import (
    C,
    ask,
    color,
    confirm,
    err,
    hint,
    info,
    menu_choice,
    ok,
    print_header,
    section,
    table,
    wrap_print,
)
from .util import fmt_ts

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None, "ad": None, "paths": None, "paths_list": None}

def _ask_paths() -> List[str]:
    hint("Enter a file, directory, or .zip of BloodHound/LDIF/CSV data.")
    hint("Multiple paths: separate with commas. Leave blank to cancel.")
    raw = ask("Input path(s)")
    if not raw:
        return []
    return [p.strip().strip("'\"") for p in raw.split(",") if p.strip()]

def _run_with_spinner(label: str, fn: Callable, *args: Any, **kwargs: Any) -> Any:
    info(f"{label} ...")
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(fn, *args, **kwargs)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not ui._NO_COLOR:
                sys.stdout.write(f"\r  {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'working… {time.time()-t0:4.1f}s', C.DIM)}")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not ui._NO_COLOR:
            sys.stdout.write("\r" + " " * 40 + "\r")
        return fut.result()

def _load_and_audit(paths: List[str], categories: Optional[List[str]] = None,
                    min_sev: Optional[str] = None,
                    with_paths: bool = True) -> Tuple[ADData, Dict[str, Any], List[Dict[str, Any]]]:
    def _do() -> Tuple[ADData, Dict[str, Any], List[Dict[str, Any]]]:
        ad = load_inputs(paths)
        rep = run_audit(ad, categories=categories,
                        min_severity=min_sev or CONFIG.get("min_severity", "info"))
        paths_out: List[Dict[str, Any]] = []
        if with_paths and not ad.is_empty():
            paths_out = find_attack_paths(ad)
        return ad, rep, paths_out
    return _run_with_spinner(f"Auditing {len(paths)} path(s)", _do)

def _remember(ad: ADData, report: Dict[str, Any],
              paths: Optional[List[Dict[str, Any]]] = None) -> None:
    _LAST["ad"] = ad
    _LAST["report"] = report
    _LAST["paths"] = paths

def module_full_audit() -> None:
    print_header("Full Offline AD Audit")
    paths = _ask_paths()
    if not paths:
        return
    ad, rep, apaths = _load_and_audit(paths)
    _remember(ad, rep, apaths)
    render_report(rep, apaths, verbose=True)
    if confirm("Export report?", False):
        offer_export(rep, apaths, label="full")

def module_category(cats: List[str], title: str) -> None:
    print_header(title)
    paths = _ask_paths()
    if not paths:
        return
    ad, rep, apaths = _load_and_audit(paths, categories=cats, with_paths=False)
    _remember(ad, rep, None)
    render_report(rep, None, verbose=True)
    if confirm("Export report?", False):
        offer_export(rep, None, label="-".join(cats))

def module_attack_paths() -> None:
    print_header("Attack Paths to Tier-0")
    if _LAST.get("ad") is None:
        paths = _ask_paths()
        if not paths:
            return
        ad = _run_with_spinner("Loading", load_inputs, paths)
        _LAST["ad"] = ad
    else:
        ad = _LAST["ad"]
        info("Reusing last loaded dataset.")
    if ad.is_empty():
        err("No AD objects loaded."); return
    seed = ask("Start principal(s) — blank = auto (Kerberoastable / AS-REP / unconstrained)")
    starts = [s.strip() for s in seed.split(",") if s.strip()] or None
    apaths = _run_with_spinner("Computing paths", find_attack_paths, ad, starts)
    _LAST["paths"] = apaths
    render_paths(apaths)
    if apaths and confirm("Export paths as JSON?", False):
        offer_save(json.dumps(apaths, indent=2, default=str),
                   f"oad-paths-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json",
                   ask_first=False)

def module_demo() -> None:
    print_header("Demo — insecure sample AD")
    info(f"Generating sample dataset under {_DEMO_DIR}")
    files = generate_demo_dataset(_DEMO_DIR)
    ok(f"Wrote {len(files)} files.")
    for f in files:
        print(f"    {color('·', C.DIM)} {f}")
    ad, rep, apaths = _load_and_audit([str(_DEMO_DIR)])
    _remember(ad, rep, apaths)
    render_report(rep, apaths, verbose=True)
    if confirm("Export demo report?", True):
        offer_export(rep, apaths, label="demo")

def module_list_rules() -> None:
    print_header(f"Rules ({len(RULES)})")
    rows = []
    for r in RULES:
        rows.append([color(r.rid, C.CYAN), sev_label(r.severity),
                     color(r.category, C.DIM), color(r.title[:48], C.WHITE)])
    table(["ID", "Severity", "Category", "Title"], rows)
    print()
    hint(f"{len(RULES)} rules across {len(CATEGORIES)} categories.")

def module_inventory() -> None:
    print_header("Inventory Browser")
    if _LAST.get("ad") is None:
        paths = _ask_paths()
        if not paths:
            return
        ad = _run_with_spinner("Loading", load_inputs, paths)
        _LAST["ad"] = ad
    else:
        ad = _LAST["ad"]
    if ad.is_empty():
        err("No AD objects loaded."); return
    c = ad.counts()
    section("Counts")
    for k, v in c.items():
        print(f"  │ {k:<12} {color(str(v), C.CYAN)}")
    print()
    opts = {"1": "Users", "2": "Computers", "3": "Groups", "4": "Domains",
            "5": "GPOs", "6": "Privileged users", "7": "Trusts", "B": "Back"}
    ch = menu_choice(opts)
    if ch in (None, "B"):
        return
    if ch == "1":
        rows = [[u["name"][:40], "Y" if u.get("enabled") else "n",
                 str(len(u.get("spns", []))),
                 "Y" if u.get("dontreqpreauth") else "",
                 fmt_ts(u.get("lastlogon"))] for u in list(ad.users.values())[:60]]
        table(["User", "En", "SPN", "ASREP", "LastLogon"], rows)
    elif ch == "2":
        rows = [[c["name"][:40], "Y" if c.get("enabled") else "n",
                 (c.get("os") or "")[:28],
                 "DC" if c.get("is_dc") else ("U" if c.get("unconstrained") else ""),
                 "Y" if c.get("laps") else ""] for c in list(ad.computers.values())[:60]]
        table(["Computer", "En", "OS", "Flags", "LAPS"], rows)
    elif ch == "3":
        rows = [[g["name"][:40], str(len(g.get("members", []))),
                 ad.priv_level(g) or ""] for g in list(ad.groups.values())[:60]]
        table(["Group", "Members", "Priv"], rows)
    elif ch == "4":
        for d in ad.domains.values():
            print(f"  · {color(d['name'], C.WHITE)}  "
                  f"FL={d.get('extra', {}).get('functionallevel', '?')}  "
                  f"MAQ={d.get('extra', {}).get('machineaccountquota', '?')}")
    elif ch == "5":
        for g in ad.gpos.values():
            print(f"  · {color(g['name'], C.WHITE)}")
            if g.get("extra", {}).get("gpcpath"):
                wrap_print(g["extra"]["gpcpath"], indent=6)
    elif ch == "6":
        rows = []
        for name, pinfo in sorted(ad.privileged_users().items()):
            rows.append([name[:40], sev_label(pinfo["level"]),
                         ", ".join(pinfo["groups"][:3])])
        table(["User", "Level", "Groups"], rows[:60])
    elif ch == "7":
        if not ad.trusts:
            info("No trusts in dataset.")
        for t in ad.trusts:
            sf = t.get("sidfiltering")
            print(f"  · {t.get('source')} → {t.get('target')}  "
                  f"{t.get('direction')}/{t.get('type')}  "
                  f"SID-filter={'on' if sf else ('OFF' if sf is False else '?')}")

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<22} {color(str(CONFIG[k])[:50], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if nv < 0:
                        raise ValueError("must be ≥ 0")
                elif isinstance(cur, float):
                    nv = float(v)
                else:
                    nv = v
                    if k == "min_severity" and nv not in _SEV_RANK:
                        raise ValueError(f"must be one of {list(_SEV_RANK)}")
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OAD")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("What OAD does")
    wrap_print("OAD is a strictly OFFLINE Active Directory security auditor. "
               "It ingests BloodHound/SharpHound JSON, ldapsearch LDIF and CSV dumps "
               "that were collected elsewhere, then flags Kerberoastable and AS-REP "
               "roastable accounts, unconstrained / constrained / RBCD delegation, "
               "oversized privileged groups, stale objects, missing LAPS, legacy OS, "
               "risky GPOs and trusts — and maps text attack paths to Domain Admins.",
               indent=4)
    print()
    section("Grading weights")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<26} {color('■' * max(1, w // 2), C.CYAN)} {w}")
    print()
    hint("OAD never opens a network connection and never modifies AD.")
    hint("Audit only data you are authorized to possess.")

