from __future__ import annotations

import sys
import time

from . import __website__, ui
from .interactive import (
    module_about,
    module_accepted,
    module_attack_paths,
    module_category,
    module_compare,
    module_demo,
    module_full_audit,
    module_inventory,
    module_list_rules,
    module_settings,
)
from .ui import C, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "all rules, grade, attack paths"),
    ("2",  C.GREEN,   "Kerberos Surface",    "Kerberoast / AS-REP / DES / krbtgt"),
    ("3",  C.CYAN,    "Delegation",          "unconstrained / constrained / RBCD"),
    ("4",  C.CYAN,    "Account Hygiene",     "PWD_NOTREQD / never-expire / secrets"),
    ("5",  C.CYAN,    "Privileged Groups",   "DA/EA/SA size, operators, ACEs"),
    ("6",  C.CYAN,    "Hosts / LAPS / OS",   "LAPS absence, legacy OS, machine pwd"),
    ("7",  C.MAGENTA, "Domain / GPO / Trust","MAQ, functional level, SID filter"),
    ("8",  C.MAGENTA, "Attack Paths",        "BFS paths to Domain Admins"),
    ("9",  C.MAGENTA, "Inventory Browser",   "users / computers / groups / trusts"),
    ("10", C.BLUE,    "Demo Dataset",        "generate & audit insecure sample AD"),
    ("11", C.BLUE,    "List Rules",          "every rule id, severity, MITRE"),
    ("12", C.BLUE,    "Compare Audits",      "what is new and what was resolved"),
    ("13", C.BLUE,    "Accepted Findings",   "known exceptions with reason and end date"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, save dir, clipboard"),
    ("A",  C.YELLOW,  "About",               "version & grading model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full_audit,
    "2":  lambda: module_category(["kerberos"], "Kerberos Attack Surface"),
    "3":  lambda: module_category(["delegation"], "Delegation Auditor"),
    "4":  lambda: module_category(["accounts", "stale"], "Account Hygiene & Stale Objects"),
    "5":  lambda: module_category(["privilege"], "Privileged Groups Auditor"),
    "6":  lambda: module_category(["hosts"], "Hosts / LAPS / OS Auditor"),
    "7":  lambda: module_category(["domain"], "Domain / GPO / Trust Auditor"),
    "8":  module_attack_paths,
    "9":  module_inventory,
    "10": module_demo,
    "11": module_list_rules,
    "12": module_compare,
    "13": module_accepted,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}"
                  f"{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)

