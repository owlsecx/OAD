# ============================================================
#              OAD — Active Directory Offline Auditor
#     BloodHound | LDIF | CSV | Kerberos | Delegation | GPO
#      Privileged Groups | Stale Objects | Attack Paths | Grade
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Strictly OFFLINE, READ-ONLY auditing of AD data that
#          was collected elsewhere — no LDAP / network calls
#   [NEW]  Tolerant ingest: BloodHound / SharpHound JSON (v3–v6,
#          plain files, directories and .zip archives), ldapsearch
#          LDIF exports (base64 + folded lines), CSV dumps
#          (PowerShell Get-ADUser / Get-ADComputer / csvde)
#   [NEW]  Format autodetection with per-file parse diagnostics
#   [NEW]  Kerberos rules — Kerberoastable SPN users, AS-REP
#          roastable (DONT_REQ_PREAUTH), DES-only, krbtgt age
#   [NEW]  Delegation rules — unconstrained, constrained with
#          protocol transition, resource-based (RBCD)
#   [NEW]  Account hygiene — PASSWD_NOTREQD, DONT_EXPIRE_PASSWORD,
#          reversible encryption, stale/inactive users & machines,
#          old machine passwords, orphaned adminCount, SIDHistory,
#          passwords in description fields
#   [NEW]  Privilege rules — oversized Domain/Enterprise/Schema
#          Admins, built-in operator groups, nested privilege,
#          disabled-but-privileged, Protected Users coverage
#   [NEW]  Host rules — LAPS absence, legacy / EOL operating
#          systems, DC hygiene, unconstrained non-DC servers
#   [NEW]  GPO / Domain rules — risky GPO names & paths, weak
#          functional level, MachineAccountQuota, trusts w/o SID
#          filtering, dangerous ACEs on high-value objects
#   [NEW]  Text attack-path engine (BFS) to Domain Admins over
#          MemberOf / AdminTo / HasSession / ACL edges
#   [NEW]  Weighted A+…F grade with per-category subscores
#   [NEW]  MITRE ATT&CK tags + remediation references per rule
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  --demo generates a realistic insecure AD dataset
#   [NEW]  Full CLI (--path, --format, --category, --min-severity,
#          --fail-on, --list-rules, --paths, --no-color ...)
# ============================================================

__version__ = "1.0.1"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
