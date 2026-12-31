<h1 align="center">🦉 OAD</h1>

<p align="center"><b>Active Directory Offline Auditor</b><br/>
BloodHound · LDIF · CSV · Kerberos · Delegation · Attack Paths · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OReconnaissance-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAD/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAD is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAD audits Active Directory data **offline**. It reads exports that were
collected elsewhere (BloodHound / SharpHound JSON, `ldapsearch` LDIF, CSV dumps)
and reports misconfigurations, attack paths to Domain Admins and an overall
A+…F grade. It never talks to LDAP or the network — it only reads files.

---

## 💭 Why I built this

On Red Team engagements the AD data usually gets collected on the client side
and analysed later, somewhere else. I wanted one tool I could point at a
SharpHound zip or an LDIF dump on my own machine, without a database or a GUI,
and get the usual Kerberos, delegation and privilege problems listed with a
fix next to each one. That is OAD.

— Khaled.s.Haddad

---

## ✨ Features

- **Strictly offline, read-only** — no LDAP / network calls
- **Tolerant ingest** — BloodHound / SharpHound JSON (v3–v6, plain files,
  directories and `.zip` archives), `ldapsearch` LDIF (base64 + folded lines),
  CSV (PowerShell `Get-ADUser` / `Get-ADComputer` / `csvde`)
- Format autodetection with per-file parse diagnostics
- **Kerberos** — Kerberoastable SPN users, AS-REP roastable, DES-only, krbtgt age
- **Delegation** — unconstrained, constrained with protocol transition, RBCD
- **Account hygiene** — PASSWD_NOTREQD, password never expires, reversible
  encryption, stale users & machines, orphaned adminCount, SIDHistory,
  passwords in description fields
- **Privilege** — oversized Domain / Enterprise / Schema Admins, operator
  groups, disabled-but-privileged, dangerous ACEs on Tier-0, Protected Users
- **Hosts** — LAPS absence, legacy / EOL operating systems, DC inventory
- **Domain / GPO / Trusts** — MachineAccountQuota, functional level, trusts
  without SID filtering, password policy, risky GPOs
- Attack-path search (BFS) to Domain Admins over MemberOf / AdminTo /
  HasSession / ACL edges
- Weighted A+ … F grade with per-category subscores
- MITRE ATT&CK tags and remediation references per rule
- **Accepted findings** — known exceptions with a reason and an optional end date;
  they leave the grade but stay listed in every report
- **Comparison** with an earlier audit — what is new, what was resolved, how the grade moved
- Export to HTML (one self-contained page) / TXT / Markdown / JSON / CSV / SARIF 2.1.0
- `--demo` generates an insecure sample AD dataset for a quick self-test
- Interactive menu when started without arguments

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only
- Optional for "copy to clipboard": `xclip`, `xsel` or `wl-copy`

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAD` from the
[v2.0.0 release](https://github.com/owlsecx/OAD/releases/tag/v2.0.0):

```bash
chmod +x OAD
./OAD --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAD.git
cd OAD
pip install .          # installs the `OAD` command
# or run it without installing:
python3 -m oad --help
```

---

## 🚀 Usage

```bash
OAD                                        # interactive menu
OAD --demo                                 # self-test with sample AD
OAD --path ./bloodhound_export.zip --paths
OAD -p ad_dump/ --format-out json -o report.json --fail-on high
OAD --path domain.ldif --format ldif --category kerberos,delegation
OAD --path ./bh --min-severity medium --format-out sarif -o oad.sarif.json
OAD ./bh --paths -o report.html            # format taken from the file name
OAD ./bh --accept accepted.json            # known exceptions, see below
OAD ./bh --baseline last-month.json        # new and resolved findings
OAD --compare old.json new.json -o diff.html
OAD --list-rules
OAD --help
```

`--fail-on <severity>` exits with code `2` when a finding at or above that
severity is present, which makes it usable in CI.

A comparison exits with code `3` when it finds something new.

Accepted findings are a JSON list; `object` may use `*` and `?`, `expires` is optional:

```json
[{"rule": "KERB-001", "object": "SVC_*@CORP.LOCAL",
  "reason": "gMSA migration planned", "expires": "2027-06-30"}]
```

The menu keeps its own list in `~/OAD/accepted.json`.

Settings are stored in `~/OAD/config.json`; demo files go to `~/OAD/demo`.

---

## 🗂️ Project layout

```
oad/
  cli.py          command line
  menu.py         interactive menu
  interactive.py  menu actions
  ingest/         BloodHound, LDIF and CSV parsers + autodetect
  rules/          audit rules, one file per category
  paths.py        attack-path search
  grade.py        scoring
  accept.py       accepted findings
  report.py       rendering and exports
  compare.py      comparison of two audits
  htmlkit.py      HTML page parts
  demo.py         sample dataset
```

---

## 🔍 Transparency

OAD is fully open source: the complete code is in this repository, so you can read exactly what it does.
**No telemetry, no analytics, no licence check-in.** OAD only reads the files
you give it. Verify it yourself:

```bash
sudo strace -f -e trace=network ./OAD --help   # watch every network call
firejail --net=none ./OAD --help               # run with no network at all
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OAD/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
