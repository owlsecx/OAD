from __future__ import annotations

import csv
import io
from typing import Any, Dict, Optional, Tuple

from ..model import ADData, _blank_obj
from ..util import as_list, dn_to_domain, short_name, to_bool, to_epoch, to_int

# ═══════════════════════════════════════════════════════════════
# PARSERS — CSV (Get-ADUser / Get-ADComputer / csvde / custom)
# ═══════════════════════════════════════════════════════════════

_CSV_ALIASES: Dict[str, Tuple[str, ...]] = {
    "sam":          ("samaccountname", "sam", "username", "user", "logon name", "account"),
    "name":         ("userprincipalname", "name", "displayname", "cn", "dnshostname", "computer"),
    "dn":           ("distinguishedname", "dn"),
    "sid":          ("objectsid", "sid", "securityidentifier"),
    "enabled":      ("enabled", "isenabled", "active"),
    "uac":          ("useraccountcontrol", "uac"),
    "spns":         ("serviceprincipalname", "serviceprincipalnames", "spn", "spns"),
    "lastlogon":    ("lastlogontimestamp", "lastlogondate", "lastlogon", "last logon"),
    "pwdlastset":   ("pwdlastset", "passwordlastset", "password last set"),
    "whencreated":  ("whencreated", "created"),
    "admincount":   ("admincount",),
    "memberof":     ("memberof", "groups", "member of"),
    "members":      ("member", "members"),
    "description":  ("description", "comment", "info"),
    "os":           ("operatingsystem", "os", "operating system"),
    "osver":        ("operatingsystemversion",),
    "dontreqpreauth": ("doesnotrequirepreauth", "dontreqpreauth", "asrep"),
    "pwdnotreqd":   ("passwordnotrequired", "passwdnotreqd", "passwordnotreqd"),
    "pwdneverexpires": ("passwordneverexpires", "pwdneverexpires"),
    "unconstrained": ("trustedfordelegation", "unconstraineddelegation"),
    "trustedtoauth": ("trustedtoauthfordelegation", "trustedtoauth"),
    "allowedtodelegate": ("msds-allowedtodelegateto", "allowedtodelegate"),
    "laps":         ("ms-mcs-admpwdexpirationtime", "mslaps-passwordexpirationtime", "haslaps", "laps"),
    "objectclass":  ("objectclass", "type", "objecttype", "class"),
    "sidhistory":   ("sidhistory",),
    "sensitive":    ("accountnotdelegated", "sensitive"),
}

def _csv_kind(row: Dict[str, str], header_kind: Optional[str]) -> str:
    oc = (row.get("objectclass") or "").lower()
    if "computer" in oc:
        return "computer"
    if "group" in oc:
        return "group"
    if "user" in oc or "person" in oc:
        return "user"
    if header_kind:
        return header_kind
    sam = row.get("sam") or ""
    return "computer" if sam.endswith("$") or row.get("os") else "user"

def parse_csv(text: str, src: str, ad: ADData) -> Dict[str, Any]:
    stat: Dict[str, Any] = {"file": src, "format": "csv", "objects": 0, "errors": 0, "type": "?"}
    lines = text.splitlines()
    # PowerShell Export-Csv adds '#TYPE ...' as first line
    while lines and (lines[0].startswith("#TYPE") or not lines[0].strip()):
        lines.pop(0)
    if not lines:
        stat["error"] = "empty CSV"; return stat
    try:
        dialect = csv.Sniffer().sniff(lines[0], delimiters=",;\t|")
        delim = dialect.delimiter
    except csv.Error:
        delim = ","
    reader = csv.reader(io.StringIO("\n".join(lines)), delimiter=delim)
    try:
        header = [h.strip().strip('"').lower() for h in next(reader)]
    except (StopIteration, csv.Error):
        stat["error"] = "no header"; return stat
    colmap: Dict[int, str] = {}
    for i, h in enumerate(header):
        for field, aliases in _CSV_ALIASES.items():
            if h in aliases and field not in colmap.values():
                colmap[i] = field; break
    if not colmap:
        stat["error"] = "no recognised AD columns"; return stat
    header_kind: Optional[str] = None
    hs = set(header)
    if "operatingsystem" in hs or "dnshostname" in hs:
        header_kind = "computer"
    elif "member" in hs or "groupscope" in hs or "groupcategory" in hs:
        header_kind = "group"
    stat["type"] = header_kind or "users"
    for lineno, cells in enumerate(reader, 2):
        try:
            if not any(c.strip() for c in cells):
                continue
            row = {colmap[i]: cells[i].strip() for i in colmap if i < len(cells)}
            kind = _csv_kind(row, header_kind)
            o = _blank_obj(kind)
            o["source"] = src
            o["sam"] = row.get("sam", "")
            o["dn"] = row.get("dn", "")
            o["sid"] = row.get("sid", "")
            dom = dn_to_domain(o["dn"])
            nm = row.get("name") or o["sam"] or short_name(o["dn"])
            if kind == "computer":
                nm = nm.rstrip("$")
                o["name"] = (nm if "." in nm or not dom else f"{nm}.{dom}").upper()
            else:
                o["name"] = (nm if "@" in nm or not dom else f"{nm}@{dom}").upper()
            o["domain"] = dom or (o["name"].split("@", 1)[1] if "@" in o["name"] else "")
            en = to_bool(row.get("enabled"))
            o["enabled"] = True if en is None else en
            o["uac"] = to_int(row.get("uac"), 0)
            o["spns"] = as_list(row.get("spns"))
            o["lastlogon"] = to_epoch(row.get("lastlogon"))
            o["pwdlastset"] = to_epoch(row.get("pwdlastset"))
            o["whencreated"] = to_epoch(row.get("whencreated"))
            o["admincount"] = to_int(row.get("admincount"), 0) == 1 or bool(to_bool(row.get("admincount")))
            o["memberof"] = as_list(row.get("memberof"))
            o["members"] = as_list(row.get("members"))
            o["description"] = row.get("description", "")
            o["os"] = " ".join(x for x in (row.get("os", ""), row.get("osver", "")) if x)
            for f in ("dontreqpreauth", "pwdnotreqd", "pwdneverexpires",
                      "unconstrained", "trustedtoauth", "sensitive"):
                o[f] = bool(to_bool(row.get(f)))
            o["allowedtodelegate"] = as_list(row.get("allowedtodelegate"))
            o["sidhistory"] = as_list(row.get("sidhistory"))
            if kind == "computer" and "laps" in row:
                lv = row.get("laps", "")
                o["laps"] = bool(to_bool(lv)) if to_bool(lv) is not None else bool(lv.strip())
            ad.add(o)
            stat["objects"] += 1
        except Exception as e:
            stat["errors"] += 1
            ad.warnings.append(f"{src}:{lineno}: bad CSV row ({e.__class__.__name__})")
    return stat

