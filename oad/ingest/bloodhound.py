from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..constants import UAC
from ..model import ADData, _blank_obj
from ..util import as_list, short_name, to_bool, to_epoch, to_int

# ═══════════════════════════════════════════════════════════════
# PARSERS — BLOODHOUND / SHARPHOUND JSON
# ═══════════════════════════════════════════════════════════════

_BH_TYPES = {"users": "user", "computers": "computer", "groups": "group",
             "domains": "domain", "gpos": "gpo", "ous": "ou", "containers": "ou"}

def _bh_results(v: Any) -> List[Any]:
    """BloodHound v4+ wraps collections as {'Results': [...], 'Collected': bool}."""
    if isinstance(v, dict):
        return as_list(v.get("Results") or v.get("results"))
    return as_list(v)

def _bh_sid(entry: Any, *keys: str) -> str:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict):
        for k in keys or ("ObjectIdentifier", "MemberId", "UserSID", "ComputerSID", "PrincipalSID"):
            if entry.get(k):
                return str(entry[k])
        for k in ("ObjectIdentifier", "MemberId", "Name", "name"):
            if entry.get(k):
                return str(entry[k])
    return ""

def _bh_object(kind: str, raw: Dict[str, Any], src: str) -> Dict[str, Any]:
    p = raw.get("Properties") or raw.get("properties") or {}
    if not isinstance(p, dict):
        p = {}
    o = _blank_obj(kind)
    o["source"] = src
    o["sid"] = str(raw.get("ObjectIdentifier") or raw.get("ObjectSid") or p.get("objectid")
                   or p.get("objectsid") or "")
    o["name"] = str(p.get("name") or raw.get("Name") or "")
    o["sam"] = str(p.get("samaccountname") or short_name(o["name"]))
    o["dn"] = str(p.get("distinguishedname") or "")
    o["domain"] = str(p.get("domain") or "").upper()
    en = to_bool(p.get("enabled"))
    o["enabled"] = True if en is None else en
    o["description"] = str(p.get("description") or "")
    o["lastlogon"] = to_epoch(p.get("lastlogontimestamp")) or to_epoch(p.get("lastlogon"))
    o["pwdlastset"] = to_epoch(p.get("pwdlastset"))
    o["whencreated"] = to_epoch(p.get("whencreated"))
    o["admincount"] = bool(to_bool(p.get("admincount")))
    o["spns"] = [str(s) for s in as_list(p.get("serviceprincipalnames")) if s]
    o["dontreqpreauth"] = bool(to_bool(p.get("dontreqpreauth")))
    o["pwdnotreqd"] = bool(to_bool(p.get("passwordnotreqd")))
    o["pwdneverexpires"] = bool(to_bool(p.get("pwdneverexpires")))
    o["unconstrained"] = bool(to_bool(p.get("unconstraineddelegation")))
    o["trustedtoauth"] = bool(to_bool(p.get("trustedtoauth")))
    o["sensitive"] = bool(to_bool(p.get("sensitive")))
    o["sidhistory"] = [str(s) for s in as_list(p.get("sidhistory")) if s]
    o["os"] = str(p.get("operatingsystem") or "")
    o["uac"] = to_int(p.get("useraccountcontrol"), 0)
    if to_bool(p.get("usedeskeyonly")):
        o["uac"] |= UAC["USE_DES_KEY_ONLY"]
    if to_bool(p.get("encryptedtextpwdallowed")):
        o["uac"] |= UAC["ENCRYPTED_TEXT_PWD_ALLOWED"]
    laps = p.get("haslaps")
    o["laps"] = to_bool(laps) if laps is not None else None
    if to_bool(p.get("isdc")) or to_bool(raw.get("IsDC")):
        o["is_dc"] = True
    o["allowedtodelegate"] = list(dict.fromkeys(
        [_bh_sid(x) for x in as_list(raw.get("AllowedToDelegate")) if _bh_sid(x)]
        + [str(x) for x in as_list(p.get("allowedtodelegate"))]))
    o["rbcd"] = [_bh_sid(x) for x in as_list(raw.get("AllowedToAct")) if _bh_sid(x)]
    o["members"] = [_bh_sid(m) for m in as_list(raw.get("Members")) if _bh_sid(m)]
    pg = raw.get("PrimaryGroupSID") or raw.get("PrimaryGroupSid")
    if pg:
        o["memberof"].append(str(pg))
    o["localadmins"] = [_bh_sid(x) for x in _bh_results(raw.get("LocalAdmins")) if _bh_sid(x)]
    for lg in as_list(raw.get("LocalGroups")):      # SharpHound v5 / v6 layout
        if isinstance(lg, dict) and str(lg.get("ObjectIdentifier") or "").endswith("-544"):
            o["localadmins"] += [_bh_sid(x) for x in _bh_results(lg) if _bh_sid(x)]
    sess: List[str] = []
    for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
        for s in _bh_results(raw.get(key)):
            u = _bh_sid(s, "UserSID", "UserId", "UserName")
            if u:
                sess.append(u)
    o["sessions"] = sess
    aces = []
    for a in as_list(raw.get("Aces")):
        if not isinstance(a, dict):
            continue
        right = str(a.get("RightName") or a.get("Right") or "")
        if not right:
            continue
        aces.append({"principal": str(a.get("PrincipalSID") or a.get("PrincipalName") or ""),
                     "ptype": str(a.get("PrincipalType") or ""),
                     "right": right, "inherited": bool(a.get("IsInherited"))})
    o["aces"] = aces
    if kind == "user":
        o["gmsa"] = bool(to_bool(p.get("gmsa")))
    if kind == "domain":
        o["extra"]["functionallevel"] = str(p.get("functionallevel") or "")
        o["extra"]["machineaccountquota"] = p.get("machineaccountquota")
        o["extra"]["minpwdlength"] = p.get("minpwdlength")
        o["extra"]["lockoutthreshold"] = p.get("lockoutthreshold")
        o["extra"]["pwdhistorylength"] = p.get("pwdhistorylength")
        o["extra"]["maxpwdage"] = p.get("maxpwdage")
        o["extra"]["links"] = [_bh_sid(x, "GUID", "ObjectIdentifier") for x in as_list(raw.get("Links"))]
    if kind == "gpo":
        o["extra"]["gpcpath"] = str(p.get("gpcpath") or "")
        o["extra"]["settings"] = p.get("settings") if isinstance(p.get("settings"), dict) else {}
    if kind == "ou":
        o["extra"]["blocksinheritance"] = bool(to_bool(p.get("blocksinheritance")))
        o["extra"]["links"] = [_bh_sid(x, "GUID", "ObjectIdentifier") for x in as_list(raw.get("Links"))]
    return o

# older collectors write numbers instead of names
_BH_TRUST_DIR = {"0": "Disabled", "1": "Inbound", "2": "Outbound", "3": "Bidirectional"}
_BH_TRUST_TYPE = {"0": "ParentChild", "1": "CrossLink", "2": "Forest", "3": "External", "4": "Unknown"}

def _bh_trusts(raw: Dict[str, Any], dom: str) -> List[Dict[str, Any]]:
    out = []
    for t in as_list(raw.get("Trusts")):
        if not isinstance(t, dict):
            continue
        ttype = _BH_TRUST_TYPE.get(str(t.get("TrustType")), str(t.get("TrustType") or ""))
        out.append({
            "source": dom,
            "target": str(t.get("TargetDomainName") or t.get("TargetDomain") or "?"),
            "direction": _BH_TRUST_DIR.get(str(t.get("TrustDirection")), str(t.get("TrustDirection") or "")),
            "type": ttype,
            "withinforest": ttype in ("ParentChild", "CrossLink", "TreeRoot"),
            "transitive": bool(to_bool(t.get("IsTransitive"))),
            "sidfiltering": to_bool(t.get("SidFilteringEnabled")),
            "tgtdelegation": to_bool(t.get("TGTDelegationEnabled")),
        })
    return out

def parse_bloodhound(text: str, src: str, ad: ADData) -> Dict[str, Any]:
    stat: Dict[str, Any] = {"file": src, "format": "bloodhound", "objects": 0, "errors": 0, "type": "?"}
    try:
        doc = json.loads(text)
    except ValueError as e:
        # tolerate truncated files: try to salvage complete objects from "data": [...]
        doc = _salvage_json(text)
        if doc is None:
            stat["errors"] += 1
            stat["error"] = f"invalid JSON: {e}"
            return stat
        stat["salvaged"] = True
    if not isinstance(doc, dict):
        if isinstance(doc, list):
            doc = {"data": doc, "meta": {}}
        else:
            stat["errors"] += 1; stat["error"] = "unexpected JSON root"; return stat
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    btype = str(meta.get("type") or "").lower()
    items: List[Any] = []
    if isinstance(doc.get("data"), list):
        items = doc["data"]
    else:
        for k in _BH_TYPES:
            if isinstance(doc.get(k), list):
                btype = btype or k; items = doc[k]; break
    if not btype:
        btype = _guess_bh_type(items, src)
    kind = _BH_TYPES.get(btype)
    stat["type"] = btype or "?"
    if not kind:
        stat["error"] = f"unsupported BloodHound type '{btype}'"
        return stat
    for raw in items:
        if not isinstance(raw, dict):
            stat["errors"] += 1; continue
        try:
            o = _bh_object(kind, raw, src)
            ad.add(o)
            stat["objects"] += 1
            if kind == "domain":
                for t in _bh_trusts(raw, o["name"]):
                    ad.add_trust(t)
        except Exception as e:  # never die on a single odd object
            stat["errors"] += 1
            ad.warnings.append(f"{src}: skipped object ({e.__class__.__name__}: {e})")
    if stat.get("salvaged"):
        ad.warnings.append(f"{src}: file is truncated - only {stat['objects']} complete "
                           "object(s) were recovered, results are incomplete")
    return stat

def _guess_bh_type(items: List[Any], src: str) -> str:
    base = Path(src).name.lower()
    for k in _BH_TYPES:
        if k in base:
            return k
    for raw in items[:5]:
        if not isinstance(raw, dict):
            continue
        p = raw.get("Properties") or {}
        if "operatingsystem" in p or "LocalAdmins" in raw or "Sessions" in raw:
            return "computers"
        if "Members" in raw:
            return "groups"
        if "Trusts" in raw or "functionallevel" in p:
            return "domains"
        if "gpcpath" in p:
            return "gpos"
        if "serviceprincipalnames" in p or "dontreqpreauth" in p:
            return "users"
    return ""

def _salvage_json(text: str) -> Optional[Any]:
    """Recover complete top-level objects from a truncated SharpHound file."""
    m = re.search(r'"data"\s*:\s*\[', text)
    if not m:
        return None
    dec = json.JSONDecoder()
    pos = m.end()
    items: List[Any] = []
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in " \r\n\t,":
            pos += 1
        if pos >= n or text[pos] == "]":
            break
        try:
            obj, end = dec.raw_decode(text, pos)
        except ValueError:
            break
        items.append(obj)
        pos = end
    if not items:
        return None
    meta: Dict[str, Any] = {}
    mm = re.search(r'"type"\s*:\s*"(\w+)"', text[-2000:])
    if mm:
        meta["type"] = mm.group(1)
    return {"data": items, "meta": meta}

