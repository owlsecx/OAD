from __future__ import annotations

import base64
from typing import Any, Dict, Iterable, List, Optional

from ..model import ADData, _blank_obj
from ..util import decode_sid, dn_to_domain, short_name, to_epoch, to_int

# ═══════════════════════════════════════════════════════════════
# PARSERS — LDIF (ldapsearch / ldifde)
# ═══════════════════════════════════════════════════════════════

_BINARY_ATTRS = {"objectsid", "objectguid", "sidhistory", "msds-allowedtoactonbehalfofotheridentity",
                 "ntsecuritydescriptor"}

_MSA_CLASSES = {"msds-groupmanagedserviceaccount", "msds-managedserviceaccount",
                "msds-delegatedmanagedserviceaccount"}

def iter_ldif_records(text: str) -> Iterable[Dict[str, List[Any]]]:
    """Yield LDIF records as {attr_lower: [values]} — folded lines, base64, comments."""
    lines: List[str] = []
    for raw in text.splitlines():
        if raw.startswith(" ") and lines:
            lines[-1] += raw[1:]
        else:
            lines.append(raw)
    rec: Dict[str, List[Any]] = {}
    for ln in lines + [""]:
        if not ln.strip():
            if rec:
                yield rec
            rec = {}
            continue
        if ln.startswith("#") or ln.lower().startswith(("version:", "search:", "result:")):
            continue
        if ":" not in ln:
            continue
        attr, _, val = ln.partition(":")
        attr = attr.strip().split(";", 1)[0].lower()
        if val.startswith(":"):
            try:
                b = base64.b64decode(val[1:].strip() + "===", validate=False)
            except (ValueError, TypeError):
                b = b""
            if attr in _BINARY_ATTRS:
                v: Any = b
            else:
                v = b.decode("utf-8", "replace")
        elif val.startswith("<"):
            v = val[1:].strip()
        else:
            v = val.strip()
        rec.setdefault(attr, []).append(v)

def _first(rec: Dict[str, List[Any]], *attrs: str) -> Any:
    for a in attrs:
        vals = rec.get(a.lower())
        if vals:
            return vals[0]
    return None

def _ldap_sid(v: Any) -> str:
    if isinstance(v, (bytes, bytearray)):
        return decode_sid(bytes(v))
    return str(v or "")

def _ldif_kind(rec: Dict[str, List[Any]]) -> Optional[str]:
    oc = {str(x).lower() for x in rec.get("objectclass", [])}
    cat = str(_first(rec, "objectcategory") or "").lower()
    if oc & _MSA_CLASSES:
        return "user"       # managed service accounts also carry the computer class
    if "contact" in oc:
        return None         # address-book entry, cannot log on
    if "computer" in oc or "cn=computer" in cat:
        return "computer"
    if "grouppolicycontainer" in oc:
        return "gpo"
    if "group" in oc or "cn=group" in cat:
        return "group"
    if "domaindns" in oc or "domain" in oc:
        return "domain"
    if "organizationalunit" in oc:
        return "ou"
    if "trusteddomain" in oc:
        return "trust"
    if "user" in oc or "person" in oc or "cn=person" in cat:
        return "user"
    sam = str(_first(rec, "samaccountname") or "")
    if sam:
        return "computer" if sam.endswith("$") else "user"
    return None

def _ldif_object(kind: str, rec: Dict[str, List[Any]], src: str) -> Dict[str, Any]:
    o = _blank_obj(kind)
    o["source"] = src
    o["dn"] = str(_first(rec, "dn", "distinguishedname") or "")
    o["sid"] = _ldap_sid(_first(rec, "objectsid"))
    o["sam"] = str(_first(rec, "samaccountname") or "")
    dom = dn_to_domain(o["dn"])
    base = o["sam"] or str(_first(rec, "cn", "name", "displayname") or short_name(o["dn"]))
    if kind == "computer":
        host = str(_first(rec, "dnshostname") or base.rstrip("$"))
        o["name"] = host.upper() if "." in host else (f"{host}.{dom}".upper() if dom else host.upper())
    elif kind in ("user", "group"):
        o["name"] = f"{base}@{dom}".upper() if dom else base.upper()
    elif kind == "domain":
        o["name"] = dom or base.upper()
    elif kind == "gpo":
        o["name"] = str(_first(rec, "displayname") or base).upper()
    else:
        o["name"] = (base + (f"@{dom}" if dom else "")).upper()
    o["domain"] = dom
    o["uac"] = to_int(_first(rec, "useraccountcontrol"), 0)
    o["description"] = str(_first(rec, "description") or "")
    o["lastlogon"] = to_epoch(_first(rec, "lastlogontimestamp")) or to_epoch(_first(rec, "lastlogon"))
    o["pwdlastset"] = to_epoch(_first(rec, "pwdlastset"))
    o["whencreated"] = to_epoch(_first(rec, "whencreated"))
    o["admincount"] = to_int(_first(rec, "admincount"), 0) == 1
    o["spns"] = [str(s) for s in rec.get("serviceprincipalname", [])]
    o["memberof"] = [str(s) for s in rec.get("memberof", [])]
    o["members"] = [str(s) for s in rec.get("member", [])]
    o["os"] = " ".join(x for x in (str(_first(rec, "operatingsystem") or ""),
                                   str(_first(rec, "operatingsystemversion") or "")) if x).strip()
    o["allowedtodelegate"] = [str(s) for s in rec.get("msds-allowedtodelegateto", [])]
    if rec.get("msds-allowedtoactonbehalfofotheridentity"):
        o["rbcd"] = ["(security descriptor present)"]
    o["sidhistory"] = [_ldap_sid(s) for s in rec.get("sidhistory", []) if _ldap_sid(s)]
    laps_attrs = ("ms-mcs-admpwdexpirationtime", "mslaps-passwordexpirationtime",
                  "ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword")
    if kind == "computer":
        o["laps"] = any(rec.get(a) for a in laps_attrs)
    if kind == "user":
        oc = {str(x).lower() for x in rec.get("objectclass", [])}
        o["gmsa"] = bool(oc & _MSA_CLASSES)
    if kind == "domain":
        o["extra"]["functionallevel"] = str(_first(rec, "msds-behavior-version") or "")
        o["extra"]["machineaccountquota"] = _first(rec, "ms-ds-machineaccountquota")
        o["extra"]["minpwdlength"] = _first(rec, "minpwdlength")
        o["extra"]["lockoutthreshold"] = _first(rec, "lockoutthreshold")
        o["extra"]["pwdhistorylength"] = _first(rec, "pwdhistorylength")
        o["extra"]["maxpwdage"] = _first(rec, "maxpwdage")
    if kind == "gpo":
        o["extra"]["gpcpath"] = str(_first(rec, "gpcfilesyspath") or "")
        o["extra"]["settings"] = {}
        flags = to_int(_first(rec, "flags"), 0)
        o["enabled"] = flags != 3
    return o

def _ldif_trust(rec: Dict[str, List[Any]], src: str) -> Dict[str, Any]:
    attrs = to_int(_first(rec, "trustattributes"), 0)
    direction = {0: "Disabled", 1: "Inbound", 2: "Outbound", 3: "Bidirectional"}.get(
        to_int(_first(rec, "trustdirection"), -1), "?")
    return {
        "source": dn_to_domain(str(_first(rec, "dn") or "")),
        "target": str(_first(rec, "trustpartner", "cn") or "?").upper(),
        "direction": direction,
        "type": {1: "Downlevel", 2: "Uplevel", 3: "MIT"}.get(to_int(_first(rec, "trusttype"), 0), "?"),
        "transitive": not bool(attrs & 0x1),
        # QUARANTINED_DOMAIN (0x4) = SID filtering; FOREST_TRANSITIVE (0x8) has it by default
        "withinforest": bool(attrs & 0x20),
        "sidfiltering": bool(attrs & 0x4) or (bool(attrs & 0x8) and not attrs & 0x40),
        "tgtdelegation": bool(attrs & 0x800),
    }

def parse_ldif(text: str, src: str, ad: ADData) -> Dict[str, Any]:
    stat: Dict[str, Any] = {"file": src, "format": "ldif", "objects": 0, "errors": 0, "type": "mixed"}
    for rec in iter_ldif_records(text):
        try:
            kind = _ldif_kind(rec)
            if kind is None:
                continue
            if kind == "trust":
                ad.add_trust(_ldif_trust(rec, src)); stat["objects"] += 1; continue
            ad.add(_ldif_object(kind, rec, src))
            stat["objects"] += 1
        except Exception as e:
            stat["errors"] += 1
            ad.warnings.append(f"{src}: bad LDIF record ({e.__class__.__name__}: {e})")
    return stat

