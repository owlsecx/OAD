from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .constants import PRIV_GROUP_NAMES, PRIV_GROUP_RIDS, TIER0_NAMES, UAC
from .findings import _SEV_RANK
from .util import dn_to_domain, rid_of, short_name, to_int

# ═══════════════════════════════════════════════════════════════
# DATA MODEL
# ═══════════════════════════════════════════════════════════════

def _blank_obj(kind: str) -> Dict[str, Any]:
    return {
        "kind": kind, "name": "", "sam": "", "dn": "", "sid": "", "domain": "",
        "enabled": True, "uac": 0, "spns": [], "description": "",
        "lastlogon": None, "pwdlastset": None, "whencreated": None,
        "admincount": False, "memberof": [], "members": [],
        "os": "", "unconstrained": False, "trustedtoauth": False,
        "allowedtodelegate": [], "rbcd": [], "laps": None,
        "sidhistory": [], "dontreqpreauth": False, "pwdnotreqd": False,
        "pwdneverexpires": False, "sensitive": False, "is_dc": False,
        "gmsa": False, "localadmins": [], "sessions": [], "aces": [],
        "source": "", "extra": {},
    }

class ADData:
    """Normalised, merged view of every object ingested from all files."""

    def __init__(self) -> None:
        self.users: Dict[str, Dict[str, Any]] = {}
        self.computers: Dict[str, Dict[str, Any]] = {}
        self.groups: Dict[str, Dict[str, Any]] = {}
        self.domains: Dict[str, Dict[str, Any]] = {}
        self.gpos: Dict[str, Dict[str, Any]] = {}
        self.ous: Dict[str, Dict[str, Any]] = {}
        self.trusts: List[Dict[str, Any]] = []
        self.sources: List[Dict[str, Any]] = []
        self.warnings: List[str] = []
        self._sid_index: Dict[str, Tuple[str, str]] = {}
        self._name_index: Dict[str, Tuple[str, str]] = {}
        self._dn_index: Dict[str, Tuple[str, str]] = {}

    # -- storage -------------------------------------------------
    def _bucket(self, kind: str) -> Dict[str, Dict[str, Any]]:
        return {"user": self.users, "computer": self.computers, "group": self.groups,
                "domain": self.domains, "gpo": self.gpos, "ou": self.ous}[kind]

    def add(self, obj: Dict[str, Any]) -> None:
        kind = obj.get("kind", "user")
        if kind not in ("user", "computer", "group", "domain", "gpo", "ou"):
            return
        key = (obj.get("sid") or obj.get("dn") or obj.get("name") or obj.get("sam") or "").upper()
        if not key:
            return
        if not obj.get("name"):
            obj["name"] = obj.get("sam") or short_name(obj.get("dn", "")) or key
        bucket = self._bucket(kind)
        existing = None
        for idx in (self._sid_index, self._dn_index, self._name_index):
            for k in (obj.get("sid", ""), obj.get("dn", ""), obj.get("name", "")):
                if k and k.upper() in idx and idx[k.upper()][0] == kind:
                    existing = bucket.get(idx[k.upper()][1])
                    if existing is not None:
                        key = idx[k.upper()][1]
                        break
            if existing is not None:
                break
        if existing is not None:
            self._merge(existing, obj)
            obj = existing
        else:
            bucket[key] = obj
        if obj.get("sid"):
            self._sid_index[obj["sid"].upper()] = (kind, key)
        if obj.get("dn"):
            self._dn_index[obj["dn"].upper()] = (kind, key)
        if obj.get("name"):
            self._name_index[obj["name"].upper()] = (kind, key)
            self._name_index.setdefault(short_name(obj["name"]).upper(), (kind, key))
        if obj.get("sam"):
            self._name_index.setdefault(obj["sam"].upper(), (kind, key))

    @staticmethod
    def _merge(a: Dict[str, Any], b: Dict[str, Any]) -> None:
        for k, v in b.items():
            if isinstance(v, list):
                if v:
                    seen = {json.dumps(x, sort_keys=True, default=str) for x in a.get(k, [])}
                    for x in v:
                        js = json.dumps(x, sort_keys=True, default=str)
                        if js not in seen:
                            a.setdefault(k, []).append(x); seen.add(js)
            elif isinstance(v, dict):
                a.setdefault(k, {}).update(v)
            elif isinstance(v, bool):
                if k == "enabled":
                    a[k] = a.get(k, True) and v
                else:
                    a[k] = a.get(k) or v
            elif v not in (None, "", 0):
                if not a.get(k):
                    a[k] = v
                elif k in ("lastlogon", "pwdlastset") and isinstance(v, (int, float)):
                    a[k] = max(a[k], v)

    def resolve(self, ref: str) -> Optional[Dict[str, Any]]:
        if not ref:
            return None
        r = str(ref).upper()
        for idx in (self._sid_index, self._dn_index, self._name_index):
            if r in idx:
                kind, key = idx[r]
                return self._bucket(kind).get(key)
        # BloodHound well-known SIDs prefixed with domain: CORP.LOCAL-S-1-5-32-544
        m = re.search(r"(S-1-5-32-\d+)$", r)
        if m and m.group(1) in self._sid_index:
            kind, key = self._sid_index[m.group(1)]
            return self._bucket(kind).get(key)
        return None

    def label(self, ref: str) -> str:
        o = self.resolve(ref)
        return o["name"] if o else str(ref)

    def all_objects(self) -> Iterable[Dict[str, Any]]:
        for b in (self.users, self.computers, self.groups, self.domains, self.gpos, self.ous):
            yield from b.values()

    def counts(self) -> Dict[str, int]:
        return {"users": len(self.users), "computers": len(self.computers),
                "groups": len(self.groups), "domains": len(self.domains),
                "gpos": len(self.gpos), "ous": len(self.ous), "trusts": len(self.trusts)}

    def is_empty(self) -> bool:
        return not any(self.counts().values())

    # -- post-processing -----------------------------------------
    def finalize(self) -> None:
        """Derive flags from UAC, back-fill memberships both ways, detect DCs."""
        for o in self.all_objects():
            u = to_int(o.get("uac"), 0)
            if u:
                o["enabled"] = o.get("enabled", True) and not (u & UAC["ACCOUNTDISABLE"])
                o["pwdnotreqd"] = o["pwdnotreqd"] or bool(u & UAC["PASSWD_NOTREQD"])
                o["pwdneverexpires"] = o["pwdneverexpires"] or bool(u & UAC["DONT_EXPIRE_PASSWORD"])
                o["dontreqpreauth"] = o["dontreqpreauth"] or bool(u & UAC["DONT_REQ_PREAUTH"])
                o["unconstrained"] = o["unconstrained"] or bool(u & UAC["TRUSTED_FOR_DELEGATION"])
                o["trustedtoauth"] = o["trustedtoauth"] or bool(u & UAC["TRUSTED_TO_AUTH_FOR_DELEGATION"])
                o["sensitive"] = o["sensitive"] or bool(u & UAC["NOT_DELEGATED"])
                if u & UAC["SERVER_TRUST_ACCOUNT"]:
                    o["is_dc"] = True
            if not o.get("domain"):
                o["domain"] = dn_to_domain(o.get("dn", "")) or (
                    o["name"].split("@", 1)[1].upper() if "@" in o.get("name", "") else "")
            if o["kind"] == "computer" and "DOMAIN CONTROLLERS" in o.get("dn", "").upper():
                o["is_dc"] = True
        # group membership consistency
        for g in self.groups.values():
            for m in list(g.get("members", [])):
                mo = self.resolve(m)
                if mo is not None:
                    ref = g.get("sid") or g.get("dn") or g["name"]
                    if ref not in mo["memberof"] and g["name"] not in mo["memberof"]:
                        mo["memberof"].append(ref)
        for o in list(self.users.values()) + list(self.computers.values()) + list(self.groups.values()):
            for gref in list(o.get("memberof", [])):
                g = self.resolve(gref)
                if g is not None and g["kind"] == "group":
                    ref = o.get("sid") or o.get("dn") or o["name"]
                    if ref not in g["members"] and o["name"] not in g["members"]:
                        g["members"].append(ref)
        # DC detection from "Domain Controllers" group (RID 516)
        for g in self.groups.values():
            if rid_of(g.get("sid", "")) == 516 or short_name(g["name"]).upper() == "DOMAIN CONTROLLERS":
                for m in g["members"]:
                    mo = self.resolve(m)
                    if mo is not None and mo["kind"] == "computer":
                        mo["is_dc"] = True
        if not self.domains:
            doms: Set[str] = {o["domain"] for o in self.all_objects() if o.get("domain")}
            for d in doms:
                dobj = _blank_obj("domain")
                dobj.update({"name": d, "domain": d, "source": "derived"})
                self.add(dobj)

    # -- group helpers --------------------------------------------
    def priv_level(self, g: Dict[str, Any]) -> Optional[str]:
        rid = rid_of(g.get("sid", ""))
        if g.get("sid", "").upper().endswith("S-1-5-32-544"):
            return "critical"
        if g.get("sid", "").upper().endswith(("S-1-5-32-548", "S-1-5-32-549",
                                               "S-1-5-32-550", "S-1-5-32-551")):
            return "high"
        if rid in PRIV_GROUP_RIDS and rid != 1101 and g.get("sid", "").startswith("S-1-5-21"):
            return PRIV_GROUP_RIDS[rid][1]
        return PRIV_GROUP_NAMES.get(short_name(g["name"]).upper())

    def effective_members(self, g: Dict[str, Any], _seen: Optional[Set[str]] = None
                          ) -> Dict[str, List[str]]:
        """Return {member_key: via_chain} for all transitive non-group members."""
        _seen = _seen if _seen is not None else set()
        out: Dict[str, List[str]] = {}
        gkey = g["name"].upper()
        if gkey in _seen:
            return out
        _seen.add(gkey)
        for m in g.get("members", []):
            mo = self.resolve(m)
            if mo is None:
                out.setdefault(str(m), [g["name"]])
                continue
            if mo["kind"] == "group":
                for k, via in self.effective_members(mo, _seen).items():
                    out.setdefault(k, [g["name"]] + via)
            else:
                out.setdefault(mo["name"], [g["name"]])
        return out

    def groups_of(self, o: Dict[str, Any], _seen: Optional[Set[str]] = None) -> Set[str]:
        """Transitive group names for an object."""
        _seen = _seen if _seen is not None else set()
        for gref in o.get("memberof", []):
            g = self.resolve(gref)
            name = g["name"] if g else str(gref)
            if name.upper() in _seen:
                continue
            _seen.add(name.upper())
            if g is not None:
                self.groups_of(g, _seen)
        return _seen

    def tier0_groups(self) -> List[Dict[str, Any]]:
        return [g for g in self.groups.values()
                if self.priv_level(g) == "critical"
                or short_name(g["name"]).upper() in TIER0_NAMES]

    def privileged_users(self) -> Dict[str, Dict[str, Any]]:
        """{user name: {'groups': [...], 'level': sev, 'via': chain}}."""
        res: Dict[str, Dict[str, Any]] = {}
        for g in self.groups.values():
            lvl = self.priv_level(g)
            if not lvl:
                continue
            for mname, via in self.effective_members(g).items():
                mo = self.resolve(mname)
                if mo is not None and mo["kind"] != "user":
                    continue
                ent = res.setdefault(mname, {"groups": [], "level": lvl, "via": via})
                ent["groups"].append(short_name(g["name"]))
                if _SEV_RANK[lvl] > _SEV_RANK[ent["level"]]:
                    ent["level"] = lvl; ent["via"] = via
        return res

