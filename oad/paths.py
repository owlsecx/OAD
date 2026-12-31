from __future__ import annotations

from collections import deque
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .constants import DANGEROUS_RIGHTS, TIER0_NAMES
from .model import ADData
from .rules import _enabled
from .ui import C, color
from .util import short_name

# ═══════════════════════════════════════════════════════════════
# ATTACK-PATH ENGINE (offline BFS over BloodHound-style edges)
# ═══════════════════════════════════════════════════════════════

def _delegation_target(ad: ADData, ref: str) -> str:
    """Name of the computer behind a SID or an SPN such as cifs/srv1.corp.local:445."""
    if ad.resolve(ref) is None and "/" in ref:
        host = ref.split("/")[1].split(":")[0]
        for name in (host, host + "$"):
            o = ad.resolve(name)
            if o is not None and o["kind"] == "computer":
                return o["name"]
    return ad.label(ref)

def _edge_graph(ad: ADData) -> Dict[str, List[Tuple[str, str]]]:
    """Build adjacency: name → [(edge_label, neighbour_name), ...]."""
    g: Dict[str, List[Tuple[str, str]]] = {}

    def add(a: str, label: str, b: str) -> None:
        if not a or not b:
            return
        g.setdefault(a, []).append((label, b))

    for o in list(ad.users.values()) + list(ad.computers.values()) + list(ad.groups.values()):
        for m in o.get("memberof", []):
            add(o["name"], "MemberOf", ad.label(m))
        for m in o.get("members", []):
            add(ad.label(m), "MemberOf", o["name"])
        for a in o.get("localadmins", []):
            add(ad.label(a), "AdminTo", o["name"])
        for s in o.get("sessions", []):
            add(o["name"], "HasSession", ad.label(s))
        for ace in o.get("aces", []):
            right = ace.get("right", "")
            if right in DANGEROUS_RIGHTS:
                add(ad.label(ace.get("principal", "")), right, o["name"])
        for t in o.get("allowedtodelegate", []):
            add(o["name"], "AllowedToDelegate", _delegation_target(ad, str(t)))
        for t in o.get("rbcd", []):
            if t != "(security descriptor present)":
                add(ad.label(t), "AllowedToAct", o["name"])
        if o.get("unconstrained") and o["kind"] == "computer":
            add(o["name"], "UnconstrainedDelegation", "*")
    return g

def find_attack_paths(ad: ADData, starts: Optional[List[str]] = None,
                      max_depth: Optional[int] = None,
                      max_paths: Optional[int] = None) -> List[Dict[str, Any]]:
    """BFS shortest paths from start principals to any Tier-0 group."""
    max_depth = max_depth if max_depth is not None else int(CONFIG.get("max_path_depth", 8))
    max_paths = max_paths if max_paths is not None else int(CONFIG.get("max_paths", 15))
    graph = _edge_graph(ad)
    goals = {g["name"] for g in ad.tier0_groups()}
    if not goals:
        # fall back to name match
        goals = {g["name"] for g in ad.groups.values()
                 if short_name(g["name"]).upper() in TIER0_NAMES}
    if starts:
        seeds = []
        for s in starts:
            o = ad.resolve(s)
            seeds.append(o["name"] if o else s)
    else:
        # interesting low-priv starting points: Kerberoastable, AS-REP, unconstrained
        seeds = []
        for u in ad.users.values():
            if not _enabled(u):
                continue
            if u.get("spns") or u.get("dontreqpreauth") or u.get("pwdnotreqd"):
                seeds.append(u["name"])
        for c in ad.computers.values():
            if c.get("unconstrained") and not c.get("is_dc") and _enabled(c):
                seeds.append(c["name"])
        if not seeds:
            seeds = [u["name"] for u in list(ad.users.values())[:20] if _enabled(u)]
    paths: List[Dict[str, Any]] = []
    seen_end: Set[Tuple[str, str]] = set()
    for seed in seeds:
        if len(paths) >= max_paths:
            break
        q: deque = deque([(seed, [])])  # node, path of (edge, node)
        visited: Set[str] = {seed}
        found = False
        while q and not found:
            node, trail = q.popleft()
            if len(trail) >= max_depth:
                continue
            for label, nxt in graph.get(node, []):
                if nxt == "*":
                    continue
                if nxt in visited:
                    continue
                new_trail = trail + [(label, nxt)]
                if nxt in goals:
                    key = (seed, nxt)
                    if key not in seen_end:
                        seen_end.add(key)
                        paths.append({
                            "start": seed, "end": nxt, "hops": len(new_trail),
                            "steps": [(seed, "")] + [(n, e) for e, n in new_trail],
                            "edges": [e for e, _ in new_trail],
                        })
                        found = True
                        break
                visited.add(nxt)
                q.append((nxt, new_trail))
    paths.sort(key=lambda p: p["hops"])
    return paths[:max_paths]

def render_path(path: Dict[str, Any]) -> str:
    steps = path["steps"]
    lines = [f"  {color('●', C.GREEN)} {color(steps[0][0], C.WHITE + C.BOLD)}"]
    for node, edge in steps[1:]:
        lines.append(f"     {color('│', C.DIM)} {color('─' + edge + '→', C.CYAN)}")
        lines.append(f"  {color('●', C.RED if any(t in node.upper() for t in TIER0_NAMES) else C.YELLOW)}"
                     f" {color(node, C.WHITE)}")
    return "\n".join(lines)

