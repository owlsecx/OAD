from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any, List, Optional

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# TIME / VALUE HELPERS
# ═══════════════════════════════════════════════════════════════

_FILETIME_EPOCH_DIFF = 11644473600  # seconds between 1601-01-01 and 1970-01-01

def ref_now() -> float:
    """Reference 'now' (epoch). Can be pinned in config for reproducible audits."""
    r = str(CONFIG.get("reference_now") or "").strip()
    if r:
        ts = to_epoch(r)
        if ts:
            return ts
    return time.time()

def to_epoch(v: Any) -> Optional[float]:
    """Convert AD time (epoch / FILETIME / GeneralizedTime / ISO / CSV) to unix seconds."""
    if v is None:
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        n = float(v)
        if n <= 0:
            return None
        if n > 1e16:                    # FILETIME
            if n >= 9.2e18:             # 0x7FFFFFFFFFFFFFFF = never
                return None
            return n / 1e7 - _FILETIME_EPOCH_DIFF
        if n > 1e11:                    # epoch milliseconds
            return n / 1000.0
        return n
    s = str(v).strip()
    if not s or s.lower() in ("never", "none", "null", "0", "-1", "n/a", "(never)"):
        return None
    if re.fullmatch(r"-?\d+(\.\d+)?", s):
        try:
            return to_epoch(float(s))
        except ValueError:
            return None
    m = re.fullmatch(r"(\d{14})(?:\.\d+)?Z?", s)
    if m:
        try:
            dt = datetime.strptime(m.group(1), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    m = re.search(r"/Date\((\d+)\)/", s)
    if m:
        return int(m.group(1)) / 1000.0
    fmts = ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%m/%d/%Y %I:%M:%S %p",
            "%m/%d/%Y %H:%M:%S", "%m/%d/%Y", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y",
            "%d.%m.%Y %H:%M:%S", "%d.%m.%Y")
    s2 = re.sub(r"([+-]\d{2}):?(\d{2})$", "", s.replace("+00:00", "Z")) if "T" in s else s
    for f in fmts:
        try:
            dt = datetime.strptime(s2, f)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None

def days_since(ts: Optional[float]) -> Optional[int]:
    if not ts:
        return None
    return max(0, int((ref_now() - ts) // 86400))

def fmt_ts(ts: Optional[float]) -> str:
    if not ts:
        return "never"
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return "?"

def to_bool(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return bool(v)
    s = str(v).strip().lower()
    if s in ("true", "yes", "1", "y", "enabled", "t"):
        return True
    if s in ("false", "no", "0", "n", "disabled", "f"):
        return False
    return None

def to_int(v: Any, default: int = 0) -> int:
    try:
        if isinstance(v, str):
            v = v.strip()
            if v.lower().startswith("0x"):
                return int(v, 16)
        return int(float(v))
    except (TypeError, ValueError):
        return default

def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, tuple):
        return list(v)
    if isinstance(v, str):
        if not v.strip():
            return []
        if any(sep in v for sep in (";", "|", "\n")):
            return [p.strip() for p in re.split(r"[;|\n]", v) if p.strip()]
        return [v.strip()]
    return [v]

def short_name(name: str) -> str:
    """'JDOE@CORP.LOCAL' -> 'JDOE', 'CN=Doe\\, J,OU=..' -> 'Doe, J'."""
    s = str(name or "")
    if s.upper().startswith("CN="):
        return re.split(r"(?<!\\),", s[3:], maxsplit=1)[0].replace("\\,", ",")
    return s.split("@", 1)[0]

def dn_to_domain(dn: str) -> str:
    parts = re.findall(r"DC=([^,]+)", dn or "", flags=re.I)
    return ".".join(parts).upper()

def rid_of(sid: str) -> Optional[int]:
    m = re.search(r"-(\d+)$", str(sid or ""))
    return int(m.group(1)) if m else None

def decode_sid(raw: bytes) -> str:
    """Decode a binary objectSid (from LDIF base64) to S-1-... form."""
    try:
        if len(raw) < 8:
            return ""
        rev = raw[0]
        cnt = raw[1]
        auth = int.from_bytes(raw[2:8], "big")
        subs = [int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "little") for i in range(cnt)]
        return "S-%d-%d" % (rev, auth) + "".join(f"-{s}" for s in subs)
    except Exception:
        return ""

