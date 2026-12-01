from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ..model import ADData
from .bloodhound import parse_bloodhound
from .csv_parse import parse_csv
from .ldif import parse_ldif

# ═══════════════════════════════════════════════════════════════
# INGEST — AUTODETECT, FILES, DIRECTORIES, ZIP ARCHIVES
# ═══════════════════════════════════════════════════════════════

INPUT_FORMATS = ("auto", "bloodhound", "ldif", "csv")
_MAX_FILE_BYTES = 512 * 1024 * 1024

def detect_format(name: str, text: str) -> Optional[str]:
    ext = Path(name).suffix.lower()
    head = text.lstrip("\ufeff \r\n\t")[:4096]
    if ext == ".json" or head.startswith(("{", "[")):
        return "bloodhound"
    if ext in (".ldif", ".ldf") or re.match(r"(#.*\n)*\s*(version:\s*\d+\s*\n)?\s*dn:", head, re.I):
        return "ldif"
    if re.search(r"^dn:\s", head, re.M) and re.search(r"^objectClass:", head, re.M | re.I):
        return "ldif"
    if ext in (".csv", ".tsv") or (head.count(",") + head.count(";") > 2 and "\n" in head):
        return "csv"
    return None

def _decode_bytes(data: bytes) -> str:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if len(data) > 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00":
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")

_PARSERS: Dict[str, Callable[[str, str, ADData], Dict[str, Any]]] = {
    "bloodhound": parse_bloodhound, "ldif": parse_ldif, "csv": parse_csv,
}

def ingest_text(text: str, src: str, ad: ADData, fmt: str = "auto") -> Dict[str, Any]:
    f = fmt if fmt != "auto" else detect_format(src, text)
    if not f:
        st = {"file": src, "format": "?", "objects": 0, "errors": 0, "type": "?",
              "error": "unrecognised format (use --format)"}
        ad.sources.append(st); return st
    try:
        st = _PARSERS[f](text, src, ad)
    except Exception as e:  # parser bug must never kill the audit
        st = {"file": src, "format": f, "objects": 0, "errors": 1, "type": "?",
              "error": f"parser crashed: {e.__class__.__name__}: {e}"}
    ad.sources.append(st)
    return st

def _ingest_zip(path: Path, ad: ADData, fmt: str) -> None:
    try:
        with zipfile.ZipFile(path) as zf:
            for zi in zf.infolist():
                if zi.is_dir() or zi.file_size > _MAX_FILE_BYTES:
                    continue
                if not re.search(r"\.(json|ldif|ldf|csv|tsv|txt)$", zi.filename, re.I):
                    continue
                try:
                    data = zf.read(zi)
                except (zipfile.BadZipFile, RuntimeError, OSError) as e:
                    ad.sources.append({"file": f"{path.name}!{zi.filename}", "format": "?",
                                       "objects": 0, "errors": 1, "type": "?", "error": str(e)})
                    continue
                ingest_text(_decode_bytes(data), f"{path.name}!{zi.filename}", ad, fmt)
    except (zipfile.BadZipFile, OSError) as e:
        ad.sources.append({"file": str(path), "format": "zip", "objects": 0, "errors": 1,
                           "type": "?", "error": f"bad zip: {e}"})

def collect_paths(paths: List[str]) -> List[Path]:
    out: List[Path] = []
    for p in paths:
        pp = Path(p).expanduser()
        if pp.is_dir():
            for f in sorted(pp.rglob("*")):
                if f.is_file() and re.search(r"\.(json|ldif|ldf|csv|tsv|zip)$", f.name, re.I):
                    out.append(f)
        elif pp.exists():
            out.append(pp)
        else:
            out.append(pp)  # reported as missing
    return out

def load_inputs(paths: List[str], fmt: str = "auto",
                progress: Optional[Callable[[int, int, str], None]] = None) -> ADData:
    ad = ADData()
    files = collect_paths(paths)
    for i, f in enumerate(files, 1):
        if progress:
            progress(i, len(files), f.name)
        if not f.exists():
            ad.sources.append({"file": str(f), "format": "?", "objects": 0, "errors": 1,
                               "type": "?", "error": "file not found"})
            continue
        try:
            if f.stat().st_size > _MAX_FILE_BYTES:
                ad.sources.append({"file": str(f), "format": "?", "objects": 0, "errors": 1,
                                   "type": "?", "error": "file too large"})
                continue
            if f.suffix.lower() == ".zip" or zipfile.is_zipfile(f):
                _ingest_zip(f, ad, fmt); continue
            data = f.read_bytes()
        except OSError as e:
            ad.sources.append({"file": str(f), "format": "?", "objects": 0, "errors": 1,
                               "type": "?", "error": str(e)})
            continue
        ingest_text(_decode_bytes(data), str(f), ad, fmt)
    ad.finalize()
    return ad

