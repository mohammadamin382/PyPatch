"""File I/O utilities: encoding/EOL preservation, atomic writes, and versioned backups."""

from __future__ import annotations

import os
import shutil
import tempfile
import tokenize
from dataclasses import dataclass
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Optional

from .native import core


@dataclass(frozen=True)
class SourceFileMeta:
    encoding: str
    has_bom: bool
    newline: str  # "\n" or "\r\n"
    trailing_newline: bool
    sha256: str


@dataclass(frozen=True)
class BackupEntry:
    path: Path
    modified_ts: float
    size: int


def sha256_text(text: str) -> str:
    return core.sha256_hex(text)


def read_python_file(path: Path) -> tuple[str, SourceFileMeta]:
    """Read a Python source file while preserving encoding, BOM, and EOL style."""
    raw = path.read_bytes()
    stats = core.analyze_text(raw)
    has_bom = stats.has_utf8_bom
    try:
        encoding, _ = tokenize.detect_encoding(BytesIO(raw).readline)
    except SyntaxError:
        encoding = "utf-8-sig" if has_bom else "utf-8"

    if has_bom and encoding.lower() == "utf-8-sig":
        text_raw = raw.decode("utf-8-sig")
        stored_encoding = "utf-8"
    else:
        text_raw = raw.decode(encoding)
        stored_encoding = encoding

    newline = "\r\n" if stats.crlf_count > stats.lf_count else "\n"
    trailing_newline = stats.trailing_newline

    normalized = text_raw.replace("\r\n", "\n").replace("\r", "\n")
    meta = SourceFileMeta(
        encoding=stored_encoding,
        has_bom=has_bom,
        newline=newline,
        trailing_newline=trailing_newline,
        sha256=sha256_text(normalized),
    )
    return normalized, meta


def write_python_file_atomic(
    path: Path,
    content_lf: str,
    meta: SourceFileMeta,
) -> None:
    """Atomically write normalized LF content back using the original encoding and EOL."""
    text = content_lf
    if meta.trailing_newline and text and not text.endswith("\n"):
        text += "\n"
    elif not meta.trailing_newline and text.endswith("\n"):
        text = text[:-1]

    if meta.newline == "\r\n":
        text = text.replace("\n", "\r\n")

    encoded = text.encode(meta.encoding)
    if meta.has_bom and not encoded.startswith(b"\xef\xbb\xbf"):
        encoded = b"\xef\xbb\xbf" + encoded

    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            shutil.copymode(path, tmp_path)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _default_snapshot_dir(path: Path) -> Path:
    return path.parent / ".pypatch_backups"


def create_backup(path: Path, backup_dir: Optional[str] = None) -> Path:
    """Create a timestamped snapshot backup (and a direct .bak symlink/copy when using default dir)."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    if backup_dir:
        bdir = Path(backup_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        dest = bdir / f"{path.name}.{stamp}.bak"
        shutil.copy2(path, dest)
        return dest

    # Keep direct .bak for convenience and a timestamped history snapshot in .pypatch_backups/
    bak = path.with_suffix(path.suffix + ".bak")
    shutil.copy2(path, bak)
    try:
        snap_dir = _default_snapshot_dir(path)
        snap_dir.mkdir(parents=True, exist_ok=True)
        snap = snap_dir / f"{path.name}.{stamp}.bak"
        shutil.copy2(path, snap)
    except OSError:
        pass
    return bak


def list_backups(path: Path, backup_dir: Optional[str] = None) -> list[BackupEntry]:
    """List available backups for `path`, ordered newest first."""
    candidates: list[Path] = []
    if backup_dir:
        bdir = Path(backup_dir)
        if bdir.is_dir():
            candidates.extend(bdir.glob(f"{path.name}.*.bak"))
    else:
        snap_dir = _default_snapshot_dir(path)
        if snap_dir.is_dir():
            candidates.extend(snap_dir.glob(f"{path.name}.*.bak"))
        direct = path.with_suffix(path.suffix + ".bak")
        if direct.exists():
            candidates.append(direct)

    seen: set[Path] = set()
    entries: list[BackupEntry] = []
    for p in candidates:
        rp = p.resolve()
        if rp in seen or not rp.exists():
            continue
        seen.add(rp)
        st = rp.stat()
        entries.append(BackupEntry(path=rp, modified_ts=st.st_mtime, size=st.st_size))

    entries.sort(key=lambda e: (e.modified_ts, e.path.name), reverse=True)
    return entries


def find_latest_backup(path: Path, backup_dir: Optional[str] = None) -> Optional[Path]:
    entries = list_backups(path, backup_dir=backup_dir)
    return entries[0].path if entries else None


def restore_backup(
    path: Path,
    backup_dir: Optional[str] = None,
    index: int = 0,
) -> Path:
    """Restore target file atomically from the specified backup index (0 = newest)."""
    entries = list_backups(path, backup_dir=backup_dir)
    if not entries:
        raise FileNotFoundError(f"No backup found for {path}")
    if index < 0 or index >= len(entries):
        raise IndexError(f"Backup index {index} out of range (available: 0..{len(entries) - 1}).")

    bak = entries[index].path
    raw = bak.read_bytes()
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".restore", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        shutil.copymode(bak, tmp_path)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return bak
