#!/usr/bin/env python3
"""USB / removable-storage write protection.

The Cyber AI Toolkit USB is configuration-only. This module:

* locates the toolkit by a manifest marker (not by drive letter);
* detects whether a path is on removable storage;
* resolves the platform-appropriate host data root;
* refuses operational writes to the toolkit or to other removable devices.

It deliberately allows the host's own filesystem even when the host is itself a
live/persistent USB boot device (e.g. a Kali live USB). The rule is: allow the
device that backs the host data root, block other removable devices.
"""
from __future__ import annotations

import os
import string
from pathlib import Path
from typing import Iterable, Optional, Tuple

TOOLKIT_MARKER = Path("CYBER_AI_TOOLKIT") / "manifest" / "toolkit.yaml"
_VIRTUAL_FS = {
    "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup", "cgroup2",
    "none", "udev", "ramfs", "squashfs", "fuse.squashfs", "devpts", "mqueue",
    "hugetlbfs", "pstore", "securityfs", "debugfs", "tracefs", "configfs",
    "fusectl", "binfmt_misc", "rpc_pipefs", "autofs", "efivarfs",
}


class USBWriteBlocked(RuntimeError):
    """Raised when a write would land on the toolkit or another removable device."""


# ---------------------------------------------------------------------------
# Linux mount helpers
# ---------------------------------------------------------------------------

def _norm(path: os.PathLike | str) -> str:
    return os.path.normpath(os.path.abspath(str(path)))


def _mountinfo() -> list[Tuple[str, str, str, str]]:
    """Return (mountpoint, source, major:minor, fstype) entries."""
    entries: list[Tuple[str, str, str, str]] = []
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                parts = line.split()
                if "-" not in parts:
                    continue
                sep = parts.index("-")
                if len(parts) < sep + 3:
                    continue
                mountpoint = parts[4].replace("\\040", " ").replace("\\011", "\t")
                major_minor = parts[2]
                fstype = parts[sep + 1]
                source = parts[sep + 2]
                entries.append((mountpoint, source, major_minor, fstype))
    except OSError:
        pass
    return entries


def _mount_for(path: os.PathLike | str) -> Optional[Tuple[str, str, str, str]]:
    target = _norm(path)
    best: Optional[Tuple[str, str, str, str]] = None
    best_len = -1
    for entry in _mountinfo():
        mountpoint = _norm(entry[0])
        if target == mountpoint or target.startswith(mountpoint.rstrip("/") + "/"):
            if len(mountpoint) > best_len:
                best, best_len = entry, len(mountpoint)
    return best


def _removable_from_major_minor(major_minor: str) -> Optional[bool]:
    base = Path("/sys/dev/block") / major_minor
    try:
        resolved = base.resolve(strict=True)
    except OSError:
        return None
    for candidate in [resolved, *resolved.parents]:
        flag = candidate / "removable"
        if flag.exists():
            try:
                return flag.read_text(encoding="utf-8").strip() == "1"
            except OSError:
                return None
    return None


def _windows_drive_root(path: os.PathLike | str) -> Optional[str]:
    drive, _ = os.path.splitdrive(os.path.abspath(str(path)))
    return (drive + "\\") if drive else None


def _windows_is_removable(path: os.PathLike | str) -> Optional[bool]:
    root = _windows_drive_root(path)
    if not root:
        return None
    try:
        import ctypes

        # DRIVE_REMOVABLE = 2
        return ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) == 2  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover
        return None


# ---------------------------------------------------------------------------
# Public helpers
# ---------------------------------------------------------------------------

def is_removable(path: os.PathLike | str) -> Optional[bool]:
    """True/False/None (unknown) for the device backing ``path``."""
    if os.name == "nt":
        return _windows_is_removable(path)
    entry = _mount_for(path)
    if entry is None:
        return None
    _mountpoint, _source, major_minor, fstype = entry
    if fstype in _VIRTUAL_FS:
        return False
    if fstype.startswith("fuse."):
        return False
    flag = _removable_from_major_minor(major_minor)
    if flag is not None:
        return flag
    return None


def _device_key(path: os.PathLike | str) -> Optional[str]:
    if os.name == "nt":
        return _windows_drive_root(path)
    entry = _mount_for(path)
    return entry[2] if entry else None


def same_device(a: os.PathLike | str, b: os.PathLike | str) -> bool:
    key_a, key_b = _device_key(a), _device_key(b)
    return bool(key_a and key_b and key_a == key_b)


def is_within(path: os.PathLike | str, parent: os.PathLike | str) -> bool:
    try:
        # resolve() normalises 8.3 short names on Windows and symlinks on Linux;
        # without it, a path and its toolkit parent can look unrelated.
        Path(_norm(path)).resolve().relative_to(Path(_norm(parent)).resolve())
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def _toolkit_roots() -> Iterable[Path]:
    roots: list[Path] = []
    if os.name == "nt":
        for letter in string.ascii_uppercase[3:]:  # D: .. Z:
            roots.append(Path(f"{letter}:\\"))
    else:
        user = os.environ.get("USER") or ""
        for base in (f"/run/media/{user}", f"/media/{user}", "/mnt", "/media"):
            p = Path(base)
            if p.is_dir():
                roots.append(p)
    return roots


def toolkit_root(explicit: Optional[os.PathLike | str] = None) -> Optional[Path]:
    """Locate the toolkit by manifest marker, not by drive letter alone."""
    if explicit:
        candidate = Path(explicit).expanduser()
        if (candidate / "manifest" / "toolkit.yaml").is_file():
            return candidate.resolve()
        if (candidate / "CYBER_AI_TOOLKIT" / "manifest" / "toolkit.yaml").is_file():
            return (candidate / "CYBER_AI_TOOLKIT").resolve()
        return None

    env = os.environ.get("ARGUS_TOOLKIT_DIR")
    if env:
        found = toolkit_root(env)
        if found:
            return found

    for base in _toolkit_roots():
        try:
            entries = list(base.iterdir())
        except OSError:
            continue
        for entry in entries:
            marker = entry / "CYBER_AI_TOOLKIT" / "manifest" / "toolkit.yaml"
            if marker.is_file():
                return (entry / "CYBER_AI_TOOLKIT").resolve()
            if entry.name == "CYBER_AI_TOOLKIT" and (entry / "manifest" / "toolkit.yaml").is_file():
                return entry.resolve()
    return None


def host_data_root() -> Path:
    """Platform-appropriate host-only data root (never the toolkit)."""
    env = os.environ.get("ARGUS_DATA_DIR")
    if env:
        candidate = Path(env).expanduser()
    elif os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        candidate = Path(base) / "CyberAIToolkit"
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        candidate = (Path(xdg) if xdg else Path.home() / ".local" / "share") / "cyber-ai-toolkit"

    tk = toolkit_root()
    if tk and is_within(candidate, tk):
        raise USBWriteBlocked(
            f"ARGUS_DATA_DIR/host data root resolves inside the toolkit USB: {candidate}"
        )
    return candidate


def assert_host_write(path: os.PathLike | str, *, allow_toolkit: bool = False) -> Path:
    """Validate that ``path`` is a safe host destination. Returns the path."""
    candidate = Path(path).expanduser()
    tk = toolkit_root()
    if tk and is_within(candidate, tk) and not allow_toolkit:
        raise USBWriteBlocked(
            f"refusing to write operational data to the toolkit USB: {candidate}"
        )

    removable = is_removable(candidate)
    if removable is True:
        try:
            host = host_data_root()
        except USBWriteBlocked:
            raise
        if not same_device(candidate, host):
            raise USBWriteBlocked(
                f"refusing to write to removable storage that is not the host data device: {candidate}"
            )
    return candidate


def removable_summary() -> dict:
    """Best-effort list of mounts relevant to safety (Linux)."""
    items = []
    if os.name != "nt":
        seen = set()
        for mountpoint, source, major_minor, fstype in _mountinfo():
            if fstype in _VIRTUAL_FS or fstype.startswith("fuse."):
                continue
            if not source.startswith("/dev/"):
                continue
            key = (source, mountpoint)
            if key in seen:
                continue
            seen.add(key)
            items.append({
                "mount": mountpoint,
                "source": source,
                "filesystem": fstype,
                "removable": _removable_from_major_minor(major_minor),
            })
    return {"devices": items, "toolkit": str(toolkit_root() or ""), "platform": os.name}
