#!/usr/bin/env python3
"""Locate, validate and identify the Cyber AI Toolkit USB configuration."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from . import usb_guard

try:  # PyYAML is a normal dependency; keep startup non-fatal.
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

_VALIDATOR = Path("scripts") / "validate-config.py"


def _load_yaml(path: Path) -> Dict[str, Any]:
    if yaml is None or not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def find_toolkit(explicit: Optional[str] = None) -> Optional[Path]:
    return usb_guard.toolkit_root(explicit)


def load_manifest(root: Path) -> Dict[str, Any]:
    return _load_yaml(root / "manifest" / "toolkit.yaml")


def load_version(root: Path) -> Dict[str, Any]:
    return _load_yaml(root / "manifest" / "version.yaml")


def validate_toolkit(root: Path) -> Dict[str, Any]:
    validator = root / _VALIDATOR
    if not validator.is_file():
        return {"ok": False, "errors": [f"validator missing: {validator}"], "warnings": [], "files_checked": 0}
    try:
        proc = subprocess.run(
            [sys.executable, str(validator), "--root", str(root), "--json"],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "errors": [f"validator failed: {exc}"], "warnings": [], "files_checked": 0}
    try:
        payload = json.loads(proc.stdout or "{}")
    except ValueError:
        return {
            "ok": False,
            "errors": [(proc.stderr or proc.stdout or "validator produced no JSON")[-500:]],
            "warnings": [],
            "files_checked": 0,
        }
    payload.setdefault("ok", proc.returncode == 0)
    return payload


# ---------------------------------------------------------------------------
# Device identity
# ---------------------------------------------------------------------------

def _run(argv: list[str], timeout: int = 10) -> str:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (proc.stdout or "").strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _lsblk(device: str) -> Dict[str, Any]:
    text = _run([
        "lsblk", "-J", "-b", "-o",
        "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL,SERIAL,VENDOR,LABEL,TRAN", device,
    ])
    if not text:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    devices = data.get("blockdevices") or []
    return devices[0] if devices else {}


def _walk(node: Dict[str, Any], name: str):
    if str(node.get("name")) == name:
        return node
    for child in node.get("children") or []:
        found = _walk(child, name)
        if found:
            return found
    return None


def _linux_identity(root: Path) -> Dict[str, Any]:
    source = _run(["findmnt", "-no", "SOURCE", "--target", str(root)])
    if not source.startswith("/dev/"):
        return {"platform": "linux", "source": source, "trusted_source": False}
    parent = _run(["lsblk", "-no", "PKNAME", source])
    disk_device = f"/dev/{parent}" if parent else source
    disk = _lsblk(disk_device)
    part = _walk(disk, Path(source).name) or disk
    try:
        size = int(disk.get("size") or 0)
    except (TypeError, ValueError):
        size = 0
    return {
        "platform": "linux",
        "source": source,
        "disk": disk_device,
        "vendor": (disk.get("vendor") or "").strip(),
        "model": (disk.get("model") or "").strip(),
        "serial": (disk.get("serial") or "").strip(),
        "capacity_gb": round(size / 1_000_000_000, 1) if size else None,
        "filesystem": (part.get("fstype") or "").strip(),
        "label": (part.get("label") or "").strip(),
        "mount": (part.get("mountpoint") or "").strip(),
        "bus": (disk.get("tran") or "").strip(),
        "trusted_source": True,
    }


def _powershell_json(script: str) -> Dict[str, Any]:
    text = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=20)
    if not text:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _windows_identity(root: Path) -> Dict[str, Any]:
    drive, _ = os.path.splitdrive(str(Path(root).resolve()))
    if not drive:
        return {"platform": "windows", "trusted_source": False}
    letter = drive.rstrip(":")
    script = (
        f"$p=Get-Partition -DriveLetter {letter} -ErrorAction Stop;"
        f"$d=$p|Get-Disk;"
        f"$v=Get-Volume -DriveLetter {letter} -ErrorAction SilentlyContinue;"
        "[pscustomobject]@{"
        "Model=$d.Model;SerialNumber=$d.SerialNumber;Size=$d.Size;BusType=$d.BusType;"
        "FileSystem=$v.FileSystem;Label=$v.FileSystemLabel;DriveLetter=$v.DriveLetter"
        "}|ConvertTo-Json"
    )
    data = _powershell_json(script)
    if not data:
        return {"platform": "windows", "source": drive, "trusted_source": False}
    try:
        size = int(data.get("Size") or 0)
    except (TypeError, ValueError):
        size = 0
    return {
        "platform": "windows",
        "source": drive,
        "vendor": "",
        "model": str(data.get("Model") or "").strip(),
        "serial": str(data.get("SerialNumber") or "").strip(),
        "capacity_gb": round(size / 1_000_000_000, 1) if size else None,
        "filesystem": str(data.get("FileSystem") or "").strip(),
        "label": str(data.get("Label") or "").strip(),
        "mount": drive,
        "bus": str(data.get("BusType") or "").strip(),
        "trusted_source": True,
    }


def device_identity(root: Path) -> Dict[str, Any]:
    if os.name == "nt":
        return _windows_identity(root)
    return _linux_identity(root)


def _norm(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())


def match_identity(manifest: Dict[str, Any], identity: Dict[str, Any]) -> Dict[str, Any]:
    expected = manifest.get("identity") or {}
    serial = str(identity.get("serial") or "").strip()
    known_serials = [str(item).strip() for item in expected.get("known_serials") or []]
    serial_match = bool(serial) and serial in known_serials

    model = _norm(identity.get("model"))
    expected_model = _norm(expected.get("model"))
    model_match = bool(model and expected_model and (model in expected_model or expected_model in model))

    vendor = _norm(identity.get("vendor"))
    expected_vendor = _norm(expected.get("vendor"))
    vendor_match = bool(vendor and expected_vendor and (vendor in expected_vendor or expected_vendor in vendor))

    capacity = identity.get("capacity_gb")
    try:
        expected_capacity = float(expected.get("capacity_gb") or 0)
        tolerance = float(expected.get("capacity_tolerance_gb") or 0)
        capacity_match = capacity is not None and abs(float(capacity) - expected_capacity) <= tolerance
    except (TypeError, ValueError):
        capacity_match = False

    fs_match = _norm(identity.get("filesystem")) == _norm(expected.get("filesystem"))
    label_match = _norm(identity.get("label")) == _norm(expected.get("volume_label"))

    matched: list[str] = []
    for key, flag in (
        ("serial", serial_match), ("model", model_match), ("vendor", vendor_match),
        ("capacity", capacity_match), ("filesystem", fs_match), ("label", label_match),
    ):
        if flag:
            matched.append(key)

    minimum = int(expected.get("min_matching_characteristics") or 2)
    # A known serial is a strong identifier. Otherwise require model+capacity.
    strong = serial_match
    weak = model_match and capacity_match
    trusted = bool(strong or (weak and len(matched) >= minimum))
    return {
        "trusted": trusted,
        "serial_match": serial_match,
        "model_match": model_match,
        "vendor_match": vendor_match,
        "capacity_match": capacity_match,
        "filesystem_match": fs_match,
        "label_match": label_match,
        "matched": matched,
        "confidence": "high" if strong else ("medium" if weak else "low"),
    }


# ---------------------------------------------------------------------------
# Profiles / status
# ---------------------------------------------------------------------------

def load_profile(root: Path, family: str) -> Dict[str, Any]:
    base = root / "profiles" / family
    return {
        "environment": _load_yaml(base / "environment.yaml"),
        "paths": _load_yaml(base / "paths.yaml"),
        "tool_detection": _load_yaml(base / "tool-detection.yaml"),
    }


def toolkit_status(explicit: Optional[str] = None) -> Dict[str, Any]:
    root = find_toolkit(explicit)
    result: Dict[str, Any] = {
        "found": bool(root),
        "root": str(root) if root else "",
        "valid": False,
        "trusted": False,
        "write_allowed": False,
        "manifest": {},
        "version": {},
        "validation": {},
        "identity": {},
        "identity_match": {},
        "profile": {},
        "host_data_root": "",
        "message": "",
    }
    if not root:
        result["message"] = "Cyber AI Toolkit USB not detected. Using last locally approved configuration if present."
        try:
            cached = usb_guard.host_data_root() / "config" / "last-approved-toolkit"
            result["last_approved_present"] = cached.is_dir()
        except usb_guard.USBWriteBlocked:
            result["last_approved_present"] = False
        return result

    manifest = load_manifest(root)
    validation = validate_toolkit(root)
    identity = device_identity(root)
    match = match_identity(manifest, identity)

    family = "windows" if os.name == "nt" else "kali"
    host_root = ""
    host_root_error = ""
    try:
        host_root = str(usb_guard.host_data_root())
    except usb_guard.USBWriteBlocked as exc:
        host_root_error = str(exc)
    result.update({
        "manifest": manifest,
        "version": load_version(root),
        "validation": validation,
        "identity": identity,
        "identity_match": match,
        "valid": bool(validation.get("ok")),
        "trusted": bool(match.get("trusted")),
        "write_allowed": bool(
            validation.get("ok") and match.get("trusted") and not host_root_error
        ),
        "profile": load_profile(root, family),
        "host_data_root": host_root,
        "host_data_root_error": host_root_error,
    })
    if host_root_error:
        result["message"] = f"Host data root is unsafe: {host_root_error}"
    elif not validation.get("ok"):
        result["message"] = "Toolkit detected but configuration validation failed."
    elif not match.get("trusted"):
        result["message"] = "Toolkit detected but device identity is uncertain; writes are blocked."
    else:
        result["message"] = "Toolkit detected and validated."
    return result
