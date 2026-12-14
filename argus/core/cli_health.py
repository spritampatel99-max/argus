#!/usr/bin/env python3
"""CLI surface for platform, toolkit, provider and doctor health commands."""
from __future__ import annotations

import argparse
import json
from typing import Any, Dict

from . import health, toolkit


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))


def _print_platform(data: Dict[str, Any]) -> None:
    os_info, host, shell, python = data["os"], data["host"], data["shell"], data["python"]
    print("Platform")
    print(f"  os        : {os_info.get('name') or os_info.get('system')} ({os_info.get('profile')})")
    print(f"  version   : {os_info.get('version')} | kernel {os_info.get('release')}")
    print(f"  arch      : {os_info.get('machine')} / {os_info.get('architecture')}")
    print(f"  user      : {host.get('user')} (admin={host.get('is_admin')})")
    print(f"  home      : {host.get('home')}")
    print(f"  shell     : {shell.get('name')} ({shell.get('path')})")
    print(f"  python    : {python.get('version')} ({python.get('implementation')})")
    print(f"  supported : {data.get('supported')}")
    for note in data.get("notes") or []:
        print(f"  note      : {note}")


def _print_validation(data: Dict[str, Any]) -> None:
    print("Cyber AI Toolkit validation")
    print(f"  root   : {data.get('root', '')}")
    print(f"  ok     : {data.get('ok')}")
    print(f"  files  : {data.get('files_checked', 0)}")
    for err in data.get("errors") or []:
        print(f"  ERROR   : {err}")
    for warn in data.get("warnings") or []:
        print(f"  warning : {warn}")


def _print_toolkit(data: Dict[str, Any]) -> None:
    print("Cyber AI Toolkit")
    print(f"  detected  : {data.get('found')}")
    if data.get("found"):
        print(f"  root      : {data.get('root')}")
        print(f"  valid     : {data.get('valid')}")
        print(f"  trusted   : {data.get('trusted')} ({data.get('identity_match', {}).get('confidence')})")
        print(f"  writable  : {data.get('write_allowed')}")
        identity = data.get("identity") or {}
        print(f"  device    : {identity.get('vendor')} {identity.get('model')} "
              f"serial={identity.get('serial', '')[:24]}... {identity.get('capacity_gb')} GB")
        print(f"  message   : {data.get('message')}")
        summary = data.get("tool_summary") or {}
        print("")
        print(f"Tools (ready {summary.get('ready', 0)}/{summary.get('total', 0)})")
        for item in data.get("tools") or []:
            mark = "ok" if item.get("status") == "installed-and-ready" else item.get("status")
            req = " required" if item.get("required") else ""
            print(f"  {item.get('name'):16} {mark}{req}"
                  + (f"  {item.get('version')}" if item.get("version") else ""))
    else:
        print(f"  message   : {data.get('message')}")


def _print_providers(data: Dict[str, Any]) -> None:
    print("AI providers (detect-only; model selection belongs to OpenCode)")
    for key in ("ollama", "freellmapi"):
        item = data[key]
        state = "available" if item["available"] else f"unavailable ({item.get('error', '')[:80]})"
        print(f"  {key:12}: {state}")
        if item["available"]:
            print(f"               models: {', '.join(item['models']) or 'none'}")
    print(f"  free-only  : {data['policy']['free_only']}")
    print(f"  message    : {data.get('message')}")


def _print_doctor(data: Dict[str, Any]) -> None:
    print("ARGUS doctor")
    _print_platform(data["platform"])
    print("")
    _print_toolkit(data["toolkit"])
    print("")
    _print_providers(data["providers"])
    print("")
    print("Specialists")
    for item in (data.get("specialists") or {}).get("specialists", []):
        print(f"  {item.get('name', '?'):10} {'ready' if item.get('ready') else 'not ready'}: {item.get('message', '')}")
    print("")
    storage = data["storage"]
    print("Storage")
    print(f"  host root : {storage['host_data_root']}")
    print(f"  evidence  : {storage['evidence_root']}")
    print(f"  write-safe: {storage['write_safe']}")
    print("")
    if data["problems"]:
        print("Problems")
        for problem in data["problems"]:
            print(f"  - {problem}")
    else:
        print("No problems detected.")


def add_parsers(sub: argparse._SubParsersAction) -> None:
    p_platform = sub.add_parser("platform", help="Show cross-platform host detection")
    p_platform.add_argument("--json", action="store_true")

    p_tk = sub.add_parser("toolkit", help="Inspect and validate the Cyber AI Toolkit USB")
    tk_sub = p_tk.add_subparsers(dest="toolkit_cmd")
    for name in ("status", "detect", "validate"):
        child = tk_sub.add_parser(name)
        child.add_argument("--dir", default=None, help="Explicit toolkit directory")
        child.add_argument("--json", action="store_true")

    p_prov = sub.add_parser("providers", help="Detect Ollama / FreeLLMAPI (never installs)")
    p_prov.add_argument("--json", action="store_true")

    p_doc = sub.add_parser("doctor", help="Full health check: platform, toolkit, tools, providers, specialists")
    p_doc.add_argument("--dir", default=None, help="Explicit toolkit directory")
    p_doc.add_argument("--json", action="store_true")


def dispatch(args: argparse.Namespace) -> int:
    if args.cmd == "platform":
        payload = health.platform_report()
        _print_json(payload) if args.json else _print_platform(payload)
        return 0

    if args.cmd == "providers":
        payload = health.providers_report()
        _print_json(payload) if args.json else _print_providers(payload)
        return 0

    if args.cmd == "toolkit":
        command = getattr(args, "toolkit_cmd", None) or "status"
        if command == "validate":
            root = toolkit.find_toolkit(args.dir)
            if not root:
                payload = {"ok": False, "errors": ["toolkit not found"], "warnings": []}
            else:
                payload = toolkit.validate_toolkit(root)
            _print_json(payload) if args.json else _print_validation(payload)
            return 0 if payload.get("ok") else 1
        payload = health.toolkit_report(args.dir)
        _print_json(payload) if args.json else _print_toolkit(payload)
        return 0 if payload.get("found") else 1

    if args.cmd == "doctor":
        payload = health.doctor_report(args.dir)
        _print_json(payload) if args.json else _print_doctor(payload)
        return 0 if payload.get("ok") else 1

    return 2
