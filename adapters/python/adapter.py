#!/usr/bin/env python3
"""CLI adapter for Python SSH config libraries (paramiko, asyncssh).

Protocol
--------
Single request::

    adapter.py --library paramiko --config /path/home/.ssh/config \\
        --home /path/home --host alpha --keys user,port --local-user ubuntu

Batch (JSON Lines on stdin, one response line per request)::

    adapter.py --library asyncssh --batch < requests.jsonl

Request object: ``{"config": ..., "home": ..., "host": ..., "keys": [...],
"local_user": "ubuntu"}``.

Response object::

    {"ok": true, "library": "paramiko", "version": "5.1.0",
     "options": {"user": ["alice"]}, "unsupported": []}

or ``{"ok": false, "library": ..., "version": ..., "error": "..."}``.
Values are always lists of strings (the framework canonicalizes them further).
Keys missing from ``options`` were not set in the config. Keys listed in
``unsupported`` cannot be represented by the library's public API.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any


def _scalar(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def _as_values(value: Any, split: bool = False) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            text = _scalar(item)
            if text is None:
                continue
            if split:
                out.extend(text.split())
            else:
                out.append(text)
        return out
    text = _scalar(value)
    if text is None:
        return []
    if split:
        return text.split()
    return [text]


def _set_env(req: dict[str, Any]) -> None:
    home = req.get("home")
    if home:
        os.environ["HOME"] = home
    local_user = req.get("local_user") or "ubuntu"
    os.environ["USER"] = local_user
    os.environ["LOGNAME"] = local_user


def run_paramiko(req: dict[str, Any]) -> dict[str, Any]:
    import paramiko

    library = "paramiko"
    version = getattr(paramiko, "__version__", "unknown")
    _set_env(req)
    try:
        cfg = paramiko.SSHConfig.from_path(req["config"])
        opts = cfg.lookup(req["host"])
    except Exception as exc:  # noqa: BLE001 - library errors are data
        return {"ok": False, "library": library, "version": version, "error": f"{type(exc).__name__}: {exc}"}

    out: dict[str, list[str]] = {}
    for key in req.get("keys", []):
        lkey = key.lower()
        if lkey in opts:
            values = _as_values(opts[lkey], split=(lkey == "sendenv"))
            if values:
                out[lkey] = values
    return {"ok": True, "library": library, "version": version, "options": out, "unsupported": []}


ASYNCSSH_NON_OPTION_HANDLERS = {"host", "match", "include"}


def _asyncssh_supported() -> set[str]:
    from asyncssh.config import SSHClientConfig

    return set(SSHClientConfig._handlers) - ASYNCSSH_NON_OPTION_HANDLERS


def run_asyncssh(req: dict[str, Any]) -> dict[str, Any]:
    import asyncssh
    from asyncssh.config import SSHClientConfig

    library = "asyncssh"
    version = getattr(asyncssh, "__version__", "unknown")
    _set_env(req)
    supported = _asyncssh_supported()
    local_user = req.get("local_user") or "ubuntu"
    config_path = req["config"]
    host = req["host"]
    try:
        # Mirror asyncssh.connection._connect(): parse with final=False, then
        # reload with reload=True, final=True when the config has Match final.
        cfg = SSHClientConfig.load(None, [config_path], False, False, False, local_user, (), host, ())
        if cfg.has_match_final():
            cfg = SSHClientConfig.load(cfg, [config_path], True, False, True, local_user, (), host, ())
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "library": library, "version": version, "error": f"{type(exc).__name__}: {exc}"}

    raw = {str(k).lower(): v for k, v in cfg._options.items()}
    out: dict[str, list[str]] = {}
    unsupported: list[str] = []
    for key in req.get("keys", []):
        lkey = key.lower()
        if lkey not in supported:
            unsupported.append(lkey)
            continue
        if lkey not in raw:
            continue
        value = raw[lkey]
        if value is None:
            continue
        values = _as_values(value)
        if values:
            out[lkey] = values
    return {
        "ok": True,
        "library": library,
        "version": version,
        "options": out,
        "unsupported": sorted(set(unsupported)),
    }


RUNNERS = {"paramiko": run_paramiko, "asyncssh": run_asyncssh}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", required=True, choices=sorted(RUNNERS))
    parser.add_argument("--config")
    parser.add_argument("--home")
    parser.add_argument("--host")
    parser.add_argument("--keys", default="")
    parser.add_argument("--local-user", default="ubuntu")
    parser.add_argument("--batch", action="store_true", help="read JSON Lines requests from stdin")
    args = parser.parse_args(argv)

    runner = RUNNERS[args.library]
    if args.batch:
        # Read stdin up front: paramiko's Match exec support calls invoke.run(),
        # which can consume/close the inherited stdin pipe.
        lines = sys.stdin.read().splitlines()
        for line in lines:
            line = line.strip()
            if not line:
                continue
            req = json.loads(line)
            sys.stdout.write(json.dumps(runner(req), ensure_ascii=False) + "\n")
            sys.stdout.flush()
        return 0

    if not args.config or not args.host:
        parser.error("--config and --host are required without --batch")
    req = {
        "config": args.config,
        "home": args.home or os.path.dirname(os.path.dirname(os.path.abspath(args.config))),
        "host": args.host,
        "keys": [k for k in args.keys.split(",") if k],
        "local_user": args.local_user,
    }
    result = runner(req)
    sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
