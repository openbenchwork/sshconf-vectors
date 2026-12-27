"""Minimize configs that trigger silent value divergences.

Line-based delta debugging (ddmin) over the fixture files. A candidate is
kept only if OpenSSH 10.2p1 still produces exactly the original asserted
values for the query AND the adapter still succeeds with a different value.
"""

from __future__ import annotations

import importlib.util
import json
import math
import os
import shlex
import shutil
import subprocess
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from . import ORACLE_LOCAL_USER
from .adapters import (
    ADAPTER_ORDER,
    ADAPTER_SPECS,
    NODE_ADAPTER_SCRIPT,
    NPM_SSH2_CONFIG_PATH,
    PYTHON_ADAPTER_SCRIPT,
    AdapterResult,
    _node_bin,
    _parse_response,
    adapter_available,
    adapters_bin_dir,
    node_modules_dir,
)
from .classify import CellResult, KeyDiff
from .corpus import Case, Corpus
from .normalize import host_home_dirs, normalize_option
from .oracle import (
    DOCKER_IMAGE,
    OracleRow,
    OracleUnavailable,
    check_oracle_ready,
    extract_expected,
    parse_ssh_g,
    runtime_dir,
)

MINIMIZE_VERSION = "10.2p1"


@dataclass
class MinimizeTarget:
    adapter: str
    case: Case
    host: str
    version: str
    expected_raw: dict[str, list[str]]
    original_diffs: tuple[KeyDiff, ...]
    oracle_options: dict[str, list[str]]


def select_targets(
    corpus: Corpus,
    cells: list[CellResult],
    oracle_rows: dict[tuple[str, str, str], OracleRow],
    *,
    per_adapter: int = 5,
    version: str = MINIMIZE_VERSION,
) -> list[MinimizeTarget]:
    """Deterministically pick up to `per_adapter` silent groups per adapter."""
    cases = corpus.by_id()
    grouped: dict[str, dict[tuple[str, str], list[CellResult]]] = {
        name: defaultdict(list) for name in ADAPTER_ORDER
    }
    for cell in cells:
        if (
            cell.version == version
            and cell.status == "silently_wrong"
            and not cell.error_parity
            and any(d.kind == "value" for d in cell.diffs)
        ):
            grouped[cell.adapter][(cell.case_id, cell.host)].append(cell)

    targets: list[MinimizeTarget] = []
    for adapter in ADAPTER_ORDER:
        keys = sorted(grouped[adapter].keys(), key=lambda item: (item[0], item[1]))
        for case_id, host in keys[:per_adapter]:
            group = grouped[adapter][(case_id, host)]
            case = cases[case_id]
            query = next(q for q in case.queries if q.host == host)
            row = oracle_rows[(version, case_id, host)]
            diffs = sorted(
                {d.key: d for c in group for d in c.diffs if d.kind == "value"}.values(),
                key=lambda d: d.key,
            )
            targets.append(
                MinimizeTarget(
                    adapter=adapter,
                    case=case,
                    host=host,
                    version=version,
                    expected_raw=dict(query.expected[version]),
                    original_diffs=tuple(diffs),
                    oracle_options=row.options,
                )
            )
    return targets


def ddmin(units: list, predicate) -> list:
    """Classic delta debugging (Zeller): 1-minimal subset satisfying predicate."""
    units = list(units)
    if not predicate(units):
        return units
    n = 2
    while len(units) >= 2:
        chunk_size = math.ceil(len(units) / n)
        chunks = [units[i : i + chunk_size] for i in range(0, len(units), chunk_size)]
        reduced = False
        for chunk in chunks:
            chunk_set = set(chunk)
            complement = [u for u in units if u not in chunk_set]
            if complement and predicate(complement):
                units = complement
                n = max(n - 1, 2)
                reduced = True
                break
        if not reduced:
            if n >= len(units):
                break
            n = min(len(units), n * 2)
    return units


def _units_to_files(case: Case, units: list[tuple[str, int]]) -> dict[str, str]:
    by_file: dict[str, dict[int, str]] = {rel: {} for rel in case.files}
    for rel, idx in units:
        lines = case.files[rel].splitlines()
        if 0 <= idx < len(lines):
            by_file[rel][idx] = lines[idx]
    out: dict[str, str] = {}
    for rel in sorted(case.files):
        selected = [by_file[rel][i] for i in sorted(by_file[rel])]
        out[rel] = ("\n".join(selected) + "\n") if selected else ""
    return out


class OracleSession:
    """Persistent network-less container for single-case oracle checks."""

    def __init__(self, version: str = MINIMIZE_VERSION) -> None:
        check_oracle_ready((version,))
        self.version = version
        self.work = Path(tempfile.mkdtemp(prefix="sshconf-min-oracle-"))
        self.work.chmod(0o777)
        self.candidate = self.work / "candidate"
        self.candidate.mkdir()
        self.candidate.chmod(0o777)
        self.cid: str | None = None
        self._ensure_empty_config()

    def start(self) -> None:
        cmd = [
            "docker",
            "run",
            "-d",
            "--rm",
            "--network",
            "none",
            "--user",
            "1000:1000",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "256",
            "-v",
            f"{runtime_dir() / 'openssh'}:/opt/openssh:ro",
            "-v",
            f"{self.work}:/stage:rw",
            "-v",
            f"{runtime_dir() / 'empty-ssh-config'}:/etc/ssh/ssh_config:ro",
            DOCKER_IMAGE,
            "sleep",
            "infinity",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise OracleUnavailable(f"could not start oracle container: {proc.stderr[-1000:]}")
        self.cid = proc.stdout.strip()

    def _ensure_empty_config(self) -> None:
        empty = runtime_dir() / "empty-ssh-config"
        if not empty.exists():
            empty.parent.mkdir(parents=True, exist_ok=True)
            empty.write_text("", encoding="utf-8")
            empty.chmod(0o644)

    def write_candidate(self, files: dict[str, str], root_prefix: str) -> None:
        if self.candidate.exists():
            shutil.rmtree(self.candidate)
        self.candidate.mkdir()
        for rel, template in files.items():
            target = self.candidate / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(template.replace("{root}", root_prefix), encoding="utf-8")
        for dirpath, _dirs, _fs in os.walk(self.candidate):
            os.chmod(dirpath, 0o755)
        for rel in files:
            p = self.candidate / rel
            if p.exists():
                os.chmod(p, 0o644)

    def close(self) -> None:
        if self.cid:
            subprocess.run(["docker", "rm", "-f", self.cid], capture_output=True, check=False)
        shutil.rmtree(self.work, ignore_errors=True)

    def run(self, files: dict[str, str], host: str) -> tuple[int, str, dict[str, list[str]]]:
        root_prefix = "/home/ubuntu/case"
        self.write_candidate(files, root_prefix)
        script = (
            "chmod -R u+rwx /home/ubuntu 2>/dev/null || true; "
            "find /home/ubuntu -mindepth 1 -delete 2>/dev/null || true; "
            "mkdir -p /home/ubuntu/case; "
            "cp -r /stage/candidate/. /home/ubuntu/case/ 2>/dev/null || true; "
            "cp -r /stage/candidate/home/. /home/ubuntu/ 2>/dev/null || true; "
            "find /home/ubuntu -type d -exec chmod 700 {} + 2>/dev/null || true; "
            "find /home/ubuntu -type f -exec chmod 600 {} + 2>/dev/null || true; "
            f"env -i HOME=/home/ubuntu USER=ubuntu LOGNAME=ubuntu PATH=/usr/bin:/bin LC_ALL=C TZ=UTC "
            f"/opt/openssh/{self.version}/bin/ssh -G {shlex.quote(host)} </dev/null 2>/tmp/err; "
            "echo; echo __SSHCONF_RC__$?"
        )
        proc = subprocess.run(
            ["docker", "exec", "--user", "1000:1000", self.cid or "", "bash", "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        stdout = proc.stdout
        marker = "__SSHCONF_RC__"
        idx = stdout.rfind(marker)
        if idx < 0:
            raise RuntimeError(f"oracle session lost rc marker: {proc.stderr[-500:]}")
        ssh_out = stdout[:idx]
        if ssh_out.endswith("\n"):
            ssh_out = ssh_out[:-1]
        rc = int(stdout[idx + len(marker) :].strip().splitlines()[0])
        return rc, ssh_out, parse_ssh_g(ssh_out)


class GoSession:
    """Persistent container for Go adapter calls with per-call home directory."""

    def __init__(self) -> None:
        self.work = Path(tempfile.mkdtemp(prefix="sshconf-min-go-"))
        self.work.chmod(0o777)
        self.cid: str | None = None

    def start(self) -> None:
        cmd = [
            "docker",
            "run",
            "-d",
            "--rm",
            "--network",
            "none",
            "--user",
            "1000:1000",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "256",
            "-v",
            f"{adapters_bin_dir() / 'go-adapter'}:/opt/go-adapter:ro",
            "-v",
            f"{self.work}:/stage:rw",
            DOCKER_IMAGE,
            "sleep",
            "infinity",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"could not start go adapter container: {proc.stderr[-1000:]}")
        self.cid = proc.stdout.strip()

    def close(self) -> None:
        if self.cid:
            subprocess.run(["docker", "rm", "-f", self.cid], capture_output=True, check=False)
        shutil.rmtree(self.work, ignore_errors=True)

    def run(self, files: dict[str, str], host: str, keys: list[str]) -> AdapterResult:
        candidate = self.work / "candidate"
        if candidate.exists():
            shutil.rmtree(candidate)
        candidate.mkdir()
        for rel, template in files.items():
            target = candidate / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(template.replace("{root}", "/stage/candidate"), encoding="utf-8")
        for dirpath, _dirs, _fs in os.walk(candidate):
            os.chmod(dirpath, 0o755)
        key_arg = ",".join(keys)
        script = (
            "chmod -R u+rwx /home/ubuntu 2>/dev/null || true; "
            "find /home/ubuntu -mindepth 1 -delete 2>/dev/null || true; "
            "cp -r /stage/candidate/home/. /home/ubuntu/ 2>/dev/null || true; "
            "find /home/ubuntu -type d -exec chmod 700 {} + 2>/dev/null || true; "
            "find /home/ubuntu -type f -exec chmod 600 {} + 2>/dev/null || true; "
            f"env -i HOME=/home/ubuntu USER=ubuntu LOGNAME=ubuntu PATH=/usr/bin:/bin LC_ALL=C "
            f"/opt/go-adapter --config /home/ubuntu/.ssh/config --host {shlex.quote(host)} "
            f"--keys {shlex.quote(key_arg)} 2>/tmp/err; "
            "echo; echo __SSHCONF_RC__$?"
        )
        proc = subprocess.run(
            ["docker", "exec", "--user", "1000:1000", self.cid or "", "bash", "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        marker = "__SSHCONF_RC__"
        idx = proc.stdout.rfind(marker)
        if idx < 0:
            return AdapterResult(
                adapter="kevinburke-ssh_config",
                version="v1.6.0",
                ok=False,
                error=f"go session error: {proc.stderr[-300:]}",
            )
        payload = proc.stdout[:idx].strip()
        if not payload:
            return AdapterResult(
                adapter="kevinburke-ssh_config",
                version="v1.6.0",
                ok=False,
                error="go adapter produced no output",
            )
        raw = json.loads(payload.splitlines()[-1])
        return _parse_response(
            "kevinburke-ssh_config",
            "v1.6.0",
            raw,
            Path("/home/ubuntu"),
            Path("/stage/candidate"),
        )


class HostAdapterRunner:
    """Single-request adapter calls on the host (plus Go in its container)."""

    def __init__(self) -> None:
        self.work = Path(tempfile.mkdtemp(prefix="sshconf-min-host-"))
        self._py_module = None
        self._go: GoSession | None = None
        self._node_env = dict(os.environ)
        self._node_env.update(
            {
                "SSH2_CONFIG_PATH": str(node_modules_dir() / NPM_SSH2_CONFIG_PATH),
                "LC_ALL": "C",
                "LANG": "C",
            }
        )

    def close(self) -> None:
        if self._go is not None:
            self._go.close()
        shutil.rmtree(self.work, ignore_errors=True)

    def _python_module(self):
        if self._py_module is None:
            spec = importlib.util.spec_from_file_location("sshconf_python_adapter", PYTHON_ADAPTER_SCRIPT)
            assert spec and spec.loader
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            self._py_module = module
        return self._py_module

    def run(self, adapter: str, files: dict[str, str], host: str, keys: list[str]) -> AdapterResult:
        spec = ADAPTER_SPECS[adapter]
        case_root = self.work / "case"
        if case_root.exists():
            shutil.rmtree(case_root)
        home = case_root / "home"
        for rel, template in files.items():
            target = case_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(template.replace("{root}", str(case_root)), encoding="utf-8")
        (home / ".ssh").mkdir(parents=True, exist_ok=True)
        request = {
            "config": str(home / ".ssh" / "config"),
            "home": str(home),
            "host": host,
            "keys": keys,
            "local_user": ORACLE_LOCAL_USER,
        }
        if spec.kind == "python":
            module = self._python_module()
            fn = module.RUNNERS[spec.library]
            raw = fn(request)
            return _parse_response(adapter, spec.version, raw, home, case_root)
        if spec.kind == "node":
            cmd = [
                str(_node_bin()),
                str(NODE_ADAPTER_SCRIPT),
                "--config",
                request["config"],
                "--home",
                request["home"],
                "--host",
                host,
                "--keys",
                ",".join(keys),
                "--local-user",
                ORACLE_LOCAL_USER,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, env=self._node_env, check=False)
            raw = json.loads(proc.stdout) if proc.stdout.strip() else {"ok": False, "error": proc.stderr[-300:]}
            return _parse_response(adapter, spec.version, raw, home, case_root)
        if spec.kind == "rust":
            cmd = [
                str(adapters_bin_dir() / "rust-adapter"),
                "--config",
                request["config"],
                "--home",
                request["home"],
                "--host",
                host,
                "--keys",
                ",".join(keys),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            raw = json.loads(proc.stdout) if proc.stdout.strip() else {"ok": False, "error": proc.stderr[-300:]}
            return _parse_response(adapter, spec.version, raw, home, case_root)
        if spec.kind == "go":
            if self._go is None:
                self._go = GoSession()
                self._go.start()
            return self._go.run(files, host, keys)
        raise AssertionError(spec.kind)


def _adapter_diff_keys(
    target: MinimizeTarget,
    adapter_values: dict[str, list[str]],
    unsupported: set[str],
    oracle_options: dict[str, list[str]],
) -> list[str]:
    tokens = {
        "h": (oracle_options.get("hostname") or [target.host])[0],
        "n": target.host,
        "r": (oracle_options.get("user") or [ORACLE_LOCAL_USER])[0],
        "p": (oracle_options.get("port") or ["22"])[0],
    }
    home_dirs = host_home_dirs()
    changed: list[str] = []
    for key in target.case.asserts:
        expected = normalize_option(
            key,
            target.expected_raw.get(key, []),
            query_host=target.host,
            local_user=ORACLE_LOCAL_USER,
            home_dirs=home_dirs,
            tokens=tokens,
        )
        actual = normalize_option(
            key,
            adapter_values.get(key, []),
            query_host=target.host,
            local_user=ORACLE_LOCAL_USER,
            home_dirs=home_dirs,
            tokens=tokens,
        )
        if expected != actual and key not in unsupported:
            changed.append(key)
    return changed


def minimize_targets(
    targets: list[MinimizeTarget],
    out_dir: str | Path,
) -> dict:
    """Minimize each target and write reproducer files + index.json."""
    out = Path(out_dir)
    min_root = out / "minimized"
    if min_root.exists():
        shutil.rmtree(min_root)
    min_root.mkdir(parents=True, exist_ok=True)

    need_go = any(t.adapter == "kevinburke-ssh_config" for t in targets)
    missing = [t.adapter for t in targets if not adapter_available(t.adapter)]
    if missing:
        raise RuntimeError(f"adapters unavailable for minimization: {sorted(set(missing))}")
    check_oracle_ready((MINIMIZE_VERSION,))

    oracle = OracleSession(MINIMIZE_VERSION)
    hosts = HostAdapterRunner()
    oracle.start()
    try:
        if need_go:
            # Start the Go session through the runner lazily per target.
            hosts._go = GoSession()
            hosts._go.start()
        entries: list[dict] = []
        used_ids: set[str] = set()
        for target in targets:
            case = target.case
            units: list[tuple[str, int]] = []
            for rel in sorted(case.files):
                for idx in range(len(case.files[rel].splitlines())):
                    units.append((rel, idx))

            def predicate(subset: list[tuple[str, int]]) -> bool:
                files = _units_to_files(case, subset)
                rc, _stdout, options = oracle.run(files, target.host)
                if rc != 0:
                    return False
                if extract_expected(options, case.asserts) != target.expected_raw:
                    return False
                res = hosts.run(target.adapter, files, target.host, list(case.asserts))
                if not res.ok:
                    return False
                return bool(_adapter_diff_keys(target, res.options, res.unsupported, options))

            minimized_units = ddmin(units, predicate)
            files = _units_to_files(case, minimized_units)
            # Prune empty non-config files if that does not affect the predicate.
            pruned = {rel: text for rel, text in files.items() if text or rel == "home/.ssh/config"}
            if pruned != files and predicate([(r, i) for r in sorted(pruned) for i in range(len(pruned[r].splitlines()))]):
                files = pruned
            files = {rel: text for rel, text in files.items() if text or rel == "home/.ssh/config"}

            rc, _stdout, options = oracle.run(files, target.host)
            res = hosts.run(target.adapter, files, target.host, list(case.asserts))
            diff_keys = _adapter_diff_keys(target, res.options, res.unsupported, options)
            verified = bool(
                rc == 0
                and extract_expected(options, case.asserts) == target.expected_raw
                and res.ok
                and diff_keys
            )
            base_id = f"{target.adapter}--{case.id}"
            entry_id = base_id
            if entry_id in used_ids:
                suffix = "".join(ch if ch.isalnum() or ch in ".-" else "-" for ch in target.host)
                entry_id = f"{base_id}--{suffix}"
            used_ids.add(entry_id)

            entry_dir = min_root / entry_id
            for rel, text in files.items():
                dest = entry_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(text, encoding="utf-8")

            tokens = {
                "h": (options.get("hostname") or [target.host])[0],
                "n": target.host,
                "r": (options.get("user") or [ORACLE_LOCAL_USER])[0],
                "p": (options.get("port") or ["22"])[0],
            }
            home_dirs = host_home_dirs()
            expected_norm = {
                key: normalize_option(
                    key,
                    target.expected_raw.get(key, []),
                    query_host=target.host,
                    local_user=ORACLE_LOCAL_USER,
                    home_dirs=home_dirs,
                    tokens=tokens,
                )
                for key in case.asserts
            }
            actual_norm = {
                key: normalize_option(
                    key,
                    res.options.get(key, []),
                    query_host=target.host,
                    local_user=ORACLE_LOCAL_USER,
                    home_dirs=home_dirs,
                    tokens=tokens,
                )
                for key in case.asserts
            }
            original_lines = sum(len(text.splitlines()) for text in case.files.values())
            minimized_lines = sum(len(text.splitlines()) for text in files.values())
            entries.append(
                {
                    "id": entry_id,
                    "adapter": target.adapter,
                    "adapter_version": res.version,
                    "case": case.id,
                    "host": target.host,
                    "version": target.version,
                    "asserts": list(case.asserts),
                    "files": files,
                    "dir": f"minimized/{entry_id}",
                    "expected": expected_norm,
                    "actual": actual_norm,
                    "mismatched_keys": diff_keys,
                    "original_lines": original_lines,
                    "minimized_lines": minimized_lines,
                    "verified": verified,
                }
            )
    finally:
        oracle.close()
        hosts.close()

    index = {
        "schema": "sshconf-vectors/minimized/v1",
        "method": "line-based ddmin; each candidate must preserve OpenSSH 10.2p1 asserted values exactly and still diverge in the adapter",
        "oracle_version": MINIMIZE_VERSION,
        "count": sum(1 for e in entries if e["verified"]),
        "entries": entries,
    }
    (min_root / "index.json").write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return index
