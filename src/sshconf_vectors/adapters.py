"""Adapters that run real SSH config libraries through a uniform CLI protocol."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from . import ORACLE_LOCAL_USER
from .corpus import PROJECT_ROOT, Case, materialize_case
from .oracle import CONTAINER_WORK_ROOT, DOCKER_IMAGE, runtime_dir

PYTHON_ADAPTER_SCRIPT = PROJECT_ROOT / "adapters" / "python" / "adapter.py"
NODE_ADAPTER_SCRIPT = PROJECT_ROOT / "adapters" / "node" / "adapter.js"
RUST_ADAPTER_LOCK = PROJECT_ROOT / "adapters" / "rust" / "Cargo.lock"
GO_ADAPTER_MOD = PROJECT_ROOT / "adapters" / "go" / "go.mod"

ASYNCSSH_SUPPORTED_KEYS = frozenset(
    {
        "addressfamily",
        "bindaddress",
        "canonicaldomains",
        "canonicalizefallbacklocal",
        "canonicalizehostname",
        "canonicalizemaxdots",
        "canonicalizepermittedcnames",
        "casignaturealgorithms",
        "certificatefile",
        "challengeresponseauthentication",
        "ciphers",
        "compression",
        "connecttimeout",
        "enablesshkeysign",
        "forwardagent",
        "forwardx11trusted",
        "globalknownhostsfile",
        "gssapiauthentication",
        "gssapidelegatecredentials",
        "gssapikeyexchange",
        "hostbasedacceptedalgorithms",
        "hostbasedauthentication",
        "hostkeyalgorithms",
        "hostkeyalias",
        "hostname",
        "identitiesonly",
        "identityagent",
        "identityfile",
        "kbdinteractiveauthentication",
        "kexalgorithms",
        "macs",
        "passwordauthentication",
        "pkcs11provider",
        "port",
        "preferredauthentications",
        "proxycommand",
        "proxyjump",
        "pubkeyacceptedalgorithms",
        "pubkeyauthentication",
        "rekeylimit",
        "remotecommand",
        "requesttty",
        "sendenv",
        "serveralivecountmax",
        "serveraliveinterval",
        "setenv",
        "tag",
        "tcpkeepalive",
        "user",
        "userknownhostsfile",
    }
)

RUSSH_SUPPORTED_KEYS = frozenset(
    {
        "user",
        "hostname",
        "port",
        "identityfile",
        "proxycommand",
        "proxyjump",
        "addkeystoagent",
        "userknownhostsfile",
        "stricthostkeychecking",
    }
)


@dataclass(frozen=True)
class AdapterSpec:
    name: str
    display: str
    language: str
    library: str
    version: str
    kind: str  # "python" | "node" | "rust" | "go"
    supported_keys: frozenset[str] | None = None
    note: str = ""


ADAPTER_SPECS: dict[str, AdapterSpec] = {
    "paramiko": AdapterSpec(
        name="paramiko",
        display="paramiko",
        language="Python",
        library="paramiko",
        version="5.1.0",
        kind="python",
        note="SSHConfig.from_path().lookup(host); invoke 3.0.3 for Match exec.",
    ),
    "asyncssh": AdapterSpec(
        name="asyncssh",
        display="asyncssh",
        language="Python",
        library="asyncssh",
        version="2.25.0",
        kind="python",
        supported_keys=ASYNCSSH_SUPPORTED_KEYS,
        note="asyncssh.config.SSHClientConfig.load() with the client's final-pass reload.",
    ),
    "kevinburke-ssh_config": AdapterSpec(
        name="kevinburke-ssh_config",
        display="kevinburke/ssh_config",
        language="Go",
        library="github.com/kevinburke/ssh_config",
        version="v1.6.0",
        kind="go",
        note="UserSettings.ConfigFinder + GetAllStrict().",
    ),
    "ssh2-config": AdapterSpec(
        name="ssh2-config",
        display="ssh2-config (npm)",
        language="Node.js",
        library="ssh2-config",
        version="0.1.0",
        kind="node",
        note="sshConfig.sync({host, userSpecificFile}).",
    ),
    "russh-config": AdapterSpec(
        name="russh-config",
        display="russh-config (Rust)",
        language="Rust",
        library="russh-config",
        version="0.67.0",
        kind="rust",
        supported_keys=RUSSH_SUPPORTED_KEYS,
        note="russh_config::parse(file, host).",
    ),
}

ADAPTER_ORDER = tuple(ADAPTER_SPECS)

NPM_SSH2_CONFIG_PATH = "ssh2-config"
NPM_SSH2_CONFIG_VERSION = "0.1.0"


class AdapterUnavailable(RuntimeError):
    """A library, toolchain, or built adapter binary is missing."""


@dataclass
class AdapterResult:
    adapter: str
    version: str
    ok: bool
    options: dict[str, list[str]] = field(default_factory=dict)
    unsupported: set[str] = field(default_factory=set)
    error: str | None = None


def adapters_bin_dir() -> Path:
    return runtime_dir() / "adapters" / "bin"


def node_modules_dir() -> Path:
    return runtime_dir() / "adapters" / "node_modules"


def _node_bin() -> Path:
    return adapters_bin_dir() / "node"


def adapter_available(name: str) -> bool:
    spec = ADAPTER_SPECS[name]
    if spec.kind == "python":
        try:
            __import__(spec.library)
        except Exception:  # noqa: BLE001
            return False
        return PYTHON_ADAPTER_SCRIPT.is_file()
    if spec.kind == "node":
        return (
            NODE_ADAPTER_SCRIPT.is_file()
            and _node_bin().is_file()
            and (node_modules_dir() / NPM_SSH2_CONFIG_PATH / "package.json").is_file()
        )
    if spec.kind == "rust":
        return (adapters_bin_dir() / "rust-adapter").is_file()
    if spec.kind == "go":
        return (adapters_bin_dir() / "go-adapter").is_file() and shutil.which("docker") is not None
    return False


def adapter_installed_version(name: str) -> str | None:
    if not adapter_available(name):
        return None
    spec = ADAPTER_SPECS[name]
    try:
        if spec.kind == "python":
            mod = __import__(spec.library)
            return str(getattr(mod, "__version__", spec.version))
        if spec.kind == "node":
            pkg = json.loads((node_modules_dir() / NPM_SSH2_CONFIG_PATH / "package.json").read_text(encoding="utf-8"))
            return str(pkg.get("version", spec.version))
    except Exception:  # noqa: BLE001
        return spec.version
    return spec.version


def require_adapters(names: Iterable[str]) -> None:
    missing = [name for name in names if not adapter_available(name)]
    if missing:
        raise AdapterUnavailable(
            "adapters unavailable: "
            + ", ".join(missing)
            + ". Run `bash experiments/setup_adapters.sh` (and `uv sync`) first."
        )


def _sanitize_error(message: str | None, home: Path, root: Path) -> str | None:
    if message is None:
        return None
    out = message.replace(str(home), "$HOME")
    out = out.replace(str(root), "{root}")
    return out


def build_request(case: Case, home: Path, host: str, local_user: str = ORACLE_LOCAL_USER) -> dict:
    return {
        "config": str(home / ".ssh" / "config"),
        "home": str(home),
        "host": host,
        "keys": list(case.asserts),
        "local_user": local_user,
    }


def _run_jsonl_adapter(cmd: list[str], env: dict[str, str], requests: list[dict]) -> list[dict]:
    payload = "".join(json.dumps(req, ensure_ascii=False) + "\n" for req in requests)
    proc = subprocess.run(
        cmd,
        input=payload,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"adapter command failed ({' '.join(shlex.quote(c) for c in cmd)}): rc={proc.returncode}\n"
            f"stdout: {proc.stdout[-1000:]}\nstderr: {proc.stderr[-2000:]}"
        )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    responses: list[dict] = []
    for line in lines:
        try:
            responses.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"adapter emitted non-JSON line: {line!r}") from exc
    if len(responses) != len(requests):
        raise RuntimeError(f"adapter returned {len(responses)} responses for {len(requests)} requests")
    return responses


def _normalize_adapter_home(value: str, home: Path) -> str:
    home_str = str(home).rstrip("/")
    if not home_str:
        return value
    if value == home_str:
        return "~"
    if value.startswith(home_str + "/"):
        return "~/" + value[len(home_str) + 1 :]
    return value


def _parse_response(adapter: str, version: str, raw: dict, home: Path, root: Path) -> AdapterResult:
    if raw.get("ok"):
        options: dict[str, list[str]] = {}
        for key, value in (raw.get("options") or {}).items():
            if isinstance(value, list):
                options[key.lower()] = [_normalize_adapter_home(str(v), home) for v in value]
            elif value is None:
                options[key.lower()] = []
            else:
                options[key.lower()] = [_normalize_adapter_home(str(value), home)]
        unsupported = {str(k).lower() for k in raw.get("unsupported") or []}
        return AdapterResult(
            adapter=adapter,
            version=str(raw.get("version", version)),
            ok=True,
            options=options,
            unsupported=unsupported,
        )
    return AdapterResult(
        adapter=adapter,
        version=str(raw.get("version", version)),
        ok=False,
        error=_sanitize_error(str(raw.get("error", "unknown error")), home, root),
    )


def run_host_adapters(
    names: Sequence[str],
    cases: Sequence[Case],
    staging_parent: str | Path | None = None,
) -> dict[str, dict[tuple[str, str], AdapterResult]]:
    """Run Python/Node/Rust adapters on the host for every case/query."""
    names = [n for n in names if ADAPTER_SPECS[n].kind != "go"]
    results: dict[str, dict[tuple[str, str], AdapterResult]] = {}
    if not names:
        return results
    work = Path(tempfile.mkdtemp(prefix="sshconf-adapters-", dir=staging_parent))
    try:
        homes: dict[str, tuple[Path, Path]] = {}
        requests: list[tuple[str, str, dict]] = []
        for case in cases:
            root = work / "cases" / case.id
            home = materialize_case(case, root)
            homes[case.id] = (home, root)
            for query in case.queries:
                requests.append((case.id, query.host, build_request(case, home, query.host)))

        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(work),
            "LC_ALL": "C",
            "LANG": "C",
            "USER": ORACLE_LOCAL_USER,
            "LOGNAME": ORACLE_LOCAL_USER,
            "PYTHONHASHSEED": "0",
        }
        for name in names:
            spec = ADAPTER_SPECS[name]
            if spec.kind == "python":
                cmd = [
                    sys.executable,
                    str(PYTHON_ADAPTER_SCRIPT),
                    "--library",
                    spec.library,
                    "--batch",
                ]
                env = dict(base_env)
            elif spec.kind == "node":
                env = dict(base_env)
                env["SSH2_CONFIG_PATH"] = str(node_modules_dir() / NPM_SSH2_CONFIG_PATH)
                cmd = [str(_node_bin()), str(NODE_ADAPTER_SCRIPT), "--batch"]
            elif spec.kind == "rust":
                cmd = [str(adapters_bin_dir() / "rust-adapter"), "--batch"]
                env = dict(base_env)
            else:  # pragma: no cover - filtered above
                raise AssertionError(spec.kind)
            raw_responses = _run_jsonl_adapter(cmd, env, [r for _, _, r in requests])
            per_name: dict[tuple[str, str], AdapterResult] = {}
            for (case_id, host, req), raw in zip(requests, raw_responses):
                home, root = homes[case_id]
                per_name[(case_id, host)] = _parse_response(name, spec.version, raw, home, root)
            results[name] = per_name
        return results
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run_go_adapter(
    cases: Sequence[Case],
    staging_parent: str | Path | None = None,
) -> dict[tuple[str, str], AdapterResult]:
    """Run the static Go adapter in a network-less container (uid 1000 home)."""
    spec = ADAPTER_SPECS["kevinburke-ssh_config"]
    require_adapters(["kevinburke-ssh_config"])
    work = Path(tempfile.mkdtemp(prefix="sshconf-go-", dir=staging_parent))
    try:
        cases_dir = work / "cases"
        out_dir = work / "out"
        cases_dir.mkdir()
        out_dir.mkdir()
        out_dir.chmod(0o777)
        for case in cases:
            materialize_case(case, cases_dir / case.id, root_placeholder=f"{CONTAINER_WORK_ROOT}/{case.id}")
        lines = [
            "set -u",
            "clean_home() {",
            "  chmod -R u+rwx /home/ubuntu 2>/dev/null || true",
            "  find /home/ubuntu -mindepth 1 -delete 2>/dev/null || true",
            "}",
        ]
        for case in cases:
            out_case = f"/out/{case.id}"
            keys = ",".join(case.asserts)
            lines.append("clean_home")
            lines.append(f"cp -r /cases/{case.id}/home/. /home/ubuntu/")
            lines.append("find /home/ubuntu -type d -exec chmod 700 {} + 2>/dev/null || true")
            lines.append("find /home/ubuntu -type f -exec chmod 600 {} + 2>/dev/null || true")
            lines.append(f"mkdir -p {out_case}")
            for idx, query in enumerate(case.queries):
                lines.append(
                    "env -i HOME=/home/ubuntu USER=ubuntu LOGNAME=ubuntu PATH=/usr/bin:/bin LC_ALL=C "
                    f"/opt/go-adapter --config /home/ubuntu/.ssh/config --host {shlex.quote(query.host)} "
                    f"--keys {shlex.quote(keys)} >{out_case}/q{idx}.json 2>{out_case}/q{idx}.err"
                )
                lines.append(f"echo $? >{out_case}/q{idx}.rc")
        script = work / "run.sh"
        script.write_text("\n".join(lines) + "\n", encoding="utf-8")
        script.chmod(0o644)
        work.chmod(0o755)
        cases_dir.chmod(0o755)
        cmd = [
            "docker",
            "run",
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
            f"{cases_dir}:{CONTAINER_WORK_ROOT}:ro",
            "-v",
            f"{out_dir}:/out:rw",
            "-v",
            f"{script}:/tmp/run.sh:ro",
            DOCKER_IMAGE,
            "bash",
            "/tmp/run.sh",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"go adapter container failed (rc={proc.returncode}): {proc.stderr[-2000:] or proc.stdout[-2000:]}"
            )
        results: dict[tuple[str, str], AdapterResult] = {}
        for case in cases:
            for idx, query in enumerate(case.queries):
                prefix = out_dir / case.id / f"q{idx}"
                rc = int((prefix.with_suffix(".rc")).read_text(encoding="utf-8").strip())
                stdout = prefix.with_suffix(".json").read_text(encoding="utf-8", errors="replace").strip()
                stderr = prefix.with_suffix(".err").read_text(encoding="utf-8", errors="replace").strip()
                if stdout:
                    raw = json.loads(stdout)
                    res = _parse_response(
                        spec.name,
                        spec.version,
                        raw,
                        Path("/home/ubuntu"),
                        Path(CONTAINER_WORK_ROOT) / case.id,
                    )
                else:
                    res = AdapterResult(
                        adapter=spec.name,
                        version=spec.version,
                        ok=False,
                        error=f"go adapter produced no JSON (rc={rc}): {stderr[:300]}",
                    )
                results[(case.id, query.host)] = res
        return results
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run_adapters(
    names: Sequence[str],
    cases: Sequence[Case],
    staging_parent: str | Path | None = None,
) -> dict[str, dict[tuple[str, str], AdapterResult]]:
    require_adapters(names)
    out = run_host_adapters(names, cases, staging_parent=staging_parent)
    if "kevinburke-ssh_config" in names:
        out["kevinburke-ssh_config"] = run_go_adapter(cases, staging_parent=staging_parent)
    return out
