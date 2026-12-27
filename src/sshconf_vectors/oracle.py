"""Real OpenSSH oracle runner (`ssh -G`) in a network-isolated container."""

from __future__ import annotations

import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import OPENSSH_VERSIONS
from .corpus import PROJECT_ROOT, Case, Corpus, materialize_case

DOCKER_IMAGE = "ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
CONTAINER_HOME = "/home/ubuntu"
CONTAINER_WORK_ROOT = "/cases"


class OracleUnavailable(RuntimeError):
    """Docker or the pinned OpenSSH binaries are missing."""


@dataclass(frozen=True)
class OracleRow:
    version: str
    case_id: str
    host: str
    exit_code: int
    stdout: str
    stderr: str
    options: dict[str, list[str]]


def runtime_dir() -> Path:
    import os

    return Path(os.environ.get("SHCONF_VECTORS_RUNTIME_DIR", str(PROJECT_ROOT / ".runtime"))).resolve()


def openssh_binary(version: str) -> Path:
    return runtime_dir() / "openssh" / version / "bin" / "ssh"


def check_oracle_ready(versions: tuple[str, ...] = OPENSSH_VERSIONS) -> None:
    missing = [str(openssh_binary(v)) for v in versions if not openssh_binary(v).is_file()]
    if missing:
        raise OracleUnavailable(
            "pinned OpenSSH binaries are missing: "
            + ", ".join(missing)
            + ". Run `bash experiments/build_openssh.sh` first."
        )
    if shutil.which("docker") is None:
        raise OracleUnavailable("docker is required to run the sandboxed ssh -G oracle")


def parse_ssh_g(stdout: str) -> dict[str, list[str]]:
    """Parse `ssh -G` stdout into {lowercase_option: [values...]}."""
    options: dict[str, list[str]] = {}
    for raw_line in stdout.splitlines():
        line = raw_line.rstrip("\r")
        if not line.strip():
            continue
        key, sep, value = line.partition(" ")
        if not sep:
            options.setdefault(key.lower(), []).append("")
            continue
        options.setdefault(key.lower(), []).append(value)
    return options


def extract_expected(options: dict[str, list[str]], asserts: tuple[str, ...] | list[str]) -> dict[str, list[str]]:
    return {key: list(options.get(key, [])) for key in asserts}


def _safe_host(host: str) -> str:
    # Hosts are validated at corpus load time; shlex.quote is defense in depth.
    return shlex.quote(host)


def build_oracle_script(cases: tuple[Case, ...], versions: tuple[str, ...]) -> str:
    lines = [
        "set -u",
        "export HOME=/home/ubuntu USER=ubuntu LOGNAME=ubuntu PATH=/usr/bin:/bin LC_ALL=C TZ=UTC",
        "clean_home() {",
        "  chmod -R u+rwx /home/ubuntu 2>/dev/null || true",
        "  find /home/ubuntu -mindepth 1 -delete 2>/dev/null || true",
        "}",
    ]
    for case in cases:
        cid = case.id
        lines.append("clean_home")
        lines.append(f"mkdir -p /home/ubuntu/case && cp -r /cases/{cid}/. /home/ubuntu/case/")
        lines.append(f"cp -r /cases/{cid}/home/. /home/ubuntu/")
        lines.append("find /home/ubuntu -type d -exec chmod 700 {} + 2>/dev/null || true")
        lines.append("find /home/ubuntu -type f -exec chmod 600 {} + 2>/dev/null || true")
        for version in versions:
            outdir = f"/out/{version}/{cid}"
            lines.append(f"mkdir -p {outdir}")
            for idx, query in enumerate(case.queries):
                prefix = f"{outdir}/q{idx}"
                ssh = f"/opt/openssh/{version}/bin/ssh"
                cmd = (
                    f"env -i HOME=/home/ubuntu USER=ubuntu LOGNAME=ubuntu PATH=/usr/bin:/bin LC_ALL=C TZ=UTC "
                    f"{ssh} -G {_safe_host(query.host)} </dev/null >{prefix}.out 2>{prefix}.err; "
                    f"echo $? >{prefix}.rc"
                )
                lines.append(cmd)
    return "\n".join(lines) + "\n"


def run_oracle(
    cases: tuple[Case, ...] | list[Case],
    versions: tuple[str, ...] = OPENSSH_VERSIONS,
    staging_parent: str | Path | None = None,
) -> dict[tuple[str, str, str], OracleRow]:
    """Run `ssh -G` for every case/query/version in one sandboxed container."""
    cases = tuple(cases)
    check_oracle_ready(versions)
    work = Path(tempfile.mkdtemp(prefix="sshconf-oracle-", dir=staging_parent))
    try:
        cases_dir = work / "cases"
        out_dir = work / "out"
        cases_dir.mkdir()
        out_dir.mkdir()
        out_dir.chmod(0o777)
        for case in cases:
            # `{root}` resolves to a copy inside the container user's home
            # (made by the runner script as uid 1000), so OpenSSH's ownership
            # and permission checks pass even when the host runner has a
            # different uid (for example GitHub Actions runner uid 1001).
            materialize_case(case, cases_dir / case.id, root_placeholder=f"{CONTAINER_HOME}/case")
        script = work / "run.sh"
        script.write_text(build_oracle_script(cases, versions), encoding="utf-8")
        script.chmod(0o644)
        for path in [work, cases_dir]:
            path.chmod(0o755)
        empty_config = runtime_dir() / "empty-ssh-config"
        if not empty_config.exists():
            empty_config.parent.mkdir(parents=True, exist_ok=True)
            empty_config.write_text("", encoding="utf-8")
            empty_config.chmod(0o644)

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
            f"{runtime_dir() / 'openssh'}:/opt/openssh:ro",
            "-v",
            f"{cases_dir}:{CONTAINER_WORK_ROOT}:ro",
            "-v",
            f"{out_dir}:/out:rw",
            "-v",
            f"{script}:/tmp/run.sh:ro",
            "-v",
            f"{empty_config}:/etc/ssh/ssh_config:ro",
            DOCKER_IMAGE,
            "bash",
            "/tmp/run.sh",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"oracle container failed (rc={proc.returncode}): {proc.stderr[-2000:] or proc.stdout[-2000:]}"
            )

        rows: dict[tuple[str, str, str], OracleRow] = {}
        for version in versions:
            for case in cases:
                for idx, query in enumerate(case.queries):
                    prefix = out_dir / version / case.id / f"q{idx}"
                    rc = int((prefix.with_suffix(".rc")).read_text(encoding="utf-8").strip())
                    stdout = prefix.with_suffix(".out").read_text(encoding="utf-8", errors="replace")
                    stderr = prefix.with_suffix(".err").read_text(encoding="utf-8", errors="replace")
                    rows[(version, case.id, query.host)] = OracleRow(
                        version=version,
                        case_id=case.id,
                        host=query.host,
                        exit_code=rc,
                        stdout=stdout,
                        stderr=stderr,
                        options=parse_ssh_g(stdout),
                    )
        return rows
    finally:
        shutil.rmtree(work, ignore_errors=True)


def verify_expected(corpus: Corpus, rows: dict[tuple[str, str, str], OracleRow]) -> list[str]:
    """Compare checked-in expected values with live oracle output.

    Returns a list of human-readable drift descriptions (empty == in sync).
    """
    drift: list[str] = []
    for case in corpus.cases:
        for query in case.queries:
            for version in corpus.openssh_versions:
                row = rows.get((version, case.id, query.host))
                if row is None:
                    drift.append(f"{case.id} [{query.host}] {version}: missing oracle row")
                    continue
                expected_exit = case.expected_exit(version)
                if expected_exit != 0:
                    if row.exit_code == 0:
                        drift.append(f"{case.id} [{query.host}] {version}: expected nonzero exit, got 0")
                    continue
                if row.exit_code != 0:
                    drift.append(f"{case.id} [{query.host}] {version}: oracle exited {row.exit_code}")
                    continue
                actual = extract_expected(row.options, case.asserts)
                expected = query.expected.get(version, {})
                if actual != expected:
                    drift.append(
                        f"{case.id} [{query.host}] {version}: expected {expected!r} != oracle {actual!r}"
                    )
    return drift
