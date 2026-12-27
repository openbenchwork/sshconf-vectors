from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from sshconf_vectors.adapters import (
    ADAPTER_ORDER,
    ADAPTER_SPECS,
    adapter_installed_version,
    require_adapters,
    run_adapters,
)
from sshconf_vectors.oracle import (
    DOCKER_IMAGE,
    check_oracle_ready,
    run_oracle,
    runtime_dir,
    verify_expected,
)

pytestmark = pytest.mark.live

ROOT = Path(__file__).resolve().parents[1]


def test_live_openssh_binaries_report_pinned_versions():
    check_oracle_ready()
    for version, expected in [("9.6p1", "OpenSSH_9.6p1"), ("9.9p2", "OpenSSH_9.9p2"), ("10.2p1", "OpenSSH_10.2p1")]:
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--user",
                "1000:1000",
                "-v",
                f"{runtime_dir() / 'openssh'}:/opt/openssh:ro",
                DOCKER_IMAGE,
                f"/opt/openssh/{version}/bin/ssh",
                "-V",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        assert expected in (proc.stderr + proc.stdout)


def test_live_oracle_matches_checked_in_expectations(corpus):
    rows = run_oracle(corpus.cases)
    assert verify_expected(corpus, rows) == []
    # Match exec allowlisted configs actually executed inside the sandbox.
    row = rows[("10.2p1", "match-exec-true", "alpha")]
    assert row.options["user"] == ["trueuser"]
    row = rows[("10.2p1", "match-exec-false", "alpha")]
    assert row.options["user"] == ["ubuntu"]


def test_live_oracle_version_specifics_and_quirk(corpus):
    cases = [
        corpus.get("value-compression-yes"),
        corpus.get("version-proxyjump-space-after-comma"),
        corpus.get("syntax-comment-only"),
    ]
    rows = run_oracle(tuple(cases))
    # OpenSSH 9.9p2 ssh -G dump bug: Compression yes parses but prints UNKNOWN.
    assert rows[("9.6p1", "value-compression-yes", "alpha")].options["compression"] == ["yes"]
    assert rows[("9.9p2", "value-compression-yes", "alpha")].options["compression"] == ["UNKNOWN"]
    assert rows[("10.2p1", "value-compression-yes", "alpha")].options["compression"] == ["yes"]
    # ProxyJump whitespace after comma: rejected by 9.6/9.9, accepted by 10.2.
    assert rows[("9.6p1", "version-proxyjump-space-after-comma", "alpha")].exit_code != 0
    assert rows[("9.9p2", "version-proxyjump-space-after-comma", "alpha")].exit_code != 0
    assert rows[("10.2p1", "version-proxyjump-space-after-comma", "alpha")].exit_code == 0
    assert rows[("10.2p1", "version-proxyjump-space-after-comma", "alpha")].options["proxyjump"] == ["jump1, jump2"]
    # Default IdentityFile lists differ across pinned versions.
    ids_96 = rows[("9.6p1", "syntax-comment-only", "alpha")].options["identityfile"]
    ids_99 = rows[("9.9p2", "syntax-comment-only", "alpha")].options["identityfile"]
    ids_102 = rows[("10.2p1", "syntax-comment-only", "alpha")].options["identityfile"]
    assert "~/.ssh/id_dsa" in ids_96 and "~/.ssh/id_dsa" not in ids_99
    assert "~/.ssh/id_xmss" in ids_99 and "~/.ssh/id_xmss" not in ids_102
    assert rows[("10.2p1", "syntax-comment-only", "alpha")].options.get("warnweakcrypto") == ["yes"]
    assert "warnweakcrypto" not in rows[("9.6p1", "syntax-comment-only", "alpha")].options


def test_live_adapters_available_with_pinned_versions():
    require_adapters(ADAPTER_ORDER)
    for name in ADAPTER_ORDER:
        assert adapter_installed_version(name) == ADAPTER_SPECS[name].version


def test_live_adapter_smoke_all_five(corpus):
    case = corpus.get("host-literal-match")
    results = run_adapters(ADAPTER_ORDER, [case])
    for name in ADAPTER_ORDER:
        res = results[name][(case.id, "alpha")]
        assert res.ok, f"{name}: {res.error}"
        assert res.options.get("user") == ["alice"]
        assert res.options.get("port") == ["2222"]
    # asyncssh declares localforward unsupported; russh-config declares it too.
    case_lf = corpus.get("list-localforward-accumulate")
    lf_results = run_adapters(["asyncssh", "russh-config"], [case_lf])
    assert "localforward" in lf_results["asyncssh"][(case_lf.id, "alpha")].unsupported
    assert "localforward" in lf_results["russh-config"][(case_lf.id, "alpha")].unsupported


def test_live_suite_and_gate_match_checked_in_evidence(corpus, manifest, tmp_path):
    sys.path.insert(0, str(ROOT / "experiments"))
    import check_gate

    out = tmp_path / "gate-live.json"
    rc = check_gate.main(["--live-verify", "--out", str(out)])
    assert rc == 0
    assert out.read_text() == (ROOT / "reports" / "gate.json").read_text()
    gate = json.loads(out.read_text())
    assert gate["gate_passed"] is True
    assert gate["criteria"][0]["observed"]["oracle_drift"] == 0
    assert gate["criteria"][4]["observed"]["verified_minimized"] >= 10
