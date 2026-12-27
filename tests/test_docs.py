from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_required_files_exist_and_nonempty():
    for rel in [
        "README.md",
        "AGENTS.md",
        "CHANGELOG.md",
        "GATE.md",
        "LICENSE",
        "docs/methodology.md",
        "reports/findings.md",
        "reports/gate.json",
        "reports/results.json",
        "reports/summary.json",
        "reports/summary.csv",
        "reports/summary.md",
        "reports/divergence-matrix.json",
        "reports/divergence-matrix.csv",
        "reports/matrix.md",
        "reports/version-differences.json",
        "reports/oracle-verification.json",
        "reports/minimized/index.json",
        ".gitignore",
        ".python-version",
        "pyproject.toml",
        "uv.lock",
    ]:
        path = ROOT / rel
        assert path.is_file(), rel
        assert path.stat().st_size > 0, rel
    assert "Apache License" in (ROOT / "LICENSE").read_text()


def test_gate_md_and_gate_json_align():
    gate_md = (ROOT / "GATE.md").read_text()
    gate = json.loads((ROOT / "reports" / "gate.json").read_text())
    for crit in gate["criteria"]:
        assert crit["id"] in gate_md
    for kill in gate["kill_criteria"]:
        assert kill["id"] in gate_md
    assert gate["gate_passed"] is True
    assert "post-release" in gate_md.lower()
    assert "net-ssh" in gate_md
    assert "no automatic issue" in gate_md.lower() or "no automatic issue/PR filing" in gate_md.lower()
    assert "python experiments/check_gate.py" in gate_md


def test_readme_snapshot_matches_generated_evidence():
    readme = (ROOT / "README.md").read_text()
    summary = json.loads((ROOT / "reports" / "summary.json").read_text())
    gate = json.loads((ROOT / "reports" / "gate.json").read_text())
    assert str(gate["criteria"][0]["observed"]["cases"]) in readme
    assert str(summary["evaluations"]) in readme
    assert str(gate["criteria"][2]["observed"]["silent_findings"]) in readme
    assert str(gate["criteria"][4]["observed"]["verified_minimized"]) in readme
    assert "PASSED" in readme
    assert "gate_passed: true" in readme
    for needle in [
        "paramiko",
        "asyncssh",
        "kevinburke",
        "ssh2-config",
        "russh-config",
        "net-ssh",
        "candidate; not maintainer-confirmed",
        "ignore-vectors",
        "WezTerm",
        "sshcfgparse.sh",
        "Match exec",
        "experiments/check_gate.py",
    ]:
        assert needle in readme, needle


def test_findings_and_methodology_content():
    findings = (ROOT / "reports" / "findings.md").read_text()
    for needle in [
        "gate_passed: true",
        "89 distinct",
        "76/76",
        "candidate",
        "not maintainer-confirmed",
        "paramiko",
        "asyncssh",
        "kevinburke",
        "ssh2-config",
        "russh-config",
        "9.9p2",
        "UNKNOWN",
        "no shared, versioned, cross-library",
        "net-ssh",
    ]:
        assert needle in findings, needle
    methodology = (ROOT / "docs" / "methodology.md").read_text()
    for needle in [
        "## 2. Oracle execution",
        "Match exec",
        "## 3. Corpus schema",
        "## 4. Adapter wrappers",
        "## 5. Normalization",
        "## 6. Classification",
        "## 7. Prior-art manifest",
        "## 8. Minimization",
        "What was and was not run",
        "net-ssh",
        "ORACLE_VALUE_QUIRKS",
    ]:
        assert needle in methodology, needle
    agents = (ROOT / "AGENTS.md").read_text()
    for needle in ["build_openssh.sh", "setup_adapters.sh", "check_gate.py", "scan_safe_text", "hand-edit expected values"]:
        assert needle in agents, needle
    changelog = (ROOT / "CHANGELOG.md").read_text()
    assert "## v0.1.0" in changelog
    assert "89 distinct silent value findings" in changelog
    assert "net-ssh" in changelog


def test_prior_art_manifest_citations(manifest):
    assert manifest["verified"] == "2026-12-27"
    urls = {entry["url"] for entry in manifest["entries"]}
    for required in [
        "https://github.com/paramiko/paramiko/issues/2361",
        "https://github.com/paramiko/paramiko/issues/1609",
        "https://github.com/paramiko/paramiko/issues/2726",
        "https://github.com/cloudishBenne/skiff/issues/76",
        "https://github.com/kevinburke/ssh_config/issues/2",
    ]:
        assert required in urls, required
    for entry in manifest["entries"]:
        assert entry["url"].startswith("https://github.com/")
        assert entry["state"] in {"open", "closed"}
        assert entry["verified"] == "2026-12-27"
        assert entry["summary"]
