from __future__ import annotations

import re
from pathlib import Path

from sshconf_vectors.adapters import (
    ADAPTER_ORDER,
    ADAPTER_SPECS,
    ASYNCSSH_SUPPORTED_KEYS,
    RUSSH_SUPPORTED_KEYS,
)

ROOT = Path(__file__).resolve().parents[1]


def test_adapter_registry_pins():
    assert ADAPTER_ORDER == ("paramiko", "asyncssh", "kevinburke-ssh_config", "ssh2-config", "russh-config")
    expected = {
        "paramiko": ("5.1.0", "Python", "paramiko"),
        "asyncssh": ("2.25.0", "Python", "asyncssh"),
        "kevinburke-ssh_config": ("v1.6.0", "Go", "github.com/kevinburke/ssh_config"),
        "ssh2-config": ("0.1.0", "Node.js", "ssh2-config"),
        "russh-config": ("0.67.0", "Rust", "russh-config"),
    }
    for name, (version, language, library) in expected.items():
        spec = ADAPTER_SPECS[name]
        assert (spec.version, spec.language, spec.library) == (version, language, library)
    assert "localforward" not in ASYNCSSH_SUPPORTED_KEYS and "match" not in ASYNCSSH_SUPPORTED_KEYS
    assert "sendenv" in ASYNCSSH_SUPPORTED_KEYS and "proxyjump" in ASYNCSSH_SUPPORTED_KEYS
    assert "identityfile" in RUSSH_SUPPORTED_KEYS and "localforward" not in RUSSH_SUPPORTED_KEYS


def test_adapter_files_and_locks_exist():
    for rel in [
        "adapters/python/adapter.py",
        "adapters/node/adapter.js",
        "adapters/go/main.go",
        "adapters/go/go.mod",
        "adapters/go/go.sum",
        "adapters/rust/src/main.rs",
        "adapters/rust/Cargo.toml",
        "adapters/rust/Cargo.lock",
        "experiments/setup_adapters.sh",
        "experiments/build_openssh.sh",
        "experiments/run_live.py",
        "experiments/check_gate.py",
    ]:
        assert (ROOT / rel).is_file(), rel

    pyproject = (ROOT / "pyproject.toml").read_text()
    assert '"paramiko==5.1.0"' in pyproject
    assert '"asyncssh==2.25.0"' in pyproject
    assert '"invoke==3.0.3"' in pyproject
    go_mod = (ROOT / "adapters" / "go" / "go.mod").read_text()
    assert "github.com/kevinburke/ssh_config v1.6.0" in go_mod
    cargo = (ROOT / "adapters" / "rust" / "Cargo.toml").read_text()
    assert 'russh-config = "=0.67.0"' in cargo


def test_setup_and_build_scripts_pin_versions_and_digests():
    setup = (ROOT / "experiments" / "setup_adapters.sh").read_text()
    assert 'NODE_VERSION="v24.24.0"' in setup
    assert 'GO_VERSION="1.27.5"' in setup
    assert 'RUST_VERSION="1.101.0"' in setup
    assert 'NODE_SSH2_CONFIG_VERSION="0.1.0"' in setup
    assert 'NODE_SSH2_CONFIG_SHA256="71c7ab8dffa162a14ea94cf2a2fe2a7d026a0c4759f9ae917126868305f7e737"' in setup
    assert 'CGO_ENABLED=0' in setup

    build = (ROOT / "experiments" / "build_openssh.sh").read_text()
    assert "ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09" in build
    assert 'VERSIONS=("9.6p1" "9.9p2" "10.2p1")' in build
    for digest in [
        "910211c07255a8c5ad654391b40ee59800710dd8119dd5362de09385aa7a777c",
        "91aadb603e08cc285eddf965e1199d02585fa94d994d6cae5b41e1721e215673",
        "ccc42c0419937959263fa1dbd16dafc18c56b984c03562d2937ce56a60f798b2",
    ]:
        assert digest in build
    assert "sha256sum -c" in build
    assert "--without-pam" in build


def test_node_adapter_and_python_adapter_protocol_strings():
    node = (ROOT / "adapters" / "node" / "adapter.js").read_text()
    assert "const VERSION = '0.1.0';" in node
    assert "sshConfig.sync({ host: req.host, userSpecificFile: req.config })" in node
    py = (ROOT / "adapters" / "python" / "adapter.py").read_text()
    assert "SSHConfig.from_path" in py
    assert "SSHClientConfig.load" in py
    assert "has_match_final" in py
    go = (ROOT / "adapters" / "go" / "main.go").read_text()
    assert "settings.ConfigFinder" in go
    assert "GetAllStrict" in go
    rust = (ROOT / "adapters" / "rust" / "src" / "main.rs").read_text()
    assert "russh_config::parse" in rust
    assert re.search(r'const VERSION: &str = "0\.67\.0";', rust)
