from __future__ import annotations

import json
from pathlib import Path

from sshconf_vectors.cli import main


def test_cli_versions(capsys):
    rc = main(["versions"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "sshconf-vectors 0.1.0" in out
    assert "9.6p1, 9.9p2, 10.2p1" in out
    assert "151 cases" in out
    assert "paramiko" in out and "russh-config" in out


def test_cli_list_and_tag_filter(capsys):
    rc = main(["list", "--tag", "match-final-all", "--json"])
    assert rc == 0
    rows = json.loads(capsys.readouterr().out)
    ids = {r["id"] for r in rows}
    assert "match-final-basic" in ids and "match-final-alone" in ids
    assert all("match-final-all" in r["tags"] for r in rows)
    rc = main(["list"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "151 cases" in captured.err


def test_cli_show_and_unknown_case(capsys):
    rc = main(["show", "host-wildcard-question"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Host web?" in out
    assert "query host: web" in out
    assert "9.6p1" in out and "10.2p1" in out
    rc = main(["show", "no-such-case"])
    assert rc == 2
    assert "unknown case id" in capsys.readouterr().err


def test_cli_show_json(capsys):
    rc = main(["show", "value-compression-yes", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["id"] == "value-compression-yes"
    assert data["queries"][0]["expected"]["9.9p2"]["compression"] == ["UNKNOWN"]
    assert data["queries"][0]["expected"]["10.2p1"]["compression"] == ["yes"]


def test_cli_validate_and_adapters(capsys):
    rc = main(["validate"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "valid corpus: 151 cases" in out
    assert "prior-art entries" in out
    rc = main(["adapters", "--json"])
    assert rc == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["name"] for r in rows] == [
        "paramiko",
        "asyncssh",
        "kevinburke-ssh_config",
        "ssh2-config",
        "russh-config",
    ]
    assert all(r["pinned_version"] for r in rows)


def test_cli_bundle(tmp_path, capsys):
    out = tmp_path / "bundle.json"
    rc = main(["bundle", "--out", str(out)])
    assert rc == 0
    assert "151 cases" in capsys.readouterr().out
    data = json.loads(out.read_text())
    assert data["tool_version"] == "0.1.0"
    assert data["case_count"] == 151
    assert data["query_count"] == 204
    assert data["openssh_versions"] == ["9.6p1", "9.9p2", "10.2p1"]
    assert data["pinned_adapters"]["paramiko"] == "5.1.0"
    assert len(data["corpus"]["cases"]) == 151
    assert data["prior_art"]["schema"] == "sshconf-vectors/prior-art/v1"
    assert len(data["corpus_sha256"]) == 64


def test_cli_custom_corpus_path(tmp_path, capsys):
    # Global options must precede the subcommand.
    path = Path(__file__).resolve().parents[1] / "corpus" / "cases.json"
    rc = main(["--corpus", str(path), "validate"])
    assert rc == 0
    assert "151 cases" in capsys.readouterr().out
