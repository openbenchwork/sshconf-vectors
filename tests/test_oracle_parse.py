from __future__ import annotations

from sshconf_vectors.oracle import build_oracle_script, extract_expected, parse_ssh_g


def test_parse_ssh_g_multi_values_and_spaces():
    out = (
        "user alice\n"
        "hostname Example.COM\n"
        "port 2222\n"
        "user second\n"
        "identityfile ~/.ssh/a\n"
        "identityfile /tmp/my key\n"
        "localforward 8080 [localhost]:80\n"
        "proxyjump jump1, jump2\n"
    )
    parsed = parse_ssh_g(out)
    assert parsed["user"] == ["alice", "second"]
    assert parsed["hostname"] == ["Example.COM"]
    assert parsed["identityfile"] == ["~/.ssh/a", "/tmp/my key"]
    assert parsed["localforward"] == ["8080 [localhost]:80"]
    assert parsed["proxyjump"] == ["jump1, jump2"]


def test_parse_ssh_g_ignores_blank_lines_and_lowercases_keys():
    parsed = parse_ssh_g("\nUser bob\n\nPORT 22\n")
    assert parsed == {"user": ["bob"], "port": ["22"]}


def test_extract_expected_returns_empty_for_absent_keys():
    parsed = {"user": ["alice"], "port": ["22"]}
    assert extract_expected(parsed, ("user", "proxyjump", "localforward")) == {
        "user": ["alice"],
        "proxyjump": [],
        "localforward": [],
    }


def test_build_oracle_script_quotes_hosts_and_versions(corpus):
    cases = [
        corpus.get("host-literal-match"),
        corpus.get("host-literal-miss"),
        corpus.get("value-compression-yes"),
    ]
    script = build_oracle_script(tuple(cases), ("9.6p1", "10.2p1"))
    assert "/opt/openssh/9.6p1/bin/ssh -G alpha" in script
    assert "/opt/openssh/10.2p1/bin/ssh -G other" in script
    assert "find /home/ubuntu -type d -exec chmod 700" in script
    assert "find /home/ubuntu -type f -exec chmod 600" in script
    assert "cp -r /cases/host-literal-match/. /home/ubuntu/case/" in script
    assert "cp -r /cases/host-literal-match/home/. /home/ubuntu/" in script
    assert "env -i HOME=/home/ubuntu" in script
    assert "--network" not in script  # isolation is a docker run flag
