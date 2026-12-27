from __future__ import annotations

import pytest

from sshconf_vectors.corpus import SAFE_EXEC_COMMANDS, SafetyError, scan_safe_text


@pytest.mark.parametrize(
    "line",
    [
        "Match exec /bin/rm -rf /",
        'Match exec "curl http://example.com"',
        "Match exec /bin/sh -c id",
        "Match host alpha exec wget http://example.com",
        "Match host alpha exec /bin/true extra",
        "Match exec /bin/true; /bin/false",
        "Match exec /bin/true # comment makes command non-literal",
    ],
)
def test_unsafe_match_exec_rejected(line):
    with pytest.raises(SafetyError):
        scan_safe_text(f"Host alpha\n  {line}\n  User x\n")


@pytest.mark.parametrize(
    "line",
    [
        "Match exec /bin/true",
        "Match exec /bin/false",
        'Match exec "/bin/true"',
        "Match host alpha exec /bin/true",
        "Match final all",
        "Match host alpha user bob",
        "# Match exec /bin/rm -rf / is a comment",
        "",
    ],
)
def test_safe_lines_accepted(line):
    scan_safe_text(f"{line}\n")


def test_exec_allowlist_is_exact():
    assert SAFE_EXEC_COMMANDS == frozenset({"/bin/true", "/bin/false"})


@pytest.mark.parametrize(
    "line",
    [
        "ProxyCommand ssh -W %h:%p bastion",
        "LocalCommand /bin/echo hello",
        "RemoteCommand /bin/true",
        "ProxyCommand nc %h %p",
    ],
)
def test_dangerous_command_directives_rejected(line):
    with pytest.raises(SafetyError):
        scan_safe_text(f"Host alpha\n  {line}\n")


@pytest.mark.parametrize(
    "line",
    [
        "ProxyCommand none",
        "LocalCommand none",
        "RemoteCommand none",
        'ProxyCommand "none"',
        "# ProxyCommand ssh -W %h:%p bastion",
    ],
)
def test_safe_noop_directives_accepted(line):
    scan_safe_text(f"Host alpha\n  {line}\n")
