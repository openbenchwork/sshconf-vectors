from __future__ import annotations

import pytest

from sshconf_vectors.normalize import (
    canonical_forward,
    effective_tokens,
    expand_late_tokens,
    host_home_dirs,
    normalize_option,
)


def test_identityfile_normalization_and_defaults():
    homes = ("/home/ubuntu", "/home/moy")
    assert normalize_option(
        "identityfile",
        ["/home/ubuntu/.ssh/a", "~/.ssh/a", "/home/moy/.ssh/b"],
        query_host="alpha",
        local_user="ubuntu",
        home_dirs=homes,
    ) == ["~/.ssh/a", "~/.ssh/b"]
    assert normalize_option(
        "identityfile", ["none"], query_host="alpha", local_user="ubuntu", home_dirs=homes
    ) == []
    defaults = [
        "~/.ssh/id_rsa",
        "~/.ssh/id_ecdsa",
        "~/.ssh/id_ecdsa_sk",
        "~/.ssh/id_ed25519",
        "~/.ssh/id_ed25519_sk",
        "~/.ssh/id_xmss",
    ]
    assert normalize_option(
        "identityfile", defaults, query_host="alpha", local_user="ubuntu", home_dirs=homes
    ) == []
    # An explicit short list that happens to use a default name is kept.
    assert normalize_option(
        "identityfile", ["~/.ssh/id_rsa"], query_host="alpha", local_user="ubuntu", home_dirs=homes
    ) == ["~/.ssh/id_rsa"]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("8080 localhost:80", ":8080->localhost:80"),
        ("8080 [localhost]:80", ":8080->localhost:80"),
        ("[127.0.0.1]:9090 db.internal:5432", "127.0.0.1:9090->db.internal:5432"),
        ("[::1]:9090 [DB.Internal]:5432", "::1:9090->db.internal:5432"),
    ],
)
def test_canonical_forward(raw, expected):
    assert canonical_forward(raw) == expected


def test_proxyjump_sendenv_booleans_and_defaults():
    def norm(key, values, **kw):
        return normalize_option(key, values, query_host="Alpha", local_user="ubuntu", **kw)

    assert norm("proxyjump", ["jump1, jump2"]) == ["jump1,jump2"]
    assert norm("proxyjump", ["none"]) == []
    assert norm("proxyjump", []) == []
    assert norm("sendenv", ["FOO", "BAR BAZ"]) == ["FOO", "BAR", "BAZ"]
    assert norm("sendenv", []) == []
    assert norm("compression", ["true"]) == ["yes"]
    assert norm("compression", ["false"]) == ["no"]
    assert norm("compression", []) == ["no"]
    assert norm("canonicalizehostname", ["false"]) == ["no"]
    assert norm("canonicalizehostname", []) == ["no"]
    assert norm("addkeystoagent", ["True"]) == ["yes"]
    assert norm("addkeystoagent", ["ask"]) == ["ask"]
    assert norm("port", ["0x22"]) == ["34"]
    assert norm("port", []) == ["22"]
    assert norm("hostname", []) == ["alpha"]
    assert norm("hostname", ["Mixed.Example"]) == ["mixed.example"]
    assert norm("user", []) == ["ubuntu"]
    assert norm("stricthostkeychecking", []) == ["ask"]
    assert norm("serveraliveinterval", []) == ["0"]
    assert norm("connecttimeout", []) == ["none"]
    assert norm("someunknownoption", []) == []


def test_late_token_expansion():
    tokens = {"h": "real.example.net", "n": "alpha", "r": "alice", "p": "2222"}
    assert expand_late_tokens("~/.ssh/%h_%r", tokens) == "~/.ssh/real.example.net_alice"
    assert expand_late_tokens("jump-%n:%p%%", tokens) == "jump-alpha:2222%"
    raw = normalize_option(
        "identityfile", ["~/.ssh/%h_%r"], query_host="alpha", local_user="ubuntu", tokens=tokens
    )
    expanded = normalize_option(
        "identityfile", ["~/.ssh/real.example.net_alice"], query_host="alpha", local_user="ubuntu", tokens=tokens
    )
    assert raw == expanded == ["~/.ssh/real.example.net_alice"]
    assert normalize_option(
        "proxyjump", ["jump-%h"], query_host="alpha", local_user="ubuntu", tokens=tokens
    ) == ["jump-real.example.net"]


def test_effective_tokens_and_home_dirs():
    tokens = effective_tokens({"hostname": ["Real.Example"], "user": ["alice"], "port": ["2201"]}, "alpha", "ubuntu")
    assert tokens == {"h": "Real.Example", "n": "alpha", "r": "alice", "p": "2201"}
    homes = host_home_dirs(("/tmp/case/home",))
    assert "/home/ubuntu" in homes
    assert "/tmp/case/home" in homes
