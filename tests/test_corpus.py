from __future__ import annotations

import json

import pytest

from sshconf_vectors import OPENSSH_VERSIONS
from sshconf_vectors.corpus import (
    CASE_ID_RE,
    CorpusError,
    SafetyError,
    corpus_from_json,
    load_corpus,
    materialize_case,
)


def test_corpus_schema_and_size(corpus):
    corpus_path = __import__("pathlib").Path(__file__).resolve().parents[1] / "corpus" / "cases.json"
    raw = json.loads(corpus_path.read_text())
    assert raw["schema"] == "sshconf-vectors/corpus/v1"
    assert len(corpus.cases) >= 150
    assert corpus.openssh_versions == OPENSSH_VERSIONS == ("9.6p1", "9.9p2", "10.2p1")
    assert sum(len(c.queries) for c in corpus.cases) >= 200
    assert len({c.id for c in corpus.cases}) == len(corpus.cases)
    for case in corpus.cases:
        assert CASE_ID_RE.match(case.id)
        assert case.title
        assert case.tags
        assert "home/.ssh/config" in case.files
        for query in case.queries:
            for version in corpus.openssh_versions:
                if case.expected_exit(version):
                    assert query.expected.get(version, {}) == {}
                else:
                    assert set(query.expected[version]) == set(case.asserts)


def test_required_feature_coverage(corpus):
    tags = {tag for case in corpus.cases for tag in case.tags}
    required_tags = {
        "host", "wildcard", "negation", "first-value", "list", "identityfile",
        "localforward", "remoteforward", "proxyjump", "sendenv", "certificatefile",
        "include", "include-relative", "include-absolute", "include-match",
        "match", "match-all", "match-host", "match-originalhost", "match-user",
        "match-localuser", "match-exec", "match-final", "match-final-all",
        "match-canonical", "quoting", "comments", "continuation", "case",
        "unknown", "ignoreunknown", "tokens", "canonical", "error-parity",
        "realistic", "defaults",
    }
    assert required_tags <= tags
    assert any("match-exec" in c.tags and "include" in c.tags for c in corpus.cases)
    assert any("include" in c.tags and "match-all" in c.tags for c in corpus.cases)
    assert any("include" in c.tags and "match-final-all" in c.tags for c in corpus.cases)
    assert any("include-absolute" in c.tags for c in corpus.cases)
    assert any("tokens" in c.tags for c in corpus.cases)


def test_error_parity_and_version_specific_cases(corpus):
    errors = [c for c in corpus.cases if c.is_error()]
    assert len(errors) >= 8
    assert all(c.expected_exit("10.2p1") != 0 for c in errors if isinstance(c.expect_exit, int))
    version_case = corpus.get("version-proxyjump-space-after-comma")
    assert version_case.expected_exit("9.6p1") == 255
    assert version_case.expected_exit("9.9p2") == 255
    assert version_case.expected_exit("10.2p1") == 0
    assert version_case.queries[0].expected["10.2p1"]["proxyjump"] == ["jump1, jump2"]
    # OpenSSH 9.9p2 ssh -G dump quirk is recorded honestly in the corpus.
    assert corpus.get("value-compression-yes").queries[0].expected["9.9p2"]["compression"] == ["UNKNOWN"]
    assert corpus.get("value-compression-yes").queries[0].expected["10.2p1"]["compression"] == ["yes"]


def test_documented_prior_art_cases_present(corpus):
    ids = corpus.by_id()
    assert "match-final-basic" in ids and "match-final-all" in ids["match-final-basic"].tags
    assert "include-relative-glob-sorted" in ids
    assert "syntax-inline-comments" in ids
    assert "tokens-hostname-percent-h" in ids
    assert ids["match-final-alone"].files["home/.ssh/config"].startswith("Match final all")


def test_loader_rejects_unsafe_exec_and_bad_paths(corpus):
    base = corpus.to_json()
    base["cases"] = [json.loads(json.dumps(base["cases"][0]))]
    base["cases"][0]["files"] = {"home/.ssh/config": "Host alpha\n  Match exec /bin/rm -rf /\n"}
    with pytest.raises(SafetyError):
        corpus_from_json(base)

    base["cases"][0]["files"] = {"home/.ssh/config": "Host alpha\n  User ok\n", "../escape": "x"}
    with pytest.raises(CorpusError):
        corpus_from_json(base)

    base["cases"][0]["files"] = {"home/.ssh/config": "Host alpha\n  User ok\n"}
    base["cases"][0]["queries"][0]["expected"] = {}
    with pytest.raises(CorpusError):
        corpus_from_json(base)


def test_materialize_case_replaces_root_and_is_readable(corpus, tmp_path):
    case = corpus.get("include-absolute-path")
    home = materialize_case(case, tmp_path / "case")
    assert home == (tmp_path / "case" / "home").resolve()
    config = (home / ".ssh" / "config").read_text()
    assert "{root}" not in config
    assert str((tmp_path / "case").resolve()) in config
    assert (tmp_path / "case" / "abs" / "extra.conf").read_text().startswith("Host alpha")
    assert (home / ".ssh" / "config").stat().st_mode & 0o777 == 0o644
    assert home.stat().st_mode & 0o777 == 0o755


def test_load_corpus_from_checked_in_path():
    path = __import__("pathlib").Path(__file__).resolve().parents[1] / "corpus" / "cases.json"
    corpus = load_corpus(path)
    assert corpus.get("host-literal-match").asserts == ("hostname", "port", "user")
