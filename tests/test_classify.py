from __future__ import annotations

from sshconf_vectors.adapters import AdapterResult
from sshconf_vectors.classify import (
    ORACLE_VALUE_QUIRKS,
    aggregate_status,
    classify_expectations,
    matching_prior_art,
    oracle_expected_values,
    prior_art_matches,
)
from sshconf_vectors.corpus import Case, Query


def _case(case_id="demo-case", tags=("host", "match"), asserts=("user", "port")):
    return Case(
        id=case_id,
        title="demo",
        tags=tuple(tags),
        files={"home/.ssh/config": "Host alpha\n  User alice\n"},
        asserts=tuple(asserts),
        queries=(Query(host="alpha", expected={"9.6p1": {}, "9.9p2": {}, "10.2p1": {}}),),
    )


def _manifest(entries):
    return {"schema": "sshconf-vectors/prior-art/v1", "verified": "2026-12-27", "entries": entries}


def _entry(eid="e1", library="paramiko", applies=None):
    return {
        "id": eid,
        "library": library,
        "url": "https://github.com/example/repo/issues/1",
        "title": "demo",
        "state": "open",
        "verified": "2026-12-27",
        "summary": "demo",
        "applies_to": applies or {"case_ids": ["demo-case"]},
    }


def _classify(adapter, case, result, expected, manifest=None, *, expect_exit=0, oracle_exit=0, version="10.2p1"):
    return classify_expectations(
        adapter,
        "1.0",
        case,
        case.queries[0],
        version,
        expected,
        result,
        oracle_exit=oracle_exit,
        expect_exit=expect_exit,
        manifest=manifest or _manifest([]),
    )


def test_correct_result():
    case = _case()
    result = AdapterResult(adapter="paramiko", version="5.1.0", ok=True, options={"user": ["alice"], "port": ["22"]})
    cell = _classify("paramiko", case, result, {"user": ["alice"], "port": ["22"]})
    assert cell.status == "correct"
    assert cell.diffs == ()


def test_silently_wrong_without_prior_art():
    case = _case()
    result = AdapterResult(adapter="paramiko", version="5.1.0", ok=True, options={"user": ["bob"], "port": ["22"]})
    cell = _classify("paramiko", case, result, {"user": ["alice"], "port": ["22"]})
    assert cell.status == "silently_wrong"
    assert [(d.key, d.kind, d.expected, d.actual) for d in cell.diffs] == [("user", "value", ["alice"], ["bob"])]
    assert not cell.error_parity


def test_documented_gap_requires_matching_prior_art():
    case = _case()
    manifest = _manifest([_entry()])
    result = AdapterResult(adapter="paramiko", version="5.1.0", ok=True, options={"user": ["bob"], "port": ["22"]})
    documented = _classify("paramiko", case, result, {"user": ["alice"], "port": ["22"]}, manifest)
    assert documented.status == "documented_gap"
    assert documented.prior_art == ("e1",)
    assert documented.diffs[0].kind == "documented"
    # Same prior-art entry does not apply to another library.
    other = _classify("asyncssh", case, result, {"user": ["alice"], "port": ["22"]}, manifest)
    assert other.status == "silently_wrong"


def test_clean_refusal():
    case = _case()
    result = AdapterResult(adapter="paramiko", version="5.1.0", ok=False, error="ConfigParseError: nope")
    cell = _classify("paramiko", case, result, {"user": ["alice"], "port": ["22"]})
    assert cell.status == "clean_refusal"
    assert cell.error == "ConfigParseError: nope"


def test_unsupported_capability():
    case = _case(asserts=("localforward",))
    result = AdapterResult(
        adapter="asyncssh",
        version="2.25.0",
        ok=True,
        options={},
        unsupported={"localforward"},
    )
    cell = _classify("asyncssh", case, result, {"localforward": ["8080 localhost:80"]})
    assert cell.status == "unsupported"
    assert cell.diffs[0].kind == "unsupported"


def test_documented_and_unsupported_mix_is_documented_gap():
    case = _case(asserts=("user", "localforward"))
    manifest = _manifest([_entry(library="russh-config")])
    result = AdapterResult(
        adapter="russh-config",
        version="0.67.0",
        ok=True,
        options={"user": ["bob"]},
        unsupported={"localforward"},
    )
    cell = _classify(
        "russh-config", case, result, {"user": ["alice"], "localforward": ["8080 localhost:80"]}, manifest
    )
    assert cell.status == "documented_gap"
    kinds = {d.key: d.kind for d in cell.diffs}
    assert kinds == {"user": "documented", "localforward": "unsupported"}


def test_error_parity_cases():
    case = _case(asserts=())
    refused = AdapterResult(adapter="paramiko", version="5.1.0", ok=False, error="parse error")
    accepted = AdapterResult(adapter="paramiko", version="5.1.0", ok=True, options={})
    rejected_cell = _classify(
        "paramiko", case, refused, {}, expect_exit=255, oracle_exit=255, version="10.2p1"
    )
    assert rejected_cell.status == "correct" and rejected_cell.error_parity
    accepted_cell = _classify(
        "paramiko", case, accepted, {}, expect_exit=255, oracle_exit=255, version="10.2p1"
    )
    assert accepted_cell.status == "silently_wrong" and accepted_cell.error_parity


def test_oracle_quirk_for_openssh_9_9_compression():
    assert ORACLE_VALUE_QUIRKS[("9.9p2", "compression", "UNKNOWN")] == ["yes"]
    assert oracle_expected_values("9.9p2", "compression", ["UNKNOWN"]) == ["yes"]
    assert oracle_expected_values("10.2p1", "compression", ["UNKNOWN"]) == ["UNKNOWN"]
    case = _case(asserts=("compression",))
    result = AdapterResult(adapter="paramiko", version="5.1.0", ok=True, options={"compression": ["yes"]})
    cell = _classify("paramiko", case, result, {"compression": ["UNKNOWN"]}, version="9.9p2")
    assert cell.status == "correct"


def test_prior_art_selectors_and_aggregate_status():
    case = _case(tags=("host", "match", "match-final-all"))
    assert prior_art_matches(_entry(applies={"tags_all": ["match", "match-final-all"]}), "paramiko", case)
    assert not prior_art_matches(_entry(applies={"tags_all": ["match", "missing"]}), "paramiko", case)
    assert prior_art_matches(_entry(applies={"tags_any": ["match-final-all"]}), "paramiko", case)
    assert not prior_art_matches(_entry(applies={"tags_any": ["other"]}), "paramiko", case)
    assert matching_prior_art(_manifest([_entry()]), "paramiko", case)
    assert aggregate_status(["correct", "unsupported"]) == "unsupported"
    assert aggregate_status(["documented_gap", "clean_refusal"]) == "documented_gap"
    assert aggregate_status(["documented_gap", "silently_wrong"]) == "silently_wrong"
    assert aggregate_status([]) == "correct"
