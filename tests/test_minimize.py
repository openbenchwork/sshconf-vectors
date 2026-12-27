from __future__ import annotations

from sshconf_vectors.classify import CellResult, KeyDiff
from sshconf_vectors.minimize import MINIMIZE_VERSION, _units_to_files, ddmin, select_targets
from sshconf_vectors.oracle import OracleRow


def test_ddmin_removes_noise_and_keeps_necessary_lines():
    config = "\n".join(
        [
            "# comment",
            "",
            "Host alpha",
            "  User alice",
            "  Port 2222",
            "  Compression yes",
            "  ServerAliveInterval 30",
            "Host *",
            "  IdentitiesOnly yes",
        ]
    )
    lines = config.splitlines()
    units = [("home/.ssh/config", i) for i in range(len(lines))]

    def predicate(subset):
        chosen = {lines[i] for _, i in subset}
        return "Host alpha" in chosen and "  User alice" in chosen

    result = ddmin(units, predicate)
    kept = [lines[i] for _, i in result]
    assert kept == ["Host alpha", "  User alice"]


def test_ddmin_handles_already_minimal_and_impossible():
    units = [("f", 0), ("f", 1)]
    assert ddmin(units, lambda subset: len(subset) == 2) == units
    # predicate false even for the full set -> returns original units unchanged
    assert ddmin(units, lambda subset: False) == units
    # single unit
    assert ddmin([("f", 0)], lambda subset: subset == [("f", 0)]) == [("f", 0)]


def test_ddmin_multi_file_and_order_preserved():
    units = [("a", 0), ("a", 1), ("b", 0), ("b", 1), ("a", 2)]

    def predicate(subset):
        keys = set(subset)
        return ("a", 1) in keys and ("b", 0) in keys

    result = ddmin(units, predicate)
    assert result == [("a", 1), ("b", 0)]


def test_units_to_files_reconstructs_texts():
    from sshconf_vectors.corpus import Case, Query

    case = Case(
        id="x",
        title="x",
        tags=("a",),
        files={"home/.ssh/config": "Host a\n  User x\n", "home/.ssh/inc.conf": "Port 22\n"},
        asserts=("user",),
        queries=(Query(host="a", expected={}),),
    )
    files = _units_to_files(case, [("home/.ssh/config", 0), ("home/.ssh/inc.conf", 0)])
    assert files == {"home/.ssh/config": "Host a\n", "home/.ssh/inc.conf": "Port 22\n"}
    files2 = _units_to_files(case, [("home/.ssh/config", 1)])
    assert files2 == {"home/.ssh/config": "  User x\n", "home/.ssh/inc.conf": ""}


def test_select_targets_is_deterministic_and_skips_non_silent(corpus):
    case = corpus.get("host-literal-match")
    diff = KeyDiff(key="user", expected=["alice"], actual=["bob"], kind="value")
    silent = CellResult(
        adapter="paramiko",
        adapter_version="5.1.0",
        case_id=case.id,
        host="alpha",
        version=MINIMIZE_VERSION,
        status="silently_wrong",
        oracle_exit=0,
        adapter_ok=True,
        diffs=(diff,),
        tags=case.tags,
    )
    refused = CellResult(
        adapter="asyncssh",
        adapter_version="2.25.0",
        case_id=case.id,
        host="alpha",
        version=MINIMIZE_VERSION,
        status="clean_refusal",
        oracle_exit=0,
        adapter_ok=False,
        error="nope",
    )
    error_parity = CellResult(
        adapter="ssh2-config",
        adapter_version="0.1.0",
        case_id=case.id,
        host="alpha",
        version=MINIMIZE_VERSION,
        status="silently_wrong",
        oracle_exit=255,
        adapter_ok=True,
        error_parity=True,
    )
    row = OracleRow(
        version=MINIMIZE_VERSION,
        case_id=case.id,
        host="alpha",
        exit_code=0,
        stdout="",
        stderr="",
        options={"user": ["alice"], "hostname": ["alpha"], "port": ["22"]},
    )
    rows = {(MINIMIZE_VERSION, case.id, "alpha"): row}
    targets = select_targets(corpus, [silent, refused, error_parity], rows, per_adapter=5)
    assert [(t.adapter, t.case.id, t.host) for t in targets] == [("paramiko", "host-literal-match", "alpha")]
    assert targets[0].expected_raw == case.queries[0].expected[MINIMIZE_VERSION]
    assert targets[0].original_diffs == (diff,)
    # Bounded per adapter.
    second = CellResult(
        adapter="paramiko",
        adapter_version="5.1.0",
        case_id="host-literal-miss",
        host="other",
        version=MINIMIZE_VERSION,
        status="silently_wrong",
        oracle_exit=0,
        adapter_ok=True,
        diffs=(KeyDiff(key="user", expected=["ubuntu"], actual=["x"], kind="value"),),
    )
    row2 = OracleRow(MINIMIZE_VERSION, "host-literal-miss", "other", 0, "", "", {"user": ["ubuntu"]})
    rows[(MINIMIZE_VERSION, "host-literal-miss", "other")] = row2
    targets = select_targets(corpus, [second, silent], rows, per_adapter=1)
    assert len(targets) == 1 and targets[0].case.id == "host-literal-match"
