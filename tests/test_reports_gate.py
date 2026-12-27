from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "experiments") not in sys.path:
    sys.path.insert(0, str(ROOT / "experiments"))

import check_gate  # noqa: E402

from sshconf_vectors.adapters import ADAPTER_ORDER  # noqa: E402
from sshconf_vectors.classify import STATUSES  # noqa: E402


def test_checked_in_reports_are_internally_consistent(corpus, manifest):
    reports = ROOT / "reports"
    results = json.loads((reports / "results.json").read_text())
    summary = json.loads((reports / "summary.json").read_text())
    cells = results["cells"]
    expected_cells = sum(len(c.queries) for c in corpus.cases) * len(ADAPTER_ORDER) * len(corpus.openssh_versions)
    assert len(cells) == expected_cells == summary["evaluations"]
    assert summary["cases"] == len(corpus.cases)
    assert results["openssh_versions"] == list(corpus.openssh_versions)
    assert set(results["adapters"]) == set(ADAPTER_ORDER)
    totals = Counter(c["status"] for c in cells)
    assert all(totals.get(s, 0) == summary["status_totals"][s] for s in STATUSES)
    for adapter in ADAPTER_ORDER:
        row = summary["per_adapter"][adapter]
        acells = [c for c in cells if c["adapter"] == adapter]
        assert row["evaluations"] == len(acells) == summary["queries"] * len(corpus.openssh_versions)
        assert row["correct"] == sum(1 for c in acells if c["status"] == "correct")
        assert row["silently_wrong"] == sum(1 for c in acells if c["status"] == "silently_wrong")
        assert row["silent_value_divergence"] == sum(
            1 for c in acells if c["status"] == "silently_wrong" and not c["error_parity"]
        )

    with (reports / "summary.csv").open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert [r["adapter"] for r in rows] == list(ADAPTER_ORDER)
    assert sum(int(r["evaluations"]) for r in rows) == len(cells)

    non_correct = [c for c in cells if c["status"] != "correct"]
    expected_div_rows = sum(len(c["diffs"]) if c["diffs"] else 1 for c in non_correct)
    div = json.loads((reports / "divergence-matrix.json").read_text())
    assert len(div["rows"]) == expected_div_rows
    with (reports / "divergence-matrix.csv").open(newline="") as fh:
        div_csv = list(csv.DictReader(fh))
    assert len(div_csv) == expected_div_rows

    matrix = (reports / "matrix.md").read_text()
    for case in corpus.cases:
        assert f"`{case.id}`" in matrix
    assert (reports / "version-differences.json").is_file()
    vd = json.loads((reports / "version-differences.json").read_text())
    assert vd["openssh_versions"] == list(corpus.openssh_versions)
    assert vd["cells_with_asserted_difference"] >= 1
    ov = json.loads((reports / "oracle-verification.json").read_text())
    assert ov["oracle_drift"] == []
    assert ov["cases"] == len(corpus.cases)


def test_documented_gap_cells_all_have_valid_citations(manifest):
    cells = json.loads((ROOT / "reports" / "results.json").read_text())["cells"]
    ids = {e["id"] for e in manifest["entries"]}
    doc_cells = [c for c in cells if c["status"] == "documented_gap"]
    assert doc_cells, "expected at least one documented_gap cell from the prior-art manifest"
    for cell in doc_cells:
        assert cell["prior_art"], cell
        assert set(cell["prior_art"]) <= ids
        assert any(d["kind"] == "documented" for d in cell["diffs"])


def test_minimized_index_integrity_and_coverage():
    reports = ROOT / "reports"
    index = json.loads((reports / "minimized" / "index.json").read_text())
    assert index["count"] == len(index["entries"]) >= 10
    assert index["oracle_version"] == "10.2p1"
    seen = set()
    for entry in index["entries"]:
        assert entry["id"] not in seen
        seen.add(entry["id"])
        assert entry["verified"] is True
        assert entry["mismatched_keys"]
        assert "home/.ssh/config" in entry["files"]
        for rel, text in entry["files"].items():
            disk = reports / "minimized" / entry["id"] / rel
            assert disk.is_file()
            assert disk.read_text() == text
        for key in entry["mismatched_keys"]:
            assert entry["expected"][key] != entry["actual"][key]
        assert entry["minimized_lines"] <= entry["original_lines"]


def test_gate_json_schema_and_values(corpus):
    gate = json.loads((ROOT / "reports" / "gate.json").read_text())
    assert gate["schema"] == "sshconf-vectors/gate/v1"
    assert [c["id"] for c in gate["criteria"]] == [
        "S1-corpus-and-oracle",
        "S2-real-adapters-full-coverage",
        "S3-silent-errors-across-libraries",
        "S4-classification-and-reports",
        "S5-minimized-reproducers",
    ]
    assert [k["id"] for k in gate["kill_criteria"]] == [
        "K1-fewer-than-10-silent-errors",
        "K2-fewer-than-3-libraries",
    ]
    for crit in gate["criteria"]:
        assert set(crit) == {"id", "description", "threshold", "observed", "passed"}
        assert crit["passed"] is True
    for kill in gate["kill_criteria"]:
        assert set(kill) == {"id", "description", "observed", "triggered"}
        assert kill["triggered"] is False
    assert gate["all_success_passed"] is True
    assert gate["kill_triggered"] is False
    assert gate["gate_passed"] is True
    assert gate["openssh_versions"] == list(corpus.openssh_versions)
    assert gate["criteria"][0]["observed"]["cases"] >= 150
    assert gate["criteria"][1]["observed"]["adapters"] >= 5
    assert gate["criteria"][2]["observed"]["silent_findings"] >= 10
    assert gate["criteria"][4]["observed"]["verified_minimized"] >= 10


def test_offline_gate_check_reproduces_checked_in_gate_json(tmp_path):
    out = tmp_path / "gate.json"
    rc = check_gate.main(["--out", str(out)])
    assert rc == 0
    assert out.read_text() == (ROOT / "reports" / "gate.json").read_text()


def test_gate_detects_tampered_evidence(tmp_path):
    # Copy reports into tmp, tamper a cell status in results.json, and make
    # sure the gate fails rather than trusting summary.json.
    import shutil

    reports = tmp_path / "reports"
    shutil.copytree(ROOT / "reports", reports)
    results = json.loads((reports / "results.json").read_text())
    for cell in results["cells"]:
        if cell["status"] == "correct":
            cell["status"] = "clean_refusal"
            break
    (reports / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    rc = check_gate.main(["--reports", str(reports), "--out", str(tmp_path / "gate.json")])
    assert rc == 1
    gate = json.loads((tmp_path / "gate.json").read_text())
    assert gate["gate_passed"] is False
    assert gate["criteria"][3]["passed"] is False
