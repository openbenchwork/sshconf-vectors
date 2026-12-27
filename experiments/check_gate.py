#!/usr/bin/env python3
"""Automated gate check for sshconf-vectors (see GATE.md).

Reads the checked-in corpus, prior-art manifest, reports and minimized
reproducers, recomputes every gate metric from that evidence, and writes
reports/gate.json. With --live-verify it also reruns real OpenSSH `ssh -G` and
all five real library adapters, requiring the live results to match the
checked-in evidence and the minimized reproducers to reproduce live.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sshconf_vectors import OPENSSH_VERSIONS, ORACLE_LOCAL_USER  # noqa: E402
from sshconf_vectors.adapters import (  # noqa: E402
    ADAPTER_ORDER,
    ADAPTER_SPECS,
    adapter_available,
    adapter_installed_version,
    run_adapters,
)
from sshconf_vectors.classify import STATUSES, load_prior_art  # noqa: E402
from sshconf_vectors.corpus import Case, Corpus, Query, load_corpus  # noqa: E402
from sshconf_vectors.minimize import MINIMIZE_VERSION  # noqa: E402
from sshconf_vectors.normalize import host_home_dirs, normalize_option  # noqa: E402
from sshconf_vectors.oracle import run_oracle, verify_expected  # noqa: E402
from sshconf_vectors.suite import run_suite  # noqa: E402

MIN_CASES = 150
MIN_VERSIONS = 3
MIN_ADAPTERS = 5
MIN_SILENT_FINDINGS = 10
MIN_SILENT_LIBRARIES = 3
MIN_VERIFIED_MINIMIZED = 10


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _recompute_from_cells(corpus: Corpus, cells: list[dict], manifest: dict) -> dict:
    manifest_ids = {e["id"] for e in manifest.get("entries", [])}
    errors: list[str] = []
    known_cases = corpus.by_id()
    cell_keys: list[tuple[str, str, str, str]] = []
    status_counts: dict[str, Counter] = defaultdict(Counter)
    unclassified = 0
    missing_citations = 0
    silent_findings: set[tuple[str, str, str]] = set()
    for cell in cells:
        adapter = cell.get("adapter")
        case_id = cell.get("case")
        host = cell.get("host")
        version = cell.get("version")
        status = cell.get("status")
        if status not in STATUSES:
            unclassified += 1
            continue
        if adapter not in ADAPTER_SPECS or case_id not in known_cases or version not in OPENSSH_VERSIONS:
            errors.append(f"cell references unknown adapter/case/version: {cell!r}")
            continue
        if host not in {q.host for q in known_cases[case_id].queries}:
            errors.append(f"cell references unknown host {host!r} for {case_id}")
        cell_keys.append((adapter, case_id, host, version))
        status_counts[adapter][status] += 1
        if status == "silently_wrong" and not cell.get("error_parity"):
            for diff in cell.get("diffs", []):
                if diff.get("kind") == "value":
                    silent_findings.add((adapter, case_id, diff["key"]))
        if status == "documented_gap":
            cited = cell.get("prior_art") or []
            if not cited or any(cid not in manifest_ids for cid in cited):
                missing_citations += 1
            has_documented = False
            for diff in cell.get("diffs", []):
                if diff.get("kind") == "documented":
                    has_documented = True
                    cited_diff = diff.get("prior_art") or []
                    if not cited_diff or any(cid not in manifest_ids for cid in cited_diff):
                        missing_citations += 1
                elif diff.get("kind") != "unsupported":
                    errors.append(f"documented_gap cell has unexpected diff kind: {adapter} {case_id} {host} {version}")
            if not has_documented:
                errors.append(f"documented_gap cell has no documented diff: {adapter} {case_id} {host} {version}")

    expected_keys = [
        (adapter, case.id, query.host, version)
        for adapter in ADAPTER_ORDER
        for case in corpus.cases
        for query in case.queries
        for version in corpus.openssh_versions
    ]
    key_counter = Counter(cell_keys)
    duplicates = sum(count - 1 for count in key_counter.values() if count > 1)
    expected_set = set(expected_keys)
    observed_set = set(cell_keys)
    missing = sorted(expected_set - observed_set)
    extra = sorted(observed_set - expected_set)

    # Per-adapter expected counts for the five pinned adapters.
    full_status_counts: dict[str, dict[str, int]] = {}
    for adapter in ADAPTER_ORDER:
        counts = Counter()
        for key in expected_keys:
            if key[0] == adapter:
                counts["_expected"] += 1
        full_status_counts[adapter] = {s: status_counts[adapter].get(s, 0) for s in STATUSES}

    libraries_with_silent = sorted({adapter for adapter, _case, _key in silent_findings})
    return {
        "errors": errors,
        "unclassified": unclassified,
        "missing_citations": missing_citations,
        "silent_findings": silent_findings,
        "libraries_with_silent": libraries_with_silent,
        "missing": missing,
        "extra": extra,
        "duplicates": duplicates,
        "status_counts": full_status_counts,
    }


def _check_reports_consistency(
    reports_dir: Path,
    corpus: Corpus,
    cells: list[dict],
    recomputed: dict,
) -> list[str]:
    errors: list[str] = []
    summary = _load_json(reports_dir / "summary.json")
    results = _load_json(reports_dir / "results.json")

    if summary.get("cases") != len(corpus.cases):
        errors.append("summary.json cases mismatch")
    queries = sum(len(c.queries) for c in corpus.cases)
    if summary.get("queries") != queries:
        errors.append("summary.json queries mismatch")
    expected_evals = queries * len(ADAPTER_ORDER) * len(corpus.openssh_versions)
    if summary.get("evaluations") != expected_evals:
        errors.append(f"summary.json evaluations {summary.get('evaluations')} != {expected_evals}")

    totals = Counter(c.get("status") for c in cells)
    for status in STATUSES:
        if summary.get("status_totals", {}).get(status) != totals.get(status, 0):
            errors.append(f"summary.json status_totals[{status}] mismatch")
        if results.get("counts", {}).get("status_totals", {}).get(status) != totals.get(status, 0):
            errors.append(f"results.json counts.status_totals[{status}] mismatch")

    for adapter in ADAPTER_ORDER:
        row = summary.get("per_adapter", {}).get(adapter)
        if row is None:
            errors.append(f"summary.json missing adapter {adapter}")
            continue
        exp = recomputed["status_counts"][adapter]
        for status in STATUSES:
            if row.get(status) != exp[status]:
                errors.append(f"summary.json {adapter}.{status} {row.get(status)} != {exp[status]}")
        if row.get("evaluations") != sum(exp.values()):
            errors.append(f"summary.json {adapter}.evaluations mismatch")
        rrow = results.get("counts", {}).get("per_adapter", {}).get(adapter, {})
        if rrow.get("silently_wrong") != row.get("silently_wrong"):
            errors.append(f"results.json counts per_adapter {adapter}.silently_wrong mismatch")

    # summary.csv rows agree with summary.json
    with (reports_dir / "summary.csv").open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    if [r["adapter"] for r in rows] != list(ADAPTER_ORDER):
        errors.append("summary.csv adapters/order mismatch")
    for r in rows:
        srow = summary.get("per_adapter", {}).get(r["adapter"], {})
        for field in ("correct", "documented_gap", "clean_refusal", "silently_wrong", "unsupported"):
            if int(r[field]) != srow.get(field):
                errors.append(f"summary.csv {r['adapter']}.{field} mismatch")

    # divergence matrix rows recomputed from cells
    expected_rows = sum(len(c.get("diffs", [])) if c.get("diffs") else 1 for c in cells if c.get("status") != "correct")
    div_json = _load_json(reports_dir / "divergence-matrix.json")
    if len(div_json.get("rows", [])) != expected_rows:
        errors.append(f"divergence-matrix.json rows {len(div_json.get('rows', []))} != {expected_rows}")
    with (reports_dir / "divergence-matrix.csv").open(encoding="utf-8", newline="") as fh:
        div_rows = list(csv.DictReader(fh))
    if len(div_rows) != expected_rows:
        errors.append(f"divergence-matrix.csv rows {len(div_rows)} != {expected_rows}")

    matrix_md = (reports_dir / "matrix.md").read_text(encoding="utf-8")
    for case in corpus.cases:
        if f"`{case.id}`" not in matrix_md:
            errors.append(f"matrix.md missing case {case.id}")
            break
    if "| Case |" not in matrix_md:
        errors.append("matrix.md missing table header")
    if not (reports_dir / "summary.md").read_text(encoding="utf-8").strip():
        errors.append("summary.md empty")
    return errors


def _check_minimized_evidence(reports_dir: Path, corpus: Corpus, silent_findings: set[tuple[str, str, str]]) -> dict:
    errors: list[str] = []
    index_path = reports_dir / "minimized" / "index.json"
    if not index_path.is_file():
        return {
            "entries": [],
            "verified": 0,
            "unverified": 0,
            "covered_findings": 0,
            "errors": ["minimized/index.json missing"],
        }
    index = _load_json(index_path)
    entries = index.get("entries", [])
    known_cases = corpus.by_id()
    verified = 0
    covered: set[tuple[str, str, str]] = set()
    seen_ids: set[str] = set()
    for entry in entries:
        ok = True
        eid = entry.get("id")
        if not isinstance(eid, str) or not eid or eid in seen_ids:
            errors.append(f"minimized entry invalid/duplicate id: {eid!r}")
            ok = False
        seen_ids.add(str(eid))
        adapter = entry.get("adapter")
        case_id = entry.get("case")
        host = entry.get("host")
        files = entry.get("files")
        if adapter not in ADAPTER_SPECS or case_id not in known_cases:
            errors.append(f"minimized {eid}: unknown adapter or case")
            ok = False
        else:
            case = known_cases[case_id]
            if host not in {q.host for q in case.queries}:
                errors.append(f"minimized {eid}: unknown host {host!r}")
                ok = False
            if set(entry.get("asserts", [])) != set(case.asserts):
                errors.append(f"minimized {eid}: asserts differ from case")
                ok = False
        if not isinstance(files, dict) or "home/.ssh/config" not in files:
            errors.append(f"minimized {eid}: files must include home/.ssh/config")
            ok = False
        else:
            min_dir = reports_dir / str(entry.get("dir", f"minimized/{eid}"))
            for rel, content in files.items():
                disk = min_dir / rel
                if not disk.is_file() or disk.read_text(encoding="utf-8") != content:
                    errors.append(f"minimized {eid}: file {rel} missing or differs on disk")
                    ok = False
        expected = entry.get("expected")
        actual = entry.get("actual")
        mismatched = entry.get("mismatched_keys")
        if not isinstance(expected, dict) or not isinstance(actual, dict) or not mismatched:
            errors.append(f"minimized {eid}: missing expected/actual/mismatched_keys")
            ok = False
        else:
            for key in mismatched:
                if expected.get(key) == actual.get(key):
                    errors.append(f"minimized {eid}: mismatched key {key} does not differ")
                    ok = False
                if adapter in ADAPTER_SPECS and case_id in known_cases:
                    covered.add((adapter, case_id, key))
        if not entry.get("verified"):
            errors.append(f"minimized {eid}: verified flag is false")
            ok = False
        if ok:
            verified += 1
        else:
            errors.append(f"minimized {eid}: failed evidence integrity")
    if index.get("count") != verified:
        errors.append(f"minimized index count {index.get('count')} != verified {verified}")
    if index.get("oracle_version") != MINIMIZE_VERSION:
        errors.append("minimized oracle_version mismatch")
    unverified = len(entries) - verified
    covered_findings = len(covered & silent_findings)
    return {
        "entries": entries,
        "verified": verified,
        "unverified": unverified,
        "covered_findings": covered_findings,
        "errors": errors,
    }


def _live_verify_minimized(
    min_info: dict,
    corpus: Corpus,
    manifest: dict,
) -> list[str]:
    errors: list[str] = []
    entries = min_info["entries"]
    if not entries:
        return ["no minimized entries to verify live"]
    min_cases: list[Case] = []
    entry_keys: list[tuple[str, str, str]] = []
    for idx, entry in enumerate(entries):
        cid = f"min-{idx:03d}"
        case = Case(
            id=cid,
            title=f"minimized {entry['id']}",
            tags=("minimized",),
            files=dict(entry["files"]),
            asserts=tuple(entry["asserts"]),
            queries=(Query(host=entry["host"], expected={}),),
            expect_exit=0,
        )
        min_cases.append(case)
        entry_keys.append((cid, entry["host"], entry["adapter"]))
    rows = run_oracle(min_cases, versions=(MINIMIZE_VERSION,))
    adapters_needed = sorted({entry["adapter"] for entry in entries}, key=ADAPTER_ORDER.index)
    adapter_results = run_adapters(adapters_needed, min_cases)
    home_dirs = host_home_dirs()
    for entry, case, (cid, host, adapter) in zip(entries, min_cases, entry_keys):
        row = rows[(MINIMIZE_VERSION, cid, host)]
        if row.exit_code != 0:
            errors.append(f"live minimized {entry['id']}: OpenSSH exited {row.exit_code}")
            continue
        tokens = {
            "h": (row.options.get("hostname") or [host])[0],
            "n": host,
            "r": (row.options.get("user") or [ORACLE_LOCAL_USER])[0],
            "p": (row.options.get("port") or ["22"])[0],
        }
        expected_norm = {
            key: normalize_option(
                key,
                row.options.get(key, []),
                query_host=host,
                local_user=ORACLE_LOCAL_USER,
                home_dirs=home_dirs,
                tokens=tokens,
            )
            for key in entry["asserts"]
        }
        if expected_norm != entry["expected"]:
            errors.append(f"live minimized {entry['id']}: oracle values {expected_norm} != recorded {entry['expected']}")
        res = adapter_results[adapter][(cid, host)]
        if not res.ok:
            errors.append(f"live minimized {entry['id']}: adapter failed: {res.error}")
            continue
        actual_norm = {
            key: normalize_option(
                key,
                res.options.get(key, []),
                query_host=host,
                local_user=ORACLE_LOCAL_USER,
                home_dirs=home_dirs,
                tokens=tokens,
            )
            for key in entry["asserts"]
        }
        if actual_norm != entry["actual"]:
            errors.append(f"live minimized {entry['id']}: adapter values {actual_norm} != recorded {entry['actual']}")
        if not any(actual_norm.get(key) != expected_norm.get(key) for key in entry["mismatched_keys"]):
            errors.append(f"live minimized {entry['id']}: adapter no longer diverges on {entry['mismatched_keys']}")
    return errors


def _live_verify_full(corpus: Corpus, manifest: dict, results: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    missing_adapters = [name for name in ADAPTER_ORDER if not adapter_available(name)]
    if missing_adapters:
        return [f"adapters unavailable for live verification: {missing_adapters}"], []
    for name in ADAPTER_ORDER:
        installed = adapter_installed_version(name)
        if installed != ADAPTER_SPECS[name].version:
            errors.append(f"adapter {name} installed version {installed} != pinned {ADAPTER_SPECS[name].version}")
    run = run_suite(corpus, adapters=ADAPTER_ORDER, manifest=manifest)
    drift = verify_expected(corpus, run.oracle_rows)
    live_cells = [c.to_json() for c in run.cells]
    if live_cells != results.get("cells"):
        for idx, (live, recorded) in enumerate(zip(live_cells, results.get("cells", []))):
            if live != recorded:
                keys = [k for k in live if live.get(k) != recorded.get(k)]
                errors.append(
                    f"live cell {idx} differs from reports/results.json in {keys}: "
                    f"live={ {k: live.get(k) for k in keys} } recorded={ {k: recorded.get(k) for k in keys} }"
                )
                break
        if len(live_cells) != len(results.get("cells", [])):
            errors.append(f"live cell count {len(live_cells)} != results.json {len(results.get('cells', []))}")
    return errors, drift


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", default=str(ROOT / "corpus" / "cases.json"))
    parser.add_argument("--prior-art", default=str(ROOT / "corpus" / "prior_art.json"))
    parser.add_argument("--reports", default=str(ROOT / "reports"))
    parser.add_argument("--out", default=None, help="gate.json output (default: <reports>/gate.json)")
    parser.add_argument("--live-verify", action="store_true", help="rerun real ssh -G, adapters and minimized reproducers")
    args = parser.parse_args(argv)

    corpus_path = Path(args.corpus)
    reports_dir = Path(args.reports)
    out_path = Path(args.out) if args.out else reports_dir / "gate.json"

    corpus = load_corpus(corpus_path)
    manifest = load_prior_art(args.prior_art)
    results = _load_json(reports_dir / "results.json")
    cells = results.get("cells", [])
    recomputed = _recompute_from_cells(corpus, cells, manifest)

    oracle_verification = _load_json(reports_dir / "oracle-verification.json")
    corpus_sha = hashlib.sha256(corpus_path.read_bytes()).hexdigest()
    oracle_evidence_errors: list[str] = []
    if results.get("schema") != "sshconf-vectors/results/v1":
        oracle_evidence_errors.append("results.json schema mismatch")
    if results.get("openssh_versions") != list(corpus.openssh_versions):
        oracle_evidence_errors.append("results.json openssh_versions mismatch")
    if oracle_verification.get("corpus_sha256") != corpus_sha:
        oracle_evidence_errors.append("oracle-verification.json corpus sha256 mismatch")
    if oracle_verification.get("openssh_versions") != list(corpus.openssh_versions):
        oracle_evidence_errors.append("oracle-verification.json versions mismatch")
    if oracle_verification.get("cases") != len(corpus.cases):
        oracle_evidence_errors.append("oracle-verification.json cases count mismatch")
    if oracle_verification.get("queries") != sum(len(c.queries) for c in corpus.cases):
        oracle_evidence_errors.append("oracle-verification.json queries count mismatch")
    oracle_drift = oracle_verification.get("oracle_drift", [])
    if not isinstance(oracle_drift, list) or oracle_drift:
        oracle_evidence_errors.append(f"oracle-verification.json reports drift: {oracle_drift!r}")

    # Adapter coverage / versions.
    adapter_errors: list[str] = []
    result_adapters = results.get("adapters", {})
    adapter_names = list(result_adapters.keys())
    for name in ADAPTER_ORDER:
        meta = result_adapters.get(name)
        if meta is None:
            adapter_errors.append(f"results.json missing adapter {name}")
            continue
        if meta.get("version") != ADAPTER_SPECS[name].version:
            adapter_errors.append(f"results.json adapter {name} version {meta.get('version')} != pin {ADAPTER_SPECS[name].version}")
    for name in adapter_names:
        if name not in ADAPTER_SPECS:
            adapter_errors.append(f"results.json unexpected adapter {name}")
    eval_count = len(cells)
    missing_count = len(recomputed["missing"])
    extra_count = len(recomputed["extra"])
    duplicates = recomputed["duplicates"]
    harness_errors = len(adapter_errors) + len(recomputed["errors"]) + recomputed["unclassified"]

    report_errors = _check_reports_consistency(reports_dir, corpus, cells, recomputed)
    report_errors.extend(oracle_evidence_errors)
    report_errors.extend(adapter_errors)
    report_errors.extend(recomputed["errors"])

    min_info = _check_minimized_evidence(reports_dir, corpus, recomputed["silent_findings"])

    silent_count = len(recomputed["silent_findings"])
    silent_libs = recomputed["libraries_with_silent"]
    oracle_case_count = len(corpus.cases)
    versions_count = len(corpus.openssh_versions)
    oracles_ready = versions_count >= MIN_VERSIONS and all(
        (reports_dir / "oracle-verification.json").is_file() for _ in [0]
    )

    criteria = [
        {
            "id": "S1-corpus-and-oracle",
            "description": "Checked-in JSON corpus covers the 150-case target, has expected values for 3 pinned real OpenSSH versions, and reproduces with zero drift against real ssh -G.",
            "threshold": f"cases>={MIN_CASES}, versions>={MIN_VERSIONS}, oracle_drift==0",
            "observed": {
                "cases": oracle_case_count,
                "versions": versions_count,
                "queries": sum(len(c.queries) for c in corpus.cases),
                "oracle_drift": len(oracle_drift) if isinstance(oracle_drift, list) else -1,
                "evidence_errors": oracle_evidence_errors,
            },
            "passed": oracle_case_count >= MIN_CASES
            and versions_count >= MIN_VERSIONS
            and oracles_ready
            and isinstance(oracle_drift, list)
            and len(oracle_drift) == 0
            and not oracle_evidence_errors,
        },
        {
            "id": "S2-real-adapters-full-coverage",
            "description": "At least 5 real pinned library adapters evaluated on every case/query/version with no coverage gaps, extra/duplicate cells, or harness errors.",
            "threshold": f"adapters>={MIN_ADAPTERS}, coverage_missing==0, coverage_extra==0, harness_errors==0",
            "observed": {
                "adapters": len([n for n in ADAPTER_ORDER if n in result_adapters and n in ADAPTER_SPECS]),
                "adapter_names": [n for n in ADAPTER_ORDER if n in result_adapters],
                "evaluations": eval_count,
                "coverage_missing": missing_count,
                "coverage_extra": extra_count,
                "duplicate_cells": duplicates,
                "harness_errors": harness_errors,
                "adapter_errors": adapter_errors,
            },
            "passed": len([n for n in ADAPTER_ORDER if n in result_adapters]) >= MIN_ADAPTERS
            and missing_count == 0
            and extra_count == 0
            and duplicates == 0
            and harness_errors == 0
            and eval_count == sum(len(c.queries) for c in corpus.cases) * len(ADAPTER_ORDER) * versions_count,
        },
        {
            "id": "S3-silent-errors-across-libraries",
            "description": "Silent value divergences (oracle accepted, adapter accepted with wrong value, distinct adapter/case/option findings) total >=10 and span >=3 libraries.",
            "threshold": f"silent_findings>={MIN_SILENT_FINDINGS}, libraries_with_silent_findings>={MIN_SILENT_LIBRARIES}",
            "observed": {
                "silent_findings": silent_count,
                "libraries_with_silent_findings": len(silent_libs),
                "libraries": silent_libs,
                "silent_cells": sum(
                    1
                    for c in cells
                    if c.get("status") == "silently_wrong" and not c.get("error_parity")
                ),
                "error_acceptances_excluded": sum(
                    1 for c in cells if c.get("status") == "silently_wrong" and c.get("error_parity")
                ),
            },
            "passed": silent_count >= MIN_SILENT_FINDINGS and len(silent_libs) >= MIN_SILENT_LIBRARIES,
        },
        {
            "id": "S4-classification-and-reports",
            "description": "Every cell is classified; every documented_gap cell cites prior art in the manifest; divergence matrix/summary artifacts are consistent with recomputed counts.",
            "threshold": "unclassified_cells==0, missing_citations==0, report_consistency_errors==0",
            "observed": {
                "classified_cells": eval_count - recomputed["unclassified"],
                "unclassified_cells": recomputed["unclassified"],
                "documented_gap_cells": sum(1 for c in cells if c.get("status") == "documented_gap"),
                "missing_citations": recomputed["missing_citations"],
                "report_consistency_errors": len(report_errors),
                "report_errors_sample": report_errors[:10],
            },
            "passed": recomputed["unclassified"] == 0 and recomputed["missing_citations"] == 0 and not report_errors,
        },
        {
            "id": "S5-minimized-reproducers",
            "description": "At least 10 distinct silent findings have minimized config reproducers verified to preserve OpenSSH 10.2p1 values while the adapter still diverges.",
            "threshold": f"verified_minimized>={MIN_VERIFIED_MINIMIZED}, unverified_minimized==0",
            "observed": {
                "minimized_entries": len(min_info["entries"]),
                "verified_minimized": min_info["verified"],
                "unverified_minimized": min_info["unverified"],
                "distinct_silent_findings_covered": min_info["covered_findings"],
                "integrity_errors": min_info["errors"][:10],
            },
            "passed": min_info["verified"] >= MIN_VERIFIED_MINIMIZED
            and min_info["unverified"] == 0
            and not min_info["errors"]
            and min_info["covered_findings"] >= MIN_VERIFIED_MINIMIZED,
        },
    ]

    kill_criteria = [
        {
            "id": "K1-fewer-than-10-silent-errors",
            "description": "Proposal kill: fewer than 10 silent errors in total (distinct adapter/case/option silent value findings).",
            "observed": {"silent_findings": silent_count},
            "triggered": silent_count < MIN_SILENT_FINDINGS,
        },
        {
            "id": "K2-fewer-than-3-libraries",
            "description": "Fewer than 3 distinct libraries exhibit a silent value divergence.",
            "observed": {"libraries_with_silent_findings": len(silent_libs), "libraries": silent_libs},
            "triggered": len(silent_libs) < MIN_SILENT_LIBRARIES,
        },
    ]

    all_success_passed = all(c["passed"] for c in criteria)
    kill_triggered = any(k["triggered"] for k in kill_criteria)
    gate_passed = all_success_passed and not kill_triggered

    gate = {
        "schema": "sshconf-vectors/gate/v1",
        "criteria": criteria,
        "kill_criteria": kill_criteria,
        "all_success_passed": all_success_passed,
        "kill_triggered": kill_triggered,
        "gate_passed": gate_passed,
        "corpus_sha256": corpus_sha,
        "prior_art_verified": manifest.get("verified"),
        "openssh_versions": list(corpus.openssh_versions),
        "pinned_adapters": {name: ADAPTER_SPECS[name].version for name in ADAPTER_ORDER},
    }

    live_errors: list[str] = []
    if args.live_verify:
        full_errors, live_drift = _live_verify_full(corpus, manifest, results)
        live_errors.extend(full_errors)
        if live_drift:
            live_errors.extend(f"live oracle drift: {d}" for d in live_drift[:20])
        live_errors.extend(_live_verify_minimized(min_info, corpus, manifest))

    if not live_errors:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(gate, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    mode = "live-verified" if args.live_verify else "checked-in evidence"
    print(f"gate check ({mode}): gate_passed={gate_passed} all_success_passed={all_success_passed} kill_triggered={kill_triggered}")
    for crit in criteria:
        print(f"  [{'PASS' if crit['passed'] else 'FAIL'}] {crit['id']}: {json.dumps(crit['observed'], ensure_ascii=False)}")
    for kill in kill_criteria:
        print(f"  [{'TRIGGERED' if kill['triggered'] else 'ok'}] {kill['id']}: {json.dumps(kill['observed'], ensure_ascii=False)}")
    if args.live_verify:
        if live_errors:
            print(f"  LIVE VERIFICATION FAILED ({len(live_errors)} errors):", file=sys.stderr)
            for err in live_errors[:20]:
                print(f"    {err}", file=sys.stderr)
            return 1
        print(
            f"  live verification passed: oracle drift=0, all {eval_count} cells matched reports/results.json, "
            f"{min_info['verified']} minimized reproducers reproduced live"
        )
    if not gate_passed:
        return 1
    return 0 if not live_errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
