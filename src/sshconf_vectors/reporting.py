"""Deterministic report generation from classified suite results."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from . import SCHEMA_RESULTS
from .adapters import ADAPTER_ORDER, ADAPTER_SPECS
from .classify import STATUSES, CellResult, aggregate_status
from .corpus import Corpus
from .oracle import OracleRow

STATUS_CODES = {
    "correct": "ok",
    "documented_gap": "doc",
    "clean_refusal": "refuse",
    "silently_wrong": "WRONG",
    "unsupported": "unsup",
}


def summarize(cells: list[CellResult], corpus: Corpus) -> dict:
    per_adapter: dict[str, dict] = {}
    for name in ADAPTER_ORDER:
        adapter_cells = [c for c in cells if c.adapter == name]
        counts = Counter(c.status for c in adapter_cells)
        silent_value = sum(
            1 for c in adapter_cells if c.status == "silently_wrong" and not c.error_parity
        )
        error_acceptance = sum(
            1 for c in adapter_cells if c.status == "silently_wrong" and c.error_parity
        )
        cases_with_divergence = sorted({c.case_id for c in adapter_cells if c.status != "correct"})
        per_adapter[name] = {
            "version": adapter_cells[0].adapter_version if adapter_cells else ADAPTER_SPECS[name].version,
            "evaluations": len(adapter_cells),
            "correct": counts.get("correct", 0),
            "documented_gap": counts.get("documented_gap", 0),
            "clean_refusal": counts.get("clean_refusal", 0),
            "silently_wrong": counts.get("silently_wrong", 0),
            "unsupported": counts.get("unsupported", 0),
            "silent_value_divergence": silent_value,
            "error_acceptance": error_acceptance,
            "cases_with_divergence": len(cases_with_divergence),
            "cases_with_silent_value_divergence": len(
                {c.case_id for c in adapter_cells if c.status == "silently_wrong" and not c.error_parity}
            ),
            "documented_gap_prior_art": sorted(
                {p for c in adapter_cells if c.status == "documented_gap" for p in c.prior_art}
            ),
        }
    totals = Counter(c.status for c in cells)
    total_silent_value = sum(
        1 for c in cells if c.status == "silently_wrong" and not c.error_parity
    )
    total_error_acceptance = sum(1 for c in cells if c.status == "silently_wrong" and c.error_parity)
    return {
        "schema": SCHEMA_RESULTS,
        "openssh_versions": list(corpus.openssh_versions),
        "cases": len(corpus.cases),
        "queries": sum(len(c.queries) for c in corpus.cases),
        "adapters": len(per_adapter),
        "evaluations": len(cells),
        "status_totals": {s: totals.get(s, 0) for s in STATUSES},
        "silent_value_divergences": total_silent_value,
        "error_acceptances": total_error_acceptance,
        "per_adapter": per_adapter,
    }


def _write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _divergence_rows(cells: list[CellResult]) -> list[dict]:
    rows: list[dict] = []
    for cell in cells:
        if cell.status == "correct":
            continue
        base = {
            "adapter": cell.adapter,
            "adapter_version": cell.adapter_version,
            "case": cell.case_id,
            "host": cell.host,
            "version": cell.version,
            "status": cell.status,
            "tags": list(cell.tags),
            "prior_art": list(cell.prior_art),
            "oracle_exit": cell.oracle_exit,
            "adapter_ok": cell.adapter_ok,
            "error_parity": cell.error_parity,
        }
        if cell.diffs:
            for diff in cell.diffs:
                rows.append(
                    {
                        **base,
                        "key": diff.key,
                        "expected": diff.expected,
                        "actual": diff.actual,
                        "kind": diff.kind,
                        "prior_art": list(diff.prior_art) or list(cell.prior_art),
                        "error": cell.error,
                    }
                )
        else:
            rows.append(
                {
                    **base,
                    "key": "",
                    "expected": [] if cell.error_parity else None,
                    "actual": None,
                    "kind": "error_parity" if cell.error_parity else "refusal",
                    "error": cell.error,
                }
            )
    return rows


def build_version_differences(
    corpus: Corpus, oracle_rows: dict[tuple[str, str, str], OracleRow]
) -> dict:
    """Record full-oracle differences across pinned OpenSSH versions."""
    cases_out: list[dict] = []
    differing_cells = 0
    asserted_differing_cells = 0
    for case in corpus.cases:
        for query in case.queries:
            rows = {v: oracle_rows.get((v, case.id, query.host)) for v in corpus.openssh_versions}
            if any(r is None for r in rows.values()):
                continue
            exits = {v: rows[v].exit_code for v in corpus.openssh_versions}
            if len(set(exits.values())) > 1:
                differing_cells += 1
                cases_out.append(
                    {
                        "case": case.id,
                        "host": query.host,
                        "asserted": list(case.asserts),
                        "exit_codes": exits,
                        "keys": {},
                        "asserted_keys_differ": [k for k in case.asserts if k in {}],
                    }
                )
                continue
            if any(code != 0 for code in exits.values()):
                continue
            all_keys = sorted({k for v in corpus.openssh_versions for k in rows[v].options})
            keys: dict[str, dict[str, list[str]]] = {}
            for key in all_keys:
                values = {v: rows[v].options.get(key, []) for v in corpus.openssh_versions}
                if len({json.dumps(val) for val in values.values()}) > 1:
                    keys[key] = values
            if keys:
                differing_cells += 1
                asserted_diff = [k for k in case.asserts if k in keys]
                if asserted_diff:
                    asserted_differing_cells += 1
                cases_out.append(
                    {
                        "case": case.id,
                        "host": query.host,
                        "asserted": list(case.asserts),
                        "exit_codes": exits,
                        "keys": keys,
                        "asserted_keys_differ": asserted_diff,
                    }
                )
    return {
        "schema": "sshconf-vectors/version-differences/v1",
        "openssh_versions": list(corpus.openssh_versions),
        "cells_with_any_difference": differing_cells,
        "cells_with_asserted_difference": asserted_differing_cells,
        "cells": cases_out,
    }


def write_reports(
    out_dir: str | Path,
    corpus: Corpus,
    cells: list[CellResult],
    manifest: dict,
    *,
    oracle_rows: dict[tuple[str, str, str], OracleRow] | None = None,
) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    summary = summarize(cells, corpus)
    cells_json = [c.to_json() for c in cells]

    results = {
        "schema": SCHEMA_RESULTS,
        "openssh_versions": list(corpus.openssh_versions),
        "cases": len(corpus.cases),
        "queries": summary["queries"],
        "adapters": {
            name: {
                "library": ADAPTER_SPECS[name].library,
                "version": summary["per_adapter"][name]["version"],
                "language": ADAPTER_SPECS[name].language,
                "pinned_version": ADAPTER_SPECS[name].version,
            }
            for name in ADAPTER_ORDER
        },
        "prior_art_entries": len(manifest.get("entries", [])),
        "counts": {
            "status_totals": summary["status_totals"],
            "silent_value_divergences": summary["silent_value_divergences"],
            "error_acceptances": summary["error_acceptances"],
            "per_adapter": summary["per_adapter"],
        },
        "cells": cells_json,
    }
    _write_json(out / "results.json", results)
    _write_json(out / "summary.json", summary)

    with (out / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(
            [
                "adapter",
                "language",
                "library",
                "pinned_version",
                "observed_version",
                "evaluations",
                "correct",
                "documented_gap",
                "clean_refusal",
                "silently_wrong",
                "unsupported",
                "silent_value_divergence",
                "error_acceptance",
                "cases_with_divergence",
                "cases_with_silent_value_divergence",
            ]
        )
        for name in ADAPTER_ORDER:
            spec = ADAPTER_SPECS[name]
            row = summary["per_adapter"][name]
            writer.writerow(
                [
                    name,
                    spec.language,
                    spec.library,
                    spec.version,
                    row["version"],
                    row["evaluations"],
                    row["correct"],
                    row["documented_gap"],
                    row["clean_refusal"],
                    row["silently_wrong"],
                    row["unsupported"],
                    row["silent_value_divergence"],
                    row["error_acceptance"],
                    row["cases_with_divergence"],
                    row["cases_with_silent_value_divergence"],
                ]
            )

    div_rows = _divergence_rows(cells)
    with (out / "divergence-matrix.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(
            [
                "adapter",
                "adapter_version",
                "case",
                "host",
                "version",
                "status",
                "key",
                "expected",
                "actual",
                "kind",
                "prior_art",
                "error",
                "tags",
                "error_parity",
            ]
        )
        for row in div_rows:
            writer.writerow(
                [
                    row["adapter"],
                    row["adapter_version"],
                    row["case"],
                    row["host"],
                    row["version"],
                    row["status"],
                    row["key"],
                    json.dumps(row["expected"], ensure_ascii=False) if row["expected"] is not None else "",
                    json.dumps(row["actual"], ensure_ascii=False) if row["actual"] is not None else "",
                    row["kind"],
                    ";".join(row["prior_art"]),
                    row["error"] or "",
                    ";".join(row["tags"]),
                    "true" if row["error_parity"] else "false",
                ]
            )
    _write_json(
        out / "divergence-matrix.json",
        {
            "schema": "sshconf-vectors/divergence-matrix/v1",
            "rows": div_rows,
        },
    )

    if oracle_rows is not None:
        _write_json(out / "version-differences.json", build_version_differences(corpus, oracle_rows))

    _write_summary_md(out / "summary.md", summary, corpus, manifest)
    _write_matrix_md(out / "matrix.md", corpus, cells)
    return summary


def _write_summary_md(path: Path, summary: dict, corpus: Corpus, manifest: dict) -> None:
    lines: list[str] = []
    lines.append("# sshconf-vectors summary (generated)")
    lines.append("")
    lines.append(
        f"Corpus: **{summary['cases']} cases**, **{summary['queries']} queries**; "
        f"pinned OpenSSH: {', '.join(summary['openssh_versions'])}; "
        f"adapters: {summary['adapters']}; evaluations: **{summary['evaluations']}**."
    )
    lines.append("")
    totals = summary["status_totals"]
    lines.append("| Metric | Count |")
    lines.append("|---|---:|")
    for status in STATUSES:
        lines.append(f"| `{status}` | {totals[status]} |")
    lines.append(f"| silent value divergences (oracle accepted) | {summary['silent_value_divergences']} |")
    lines.append(f"| error acceptances (oracle rejected, adapter accepted) | {summary['error_acceptances']} |")
    lines.append("")
    lines.append("## Per adapter")
    lines.append("")
    lines.append(
        "| Adapter | Language | Version | Evaluations | correct | documented_gap | clean_refusal | "
        "silently_wrong | unsupported | silent value | error acceptance |"
    )
    lines.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name in ADAPTER_ORDER:
        spec = ADAPTER_SPECS[name]
        row = summary["per_adapter"][name]
        lines.append(
            f"| `{name}` | {spec.language} | {row['version']} | {row['evaluations']} | "
            f"{row['correct']} | {row['documented_gap']} | {row['clean_refusal']} | "
            f"{row['silently_wrong']} | {row['unsupported']} | {row['silent_value_divergence']} | "
            f"{row['error_acceptance']} |"
        )
    lines.append("")
    lines.append("## Documented gap citations")
    lines.append("")
    for name in ADAPTER_ORDER:
        row = summary["per_adapter"][name]
        if row["documented_gap_prior_art"]:
            lines.append(f"- `{name}`: " + ", ".join(f"`{p}`" for p in row["documented_gap_prior_art"]))
    lines.append("")
    lines.append(
        f"Prior-art manifest: {len(manifest.get('entries', []))} entries, verified {manifest.get('verified', '?')}. "
        "`silently_wrong` counts include error-parity acceptances only in the breakdown above; "
        "they are configs OpenSSH rejects but the library accepts (lenient parsing), not necessarily bugs."
    )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _write_matrix_md(path: Path, corpus: Corpus, cells: list[CellResult]) -> None:
    by_adapter_case: dict[tuple[str, str], list[str]] = defaultdict(list)
    for cell in cells:
        by_adapter_case[(cell.adapter, cell.case_id)].append(cell.status)
    lines = [
        "# sshconf-vectors divergence matrix (generated)",
        "",
        "Worst status per adapter and case across all queries and pinned OpenSSH versions.",
        "",
        "Legend: `ok` correct, `doc` documented gap, `refuse` clean refusal, `WRONG` silently wrong, `unsup` unsupported.",
        "",
        "| Case | " + " | ".join(f"`{name}`" for name in ADAPTER_ORDER) + " |",
        "|---|" + "|".join("---" for _ in ADAPTER_ORDER) + "|",
    ]
    for case in corpus.cases:
        group = []
        for name in ADAPTER_ORDER:
            statuses = by_adapter_case.get((name, case.id), [])
            status = aggregate_status(statuses)
            group.append(STATUS_CODES[status])
        lines.append(f"| `{case.id}` | " + " | ".join(group) + " |")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
