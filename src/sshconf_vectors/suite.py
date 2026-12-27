"""Run the oracle and adapters over the corpus and classify every cell."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import OPENSSH_VERSIONS, ORACLE_LOCAL_USER
from .adapters import ADAPTER_ORDER, ADAPTER_SPECS, AdapterResult, run_adapters
from .classify import CellResult, classify_expectations, load_prior_art
from .corpus import Case, Corpus
from .normalize import host_home_dirs
from .oracle import OracleRow, run_oracle


@dataclass
class SuiteRun:
    corpus: Corpus
    oracle_rows: dict[tuple[str, str, str], OracleRow]
    adapter_results: dict[str, dict[tuple[str, str], AdapterResult]]
    cells: list[CellResult]
    manifest: dict


def run_suite(
    corpus: Corpus,
    *,
    adapters: list[str] | tuple[str, ...] = ADAPTER_ORDER,
    versions: tuple[str, ...] = OPENSSH_VERSIONS,
    cases: list[Case] | tuple[Case, ...] | None = None,
    manifest: dict | None = None,
    staging_parent: str | Path | None = None,
) -> SuiteRun:
    selected_cases = tuple(cases) if cases is not None else corpus.cases
    manifest = manifest if manifest is not None else load_prior_art()
    oracle_rows = run_oracle(selected_cases, versions=versions, staging_parent=staging_parent)

    adapters = [a for a in ADAPTER_ORDER if a in adapters]
    adapter_results = run_adapters(adapters, selected_cases, staging_parent=staging_parent)

    home_dirs = host_home_dirs()
    cells: list[CellResult] = []
    for adapter_name in adapters:
        spec = ADAPTER_SPECS[adapter_name]
        for case in selected_cases:
            for query in case.queries:
                result = adapter_results[adapter_name][(case.id, query.host)]
                for version in versions:
                    row = oracle_rows[(version, case.id, query.host)]
                    tokens = {
                        "h": (row.options.get("hostname") or [query.host])[0],
                        "n": query.host,
                        "r": (row.options.get("user") or [ORACLE_LOCAL_USER])[0],
                        "p": (row.options.get("port") or ["22"])[0],
                    }
                    cells.append(
                        classify_expectations(
                            adapter_name,
                            result.version or spec.version,
                            case,
                            query,
                            version,
                            query.expected.get(version, {}),
                            result,
                            oracle_exit=row.exit_code,
                            expect_exit=case.expected_exit(version),
                            manifest=manifest,
                            home_dirs=home_dirs,
                            tokens=tokens,
                        )
                    )
    return SuiteRun(
        corpus=corpus,
        oracle_rows=oracle_rows,
        adapter_results=adapter_results,
        cells=cells,
        manifest=manifest,
    )
