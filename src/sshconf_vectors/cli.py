"""Command-line interface for sshconf-vectors."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import sys
from pathlib import Path

from . import OPENSSH_VERSIONS, SCHEMA_CORPUS, __version__
from .adapters import (
    ADAPTER_ORDER,
    ADAPTER_SPECS,
    AdapterUnavailable,
    adapter_available,
    adapter_installed_version,
)
from .classify import load_prior_art
from .corpus import DEFAULT_CORPUS_PATH, PROJECT_ROOT, Case, Corpus, Query, load_corpus, save_corpus
from .oracle import OracleUnavailable, extract_expected, run_oracle, verify_expected
from .reporting import write_reports
from .suite import run_suite

DEFAULT_PRIOR_ART = PROJECT_ROOT / "corpus" / "prior_art.json"
DEFAULT_REPORTS = PROJECT_ROOT / "reports"


def _load_manifest(path: str) -> dict:
    return load_prior_art(path)


def cmd_versions(args: argparse.Namespace) -> int:
    print(f"sshconf-vectors {__version__}")
    print(f"pinned OpenSSH (upstream portable): {', '.join(OPENSSH_VERSIONS)}")
    for name in ADAPTER_ORDER:
        spec = ADAPTER_SPECS[name]
        installed = adapter_installed_version(name)
        state = f"installed {installed}" if installed else "not built/available"
        print(f"adapter {name:24s} {spec.language:8s} pinned {spec.version:8s} ({state})")
    try:
        corpus = load_corpus(args.corpus)
        print(f"corpus: {len(corpus.cases)} cases, {sum(len(c.queries) for c in corpus.cases)} queries -> {args.corpus}")
    except Exception as exc:  # noqa: BLE001
        print(f"corpus error: {exc}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    corpus = load_corpus(args.corpus)
    rows = []
    for case in corpus.cases:
        if args.tag and args.tag not in case.tags:
            continue
        rows.append({"id": case.id, "title": case.title, "tags": list(case.tags), "queries": [q.host for q in case.queries]})
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
    else:
        for row in rows:
            print(f"{row['id']:44s} {row['title']}  [{','.join(row['tags'])}]")
        print(f"{len(rows)} cases", file=sys.stderr)
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    corpus = load_corpus(args.corpus)
    try:
        case = corpus.get(args.case)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(case.to_json(), indent=2, ensure_ascii=False))
        return 0
    print(f"# {case.id}: {case.title}")
    print(f"tags: {', '.join(case.tags)}")
    if case.notes:
        print(f"notes: {case.notes}")
    print(f"asserts: {', '.join(case.asserts) or '(none)'}")
    if case.is_error():
        print(f"expect_exit: {case.expect_exit}")
    for rel, content in sorted(case.files.items()):
        print(f"\n--- {rel} ---")
        print(content, end="" if content.endswith("\n") else "\n")
    for query in case.queries:
        print(f"\nquery host: {query.host}")
        for version in corpus.openssh_versions:
            expected = query.expected.get(version, {})
            print(f"  {version}: {json.dumps(expected, ensure_ascii=False)}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    corpus = load_corpus(args.corpus)
    manifest = _load_manifest(args.prior_art)
    print(
        f"valid corpus: {len(corpus.cases)} cases, {sum(len(c.queries) for c in corpus.cases)} queries, "
        f"{len(corpus.openssh_versions)} OpenSSH versions; {len(manifest.get('entries', []))} prior-art entries; "
        "all fixtures passed the safe-exec allowlist"
    )
    return 0


def _select_cases(corpus: Corpus, case_ids: list[str] | None) -> tuple[Case, ...]:
    if not case_ids:
        return corpus.cases
    selected = []
    for cid in case_ids:
        try:
            selected.append(corpus.get(cid))
        except KeyError:
            raise SystemExit(f"unknown case id: {cid}")
    return tuple(selected)


def cmd_oracle(args: argparse.Namespace) -> int:
    corpus = load_corpus(args.corpus)
    cases = _select_cases(corpus, args.case)
    versions = tuple(args.version) if args.version else corpus.openssh_versions
    rows = run_oracle(cases, versions=versions)
    out = []
    for version in versions:
        for case in cases:
            for query in case.queries:
                row = rows[(version, case.id, query.host)]
                out.append(
                    {
                        "version": version,
                        "case": case.id,
                        "host": query.host,
                        "exit_code": row.exit_code,
                        "options": row.options if args.full else extract_expected(row.options, case.asserts),
                        "stderr_head": row.stderr.splitlines()[:2] if row.exit_code != 0 else [],
                    }
                )
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_check_oracle(args: argparse.Namespace) -> int:
    corpus = load_corpus(args.corpus)
    cases = _select_cases(corpus, args.case)
    rows = run_oracle(cases)
    drift = verify_expected(corpus if not args.case else dataclasses.replace(corpus, cases=cases), rows)
    if drift:
        print(f"oracle drift: {len(drift)} problems", file=sys.stderr)
        for item in drift[:50]:
            print(f"  {item}", file=sys.stderr)
        return 1
    print(f"oracle matches checked-in expectations: {len(corpus.cases)} cases x {len(corpus.openssh_versions)} versions, 0 drift")
    return 0


def cmd_regenerate_corpus(args: argparse.Namespace) -> int:
    corpus = load_corpus(args.corpus)
    rows = run_oracle(corpus.cases)
    new_cases: list[Case] = []
    errors: list[str] = []
    for case in corpus.cases:
        new_queries: list[Query] = []
        for query in case.queries:
            expected: dict[str, dict[str, list[str]]] = {}
            for version in corpus.openssh_versions:
                row = rows[(version, case.id, query.host)]
                want_exit = case.expected_exit(version)
                if want_exit != 0:
                    if row.exit_code == 0:
                        errors.append(f"{case.id} [{query.host}] {version}: declared exit {want_exit}, oracle exited 0")
                    expected[version] = {}
                else:
                    if row.exit_code != 0:
                        errors.append(f"{case.id} [{query.host}] {version}: oracle exited {row.exit_code}: {row.stderr[:200]}")
                        continue
                    expected[version] = extract_expected(row.options, case.asserts)
            new_queries.append(Query(host=query.host, expected=expected))
        new_cases.append(dataclasses.replace(case, queries=tuple(new_queries)))
    if errors:
        for err in errors[:30]:
            print(err, file=sys.stderr)
        print(f"{len(errors)} oracle/expect_exit mismatches; corpus not updated", file=sys.stderr)
        return 1
    updated = Corpus(cases=tuple(new_cases), openssh_versions=corpus.openssh_versions, schema=corpus.schema)
    out = Path(args.out) if args.out else Path(args.corpus)
    save_corpus(updated, out)
    print(f"updated expectations for {len(updated.cases)} cases from {', '.join(updated.openssh_versions)} -> {out}")
    return 0


def cmd_adapters(args: argparse.Namespace) -> int:
    rows = []
    for name in ADAPTER_ORDER:
        spec = ADAPTER_SPECS[name]
        rows.append(
            {
                "name": name,
                "language": spec.language,
                "library": spec.library,
                "pinned_version": spec.version,
                "available": adapter_available(name),
                "installed_version": adapter_installed_version(name),
                "note": spec.note,
            }
        )
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
    else:
        for row in rows:
            state = "available" if row["available"] else "unavailable"
            print(f"{row['name']:24s} {row['language']:8s} {row['pinned_version']:8s} {state:11s} {row['library']}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    corpus = load_corpus(args.corpus)
    manifest = _load_manifest(args.prior_art)
    cases = _select_cases(corpus, args.case)
    adapters = [a for a in (args.adapter or ADAPTER_ORDER)]
    for name in adapters:
        if name not in ADAPTER_SPECS:
            raise SystemExit(f"unknown adapter: {name}")
    versions = tuple(args.version) if args.version else corpus.openssh_versions
    run = run_suite(corpus, adapters=adapters, versions=versions, cases=cases, manifest=manifest)
    drift = verify_expected(corpus if not args.case else dataclasses.replace(corpus, cases=cases), run.oracle_rows)
    if drift and not args.allow_drift:
        print(f"oracle drift detected: {len(drift)} problems (use --allow-drift to ignore for exploration)", file=sys.stderr)
        for item in drift[:10]:
            print(f"  {item}", file=sys.stderr)
        return 1
    summary = None
    if args.out:
        dry_corpus = corpus if not args.case else dataclasses.replace(corpus, cases=cases)
        summary = write_reports(args.out, dry_corpus, run.cells, manifest, oracle_rows=run.oracle_rows)
    from .reporting import summarize

    dry_corpus = corpus if not args.case else dataclasses.replace(corpus, cases=cases)
    summary = summary or summarize(run.cells, dry_corpus)
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(
            f"{summary['evaluations']} evaluations, {summary['cases']} cases, {summary['queries']} queries, "
            f"{summary['adapters']} adapters, {len(versions)} OpenSSH versions"
        )
        for name in adapters:
            row = summary["per_adapter"][name]
            print(
                f"  {name:24s} correct={row['correct']:4d} doc={row['documented_gap']:3d} "
                f"refuse={row['clean_refusal']:3d} silent_value={row['silent_value_divergence']:3d} "
                f"error_accept={row['error_acceptance']:3d} unsupported={row['unsupported']:3d}"
            )
    return 0


def cmd_minimize(args: argparse.Namespace) -> int:
    from .minimize import MINIMIZE_VERSION, minimize_targets, select_targets

    corpus = load_corpus(args.corpus)
    manifest = _load_manifest(args.prior_art)
    cases = _select_cases(corpus, [args.case])
    if args.adapter not in ADAPTER_SPECS:
        raise SystemExit(f"unknown adapter: {args.adapter}")
    run = run_suite(corpus, adapters=[args.adapter], versions=(MINIMIZE_VERSION,), cases=cases, manifest=manifest)
    targets = select_targets(
        dataclasses.replace(corpus, cases=cases), run.cells, run.oracle_rows, per_adapter=50, version=MINIMIZE_VERSION
    )
    if args.host:
        targets = [t for t in targets if t.host == args.host]
    if not targets:
        print(f"no silent value divergence for {args.adapter} on {args.case} at {MINIMIZE_VERSION}", file=sys.stderr)
        return 1
    out = Path(args.out)
    index = minimize_targets(targets, out)
    print(json.dumps(index, indent=2, ensure_ascii=False))
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    corpus = load_corpus(args.corpus)
    manifest = _load_manifest(args.prior_art)
    corpus_path = Path(args.corpus)
    manifest_path = Path(args.prior_art)
    bundle = {
        "schema": SCHEMA_CORPUS,
        "bundle_version": "v1",
        "tool_version": __version__,
        "openssh_versions": list(corpus.openssh_versions),
        "case_count": len(corpus.cases),
        "query_count": sum(len(c.queries) for c in corpus.cases),
        "corpus_sha256": hashlib.sha256(corpus_path.read_bytes()).hexdigest(),
        "prior_art_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "pinned_adapters": {name: ADAPTER_SPECS[name].version for name in ADAPTER_ORDER},
        "corpus": corpus.to_json(),
        "prior_art": manifest,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out} ({bundle['case_count']} cases, {bundle['query_count']} queries, OpenSSH {', '.join(corpus.openssh_versions)})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sshconf-vectors", description="Shared ssh_config conformance corpus and library comparison harness.")
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS_PATH), help="path to corpus JSON")
    parser.add_argument("--prior-art", default=str(DEFAULT_PRIOR_ART), help="path to prior-art manifest JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("versions", help="show pinned OpenSSH/adapter versions and corpus stats")
    p.set_defaults(func=cmd_versions)

    p = sub.add_parser("list", help="list corpus cases")
    p.add_argument("--tag")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("show", help="show one case with fixtures and expected values")
    p.add_argument("case")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("validate", help="validate corpus schema, safety allowlist and prior-art manifest (offline)")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("oracle", help="run real pinned OpenSSH ssh -G on cases (Docker required)")
    p.add_argument("--case", action="append")
    p.add_argument("--version", action="append", choices=list(OPENSSH_VERSIONS))
    p.add_argument("--full", action="store_true", help="print all effective options, not only asserted keys")
    p.set_defaults(func=cmd_oracle)

    p = sub.add_parser("check-oracle", help="verify checked-in expected values against live ssh -G")
    p.add_argument("--case", action="append")
    p.set_defaults(func=cmd_check_oracle)

    p = sub.add_parser("regenerate-corpus", help="fill expected values from live ssh -G")
    p.add_argument("--out")
    p.set_defaults(func=cmd_regenerate_corpus)

    p = sub.add_parser("adapters", help="show adapter availability and versions")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_adapters)

    p = sub.add_parser("run", help="run oracle + adapters over cases and print/save results (live)")
    p.add_argument("--adapter", action="append", choices=list(ADAPTER_ORDER))
    p.add_argument("--case", action="append")
    p.add_argument("--version", action="append", choices=list(OPENSSH_VERSIONS))
    p.add_argument("--out", help="write reports to this directory")
    p.add_argument("--json", action="store_true")
    p.add_argument("--allow-drift", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("minimize", help="minimize one silent divergence for a case (live)")
    p.add_argument("--adapter", required=True, choices=list(ADAPTER_ORDER))
    p.add_argument("--case", required=True)
    p.add_argument("--host")
    p.add_argument("--out", default=str(PROJECT_ROOT / ".runtime" / "minimized"))
    p.set_defaults(func=cmd_minimize)

    p = sub.add_parser("bundle", help="write a versioned JSON corpus bundle (offline)")
    p.add_argument("--out", default=str(PROJECT_ROOT / "dist" / "sshconf-vectors-corpus-v1.json"))
    p.set_defaults(func=cmd_bundle)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OracleUnavailable, AdapterUnavailable) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
