#!/usr/bin/env python3
"""Run the live suite against pinned OpenSSH and real library adapters.

Writes deterministic JSON/CSV/Markdown reports under --out-dir (default:
reports/). Requires Docker, built OpenSSH binaries (.runtime/openssh via
experiments/build_openssh.sh), and built adapters (.runtime/adapters via
experiments/setup_adapters.sh).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sshconf_vectors.adapters import ADAPTER_ORDER, adapter_installed_version  # noqa: E402
from sshconf_vectors.classify import load_prior_art  # noqa: E402
from sshconf_vectors.corpus import DEFAULT_CORPUS_PATH, load_corpus  # noqa: E402
from sshconf_vectors.minimize import minimize_targets, select_targets  # noqa: E402
from sshconf_vectors.oracle import verify_expected  # noqa: E402
from sshconf_vectors.reporting import write_reports  # noqa: E402
from sshconf_vectors.suite import run_suite  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", default=str(ROOT / "reports"))
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS_PATH))
    parser.add_argument("--prior-art", default=str(ROOT / "corpus" / "prior_art.json"))
    parser.add_argument("--adapters", default=",".join(ADAPTER_ORDER))
    parser.add_argument("--skip-oracle-check", action="store_true")
    parser.add_argument("--summary-only", action="store_true")
    parser.add_argument("--no-minimize", action="store_true", help="skip minimized reproducer generation")
    parser.add_argument("--minimize-per-adapter", type=int, default=100)
    args = parser.parse_args(argv)

    corpus = load_corpus(args.corpus)
    manifest = load_prior_art(args.prior_art)
    adapters = [a for a in args.adapters.split(",") if a]
    t0 = time.monotonic()
    run = run_suite(corpus, adapters=adapters, manifest=manifest)
    elapsed = time.monotonic() - t0

    drift = [] if args.skip_oracle_check else verify_expected(corpus, run.oracle_rows)
    if drift:
        print("checked-in corpus expectations drifted from live OpenSSH:", file=sys.stderr)
        for item in drift[:40]:
            print(f"  {item}", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    corpus_sha = hashlib.sha256(Path(args.corpus).read_bytes()).hexdigest()
    (out_dir / "oracle-verification.json").write_text(
        json.dumps(
            {
                "schema": "sshconf-vectors/oracle-verification/v1",
                "openssh_versions": list(corpus.openssh_versions),
                "cases": len(corpus.cases),
                "queries": sum(len(c.queries) for c in corpus.cases),
                "corpus_sha256": corpus_sha,
                "oracle_drift": drift,
                "verified_exit_codes": "all per-version expected exits matched",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    summary = write_reports(out_dir, corpus, run.cells, manifest, oracle_rows=run.oracle_rows)
    print(
        f"ran {summary['evaluations']} evaluations ({summary['cases']} cases, {summary['queries']} queries, "
        f"{len(adapters)} adapters x {len(corpus.openssh_versions)} OpenSSH versions) in {elapsed:.1f}s"
    )
    for name in adapters:
        row = summary["per_adapter"][name]
        print(
            f"  {name:24s} {row['version']:8s} correct={row['correct']:4d} doc={row['documented_gap']:3d} "
            f"refuse={row['clean_refusal']:3d} silent_value={row['silent_value_divergence']:3d} "
            f"error_accept={row['error_acceptance']:3d} unsupported={row['unsupported']:3d}"
        )
    if not args.summary_only:
        if args.no_minimize:
            if (out_dir / "minimized").exists():
                import shutil

                shutil.rmtree(out_dir / "minimized")
        else:
            targets = select_targets(corpus, run.cells, run.oracle_rows, per_adapter=args.minimize_per_adapter)
            t1 = time.monotonic()
            index = minimize_targets(targets, out_dir)
            print(
                f"minimized {index['count']}/{len(index['entries'])} reproducers "
                f"({sum(e['original_lines'] for e in index['entries'])} -> "
                f"{sum(e['minimized_lines'] for e in index['entries'])} lines) in {time.monotonic() - t1:.1f}s"
            )
        print(f"wrote reports to {out_dir}")
    print(json.dumps({n: adapter_installed_version(n) for n in adapters}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
