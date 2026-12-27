# AGENTS.md — sshconf-vectors

Project-local rules for agents. Workspace/host rules live one level up.

## What this is

Shared `ssh_config` conformance corpus + differential harness. Real OpenSSH
`ssh -G` (pinned 9.6p1, 9.9p2, 10.2p1) is the oracle; five real adapters
(paramiko 5.1.0, asyncssh 2.25.0, kevinburke/ssh_config v1.6.0, ssh2-config
0.1.0, russh-config 0.67.0) are compared per case/query/version. Gate-first
project: see `GATE.md`; result is `reports/gate.json`.

## Commands

```bash
uv sync
bash experiments/build_openssh.sh      # Docker needed; builds pinned ssh into .runtime/openssh
bash experiments/setup_adapters.sh     # downloads Node/Go/Rust + builds adapters into .runtime/
uv run sshconf-vectors versions
uv run sshconf-vectors validate
uv run sshconf-vectors check-oracle
uv run python experiments/run_live.py  # regenerates reports/ (incl. 76 minimized reproducers)
uv run python experiments/check_gate.py
uv run python experiments/check_gate.py --live-verify --out .runtime/gate-live.json
uv run ruff check .
uv run pytest -m "not live"            # offline, no Docker/toolchains needed
uv run pytest -m live                  # needs Docker + built openssh + adapters
uv build
```

## Layout

- `corpus/cases.json` — 151 cases with oracle-generated expectations (do NOT hand-edit expected values; use `sshconf-vectors regenerate-corpus`).
- `corpus/prior_art.json` — verified upstream citations + case selectors. Only add entries for issues/PRs you actually checked; record `verified` date and state.
- `src/sshconf_vectors/` — corpus schema/safety, oracle runner, adapters runner, normalization, classification, reporting, ddmin minimizer, suite, CLI.
- `adapters/{python,node,go,rust}/` — real library CLI wrappers; `experiments/setup_adapters.sh` pins toolchains and checksums.
- `experiments/` — `build_openssh.sh`, `setup_adapters.sh`, `run_live.py`, `check_gate.py`.
- `reports/` — generated evidence (`results.json`, `summary.*`, `divergence-matrix.*`, `matrix.md`, `version-differences.json`, `minimized/`, `oracle-verification.json`, `gate.json`) + hand-written `findings.md`.
- `tests/` — offline unit tests; `test_live.py` is marked `live`.
- `.runtime/` — git-ignored toolchains, OpenSSH binaries, adapter binaries, scratch.

## Invariants (do not break)

- **Safety**: fixtures may contain `Match exec` only with exact commands `/bin/true` or `/bin/false`; no non-`none` `ProxyCommand`/`LocalCommand`/`RemoteCommand`. `corpus.py:scan_safe_text` enforces this; never loosen it without explicit human approval. Oracle runs in `docker --network none` as uid 1000 with `env -i` and isolated `/home/ubuntu`; no host network or secrets.
- **No hand-edited numbers**: report numbers come from `experiments/run_live.py`; gate values from `experiments/check_gate.py`. Do not edit `reports/gate.json` or `corpus/cases.json` expectations by hand.
- **Honesty**: `documented_gap` requires a verified citation in `prior_art.json`; uncited mismatches are `silently_wrong` candidates (not maintainer-confirmed). Keep `error_parity` lenience separate from silent value divergence. Do not claim upstream filing or adoption.
- **Oracle quirk**: `ORACLE_VALUE_QUIRKS[("9.9p2","compression","UNKNOWN")] = ["yes"]` documents the upstream 9.9p2 `ssh -G` dump bug. Keep raw expected snapshot `UNKNOWN`; do not hide it in corpus.
- **Go adapter home**: library resolves Includes via passwd home, so `go-adapter` runs in a `--network none` container with fixture home `/home/ubuntu`. Python/Node/Rust adapters run on host with per-request HOME/USER/LOGNAME=ubuntu. Keep alignment if changing runners.
- **Python adapter batch**: reads stdin fully before processing because paramiko `Match exec` (`invoke.run`) can consume the inherited pipe.
- **No automatic upstream filing**; no services/timers/ports/secrets; no paid APIs.

## Current state (v0.1.0)

- Gate passed (5/5 success criteria, 0 kills): 151 cases, 204 queries, 3060 cells, 89 distinct silent value findings across 5 libraries, 76/76 minimized reproducers verified; documented gaps 102 cells; error acceptances 99 cells (separate).
- 5 of 6 proposed adapters; Ruby `net-ssh` not attempted (no Ruby toolchain).
- Reports deterministic; CI offline job runs offline tests + offline gate check + build; live job builds pinned tools, runs live tests, regenerates reports into `reports-check/` and diffs, runs live gate verification.
- When editing a fixture/prior-art case, rerun `run_live.py` (needs Docker + built tools) and `check_gate.py`, and commit regenerated reports + gate.json together.
