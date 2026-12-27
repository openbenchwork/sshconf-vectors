# GATE.md — pre-registered gate for sshconf-vectors

Source proposal: `proposals/batch-04-claude.md` §3 "sshconf-vectors".

Gate protocol: `/home/moy/workspaces/proposals/GATE_PROTOCOL.md` (v2, gated).
Criteria are pre-registered here before any public repo, push, tag, or release.
All criteria are locally decidable from checked-in corpus/reports plus real
local tool runs (pinned OpenSSH + real library adapters). External clauses from
the proposal ("5 upstream reports", "2 projects adopting the vectors", and
"no maintainer engagement within 6 weeks") are **not** gate criteria; they are
post-release distribution goals listed separately below.

## Success criteria (all must pass)

| ID | Description | Threshold | Exact check |
|---|---|---|---|
| `S1-corpus-and-oracle` | Checked-in JSON corpus covers the proposal's 150-case target, carries expected effective values from three pinned real OpenSSH versions (`ssh -G`), and reproduces with zero drift against live pinned OpenSSH. | `cases >= 150`, `versions >= 3`, `oracle_drift == 0` | `uv run python experiments/check_gate.py` (reads `corpus/cases.json`, `reports/oracle-verification.json`; with `--live-verify` reruns real `ssh -G` for all cases/versions) |
| `S2-real-adapters-full-coverage` | At least 5 real pinned library adapters (paramiko 5.1.0, asyncssh 2.25.0, kevinburke/ssh_config v1.6.0, ssh2-config 0.1.0, russh-config 0.67.0) run over the full corpus for every pinned OpenSSH version with no harness/coverage errors. | `adapters >= 5`, `coverage_missing == 0`, `coverage_extra == 0`, `harness_errors == 0`, each adapter version equals pin | `uv run python experiments/check_gate.py` (recomputes expected cell set from corpus × adapters × versions against `reports/results.json`; `--live-verify` also runs the adapters) |
| `S3-silent-errors-across-libraries` | Silent value divergences (OpenSSH accepts and exits 0; adapter succeeds and returns at least one wrong asserted value after canonicalization) are found in at least 3 distinct libraries and total at least 10 distinct `(adapter, case, option)` findings. (Error-parity lenience is reported separately and not counted here.) | `silent_findings >= 10`, `libraries_with_silent_findings >= 3` | `uv run python experiments/check_gate.py` (recomputed from `reports/results.json` cells with `status == silently_wrong`, `error_parity == false`, diff kind `value`) |
| `S4-classification-and-reports` | Every evaluated cell is classified into exactly one of `correct`, `documented_gap`, `clean_refusal`, `silently_wrong`, `unsupported`; every `documented_gap` cell cites a prior-art entry present in `corpus/prior_art.json`; divergence matrix JSON/CSV/Markdown and summary artifacts are internally consistent with recomputed counts. | `unclassified_cells == 0`, `missing_citations == 0`, `report_consistency_errors == 0` | `uv run python experiments/check_gate.py` (recomputes counts from `reports/results.json` and cross-checks `summary.json`, `summary.csv`, `divergence-matrix.json`, `divergence-matrix.csv`, `matrix.md`, `summary.md`, `corpus/prior_art.json`) |
| `S5-minimized-reproducers` | At least 10 distinct silent findings have minimized config reproducers that are verified to preserve OpenSSH 10.2p1 asserted values exactly while the adapter still diverges. | `verified_minimized >= 10`, `unverified_minimized == 0` | `uv run python experiments/check_gate.py` (verifies checked-in `reports/minimized/index.json` and files; with `--live-verify` reruns real OpenSSH 10.2p1 + real adapters on each minimized config) |

## Kill criteria (any triggered ⇒ gate fails, count = 0)

| ID | Description | Trigger condition | Exact check |
|---|---|---|---|
| `K1-fewer-than-10-silent-errors` | Proposal kill: fewer than 10 silent errors in total. | `silent_findings < 10` | `uv run python experiments/check_gate.py` |
| `K2-fewer-than-3-libraries` | Local equivalent of the proposal success bar: fewer than 3 libraries exhibit a silent value divergence. | `libraries_with_silent_findings < 3` | `uv run python experiments/check_gate.py` |

Proposal text removed as external/human and therefore not gated: "5 upstream
reports" and "2 projects adopting the vectors", and the proposal kill clause
"no maintainer engagement within 6 weeks of reporting".

## Gate decision rule

- `gate_passed = all_success_passed and not kill_triggered`.
- `reports/gate.json` is the machine-readable result:
  `criteria[{id, description, threshold, observed, passed}]`,
  `kill_criteria[{id, description, observed, triggered}]`,
  `all_success_passed`, `kill_triggered`, `gate_passed`.
- If `gate_passed` is false: do **not** create/push a public repo, tag, or
  release; report NOT RELEASED with observed values vs thresholds.
- Only when `gate_passed` is true: create the public repo, run CI green, tag
  `v0.1.0`, publish release.

## Bounded scope and honest notes

- Oracle: upstream portable OpenSSH 9.6p1, 9.9p2, 10.2p1 built from pinned
  tarballs (SHA-256 pinned in `experiments/build_openssh.sh`) inside a
  digest-pinned `ubuntu:24.04` container, executed with `--network none`,
  read-only `/etc/ssh/ssh_config` neutralized, isolated `HOME`.
- Adapters: 5 of the 6 libraries named in the proposal MVP. Ruby `net-ssh` is
  not implemented in v0.1.0 (no Ruby toolchain on the build host; adapter
  protocol is language-agnostic). This is disclosed, not hidden.
- `Match exec` fixtures are limited by `corpus.py`'s safety validator to
  exactly `/bin/true` and `/bin/false`; oracle containers run with no network.
- Minimized reproducers in v0.1.0 cover all distinct silent `(adapter, case,
  host)` groups (bounded by `--minimize-per-adapter`, default 100).
- "Documented gap" requires a real cited upstream issue/PR verified in
  `corpus/prior_art.json`; all other value divergences are labeled
  `silently_wrong` with the caveat "candidate; not maintainer-confirmed".

## Commands

```bash
# offline gate check (uses checked-in reports + integrity checks)
uv run python experiments/check_gate.py

# live evidence (Docker + built OpenSSH + built adapters required)
bash experiments/build_openssh.sh
bash experiments/setup_adapters.sh
uv run python experiments/run_live.py            # regenerates reports/
uv run python experiments/check_gate.py --live-verify --out .runtime/gate-live.json
```

## Post-release distribution goals (not gated)

- File focused upstream reproducers for candidate silent divergences
  (no automatic issue/PR filing).
- Seek maintainer confirmation and adoption of vectors by SSH libraries,
  editors, and deployment tools.

## Gate result

See `reports/gate.json` (generated by `experiments/check_gate.py`).
