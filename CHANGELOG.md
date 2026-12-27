# Changelog

## v0.1.0 — 2026-12-27

First public release. Gate-first (pre-registered criteria in `GATE.md`):
`gate_passed: true` (`reports/gate.json`), no kill criteria triggered.

### Added
- **Corpus**: 151 checked-in `ssh_config` cases / 204 host queries in
  `corpus/cases.json` with expected effective values generated from three
  pinned real OpenSSH versions (`9.6p1`, `9.9p2`, `10.2p1`) built from
  SHA-256-pinned upstream tarballs in a digest-pinned `ubuntu:24.04` image.
  Coverage: Host wildcards/negations/case/brackets/commas, globals, first-value
  vs list options (`IdentityFile`, `LocalForward`, `RemoteForward`, `SendEnv`,
  `CertificateFile`, `ProxyJump`), `Include` (relative/tilde/absolute/glob/
  nested/missing/inside Host/inside Match), `Match` (all/host/originalhost/
  user/localuser/exec/final/canonical, negation, comma lists, multi-criteria),
  quoting/comments/CRLF/whitespace/no-continuation, case-insensitivity,
  `IgnoreUnknown`/unknown/invalid values, `%` tokens, realistic configs, and
  12 error-parity cases.
- **Oracle harness**: sandboxed `ssh -G` runner (`docker --network none`, uid
  1000, `--cap-drop ALL`, `no-new-privileges`, empty system config, `env -i`);
  corpus loader safety scanner limiting `Match exec` to `/bin/true` and
  `/bin/false`; `corpus` regeneration and drift checks.
- **Real library adapters** (uniform JSON CLI, `--batch` for Python/Node/Rust):
  - Python paramiko 5.1.0 and asyncssh 2.25.0 (two-pass `Match final` flow).
  - Go kevinburke/ssh_config v1.6.0 (Go 1.27.5, static binary in container).
  - Node ssh2-config 0.1.0 (Node v24.24.0, pinned npm tarball SHA-256).
  - Rust russh-config 0.67.0 (Rust 1.101.0, pinned `Cargo.lock`).
- **Classification**: `correct`, `documented_gap`, `clean_refusal`,
  `silently_wrong` (split into silent value divergence vs error acceptance),
  and `unsupported`; semantic normalization for home paths, booleans, forward
  endpoints, late `%` tokens, `none`, and version-dependent default identity
  lists; explicit oracle quirk for OpenSSH 9.9p2 `compression UNKNOWN`.
- **Prior-art manifest** (`corpus/prior_art.json`, 8 verified entries):
  paramiko #2361/#1609/#2726, kevinburke #2, skiff #76 facets.
- **Reports**: `results.json`, `summary.{json,csv,md}`, deterministic
  `divergence-matrix.{json,csv}`, `matrix.md`, `version-differences.json`,
  `oracle-verification.json`, `minimized/` (76 verified ddmin reproducers,
  318 → 188 lines), `gate.json`, and narrative `findings.md`.
- **Gate**: `GATE.md` + `experiments/check_gate.py` (offline evidence
  integrity checks and `--live-verify` full rerun of OpenSSH, adapters, and
  minimized reproducers).
- **Packaging/CI**: `pyproject.toml`, `uv.lock`, `uv build`, ruff, offline +
  live pytest suites, GitHub Actions workflow with cached toolchains and
  report-drift check, Apache-2.0 license.

### Results snapshot
- 3060 evaluations (204 queries × 5 adapters × 3 OpenSSH versions).
- Status cells: 2086 correct, 102 documented gap, 455 clean refusal,
  327 silently wrong (228 silent value + 99 error acceptance), 90 unsupported.
- **89 distinct silent value findings across all 5 libraries** (5/5).
- 76/76 minimized reproducers verified live, covering 87 distinct silent
  findings.
- Oracle/version findings: 9.9p2 `Compression yes` → `UNKNOWN` dump bug;
  `ProxyJump jump1, jump2` accepted only by 10.2p1; default IdentityFile sets
  and ciphers/kex/ipqos/warnweakcrypto differ across versions (192 full-output
  cells, 8 asserted).

### Known limitations
- Ruby `net-ssh` (6th proposed adapter) not implemented (no Ruby toolchain).
- Linux/amd64 only; no positive canonicalization/DNS paths; `ssh -G` config
  semantics only (no connections/keys/auth); candidate findings are not
  maintainer-confirmed; no upstream reports filed.
