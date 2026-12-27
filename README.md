# sshconf-vectors

[![CI](https://github.com/openbenchwork/sshconf-vectors/actions/workflows/ci.yml/badge.svg)](https://github.com/openbenchwork/sshconf-vectors/actions/workflows/ci.yml)

**Shared `ssh_config` conformance corpus judged by real OpenSSH `ssh -G`, across five real libraries.**

`ssh -G` is the oracle. sshconf-vectors materializes each fixture in an isolated
home directory, asks pinned upstream OpenSSH to print the effective configuration
for a queried host, then asks each library adapter for the same options. Every
mismatch is classified against a checked-in prior-art manifest and published as
a reproducible fixture, divergence matrix, and minimized reproducer.

Everything is CPU-only and local: real OpenSSH binaries, pinned open-source
libraries, Docker with `--network none`, and tiny text fixtures. No model
weights, GPUs, paid APIs, or secrets are involved. The methodology deliberately
echoes [ignore-vectors](https://github.com/openbenchwork/ignore-vectors)
(shared fixtures judged by the real reference tool), applied to a different
domain: `ssh_config` parsing instead of `.gitignore` matching.

## Gate status — PASSED (pre-registered)

Criteria were pre-registered in [GATE.md](GATE.md) before any public repo,
push, tag, or release. `reports/gate.json` is generated from real execution
evidence by `experiments/check_gate.py`:

| Criterion | Threshold | Observed | Passed |
|---|---|---|---:|
| `S1-corpus-and-oracle` | cases ≥ 150, versions ≥ 3, oracle drift = 0 | 151 cases, 204 queries, 3 versions, 0 drift | yes |
| `S2-real-adapters-full-coverage` | adapters ≥ 5, no missing/extra cells, no harness errors | 5 adapters, 3060 evaluations, 0 coverage/harness errors | yes |
| `S3-silent-errors-across-libraries` | silent findings ≥ 10 across ≥ 3 libraries | 89 distinct findings across 5 libraries | yes |
| `S4-classification-and-reports` | unclassified = 0, missing citations = 0, report errors = 0 | 3060 classified, 102 documented-gap cells all cited, 0 errors | yes |
| `S5-minimized-reproducers` | verified minimized ≥ 10, unverified = 0 | 76/76 verified, covering 87 distinct silent findings | yes |
| `K1-fewer-than-10-silent-errors` | kill if silent findings < 10 | 89 | not triggered |
| `K2-fewer-than-3-libraries` | kill if libraries with silent findings < 3 | 5 | not triggered |

`gate_passed: true`, `all_success_passed: true`, `kill_triggered: false`.
External proposal clauses (5 upstream reports, 2 adopting projects, maintainer
engagement within 6 weeks) are intentionally **not** gate criteria and were not
used; no upstream issue or PR was filed.

## Snapshot — 2026-12-27

Pinned real tools: **OpenSSH 9.6p1, 9.9p2, 10.2p1** (upstream portable tarballs,
SHA-256 pinned, built in digest-pinned `ubuntu:24.04`), **paramiko 5.1.0** and
**asyncssh 2.25.0** (Python 3.12.13; invoke 3.0.3 for paramiko `Match exec`),
**kevinburke/ssh_config v1.6.0** (Go 1.27.5), **ssh2-config 0.1.0** (Node
v24.24.0), **russh-config 0.67.0** (Rust 1.101.0).

### Corpus

| Metric | Value |
|---|---:|
| JSON cases | **151** |
| Host queries | **204** |
| Pinned OpenSSH versions | **3** (9.6p1, 9.9p2, 10.2p1) |
| Adapters × versions × queries (evaluations) | **3060** |
| Error-parity cases (OpenSSH rejects; valid configs that error) | 12 |
| Version-specific `expect_exit` case | 1 (`ProxyJump jump1, jump2`: rejected by 9.6/9.9, accepted by 10.2) |
| Full-oracle cells differing across versions | 192 (8 on asserted keys) |
| Minimized reproducers verified live | **76 / 76** (318 → 188 lines) |

Coverage includes Host patterns/wildcards/negations and case sensitivity,
options before the first Host, first-value-wins vs list accumulation
(IdentityFile, LocalForward, RemoteForward, SendEnv, CertificateFile,
ProxyJump), Include (relative under `~/.ssh`, tilde, absolute, globs, sorted
order, nested, missing, inside Host, inside Match), Match (all, host,
originalhost, user, localuser, exec `/bin/true`/`/bin/false`, final, canonical,
negation, comma lists, multiple criteria), quoting/comments/CRLF/no line
continuation, keyword/option case-insensitivity, `Key=Value`, `IgnoreUnknown`,
unknown/typo/invalid values, `%h`/`%r` tokens, and realistic multi-file configs.

### Adapter results

| Adapter | Language | Version | Eval | correct | documented gap | clean refusal | silently wrong | unsupported | silent value | error acceptance |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `paramiko` | Python | 5.1.0 | 612 | 484 | 63 | 27 | 38 | 0 | 21 | 17 |
| `asyncssh` | Python | 2.25.0 | 612 | 563 | 0 | 1 | 33 | 15 | 15 | 18 |
| `kevinburke-ssh_config` | Go | v1.6.0 | 612 | 433 | 3 | 87 | 89 | 0 | 51 | 38 |
| `ssh2-config` | Node.js | 0.1.0 | 612 | 323 | 0 | 181 | 108 | 0 | 105 | 3 |
| `russh-config` | Rust | 0.67.0 | 612 | 283 | 36 | 159 | 59 | 75 | 36 | 23 |
| **Total** | | | **3060** | **2086** | **102** | **455** | **327** | **90** | **228** | **99** |

Definitions (full detail in [docs/methodology.md](docs/methodology.md)):

- **silent value divergence** — OpenSSH accepts and exits 0; adapter accepts
  and returns at least one wrong asserted value after canonicalization. `228`
  cells, collapsing (across pinned versions) to **89 distinct
  `(adapter, case, option)` findings across all 5 libraries**. `K1`/`K2` use
  this de-duplicated count.
- **error acceptance** — OpenSSH rejects the config (exit 255) but the adapter
  accepts it (`99` cells). This is lenient parsing, reported separately and not
  counted as a silent value error.
- **documented gap** — a value divergence (or unsupported key in the same cell)
  acknowledged by a cited upstream issue/PR in `corpus/prior_art.json`.
- **clean refusal** — adapter raises/returns an explicit error on a config
  OpenSSH accepts (for example paramiko raising on `Match final all`).
- **unsupported** — the library's public API/model has no field or handler for
  an asserted option (for example `LocalForward` in asyncssh and russh-config).

### Key findings (candidate unless cited)

All uncited findings below are **candidate; not maintainer-confirmed**. No
upstream report was filed.

- **All five libraries silently diverge somewhere; 89 distinct silent findings.**
  Every adapter is correct on the basic controls (literal Host, first-value
  wins, negation, glob-star, simple Include, common Match/exec/final cases).
- **paramiko 5.1.0**: `Include` is never processed (57 documented-gap cells
  across 19 included-file cases; issue #1609 open). `Match final all` raises
  `ConfigParseError` (27 clean-refusal cells across 6 cases; issue #2361 open).
  Trailing `# comments` stay in values (6 documented-gap cells; #2726 open). Beyond citations:
  `SendEnv` and `CertificateFile` keep only the first value, single-quoted
  values keep their quotes, and `Host host[0-9]` is treated as a character
  class via `fnmatch` while OpenSSH treats brackets literally.
- **asyncssh 2.25.0**: Host patterns are matched case-insensitively (3 cases;
  OpenSSH is case-sensitive), `Host alpha,beta` is treated as a two-host list
  (OpenSSH treats commas literally in `Host`, only `Match host` splits commas),
  and a `Match final all` block placed **before** a `Host` block overrides the
  earlier pass's `User` (`alice` → `globalfinal`). `LocalForward`,
  `RemoteForward`, and `StrictHostKeyChecking` are not config handlers and are
  ignored (`unsupported`, documented partial config support).
- **kevinburke/ssh_config v1.6.0 (Go)**: `Host web?` also matches `web`
  (`NewPattern` compiles `?` to regex `.?`); `Host` lines with tab separators
  are not matched; quoted `Include` paths with spaces fail; `Match host` uses
  the alias instead of the resolved `HostName`, ignores comma lists, and treats
  extra criteria as Host patterns (`Match host alpha user bob` matches alpha);
  default `IdentityFile` fallback returns the obsolete `~/.ssh/identity`;
  `#` inside double quotes is truncated. Percent tokens in `HostName` are not
  expanded (documented gap, issue #2 / PR #49 open). `Match` support is partial
  and rejects `final`, `user`, `originalhost`, `localuser`, and `exec` with
  explicit parse errors (clean refusals), despite CHANGELOG v1.5 saying
  `user`/`originalhost`/`localuser` were implemented and README still saying
  Match is unsupported.
- **ssh2-config 0.1.0 (Node, nak2k)**: `Include` is parsed as an inert key and
  never loaded; multi-valued directives keep only the first value
  (`IdentityFile`, `LocalForward`, `RemoteForward`, `SendEnv`,
  `CertificateFile`); `*` in Host patterns does not match zero characters
  (`web*.example.com` misses `web.example.com`); `HostName %h.internal` is not
  expanded; single-quoted values keep quotes; valid quoted values containing
  spaces and inline comments are rejected (clean refusals). It rejects `Match`
  and unknown keywords outright (181 clean refusals).
- **russh-config 0.67.0 (Rust)**: documented (skiff #76) gaps account for 36
  cells: any top-level option/Include before the first Host returns
  `Host not found`, `Include` is ignored, tabs/`Key=Value` are not split, and
  `Match` options are attributed to the preceding Host. Beyond that issue:
  duplicate keys within one Host block are **last**-wins (`User one; User two`
  → `two`; same for `ProxyJump`); quoted values keep their quotes; inline
  comments leak into values; single-quoted values keep quotes; `Host host[0-9]`
  is a globset character class; `HostName %h` stays literal; and
  `StrictHostKeyChecking accept-new` becomes `yes`. Its `HostConfig` exposes
  only 9 fields, so 75 cells assert options the API cannot represent
  (`unsupported`), plus 159 clean refusals (mostly `Host not found`).
- **Oracle/pinning findings**: OpenSSH 9.9p2 has an upstream `ssh -G` dump bug —
  `Compression yes` parses but prints `compression UNKNOWN`
  (`readconf.c:fmt_intarg` lacks `oCompression`; 9.6p1 maps yes→COMP_ZLIB and
  10.2p1 added the case). The corpus records the raw `UNKNOWN`; comparison maps
  it to the semantic `yes` via an explicit quirk table. `ProxyJump jump1, jump2`
  is rejected by 9.6p1/9.9p2 and accepted by 10.2p1. Default `IdentityFile`
  lists differ (9.6 includes `id_dsa`; 9.9/10.2 drop it; 10.2 also drops
  `id_xmss`), and default ciphers/kex/ipqos/warnweakcrypto differ across
  versions (192 full-output cells differ; only 8 asserted cells).
- **Error handling**: leniency differs sharply. `IgnoreUnknown`/unknown-option
  rejection is enforced by OpenSSH, node (clean refusal), and partially
  asyncssh/kevinburke; paramiko, asyncssh, kevinburke, and russh accept unknown
  options or invalid ports/line continuations that OpenSSH rejects
  (`error acceptance`: 17, 18, 38, 3, 23 cells respectively).

### Minimized reproducers

`reports/minimized/index.json` + `reports/minimized/<id>/` hold **76**
line-minimized configs (one per silent `(adapter, case, host)` group, 318 → 188
lines), each verified live: pinned OpenSSH 10.2p1 returns the original asserted
values exactly while the adapter still diverges. Example:
`reports/minimized/kevinburke-ssh_config--host-wildcard-question/home/.ssh/config`
is two lines (`Host web?` / `User qmark`) and reproduces the `?` bug.

## Prior art and honesty

Verified 2026-12-27 against GitHub (see `corpus/prior_art.json`):

- [paramiko #2361](https://github.com/paramiko/paramiko/issues/2361) (open):
  `Match final all` rejected — 27 cells / 6 cases / 9 queries, clean refusals.
- [paramiko #1609](https://github.com/paramiko/paramiko/issues/1609) (open):
  Include unsupported — 57 cells across 18 cases, documented gaps.
- [paramiko #2726](https://github.com/paramiko/paramiko/issues/2726) (open)
  and open fix PR #2749: inline comments kept in values — 6 cells.
- [kevinburke/ssh_config #2](https://github.com/kevinburke/ssh_config/issues/2)
  and [PR #49](https://github.com/kevinburke/ssh_config/pull/49) (open):
  percent-token substitution not implemented — 3 cells.
- [skiff #76](https://github.com/cloudishBenne/skiff/issues/76) (closed with a
  workaround in skiff; `russh-config` unchanged): top-level options/Include
  before Host → `Host not found`; no Include support; single-space-only split
  (no tabs/`Key=Value`); Match options attributed to the preceding Host.
  Accounts for 36 documented-gap cells in russh-config (18 separators,
  12 Include, 6 Match attribution).
- [OpenSSH regress/sshcfgparse.sh](https://github.com/openssh/openssh-portable/blob/master/regress/sshcfgparse.sh)
  is upstream's small shell regression script, not a shared cross-library
  corpus. [WezTerm PR #7739](https://github.com/wezterm/wezterm/pull/7739)
  (open) checks `ssh -G` fixtures inside that PR only.
- Proposal-cited related items verified: [open-remote-ssh PR #340](https://github.com/jeanp413/open-remote-ssh/pull/340)
  (closed; Include inside Match) and [oferchen/rsync PR #7856](https://github.com/oferchen/rsync/pull/7856)
  (closed; options before first Host). A bounded GitHub/web search on 2026-12-27
  found no shared, versioned cross-library `ssh_config` corpus.
- Proposal leak: `kevinburke/ssh_config` README still says Match is unsupported,
  its v1.5 changelog claims `Match originalhost/user/localuser` work, and the
  v1.6.0 parser actually supports only `Match all` and `Match host` (the others
  raise explicit errors). Reported here as evidence, not filed upstream.

**Scope honesty**: 5 of 6 proposed libraries are implemented; Ruby `net-ssh` was
not attempted because the build host has no Ruby toolchain. No upstream
issue/PR was filed, no maintainer confirmed any candidate, and no external
adoption is claimed.

## Quick start

Requirements: Python 3.12 + [uv](https://docs.astral.sh/uv/), Docker for the
oracle and Go adapter container, and network once to build pinned toolchains.

```bash
uv sync
bash experiments/build_openssh.sh        # builds 9.6p1, 9.9p2, 10.2p1 into .runtime/openssh
bash experiments/setup_adapters.sh       # Node/Go/Rust toolchains + adapters into .runtime/
uv run sshconf-vectors versions
uv run sshconf-vectors validate
uv run sshconf-vectors list --tag match-final-all
uv run sshconf-vectors show host-wildcard-question
uv run sshconf-vectors oracle --case value-compression-yes   # real ssh -G, requires Docker
uv run sshconf-vectors check-oracle                          # corpus drift check
uv run sshconf-vectors run --out .runtime/reports
uv run python experiments/run_live.py                        # regenerate checked-in reports/
uv run python experiments/check_gate.py                      # writes reports/gate.json
uv run python experiments/check_gate.py --live-verify --out .runtime/gate-live.json
uv run pytest -m "not live"               # fast offline checks (no Docker/toolchains)
uv run pytest -m live                     # real ssh -G + real adapters + minimized reproducers
```

## CLI

| Command | Purpose |
|---|---|
| `sshconf-vectors versions` | pinned OpenSSH/adapter versions, availability, corpus size |
| `sshconf-vectors list [--tag T] [--json]` | list cases |
| `sshconf-vectors show CASE [--json]` | show fixtures and per-version expected values |
| `sshconf-vectors validate` | offline schema, path-safety and `Match exec` allowlist validation |
| `sshconf-vectors oracle [--case C] [--version V] [--full]` | run real `ssh -G` and print JSON |
| `sshconf-vectors check-oracle [--case C]` | verify checked-in expectations against live `ssh -G` |
| `sshconf-vectors regenerate-corpus [--out PATH]` | refill expected values from live `ssh -G` (never hand-edited) |
| `sshconf-vectors adapters [--json]` | adapter availability and versions |
| `sshconf-vectors run [--adapter A] [--case C] [--version V] [--out DIR]` | run suite, print summary, optionally write reports |
| `sshconf-vectors minimize --adapter A --case C [--host H]` | minimize one silent divergence |
| `sshconf-vectors bundle [--out PATH]` | versioned JSON corpus + prior-art bundle for releases |

### Adapter CLI contract

Each library is wrapped in a standalone CLI (source under `adapters/`) that
reads an ssh_config path and prints JSON for requested option keys:

```bash
# Python: paramiko | asyncssh
uv run python adapters/python/adapter.py --library paramiko \
  --config /tmp/home/.ssh/config --home /tmp/home --host alpha --keys user,port

# Node (ssh2-config), Go (kevinburke/ssh_config), Rust (russh-config)
.runtime/adapters/bin/node adapters/node/adapter.js --config ... --host alpha --keys user,port
.runtime/adapters/bin/go-adapter --config ... --host alpha --keys user,port
.runtime/adapters/bin/rust-adapter --config ... --host alpha --keys user,port
```

Output: `{"ok": true, "library": "paramiko", "version": "5.1.0", "options":
{"user": ["alice"], "port": ["2222"]}, "unsupported": []}` or
`{"ok": false, ..., "error": "..."}`. Python/Node/Rust also accept `--batch`
(JSON Lines requests on stdin). The Go adapter runs inside a network-less
container so its passwd home is `/home/ubuntu`, matching the oracle.

### Python API

```python
from sshconf_vectors.corpus import load_corpus
from sshconf_vectors.suite import run_suite
from sshconf_vectors.reporting import write_reports

corpus = load_corpus("corpus/cases.json")
run = run_suite(corpus)                      # real ssh -G + all adapters
write_reports(".runtime/reports", corpus, run.cells, run.manifest, oracle_rows=run.oracle_rows)
```

## Reports

| File | Contents |
|---|---|
| `reports/gate.json` | pre-registered gate criteria, observed values, kill status, `gate_passed` |
| `reports/results.json` | every cell: adapter, case, host, OpenSSH version, status, diffs, error, citations |
| `reports/summary.json` / `.csv` / `.md` | per-adapter and overall counts |
| `reports/divergence-matrix.json` / `.csv` | every non-correct cell expanded per key diff |
| `reports/matrix.md` | compact adapter × case status grid |
| `reports/version-differences.json` | full-oracle differences across the three pinned OpenSSH versions |
| `reports/minimized/index.json` + `<id>/` | minimized reproducer configs, expected/actual normalized values |
| `reports/oracle-verification.json` | corpus SHA-256 + zero-drift oracle evidence |
| `reports/findings.md` | narrative findings, prior-art status, limitations |

Reports are deterministic (no timestamps or host paths) and regenerated by
`experiments/run_live.py`.

## Safety: `Match exec` and network isolation

`Match exec` runs commands while parsing, so the corpus loader
(`corpus.py:scan_safe_text`) rejects every fixture whose `Match exec` command is
not **exactly** `/bin/true` or `/bin/false` (optional quotes), and rejects any
non-`none` `ProxyCommand`/`LocalCommand`/`RemoteCommand`. Unit tests verify the
allowlist blocks `curl`, `sh -c`, extra arguments, etc. The oracle runs in
Docker with `--network none --user 1000:1000 --cap-drop ALL
--security-opt no-new-privileges --pids-limit 256`, a neutralized
`/etc/ssh/ssh_config`, isolated home, and `env -i`; stdin is `/dev/null`.
Adapters only ever parse the same audited fixtures.

## Limitations

- **Bounded experiment**: 5 libraries, Linux/amd64, OpenSSH 9.6p1/9.9p2/10.2p1;
  no Ruby `net-ssh`, no OpenSSH versions before 9.6, no Windows/macOS paths.
- **Oracle scope**: `ssh -G` only reports parsed effective config; this corpus
  does not connect to servers, load real keys, or exercise authentication.
  Hostname canonicalization (`CanonicalizeHostname yes/always`, `Match
  canonical` positive paths) is deliberately excluded to avoid DNS/network.
- **Asserted keys only**: each case asserts a small option set; full `ssh -G`
  output is compared only for the version-difference report.
- **Normalization choices**: paths under home dirs map to `~`; identity lists
  dedupe; `IdentityFile none` and `ProxyJump none` mean empty; boolean spellings
  normalize; `LocalForward`/`RemoteForward` compare parsed endpoints; full
  default `IdentityFile` lists count as unset; late `%`-tokens in
  IdentityFile/CertificateFile/ProxyJump are expanded before compare. `HostName`
  tokens are compared literally because OpenSSH expands them in `ssh -G`.
- **Documented vs candidate**: "documented gap" requires a real cited issue/PR
  verified in the manifest; everything else is a candidate with bounded search
  caveats. The manifest is not exhaustive.
- **Minimization** is line-level ddmin against OpenSSH 10.2p1; comments/blank
  lines are removed; individual tokens within a line are not reduced.
- **Lenient parsing** (`error acceptance`) is reported separately and excluded
  from the silent-error gate count.

## License

Apache-2.0. See [LICENSE](LICENSE).
