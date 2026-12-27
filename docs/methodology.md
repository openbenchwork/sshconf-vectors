# Methodology

sshconf-vectors is a differential conformance harness: OpenSSH's own
`ssh -G` is the oracle, and each library adapter is asked for the effective
options of the same host from the same config. This document records exactly
how fixtures, oracle runs, adapter wrappers, normalization, classification,
minimization, and the gate work, plus what was and was not run.

## 1. Pinned tools and environment

| Component | Pin | How obtained |
|---|---|---|
| OpenSSH 9.6p1 | tarball SHA-256 `910211c07255a8c5ad654391b40ee59800710dd8119dd5362de09385aa7a777c` | `https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-9.6p1.tar.gz` |
| OpenSSH 9.9p2 | tarball SHA-256 `91aadb603e08cc285eddf965e1199d02585fa94d994d6cae5b41e1721e215673` | same upstream directory |
| OpenSSH 10.2p1 | tarball SHA-256 `ccc42c0419937959263fa1dbd16dafc18c56b984c03562d2937ce56a60f798b2` | same upstream directory |
| Build/runtime image | `ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09` (ubuntu:24.04) | Docker Hub |
| paramiko | 5.1.0 (+ invoke 3.0.3) | PyPI via `uv.lock` |
| asyncssh | 2.25.0 | PyPI via `uv.lock` |
| kevinburke/ssh_config | v1.6.0 | Go module `github.com/kevinburke/ssh_config v1.6.0`, toolchain go1.27.5 |
| ssh2-config | 0.1.0 (nak2k/node-ssh2-config) | npm tarball SHA-256 `71c7ab8dffa162a14ea94cf2a2fe2a7d026a0c4759f9ae917126868305f7e737`, Node v24.24.0 |
| russh-config | 0.67.0 | crates.io, Rust 1.101.0 (`Cargo.lock` checked in) |
| Python | 3.12.13 | `.python-version` / `uv.lock` |

`experiments/build_openssh.sh` builds portable OpenSSH inside the digest-pinned
container with `./configure --prefix=/out/<version> --without-pam
--disable-etc-default-login` and `make ssh`, verifying each tarball's SHA-256.
Only the `ssh` binary is used; `sshd` is never built or started. Binaries live
under git-ignored `.runtime/openssh/<version>/bin/ssh`. Toolchains and adapter
binaries live under `.runtime/toolchains` and `.runtime/adapters`.

All commands are CPU-only and local. Network access is needed only to fetch
toolchains/tarballs/packages during setup; oracle and adapter runs use no
network.

## 2. Oracle execution (`ssh -G`)

`oracle.py:run_oracle()` materializes every case under a temporary directory:

- A case owns a set of relative fixture files (`home/.ssh/config`,
  `home/.ssh/conf.d/*.conf`, `abs/*`, ...). `{root}` inside a fixture is
  replaced with the case's absolute directory (the container-visible path for
  container runs), enabling absolute `Include` tests without host-specific
  paths. Asserted values never contain the substituted root.
- A single container runs all cases × queries × versions:
  `docker run --rm --network none --user 1000:1000 --cap-drop ALL
  --security-opt no-new-privileges --pids-limit 256`.
- The container image has no `/etc/ssh/ssh_config`; an empty read-only file is
  bind-mounted over it so distro defaults cannot leak in.
- For each case, files are copied into `/home/ubuntu` (the passwd home of uid
  1000 in the image; OpenSSH resolves `~/.ssh/config` via `getpwuid`, not
  `$HOME`), permissions are tightened to 0700 directories / 0600 files to pass
  OpenSSH's permission checks, then for each pinned version and query:
  `env -i HOME=/home/ubuntu USER=ubuntu LOGNAME=ubuntu PATH=/usr/bin:/bin
  LC_ALL=C TZ=UTC /opt/openssh/<version>/bin/ssh -G <host> </dev/null`.
- `ssh -G` prints one `key value` line per effective value (repeated lines for
  multi-valued options). `parse_ssh_g()` lowercases keys and collects values in
  order. Exit code and stderr are recorded.
- Expected values in `corpus/cases.json` are **generated** by
  `sshconf-vectors regenerate-corpus` (or the authoring fill step) from these
  real outputs and never hand-edited. `experiments/run_live.py` and
  `check-oracle` re-run the oracle and fail on any drift; the live gate test
  enforces the same.

### Version-specific outcomes

A case has `expect_exit` (an integer or a per-version map). Error cases expect
a nonzero exit (255 in this corpus) and empty expected values. Exactly one
case (`version-proxyjump-space-after-comma`) has per-version exits: 9.6p1 and
9.9p2 reject `ProxyJump jump1, jump2`, 10.2p1 accepts it and prints the value
with the space preserved. `reports/version-differences.json` records every
full-oracle difference across versions for every query (ciphers, kex,
identityfile defaults, ipqos, warnweakcrypto, compression quirk, exit codes).

### Upstream `ssh -G` dump quirk in 9.9p2

`Compression yes` parses to `COMP_DELAYED` (2). In 9.9p2's `readconf.c`,
`fmt_intarg()` has no `oCompression` case, so its fallback switch maps 0→"no",
1→"yes", and 2→`UNKNOWN`; `ssh -G` prints `compression UNKNOWN`. OpenSSH 9.6p1
maps `yes` to `COMP_ZLIB` (1), and 10.2p1 added `case oCompression`. The corpus
stores the raw `UNKNOWN` snapshot; `classify.py:ORACLE_VALUE_QUIRKS` maps the
single tuple `("9.9p2", "compression", "UNKNOWN")` to the semantic `["yes"]`
during adapter comparison. A live test asserts this behavior on the real
binaries.

### `Match exec` sandboxing and safety

`ssh -G` does not connect or execute `ProxyCommand`/`LocalCommand`, but it does
execute `Match exec` commands during parsing. Safety is enforced in layers:

1. `corpus.py:scan_safe_text()` scans every fixture file. A `Match` line with
   an `exec` criterion is rejected unless the command is **exactly**
   `/bin/true` or `/bin/false` (surrounding double/single quotes stripped).
   Any non-`none` `ProxyCommand`, `LocalCommand`, or `RemoteCommand` is
   rejected. Every corpus load validates the whole corpus.
2. The oracle container runs with `--network none`, all capabilities dropped,
   `no-new-privileges`, a pid limit, and no secrets or host home mounted.
3. Host-side adapters only ever see the same audited fixtures; the Go adapter
   runs in its own `--network none` container. Python `Match exec` calls go
   through paramiko's `invoke.run`/asyncssh's subprocess handling on
   `/bin/true`/`/bin/false` only.

## 3. Corpus schema

`corpus/cases.json` (`schema: sshconf-vectors/corpus/v1`) holds:

- `openssh_versions`: `["9.6p1", "9.9p2", "10.2p1"]`.
- `cases[]`: `id`, `title`, `tags[]`, optional `notes`, optional `expect_exit`
  (int or per-version map), `asserts[]` (lowercase effective option names),
  `files{}` (relative paths under `home/`, `abs/`, or `fixtures/`; no `..` or
  absolute paths; must include `home/.ssh/config`), and `queries[]` with `host`
  and `expected` (`{version: {key: [values]}}`).

Validation (`load_corpus`) checks uniqueness, schema, path safety, host
syntax, exact expected key sets for non-error versions, and runs the safe-exec
scanner. `materialize_case()` writes files 0644/0755 (container copies them into
`/home/ubuntu` and tightens to 0700/0600).

The 151 cases cover Host patterns (`*`, `?`, negation, case sensitivity,
brackets-literally, comma-literals, multiple patterns), global options,
first-value-wins and list options, Include (relative/tilde/absolute/globs/
sorted/missing/nested/inside Host/inside Match), Match (all/host/originalhost/
user/localuser/exec/final/canonical, negation, comma lists, multi-criteria),
quoting/comments/CRLF/continuation/tabs/`=` syntax, case-insensitivity,
unknown options/`IgnoreUnknown`/invalid values, tokens, canonicalization
values, and realistic multi-file configurations. Canonicalization that would
perform DNS or network I/O is deliberately excluded.

## 4. Adapter wrappers

All adapters implement the same JSON protocol
(`{"ok": true, "library", "version", "options": {key: [values]},
"unsupported": [...]}` or `{"ok": false, ..., "error"}`) and can be invoked as
a CLI (`adapters/`), plus `--batch` JSONL for Python/Node/Rust.

- **paramiko 5.1.0** (`adapters/python/adapter.py`): `SSHConfig.from_path(config)`
  then `lookup(host)`. `lookup` defaults to the final pass (`final=True`), so
  `Match final` is evaluated. `HOME`/`USER`/`LOGNAME` are set per request to
  the fixture home and `ubuntu` so `~` expansion and `Match localuser`/`user`
  match the oracle container. Batch mode reads all stdin before processing
  because paramiko's `invoke.run()` can consume the inherited stdin pipe.
- **asyncssh 2.25.0**: drives `asyncssh.config.SSHClientConfig.load()` — the
  config engine behind `SSHClientConnectionOptions` — instead of the
  connection-options constructor (which tries to open `~/.ssh/id_*` key files
  and `known_hosts`). It mirrors the real client flow in
  `asyncssh/connection.py:_connect`: load with `final=False`, then if
  `cfg.has_match_final()` reload with `reload=True, final=True`, passing
  `local_user`, `user=()`, `host`, `port=()` and the config path. This was
  cross-checked against `SSHClientConnectionOptions.construct(...).update(...)`.
  Keys outside `SSHClientConfig._handlers` are reported as `unsupported`.
- **kevinburke/ssh_config v1.6.0** (`adapters/go/main.go`): constructs a
  `UserSettings` with `ConfigFinder` pointing only at the fixture config (so
  `/etc/ssh` and host `~/.ssh/config` never leak in) and calls
  `GetAllStrict(host, key)`. Single-valued options take the first returned
  value; multi-valued options (`identityfile`, `localforward`, `remoteforward`,
  `sendenv`, `certificatefile`) keep all. `GetAllStrict` falls back to the
  library's `Default(key)` table when nothing matches. The static binary
  (`CGO_ENABLED=0`) runs in a `--network none` container as uid 1000 with the
  fixture copied to `/home/ubuntu`, because the library resolves relative and
  `~` Include paths via `os/user.Current().HomeDir` (passwd, not `$HOME`).
- **ssh2-config 0.1.0** (`adapters/node/adapter.js`): calls
  `sshConfig.sync({host, userSpecificFile: config})` with the pinned package
  extracted under `.runtime/adapters/node_modules/ssh2-config` (no npm install
  needed; zero dependencies). Returned keys are looked up case-insensitively;
  nested parser result arrays (e.g. `LocalForward`, `SendEnv`) are flattened.
- **russh-config 0.67.0** (`adapters/rust/src/main.rs`): reads the config and
  calls `russh_config::parse(contents, host)`. Only the nine fields of
  `HostConfig` are representable; other requested keys are listed in
  `unsupported`. Typed enums are stringified (`AddKeysToAgent` to
  yes/confirm/ask/no; `StrictHostKeyChecking` bool to yes/no). `HOME` is set
  per request for `~` expansion of `IdentityFile`/`UserKnownHostsFile`.

Adapter response error strings have fixture home/root paths replaced with
`$HOME`/`{root}` so reports are deterministic across machines.

## 5. Normalization (`normalize.py`)

Comparison is semantic over asserted keys (lists of strings):

- `hostname`: lowercased; missing → query host. `user`: exact; missing →
  `ubuntu`. `port`: integer string; missing → `22`.
- Booleans (`compression`, `forwardagent`, `identitiesonly`, `tcpkeepalive`,
  `batchmode`, auth flags, ...): yes/true → `yes`, no/false → `no`; missing →
  OpenSSH default. `canonicalizehostname` and `controlmaster` normalize
  true/false to yes/no; `addkeystoagent` maps true/false to yes/no. Defaults
  for asserted defaults (`port 22`, `stricthostkeychecking ask`,
  `serveraliveinterval 0`, `serveralivecountmax 3`, `connecttimeout none`, ...)
  follow `ssh -G -F /dev/null` on the pinned versions.
- `identityfile` / `certificatefile`: home prefixes (`/home/ubuntu`, host
  passwd home, `$HOME`, fixture home) → `~`; quoted values unquoted; order
  preserved, duplicates removed (OpenSSH dedupes); `none` → `[]`; a full
  default list (≥5 entries all named `id_rsa|id_ecdsa|...|id_dsa`) is treated
  as unset because the default set is version-dependent.
- `localforward` / `remoteforward`: each value parsed as two endpoints
  `[bind:]port` and `host:hostport` (brackets optional around hosts) and
  canonicalized to `bind:port->host:port`, preserving list order. This makes
  raw library strings, `ssh -G`'s bracketed form, and `[bind]:port` equal.
- `proxyjump`: whitespace around commas removed; `none` or empty → `[]`.
- `sendenv`: values split on whitespace and flattened; empty → `[]`.
- Late `%`-tokens in `identityfile`, `certificatefile`, `proxyjump`, and
  `userknownhostsfile` are expanded on **both** oracle and adapter values using
  the oracle's effective `%h` (hostname), `%n` (query host), `%r` (user),
  `%p` (port), `%%`, because OpenSSH leaves these tokens unexpanded in
  `ssh -G` while some libraries expand them eagerly. `HostName` tokens are
  **not** re-expanded: OpenSSH resolves them in `ssh -G`, so a raw `%h` from a
  library is a real divergence (e.g. kevinburke issue #2).

## 6. Classification (`classify.py`)

Each `(adapter, case, query, OpenSSH version)` cell gets one status:

1. **correct** — adapter and oracle agree on every asserted key (or both
   reject an error-parity config).
2. **clean_refusal** — OpenSSH accepts; adapter returns/raises an explicit
   error. (Paramiko's `Match final all` error is a clean refusal and is cited.)
3. **silently_wrong** — OpenSSH accepts, adapter succeeds, and at least one
   asserted value differs after normalization with no matching prior-art
   citation. Split by `error_parity`:
   - `error_parity=false`: a silent **value** divergence (counted by the gate).
   - `error_parity=true`: OpenSSH rejected the config but the adapter accepted
     it (**error acceptance**, lenient parsing; reported separately, not counted
     in the gate's silent-error metric).
4. **documented_gap** — successful parse with a value mismatch (and possibly
   unsupported keys too) where a cited prior-art entry matches the adapter and
   case. Requires at least one value diff and valid `prior_art` ids.
5. **unsupported** — all mismatches are keys the adapter declares
   unrepresentable (asyncssh handlers missing, russh-config struct fields
   missing).

Precedence: any undocumented value diff → `silently_wrong`; otherwise any
documented value diff → `documented_gap`; otherwise `unsupported`; no diffs →
`correct`. Prior-art entries only match their own library and either explicit
`case_ids`, `tags_any`, or `tags_all`; the manifest is validated at load time.

Gate metrics de-duplicate silent value divergences by
`(adapter, case, option)` across pinned versions (89 findings), separate from
the 228 per-version cell count. Per-adapter summaries in `reports/summary.*`
report both.

## 7. Prior-art manifest

`corpus/prior_art.json` holds 8 entries verified 2026-12-27: paramiko #2361,
#1609, #2726; kevinburke #2; and four facets of skiff #76 for russh-config
(Include, leading options, separators, Match attribution). Each entry records
library, URL, title, state, verification date, summary, and case selectors.
New entries require an actually checked upstream issue/PR; search was bounded
(proposal references plus targeted GitHub searches) and is not exhaustive, so
all uncited divergences are labeled "candidate; not maintainer-confirmed".

## 8. Minimization (`minimize.py`)

For each silent value cell in OpenSSH 10.2p1 (up to
`--minimize-per-adapter`, default 100 = all 76 groups), the fixture lines
across all files form the ddmin unit set. A candidate is accepted only if
(a) live OpenSSH 10.2p1 exits 0 and prints exactly the original asserted raw
values, and (b) the adapter still parses successfully and differs on at least
one asserted key after normalization. Classic ddmin removes chunks to a
1-minimal line set. Persistent `--network none` container sessions make this
fast (~40-80 s for 76 reproducers). Each output directory is
`reports/minimized/<adapter>--<case>[/--<host>]/...`; `index.json` records
expected/actual canonical values, mismatched keys, line counts, and
`verified: true`. `check_gate.py --live-verify` re-runs OpenSSH and the adapter
on every minimized config and compares against the recorded values.

## 9. Reproducibility and gate

`experiments/run_live.py` regenerates every checked-in report under `reports/`
deterministically (no timestamps, host paths sanitized, fixed ordering) and
writes `oracle-verification.json` with the corpus SHA-256 and zero-drift
oracle result. `experiments/check_gate.py` recomputes all gate metrics from
the corpus, manifest, `results.json`, `summary.*`, `divergence-matrix.*`, and
`minimized/index.json`; it checks coverage (exactly `queries × adapters ×
versions` cells), citation validity, and report consistency, then writes
`reports/gate.json`. With `--live-verify` it also re-runs the full suite and
all minimized reproducers live, failing if any live cell or value differs from
the checked-in evidence. CI runs the offline gate check, builds pinned tools
and runs live tests + `run_live.py` + `check_gate.py --live-verify`, and fails
on report drift.

## 10. What was and was not run

**Run** (2026-12-27, EliteDesk, Linux x86_64, Docker 29.1.3, Python 3.12.13):
151 cases × 204 queries × 3 OpenSSH versions × 5 adapters = 3060 evaluations;
live oracle drift check; 76 minimized reproducers verified live; offline and
live test suites; CI (see badge).

**Not run / not covered**: Ruby `net-ssh` (no Ruby toolchain; 6th proposed
adapter omitted); OpenSSH versions other than 9.6p1/9.9p2/10.2p1; positive
hostname-canonicalization/DNS paths; real network connections, key loading, or
authentication; non-Linux paths; Windows/macOS-specific libraries; fuzzing;
upstream issue/PR filing or maintainer contact. Limits are stated in README
and `reports/findings.md`.
