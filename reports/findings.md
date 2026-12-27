# Findings — sshconf-vectors v0.1.0

Snapshot date: 2026-12-27. All numbers below come from the checked-in,
code-generated evidence in `reports/` (`results.json`, `summary.json`,
`divergence-matrix.json`, `minimized/index.json`, `gate.json`). Nothing here
was filed upstream; uncited items are **candidates, not maintainer-confirmed**.

## Gate result

Pre-registered criteria in `GATE.md` all passed and no kill criterion
triggered (`reports/gate.json`: `gate_passed: true`):

- **S1**: 151 JSON cases, 204 queries, 3 pinned upstream OpenSSH versions
  (9.6p1, 9.9p2, 10.2p1), 0 oracle drift on live `ssh -G`.
- **S2**: 5 real pinned library adapters, 3060 evaluations
  (`204 × 5 × 3`), 0 missing/extra cells, 0 harness errors.
- **S3**: 89 distinct silent value findings (`adapter, case, option`) across
  all 5 libraries (228 per-version cells).
- **S4**: 3060/3060 cells classified; 102 documented-gap cells all cite
  verified prior art; report consistency errors 0.
- **S5**: 76/76 minimized reproducers verified live (318 → 188 lines),
  covering 87 distinct silent findings.
- **K1/K2**: not triggered (89 ≥ 10; 5 ≥ 3).

External proposal clauses (5 upstream reports, 2 adopting projects,
maintainer engagement within 6 weeks) were removed from the gate and are not
claimed.

## Headline matrix

| Adapter | Language | Version | correct | documented gap | clean refusal | silently wrong | silent value cells | silent findings | error acceptance | unsupported |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `paramiko` | Python | 5.1.0 | 484 | 63 | 27 | 38 | 21 | 7 | 17 | 0 |
| `asyncssh` | Python | 2.25.0 | 563 | 0 | 1 | 33 | 15 | 5 | 18 | 15 |
| `kevinburke-ssh_config` | Go | v1.6.0 | 433 | 3 | 87 | 89 | 51 | 16 | 38 | 0 |
| `ssh2-config` | Node.js | 0.1.0 | 323 | 0 | 181 | 108 | 105 | 47 | 3 | 0 |
| `russh-config` | Rust | 0.67.0 | 283 | 36 | 159 | 59 | 36 | 14 | 23 | 75 |
| **Total** | | | **2086** | **102** | **455** | **327** | **228** | **89** | **99** | **90** |

"silent findings" counts distinct `(adapter, case, option)` across versions;
"silent value cells" counts per-version evaluations. "error acceptance" is
lenient parsing of configs OpenSSH rejects; it is not included in silent
findings. Full per-cell detail is in `reports/divergence-matrix.csv`.

## What every library got right

Controls pass broadly across all five libraries: literal `Host` matching and
misses, `Host *` catch-alls with first-value-wins ordering, multiple patterns,
grounded `*` wildcards, negation exceptions, options before the first `Host`,
simple `Include` order/accumulation in Go/asyncssh (paramiko/node/russh
noted below), `Match all`, `Match host`, `Match user`, `Match localuser`,
`Match exec /bin/true`/`/bin/false`, `Match final` when the block follows the
`Host`, `LocalForward` accumulation in paramiko/asyncssh (unsupported in
russh), `ProxyJump` chains/first-value in most, comments/CRLF/`=` syntax in
the strongly parsing libraries, and `error_parity` rejection for several
malformed `Match` forms.

## Per-library narrative

### paramiko 5.1.0 (Python)

- **Documented gaps (63 cells)**:
  - `Include` is never processed (57 cells across 18 cases; [issue #1609](https://github.com/paramiko/paramiko/issues/1609), open). Included hosts/options are invisible; include fixtures fail or return defaults.
  - Trailing inline comments stay in values (6 cells): `User alice # note` → `alice # note` ([issue #2726](https://github.com/paramiko/paramiko/issues/2726), open; fix PR #2749 open).
- **Documented clean refusal (27 cells, 6 cases)**: `Match final all` raises `ConfigParseError: Match does not allow 'all' mixed with anything but 'canonical'` ([issue #2361](https://github.com/paramiko/paramiko/issues/2361), open). Note OpenSSH accepts `Match final all` and also accepts `Match canonical all`; paramiko's allowed-mix rule is narrower.
- **Candidate silent value findings (7 cases)**:
  - `SendEnv` keeps only the first line/value (`SendEnv FOO` + `SendEnv BAR BAZ` → only `FOO`); `CertificateFile` likewise keeps only the first path. Paramiko only special-cases `identityfile`, `localforward`, `remoteforward` as lists in `SSHConfig.parse`.
  - Single-quoted values keep the quotes (`User 'alice'` → `'alice'`; OpenSSH strips both single and double quotes).
  - `Host host[0-9]` is matched as an `fnmatch` character class (`host0` matches; OpenSSH treats `[` `]` literally in Host patterns).
- **Error acceptance (17 cells, 6 cases)**: unknown options, invalid `Port`, and `ProxyJump jump1, jump2` on 9.6/9.9 are accepted; line continuation and malformed Match forms are rejected like OpenSSH.
- Correctly expands `%h`/`%r` late tokens in `IdentityFile`/`ProxyJump` (canonicalized equivalently to OpenSSH's raw `ssh -G` output), supports `Match exec` via invoke when allowed, and handles `Match host` using the resolved `HostName`.

### asyncssh 2.25.0 (Python)

- **Candidate silent value findings (5 cases, 15 cells)**:
  - Host patterns are matched **case-insensitively** (`Host *.example.com` matches `GOOD.EXAMPLE.COM`; `Host WEB*.EXAMPLE.COM` matches `web1.example.com`). OpenSSH's Host matching is case-sensitive (`ssh -G` lowercases the displayed default hostname but matches against the original argument).
  - `Host alpha,beta` is treated as a comma-separated host list (`alpha` matches); OpenSSH treats commas literally in `Host` (only `Match host` splits on commas).
  - **Match final ordering**: with `Match final all` placed *before* `Host alpha`, asyncssh's final reload parses the whole file again, so `Match final all` sets `User globalfinal` before `Host alpha` sets `User alice`; OpenSSH's first pass already fixed `User alice`, and the final pass can only fill unset options. Real connect flow (`_connect` calls `options.update(..., reload=True, final=True)`) reproduces this; verified against `SSHClientConnectionOptions`.
- **Unsupported (15 cells)**: `LocalForward`, `RemoteForward`, and `StrictHostKeyChecking` are not in `SSHClientConfig._handlers` and are silently ignored; asyncssh's docs state it has partial OpenSSH config support and unsupported options are ignored. `Match exec` does run in the corpus and matched.
- **Clean refusal (1 cell)**: `ProxyJump jump1, jump2` is rejected even on 10.2p1 (where OpenSSH accepts it); on 9.6/9.9 asyncssh rejection matches OpenSSH (correct).
- **Error acceptance (18 cells)**: unknown options (by documented partial-support policy), malformed `Match all` combinations, and invalid ports are accepted/lenient or rejected differently than OpenSSH depending on form.

### kevinburke/ssh_config v1.6.0 (Go)

- **Documented gap (3 cells)**: `HostName %h.internal` is returned literally (`%h.internal`) instead of `alpha.internal` ([issue #2](https://github.com/kevinburke/ssh_config/issues/2) open; [PR #49](https://github.com/kevinburke/ssh_config/pull/49) open). The same missing expansion appears on other hostname-token cases and is part of `match-host-expanded-hostname`.
- **Candidate silent value findings (13 cases, 16 findings)**:
  - `?` wildcard compiles to regex `.?`: `Host web?` matches `web` (zero characters) — `NewPattern` writes `.?` for `?`. Also seen in `Host app-?-web` matching `app--web`.
  - `Host` line with tab separators (`Host\talpha\tbeta`) is not matched at all (lexer treats the tab as part of the key); `User`/`Port` on that block never apply.
  - `Include "conf.d/with space.conf"` is not expanded (quoted Include path tokenization); Go returns main defaults.
  - `Match host alpha,beta` does not match either host (comma list not split); `Match host alpha user bob` matches `alpha` (extra criteria are treated as additional Host patterns rather than ANDed criteria); `Match host` is matched against the alias rather than the resolved `HostName`, so `Match host real.example.net` after `HostName real.example.net` fails, and `Match host real.example.net` after an earlier HostName assignment also fails.
  - Default `IdentityFile` fallback returns obsolete `~/.ssh/identity` when no file matches (the v1.6 defaults table still has `strings.ToLower("IdentityFile"): "~/.ssh/identity"`), so queries with no configured identity file that assert `identityfile` diverge from OpenSSH's default list.
  - A `#` inside a double-quoted value is truncated (`IdentityFile "/tmp/keys/a#b"` → `"/tmp/keys/a`).
  - Single-quoted values keep quotes; `Host "alpha"` is not unquoted.
- **Clean refusals (87 cells, 20 cases)**: parser explicitly rejects `Match final`, `Match user`, `Match originalhost`, `Match localuser`, `Match exec`, `Match ... canonical` (unsupported criterion error) and some malformed configs. This is partial Match support: README still says "Match directive is currently unsupported", CHANGELOG v1.5 says `Match originalhost/user/localuser` were implemented, and v1.6.0's code only handles `all` and `host` (rejecting `exec` deliberately for safety). The doc/code mismatch is itself an honest observation (not filed).
- **Error acceptance (38 cells, 13 cases)**: lenient on unknown options, invalid ports, line continuation, several `Match` forms OpenSSH rejects, and `ProxyJump jump1, jump2` on 9.6/9.9.

### ssh2-config 0.1.0 (Node.js, nak2k)

- **Candidate silent value findings (34 cases, 47 findings)** — no upstream issue or README caveat documents these, and the repository has almost no issue history:
  - `Include` is recognized as a keyword but stored as an inert value; included files are never read (applies to all Include cases, including host-only Include sources and quoted paths).
  - First-value-only for every directive: `IdentityFile`, `LocalForward`, `RemoteForward`, `SendEnv`, `CertificateFile` keep only the first line/value (no accumulation; no list semantics; identity dedupe consequently differs).
  - `*` in Host patterns does not match zero characters: `Host web*.example.com` misses `web.example.com`, `Host app-*-prod` misses `app--prod`.
  - `HostName %h.internal` is returned raw (`%h.internal`) — no token expansion.
  - Single-quoted values keep quotes (`User 'alice'` → `'alice'`).
- **Clean refusals (181 cells, 45 cases)**: `Match` is an unknown keyword; unknown options and `IgnoreUnknown` are rejected (OpenSSH-compatible strictness); valid configs with quoted values containing spaces and Include paths containing quotes/spaces are rejected with parse errors. The parser being strict yields many clean refusals rather than silently wrong values.
- **Error acceptance (3 cells, 1 case)**: `tokens-hostname-percent-n-error` — node stores `HostName %n.example.org` literally without error, while OpenSSH rejects `%n` in `HostName` on all three versions.
- No documented gaps (nothing in README/issues matches).

### russh-config 0.67.0 (Rust)

- **Documented gaps (36 cells)**, all from [skiff #76](https://github.com/cloudishBenne/skiff/issues/76) (closed with a skiff-side preprocessor, not a russh-config fix):
  - Include missing (12 cells: included options invisible).
  - Tabs/`Key=Value` separator failures (18 cells: `Host\talpha\tbeta` ignored; `User\talice` skipped; `User=alice` or `User = alice` not parsed; `\tUser\t\talice` skipped). `Host` tabs case also yields defaults for both `user` and `port`.
  - Match attribution (6 cells: `Match final all` options are attached to the preceding Host block; for a non-matching query the port stays 22 while OpenSSH applies `Match final all`, and `Match final all User finaluser` overrides the earlier `Host beta User bob` because the attributed block is the same Host block and the parser is last-wins).
- **Clean refusals (159 cells)**: top-level option/Include/Match before the first `Host` returns `Host not found` (documented in skiff #76; includes all leading-Include and leading-option configurations); also rejects configs OpenSSH rejects.
- **Unsupported (75 cells)**: `HostConfig` only models `user`, `hostname`, `port`, `identityfile`, `proxycommand`, `proxyjump`, `addkeystoagent`, `userknownhostsfile`, `stricthostkeychecking`; 9 other asserted options (`serveraliveinterval`, `localforward`, `remoteforward`, `sendenv`, `certificatefile`, `compression`, `hostkeyalgorithms`, `forwardagent`, `identitiesonly`, `requesttty`) are unrepresentable. Options are still parsed and ignored, so from a consumer's view they are silently dropped; we label them `unsupported` because the public struct has no field.
- **Candidate silent value findings beyond the documented issue (12 cases, 14 findings)**:
  - Duplicate keys within one Host block are **last-wins**: `User one; User two` → `two`, `Port 2201; Port 2202` → `2202`, `ProxyJump j1; ProxyJump j2` → `j2` (OpenSSH first-value-wins).
  - `Host host[0-9]` uses globset character classes (`host0` matches).
  - Quoted values keep their surrounding quotes (`User "alice"` → `"alice"`, `User "alice smith"` unchanged); single-quoted values keep quotes; `Host "alpha"` pattern retains quotes and fails to match `alpha`.
  - Trailing `# comments` leak into values (`User alice # note`), and invalid integer `Port 2222 # note` is silently ignored → default 22.
  - `HostName %h.internal` stays literal (`%h.internal`); `StrictHostKeyChecking accept-new` is coerced to boolean `true` → `yes` (only `no` maps to false; every other value becomes true, including `ask`/`accept-new`).
- **Error acceptance (23 cells, 8 cases)**: invalid `Port`, empty `User`, backslash line continuation, unknown options/typos, invalid `%n` in `HostName`, and `ProxyJump jump1, jump2` (9.6/9.9) are accepted; all 8 cases are listed in `reports/summary.json` / `divergence-matrix.csv`.

## Oracle and version-pinning findings

Pinning three real upstream versions was not cosmetic:

- **OpenSSH 9.9p2 `ssh -G` dump quirk**: `Compression yes` prints
  `compression UNKNOWN` on 9.9p2 (raw expected snapshot in
  `corpus/cases.json`), while 9.6p1 and 10.2p1 print `yes`. Cause verified in
  source: 9.9p2 `readconf.c:fmt_intarg()` lacks `case oCompression`, so value 2
  (`COMP_DELAYED`) falls to its `default` switch and prints `UNKNOWN`; 10.2p1
  added the case. `classify.py:ORACLE_VALUE_QUIRKS` maps only this tuple to
  `yes` during library comparison; live tests assert the raw output.
- **ProxyJump whitespace**: `ProxyJump jump1, jump2` is rejected by 9.6p1 and
  9.9p2 (exit 255) but accepted by 10.2p1 (prints value with space). This is
  the only per-version `expect_exit` case (3 cells with version-specific
  statuses; node/kevinburke/asyncssh behaviors judged per version).
- **Default lists differ**: baseline/full output diff across 9.6p1 → 9.9p2 →
  10.2p1 includes `kexalgorithms` (mlkem768 added in 9.9), default
  `IdentityFile` sets (9.6 has `id_dsa`; 9.9 drops it; 10.2 drops `id_xmss`),
  `ciphers` order/set, `ipqos` (af21 cs1 → ef cs0), and new `warnweakcrypto
  yes` in 10.2. `reports/version-differences.json`: 192 cells differ in full
  output; 8 asserted cells differ (compression quirk, proxyjump exit, default
  identityfile lists in realistic cases).
- This is why expected values are stored per pinned version and why the
  harness builds upstream tarballs rather than using a distro's `ssh`.

## Prior art and its limits

Closest prior art checked 2026-12-27:

- OpenSSH's own [`regress/sshcfgparse.sh`](https://github.com/openssh/openssh-portable/blob/master/regress/sshcfgparse.sh)
  is a small in-tree shell regression script for a handful of options (`-o`,
  `-l`, `-W`, algorithm defaults), not a shared cross-library corpus.
- [WezTerm PR #7739](https://github.com/wezterm/wezterm/pull/7739) (open)
  checks `ssh -G` fixtures inside a feature PR; fixtures are not published as a
  shared corpus.
- [open-remote-ssh PR #340](https://github.com/jeanp413/open-remote-ssh/pull/340)
  (closed) fixed Include inside Match in an editor client;
  [oferchen/rsync PR #7856](https://github.com/oferchen/rsync/pull/7856)
  (closed) fixed options before the first Host in an rsync port.
- Documented library issues: paramiko #2361, #1609, #2726 (open; PR #2749
  open); kevinburke #2 / PR #49 (open); skiff #76 (closed with workaround).
- A bounded web/GitHub search found no shared, versioned, cross-library
  `ssh_config` corpus. This is a bounded-search statement, not proof of
  absence. The format and oracle-driven approach deliberately mirror
  `openbenchwork/ignore-vectors` in a different domain.

Bounded search caveats: we did not exhaustively search all SSH libraries
(libssh, russh main client, Go x/crypto/ssh config helpers, Python fabric,
etc.), and "candidate" findings were not confirmed by maintainers. We did not
file any upstream issue or PR.

## Practical takeaways

1. **Do not trust a library's returned dict without defaults.** A missing key
   and a defaulted key are different; several silent failures here are
   "option dropped/ignored" or "default differs" (russh `unsupported`, Go
   obsolete identity default, asyncssh partial handlers, node first-only lists).
2. **Check whether Include, list-valued directives, and Match are actually
   implemented** — paramiko, node, and russh-config each fail whole classes
   cheaply.
3. **Normalize only representation, not semantics** — `~`, tokens, booleans,
   and forward endpoints are representation; case-insensitive Host matching,
   comma splitting in `Host`, last-wins, and `*` not matching empty are
   semantics and remain divergent.
4. **Pin the oracle.** A distro's `ssh -G` hides real cross-version behavior
   (9.9p2's `UNKNOWN` dump bug, 10.2's ProxyJump acceptance).
5. **Test error parity too.** Lenient parsers accept configs OpenSSH rejects;
   only node enforces unknown-option rejection.

## Proposed next steps (not done here)

- File minimized reproducers for the candidate bugs above (one issue per
  library/class, attaching `reports/minimized/<id>/`), after human review.
- Add Ruby `net-ssh` (sixth proposed adapter) where a Ruby toolchain is
  available.
- Extend the corpus with canonicalization cases run in a DNS-controlled
  network namespace, and with options outside the current asserted subset.
