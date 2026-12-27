# sshconf-vectors summary (generated)

Corpus: **151 cases**, **204 queries**; pinned OpenSSH: 9.6p1, 9.9p2, 10.2p1; adapters: 5; evaluations: **3060**.

| Metric | Count |
|---|---:|
| `correct` | 2086 |
| `documented_gap` | 102 |
| `clean_refusal` | 455 |
| `silently_wrong` | 327 |
| `unsupported` | 90 |
| silent value divergences (oracle accepted) | 228 |
| error acceptances (oracle rejected, adapter accepted) | 99 |

## Per adapter

| Adapter | Language | Version | Evaluations | correct | documented_gap | clean_refusal | silently_wrong | unsupported | silent value | error acceptance |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `paramiko` | Python | 5.1.0 | 612 | 484 | 63 | 27 | 38 | 0 | 21 | 17 |
| `asyncssh` | Python | 2.25.0 | 612 | 563 | 0 | 1 | 33 | 15 | 15 | 18 |
| `kevinburke-ssh_config` | Go | v1.6.0 | 612 | 433 | 3 | 87 | 89 | 0 | 51 | 38 |
| `ssh2-config` | Node.js | 0.1.0 | 612 | 323 | 0 | 181 | 108 | 0 | 105 | 3 |
| `russh-config` | Rust | 0.67.0 | 612 | 283 | 36 | 159 | 59 | 75 | 36 | 23 |

## Documented gap citations

- `paramiko`: `paramiko-include-unsupported`, `paramiko-trailing-comments`
- `kevinburke-ssh_config`: `kevinburke-percent-tokens`
- `russh-config`: `russh-skiff-76-include`, `russh-skiff-76-match-attribution`, `russh-skiff-76-separators`

Prior-art manifest: 8 entries, verified 2026-12-27. `silently_wrong` counts include error-parity acceptances only in the breakdown above; they are configs OpenSSH rejects but the library accepts (lenient parsing), not necessarily bugs.
