"""Corpus schema, safety validation, loading, and materialization."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from . import OPENSSH_VERSIONS, SCHEMA_CORPUS

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CORPUS_PATH = PROJECT_ROOT / "corpus" / "cases.json"

CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,60}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,252}$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
KEY_RE = re.compile(r"^[a-z][a-z0-9]*$")

# The only Match exec commands permitted anywhere in the corpus. Every config
# fixture is scanned before it is materialized or run; adapters execute the
# same audited configs.
SAFE_EXEC_COMMANDS = frozenset({"/bin/true", "/bin/false"})
SAFE_NOOP_VALUE_KEYS = frozenset({"proxycommand", "localcommand", "remotecommand"})


class CorpusError(ValueError):
    """Invalid corpus structure or content."""


class SafetyError(CorpusError):
    """A fixture contains a command or directive that is not sandbox-safe."""


@dataclass(frozen=True)
class Query:
    host: str
    expected: dict[str, dict[str, list[str]]]

    def to_json(self) -> dict:
        return {"host": self.host, "expected": self.expected}


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    tags: tuple[str, ...]
    files: dict[str, str]
    asserts: tuple[str, ...]
    queries: tuple[Query, ...]
    expect_exit: int | dict[str, int] = 0
    notes: str = ""

    def expected_exit(self, version: str) -> int:
        if isinstance(self.expect_exit, dict):
            return int(self.expect_exit.get(version, 0))
        return int(self.expect_exit)

    def is_error(self, version: str | None = None) -> bool:
        if version is not None:
            return self.expected_exit(version) != 0
        if isinstance(self.expect_exit, dict):
            return any(int(v) != 0 for v in self.expect_exit.values())
        return int(self.expect_exit) != 0

    def to_json(self) -> dict:
        out: dict = {"id": self.id, "title": self.title, "tags": list(self.tags)}
        if self.notes:
            out["notes"] = self.notes
        if self.expect_exit:
            out["expect_exit"] = self.expect_exit
        out["asserts"] = list(self.asserts)
        out["files"] = dict(sorted(self.files.items()))
        out["queries"] = [q.to_json() for q in self.queries]
        return out


@dataclass(frozen=True)
class Corpus:
    cases: tuple[Case, ...]
    openssh_versions: tuple[str, ...]
    schema: str = SCHEMA_CORPUS

    def by_id(self) -> dict[str, Case]:
        return {c.id: c for c in self.cases}

    def get(self, case_id: str) -> Case:
        for case in self.cases:
            if case.id == case_id:
                return case
        raise KeyError(f"unknown case id: {case_id}")

    def to_json(self) -> dict:
        return {
            "schema": self.schema,
            "description": (
                "Shared ssh_config conformance corpus. Inputs are authored fixtures; "
                "expected effective values are generated from pinned upstream OpenSSH "
                "ssh -G and must not be hand-edited."
            ),
            "openssh_versions": list(self.openssh_versions),
            "cases": [c.to_json() for c in self.cases],
        }


def _line_keyword_and_rest(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    m = re.match(r"([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)?(.*)$", stripped)
    if not m:
        return None
    return m.group(1).lower(), m.group(2)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def scan_safe_text(text: str, source: str = "<fixture>") -> None:
    """Reject fixture lines that could execute unsafe commands.

    OpenSSH only runs commands from `Match exec` while parsing (`ssh -G` does
    not run ProxyCommand/LocalCommand/RemoteCommand, but we reject non-`none`
    values as defense in depth). `Match exec` commands must be exactly
    `/bin/true` or `/bin/false`, optionally quoted.
    """
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        parsed = _line_keyword_and_rest(raw_line)
        if parsed is None:
            continue
        keyword, rest = parsed
        if keyword == "match":
            # Match criteria are whitespace-separated until the next criterion
            # keyword; `exec` consumes the remainder of the line (a command).
            tokens = rest.strip()
            m = re.search(r"(?:^|\s)(?:!\s*)?exec\s+(.*)$", tokens, flags=re.IGNORECASE)
            if not m:
                continue
            command = m.group(1).strip()
            # Drop a trailing comment only when it is separated by whitespace
            # and not inside quotes; fixtures use plain commands.
            command = _unquote(command)
            if command not in SAFE_EXEC_COMMANDS:
                raise SafetyError(
                    f"{source}:{lineno}: Match exec command {command!r} is not in the safe allowlist "
                    f"{sorted(SAFE_EXEC_COMMANDS)}"
                )
        elif keyword in SAFE_NOOP_VALUE_KEYS:
            value = _unquote(rest)
            if value.lower() not in ("none", ""):
                raise SafetyError(
                    f"{source}:{lineno}: {keyword} value {value!r} is not permitted in fixtures "
                    "(only 'none' is allowed)"
                )


def validate_case_files_safety(files: dict[str, str], case_id: str = "?") -> None:
    for rel, content in files.items():
        scan_safe_text(content, f"{case_id}:{rel}")


def _validate_rel_path(rel: str) -> None:
    if not isinstance(rel, str) or not rel:
        raise CorpusError("file path must be a non-empty string")
    if rel.startswith("/") or "\\" in rel:
        raise CorpusError(f"file path must be a relative POSIX path: {rel!r}")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise CorpusError(f"file path contains an unsafe component: {rel!r}")
    if not (parts[0] == "home" or parts[0] == "abs" or parts[0] == "fixtures"):
        raise CorpusError(f"fixture files must live under home/, abs/, or fixtures/: {rel!r}")


def load_corpus(path: str | Path = DEFAULT_CORPUS_PATH) -> Corpus:
    path = Path(path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CorpusError(f"corpus not found: {path}") from exc
    return corpus_from_json(raw)


def corpus_from_json(raw: dict) -> Corpus:
    if not isinstance(raw, dict):
        raise CorpusError("corpus root must be an object")
    if raw.get("schema") != SCHEMA_CORPUS:
        raise CorpusError(f"unexpected corpus schema: {raw.get('schema')!r}")
    versions = tuple(raw.get("openssh_versions", ()))
    if versions != OPENSSH_VERSIONS:
        raise CorpusError(f"corpus openssh_versions must be {OPENSSH_VERSIONS}, got {versions}")
    raw_cases = raw.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise CorpusError("corpus must contain a non-empty cases list")

    seen: set[str] = set()
    cases: list[Case] = []
    for index, item in enumerate(raw_cases):
        where = f"cases[{index}]"
        if not isinstance(item, dict):
            raise CorpusError(f"{where}: case must be an object")
        case_id = item.get("id")
        if not isinstance(case_id, str) or not CASE_ID_RE.match(case_id):
            raise CorpusError(f"{where}: invalid or missing id {case_id!r}")
        if case_id in seen:
            raise CorpusError(f"duplicate case id: {case_id}")
        seen.add(case_id)
        where = f"case {case_id}"

        title = item.get("title")
        if not isinstance(title, str) or not title.strip():
            raise CorpusError(f"{where}: title is required")

        tags = item.get("tags")
        if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and TAG_RE.match(t) for t in tags):
            raise CorpusError(f"{where}: tags must be a non-empty list of lowercase kebab tags")
        if len(set(tags)) != len(tags):
            raise CorpusError(f"{where}: duplicate tags")

        notes = item.get("notes", "")
        if not isinstance(notes, str):
            raise CorpusError(f"{where}: notes must be a string")

        expect_exit = item.get("expect_exit", 0)
        if isinstance(expect_exit, dict):
            if set(expect_exit) != set(OPENSSH_VERSIONS):
                raise CorpusError(f"{where}: expect_exit dict must have exactly the pinned versions")
            for ver, code in expect_exit.items():
                if not isinstance(code, int) or isinstance(code, bool) or not (0 <= code <= 255):
                    raise CorpusError(f"{where}: expect_exit[{ver}] must be an integer 0..255")
        elif not isinstance(expect_exit, int) or isinstance(expect_exit, bool) or not (0 <= expect_exit <= 255):
            raise CorpusError(f"{where}: expect_exit must be an integer 0..255 or a per-version object")

        def exit_for(ver: str) -> int:
            return int(expect_exit.get(ver, 0)) if isinstance(expect_exit, dict) else int(expect_exit)

        if not isinstance(expect_exit, (int, dict)) or isinstance(expect_exit, bool):
            raise CorpusError(f"{where}: invalid expect_exit")

        asserts = item.get("asserts")
        if not isinstance(asserts, list) or (not asserts and exit_for(versions[0]) == 0):
            raise CorpusError(f"{where}: asserts must be a non-empty list unless every version expects an error")
        if not all(isinstance(k, str) and KEY_RE.match(k) for k in asserts):
            raise CorpusError(f"{where}: asserts must be lowercase option names")
        if len(set(asserts)) != len(asserts):
            raise CorpusError(f"{where}: duplicate asserts")
        assert_set = set(asserts)

        files = item.get("files")
        if not isinstance(files, dict) or not files:
            raise CorpusError(f"{where}: files must be a non-empty object")
        for rel, content in files.items():
            _validate_rel_path(rel)
            if not isinstance(content, str):
                raise CorpusError(f"{where}: file {rel!r} content must be a string")
        if "home/.ssh/config" not in files:
            raise CorpusError(f"{where}: files must include home/.ssh/config")
        validate_case_files_safety(files, case_id)

        raw_queries = item.get("queries")
        if not isinstance(raw_queries, list) or not raw_queries:
            raise CorpusError(f"{where}: queries must be a non-empty list")
        queries: list[Query] = []
        seen_hosts: set[str] = set()
        for q_index, q in enumerate(raw_queries):
            qwhere = f"{where} queries[{q_index}]"
            if not isinstance(q, dict):
                raise CorpusError(f"{qwhere}: query must be an object")
            host = q.get("host")
            if not isinstance(host, str) or not HOST_RE.match(host):
                raise CorpusError(f"{qwhere}: invalid host {host!r}")
            if host in seen_hosts:
                raise CorpusError(f"{qwhere}: duplicate query host {host!r} in case")
            seen_hosts.add(host)
            expected = q.get("expected", {})
            if not isinstance(expected, dict):
                raise CorpusError(f"{qwhere}: expected must be an object")
            if set(expected) - set(OPENSSH_VERSIONS):
                raise CorpusError(f"{qwhere}: unexpected version keys {sorted(set(expected) - set(OPENSSH_VERSIONS))}")
            normalized: dict[str, dict[str, list[str]]] = {}
            for version in OPENSSH_VERSIONS:
                vexp = expected.get(version, {})
                if not isinstance(vexp, dict):
                    raise CorpusError(f"{qwhere}: expected[{version}] must be an object")
                if exit_for(version) != 0:
                    if vexp:
                        raise CorpusError(f"{qwhere}: expected[{version}] must be empty when that version rejects the config")
                    normalized[version] = {}
                    continue
                if set(vexp) != assert_set:
                    missing = sorted(assert_set - set(vexp))
                    extra = sorted(set(vexp) - assert_set)
                    raise CorpusError(f"{qwhere}: expected[{version}] key mismatch missing={missing} extra={extra}")
                clean: dict[str, list[str]] = {}
                for key in asserts:
                    vals = vexp[key]
                    if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
                        raise CorpusError(f"{qwhere}: expected[{version}][{key}] must be a list of strings")
                    clean[key] = list(vals)
                normalized[version] = clean
            expected = normalized
            queries.append(Query(host=host, expected=expected))

        cases.append(
            Case(
                id=case_id,
                title=title,
                tags=tuple(tags),
                files=dict(files),
                asserts=tuple(asserts),
                queries=tuple(queries),
                expect_exit=expect_exit,
                notes=notes,
            )
        )
    return Corpus(cases=tuple(cases), openssh_versions=versions)


def save_corpus(corpus: Corpus, path: str | Path = DEFAULT_CORPUS_PATH) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(corpus.to_json(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def materialize_case(case: Case, dest_root: str | Path, root_placeholder: str | None = None) -> Path:
    """Write a case fixture under dest_root and return its home directory.

    `{root}` in fixture files is replaced with the case root path (or with
    `root_placeholder`, used when materializing for a container mount).
    Files are world-readable (0644) and directories 0755 so a container user
    with a different uid can copy them into its own home; the oracle script
    tightens permissions to 0700/0600 inside the container afterward so the
    fixtures match OpenSSH's strict permission checks.
    """
    root = Path(dest_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    placeholder = str(root) if root_placeholder is None else root_placeholder
    for rel, template in case.files.items():
        _validate_rel_path(rel)
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        content = template.replace("{root}", placeholder)
        target.write_text(content, encoding="utf-8")
    for dirpath, _dirnames, _filenames in os.walk(root):
        p = Path(dirpath)
        os.chmod(p, 0o755)
    for rel in case.files:
        os.chmod(root / rel, 0o644)
    return root / "home"


def iter_queries(corpus: Corpus):
    for case in corpus.cases:
        for q_index, query in enumerate(case.queries):
            yield case, q_index, query
