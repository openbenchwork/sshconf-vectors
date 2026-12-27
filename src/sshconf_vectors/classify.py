"""Classify adapter results against OpenSSH expectations and prior art."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import ORACLE_LOCAL_USER, SCHEMA_PRIOR_ART
from .adapters import ADAPTER_SPECS, AdapterResult
from .corpus import PROJECT_ROOT, Case, Query
from .normalize import effective_tokens, normalize_option

DEFAULT_PRIOR_ART_PATH = PROJECT_ROOT / "corpus" / "prior_art.json"

STATUSES = ("correct", "documented_gap", "clean_refusal", "silently_wrong", "unsupported")
STATUS_PRIORITY = {
    "silently_wrong": 5,
    "documented_gap": 4,
    "clean_refusal": 3,
    "unsupported": 2,
    "correct": 1,
}


class PriorArtError(ValueError):
    """Malformed prior-art manifest."""


@dataclass(frozen=True)
class KeyDiff:
    key: str
    expected: list[str]
    actual: list[str]
    kind: str  # "value" | "unsupported" | "documented"
    prior_art: tuple[str, ...] = ()

    def to_json(self) -> dict:
        return {
            "key": self.key,
            "expected": self.expected,
            "actual": self.actual,
            "kind": self.kind,
            "prior_art": list(self.prior_art),
        }


@dataclass(frozen=True)
class CellResult:
    adapter: str
    adapter_version: str
    case_id: str
    host: str
    version: str
    status: str
    oracle_exit: int
    adapter_ok: bool
    error: str | None = None
    diffs: tuple[KeyDiff, ...] = ()
    prior_art: tuple[str, ...] = ()
    error_parity: bool = False
    tags: tuple[str, ...] = field(default_factory=tuple)

    def to_json(self) -> dict:
        return {
            "adapter": self.adapter,
            "adapter_version": self.adapter_version,
            "case": self.case_id,
            "host": self.host,
            "version": self.version,
            "status": self.status,
            "oracle_exit": self.oracle_exit,
            "adapter_ok": self.adapter_ok,
            "error": self.error,
            "diffs": [d.to_json() for d in self.diffs],
            "prior_art": list(self.prior_art),
            "error_parity": self.error_parity,
            "tags": list(self.tags),
        }


def load_prior_art(path: str | Path = DEFAULT_PRIOR_ART_PATH) -> dict:
    path = Path(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("schema") != SCHEMA_PRIOR_ART:
        raise PriorArtError(f"unexpected prior-art schema: {raw.get('schema')!r}")
    entries = raw.get("entries")
    if not isinstance(entries, list):
        raise PriorArtError("prior-art entries must be a list")
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise PriorArtError("prior-art entry must be an object")
        for field_name in ("id", "library", "url", "title", "state", "summary", "verified", "applies_to"):
            if field_name not in entry:
                raise PriorArtError(f"prior-art entry missing {field_name}: {entry!r}")
        if entry["id"] in seen:
            raise PriorArtError(f"duplicate prior-art id: {entry['id']}")
        seen.add(entry["id"])
        if entry["library"] not in ADAPTER_SPECS:
            raise PriorArtError(f"prior-art entry {entry['id']} references unknown library {entry['library']!r}")
        applies = entry["applies_to"]
        if not isinstance(applies, dict) or not any(k in applies for k in ("case_ids", "tags_all", "tags_any")):
            raise PriorArtError(f"prior-art entry {entry['id']} needs case_ids, tags_all, or tags_any in applies_to")
    return raw


def prior_art_matches(entry: dict, adapter: str, case: Case) -> bool:
    if entry["library"] != adapter:
        return False
    applies = entry["applies_to"]
    case_ids = applies.get("case_ids")
    tags_any = applies.get("tags_any")
    tags_all = applies.get("tags_all")
    if case_ids is not None and case.id in case_ids:
        return True
    if tags_any and any(tag in case.tags for tag in tags_any):
        return True
    if tags_all and all(tag in case.tags for tag in tags_all):
        return True
    return False


def matching_prior_art(manifest: dict, adapter: str, case: Case) -> list[dict]:
    return [entry for entry in manifest.get("entries", []) if prior_art_matches(entry, adapter, case)]


# Upstream OpenSSH 9.9p2 dump bug: `Compression yes` parses to COMP_DELAYED (2)
# but readconf.c fmt_intarg() lacks an oCompression case, so `ssh -G` prints
# `compression UNKNOWN` (0 -> "no", 1 -> "yes", anything else -> "UNKNOWN").
# OpenSSH 9.6p1 maps yes -> COMP_ZLIB (1) and 10.2p1 added the oCompression
# case. The corpus keeps the raw `UNKNOWN` snapshot; adapter comparison treats
# it as the semantic value `yes`. Verified in live tests.
ORACLE_VALUE_QUIRKS: dict[tuple[str, str, str], list[str]] = {
    ("9.9p2", "compression", "UNKNOWN"): ["yes"],
}


def oracle_expected_values(version: str, key: str, values: list[str]) -> list[str]:
    if len(values) == 1:
        quirk = ORACLE_VALUE_QUIRKS.get((version, key, values[0]))
        if quirk is not None:
            return list(quirk)
    return list(values)


def classify_expectations(
    adapter_name: str,
    adapter_version: str,
    case: Case,
    query: Query,
    version: str,
    expected_raw: dict[str, list[str]],
    adapter_result: AdapterResult,
    *,
    oracle_exit: int,
    expect_exit: int,
    manifest: dict,
    home_dirs: tuple[str, ...] = (),
    local_user: str = ORACLE_LOCAL_USER,
    tokens: dict[str, str] | None = None,
) -> CellResult:
    """Compare one adapter's parse result with OpenSSH's effective values."""
    citations = matching_prior_art(manifest, adapter_name, case)
    citation_ids = tuple(entry["id"] for entry in citations)

    if expect_exit != 0:
        if not adapter_result.ok:
            return CellResult(
                adapter=adapter_name,
                adapter_version=adapter_version,
                case_id=case.id,
                host=query.host,
                version=version,
                status="correct",
                oracle_exit=oracle_exit,
                adapter_ok=False,
                error=adapter_result.error,
                prior_art=citation_ids,
                error_parity=True,
                tags=case.tags,
            )
        return CellResult(
            adapter=adapter_name,
            adapter_version=adapter_version,
            case_id=case.id,
            host=query.host,
            version=version,
            status="silently_wrong",
            oracle_exit=oracle_exit,
            adapter_ok=True,
            prior_art=citation_ids,
            error_parity=True,
            tags=case.tags,
        )

    if not adapter_result.ok:
        return CellResult(
            adapter=adapter_name,
            adapter_version=adapter_version,
            case_id=case.id,
            host=query.host,
            version=version,
            status="clean_refusal",
            oracle_exit=oracle_exit,
            adapter_ok=False,
            error=adapter_result.error,
            prior_art=citation_ids,
            tags=case.tags,
        )

    diffs: list[KeyDiff] = []
    if tokens is None:
        tokens = effective_tokens(expected_raw, query.host, local_user)
    for key in case.asserts:
        expected = normalize_option(
            key,
            oracle_expected_values(version, key, expected_raw.get(key, [])),
            query_host=query.host,
            local_user=local_user,
            home_dirs=home_dirs,
            tokens=tokens,
        )
        actual = normalize_option(
            key,
            adapter_result.options.get(key, []),
            query_host=query.host,
            local_user=local_user,
            home_dirs=home_dirs,
            tokens=tokens,
        )
        if expected == actual:
            continue
        if key in adapter_result.unsupported:
            diffs.append(KeyDiff(key=key, expected=expected, actual=actual, kind="unsupported"))
        else:
            diffs.append(
                KeyDiff(
                    key=key,
                    expected=expected,
                    actual=actual,
                    kind="documented" if citations else "value",
                    prior_art=citation_ids if citations else (),
                )
            )

    if not diffs:
        status = "correct"
    elif any(d.kind == "value" for d in diffs):
        status = "silently_wrong"
    elif any(d.kind == "documented" for d in diffs):
        status = "documented_gap"
    else:
        status = "unsupported"

    return CellResult(
        adapter=adapter_name,
        adapter_version=adapter_version,
        case_id=case.id,
        host=query.host,
        version=version,
        status=status,
        oracle_exit=oracle_exit,
        adapter_ok=True,
        error=None,
        diffs=tuple(diffs),
        prior_art=citation_ids,
        tags=case.tags,
    )


def aggregate_status(statuses: list[str]) -> str:
    if not statuses:
        return "correct"
    return max(statuses, key=lambda s: STATUS_PRIORITY[s])
