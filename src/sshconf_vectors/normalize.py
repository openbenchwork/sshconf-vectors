"""Canonicalize effective option values so OpenSSH `ssh -G` output and
library-native representations can be compared semantically.
"""

from __future__ import annotations

import os
import pwd
from collections.abc import Iterable, Sequence

BOOLEAN_KEYS = frozenset(
    {
        "forwardagent",
        "forwardx11",
        "forwardx11trusted",
        "compression",
        "identitiesonly",
        "tcpkeepalive",
        "batchmode",
        "passwordauthentication",
        "pubkeyauthentication",
        "kbdinteractiveauthentication",
        "challengeresponseauthentication",
        "hashknownhosts",
        "permitlocalcommand",
        "gssapiauthentication",
        "gssapidelegatecredentials",
        "hostbasedauthentication",
        "exitonforwardfailure",
        "clearallforwardings",
        "visualhostkey",
    }
)

BOOLISH_KEYS = frozenset({"canonicalizehostname", "controlmaster", "addkeystoagent"})

# OpenSSH keeps %-tokens unexpanded in `ssh -G` output for these options and
# expands them when the value is used. Libraries may return either the raw
# template or the expanded value; both are canonicalized by expanding tokens.
LATE_TOKEN_KEYS = frozenset({"identityfile", "certificatefile", "proxyjump", "userknownhostsfile"})

DEFAULT_VALUES: dict[str, list[str]] = {
    "port": ["22"],
    "canonicalizehostname": ["no"],
    "compression": ["no"],
    "forwardagent": ["no"],
    "forwardx11": ["no"],
    "identitiesonly": ["no"],
    "stricthostkeychecking": ["ask"],
    "serveraliveinterval": ["0"],
    "serveralivecountmax": ["3"],
    "tcpkeepalive": ["yes"],
    "batchmode": ["no"],
    "passwordauthentication": ["yes"],
    "pubkeyauthentication": ["yes"],
    "kbdinteractiveauthentication": ["yes"],
    "hashknownhosts": ["no"],
    "permitlocalcommand": ["no"],
    "connecttimeout": ["none"],
    "controlmaster": ["no"],
    "addkeystoagent": ["no"],
    "proxyjump": [],
    "localforward": [],
    "remoteforward": [],
    "sendenv": [],
    "identityfile": [],
    "certificatefile": [],
    "proxycommand": [],
}

IDENTITY_DEFAULT_BASENAMES = frozenset(
    {
        "id_rsa",
        "id_ecdsa",
        "id_ecdsa_sk",
        "id_ed25519",
        "id_ed25519_sk",
        "id_xmss",
        "id_dsa",
    }
)

_TRUE = {"yes", "true"}
_FALSE = {"no", "false"}


def default_values(key: str, *, query_host: str, local_user: str) -> list[str]:
    key = key.lower()
    if key == "user":
        return [local_user]
    if key == "hostname":
        return [query_host.lower()]
    if key in DEFAULT_VALUES:
        return list(DEFAULT_VALUES[key])
    if key in BOOLEAN_KEYS:
        return ["no"]
    return []


def host_home_dirs(extra: Iterable[str] = ()) -> tuple[str, ...]:
    """Home directory spellings that should normalize to `~`."""
    candidates: list[str] = []
    try:
        pw = pwd.getpwuid(os.getuid())
        if pw.pw_dir:
            candidates.append(pw.pw_dir)
    except (KeyError, OSError):
        pass
    env_home = os.environ.get("HOME")
    if env_home:
        candidates.append(env_home)
    candidates.append("/home/ubuntu")
    candidates.append("/root")
    for item in extra:
        if item:
            candidates.append(str(item))
    out: list[str] = []
    seen: set[str] = set()
    for path in candidates:
        path = path.rstrip("/") or "/"
        if path == "/":
            continue
        if path not in seen:
            seen.add(path)
            out.append(path)
    # Longest first so nested homes match before parents.
    out.sort(key=len, reverse=True)
    return tuple(out)


def _to_tilde(path: str, home_dirs: Sequence[str]) -> str:
    for home in home_dirs:
        if path == home:
            return "~"
        if path.startswith(home + "/"):
            return "~/" + path[len(home) + 1 :]
    return path


def _map_bool(value: str) -> str:
    low = value.strip().lower()
    if low in _TRUE:
        return "yes"
    if low in _FALSE:
        return "no"
    return low


def _canonicalize_hostname(value: str) -> str:
    low = value.strip().lower()
    if low in _FALSE or low == "no":
        return "no"
    if low in _TRUE or low == "yes":
        return "yes"
    return low


def _add_keys_to_agent(value: str) -> str:
    low = value.strip().lower()
    if low in _TRUE:
        return "yes"
    if low in _FALSE:
        return "no"
    return low


def _parse_endpoint(token: str) -> tuple[str | None, str]:
    token = token.strip()
    if token.startswith("["):
        host, _, rest = token[1:].partition("]")
        return host.lower(), rest.lstrip(":")
    if ":" in token:
        host, _, port = token.rpartition(":")
        return host.lower(), port
    return None, token


def canonical_forward(value: str) -> str:
    parts = value.split()
    if len(parts) != 2:
        return " ".join(parts)
    listen_host, listen_port = _parse_endpoint(parts[0])
    target_host, target_port = _parse_endpoint(parts[1])
    return f"{listen_host or ''}:{listen_port}->{target_host or ''}:{target_port}"


def expand_late_tokens(value: str, tokens: dict[str, str] | None) -> str:
    """Expand ssh_config %-tokens that OpenSSH resolves at use time."""
    if not tokens or "%" not in value:
        return value
    out: list[str] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "%" and i + 1 < len(value):
            nxt = value[i + 1]
            if nxt == "%":
                out.append("%")
                i += 2
                continue
            if nxt in tokens:
                out.append(tokens[nxt])
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_identity(values: list[str], home_dirs: Sequence[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        value = raw.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if value.lower() == "none":
            # IdentityFile none means "no explicit identity files".
            return []
        value = _to_tilde(value, home_dirs)
        if value not in seen:
            seen.add(value)
            out.append(value)
    # ssh -G prints version-dependent default identity files when the config
    # sets none (9.6 has id_dsa, 10.2 drops id_xmss). Treat a full default list
    # as "unset" on both sides; explicit short lists are compared verbatim.
    if len(out) >= 5 and all(
        v.startswith("~/.ssh/") and v.rsplit("/", 1)[-1] in IDENTITY_DEFAULT_BASENAMES for v in out
    ):
        return []
    return out


def normalize_option(
    key: str,
    raw_values: Sequence[str] | str | None,
    *,
    query_host: str,
    local_user: str,
    home_dirs: Sequence[str] = (),
    tokens: dict[str, str] | None = None,
) -> list[str]:
    """Return the canonical list-of-strings representation for one option."""
    key = key.lower()
    if raw_values is None:
        values: list[str] = []
    elif isinstance(raw_values, str):
        values = [raw_values]
    else:
        values = [str(v) for v in raw_values if v is not None]
    values = [v for v in values if v != ""]
    if key in LATE_TOKEN_KEYS and tokens:
        values = [expand_late_tokens(v, tokens) for v in values]

    if key == "user":
        return [values[0]] if values else [local_user]
    if key == "hostname":
        return [values[0].strip().lower()] if values else [query_host.lower()]
    if key == "port":
        if not values:
            return ["22"]
        out = []
        for v in values:
            text = v.strip()
            try:
                out.append(str(int(text, 0)))
            except ValueError:
                out.append(text)
        return out[:1]
    if key in ("identityfile", "certificatefile"):
        return _normalize_identity(values, home_dirs)
    if key in ("localforward", "remoteforward"):
        if not values:
            return []
        return [canonical_forward(v) for v in values]
    if key == "proxyjump":
        joined = ",".join(values)
        jumps = [j.strip() for j in joined.split(",")]
        jumps = [j for j in jumps if j and j.lower() != "none"]
        return [",".join(jumps)] if jumps else []
    if key == "sendenv":
        out: list[str] = []
        for v in values:
            out.extend(v.split())
        return out
    if key == "canonicalizehostname":
        if not values:
            return ["no"]
        return [_canonicalize_hostname(values[0])]
    if key == "addkeystoagent":
        if not values:
            return ["no"]
        return [_add_keys_to_agent(values[0])]
    if key in BOOLEAN_KEYS:
        if not values:
            return ["no"]
        return [_map_bool(v) for v in values]
    if key == "controlmaster":
        if not values:
            return ["no"]
        return [_map_bool(values[0])]
    if key == "connecttimeout":
        if not values:
            return ["none"]
        return [values[0].strip().lower()]
    if not values:
        return default_values(key, query_host=query_host, local_user=local_user)
    return [v.strip() if key not in ("proxycommand", "localcommand", "remotecommand") else v for v in values]


def effective_tokens(expected_raw: dict[str, list[str]], query_host: str, local_user: str) -> dict[str, str]:
    """Effective %-token values derived from OpenSSH's expectations for a query."""
    hostname = (expected_raw.get("hostname") or [query_host])[0]
    user = (expected_raw.get("user") or [local_user])[0]
    port = (expected_raw.get("port") or ["22"])[0]
    return {"h": hostname, "n": query_host, "r": user, "p": port}


def normalize_map(
    keys: Iterable[str],
    values_by_key: dict[str, Sequence[str]],
    *,
    query_host: str,
    local_user: str,
    home_dirs: Sequence[str] = (),
    tokens: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    return {
        key: normalize_option(
            key,
            values_by_key.get(key, []),
            query_host=query_host,
            local_user=local_user,
            home_dirs=home_dirs,
            tokens=tokens,
        )
        for key in keys
    }
