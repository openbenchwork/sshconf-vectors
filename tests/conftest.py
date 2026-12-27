from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sshconf_vectors.classify import load_prior_art  # noqa: E402
from sshconf_vectors.corpus import load_corpus  # noqa: E402


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def corpus():
    return load_corpus(ROOT / "corpus" / "cases.json")


@pytest.fixture(scope="session")
def manifest():
    return load_prior_art(ROOT / "corpus" / "prior_art.json")
