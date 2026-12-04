from __future__ import annotations

import base64
import os
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tabula.config import Config
from tabula.memory import Tabula


def new_root_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Callable[..., Tabula]]:
    """Factory for stores in a temp dir. Every store is closed after the test."""
    opened: list[Tabula] = []
    base = Config(data_dir=tmp_path / "data", root_key=new_root_key(), audit_file=str(tmp_path / "data" / "audit.jsonl"))

    def factory(**overrides: Any) -> Tabula:
        t = Tabula(replace(base, **overrides))
        opened.append(t)
        return t

    yield factory
    for t in opened:
        t.close()


@pytest.fixture
def tab(make: Callable[..., Tabula]) -> Tabula:
    """A store with forget and restore switched on."""
    return make(allow_forget=True, allow_restore=True)


@pytest.fixture
def locked(make: Callable[..., Tabula]) -> Tabula:
    """A store with the defaults: forget and restore off."""
    return make()
