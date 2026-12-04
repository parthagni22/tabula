"""The benchmark scenarios are the acceptance tests: zero residue in every layer."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from tabula.canary import SCENARIOS, run_bench
from tabula.memory import Tabula


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario(name: str, make: Callable[..., Tabula]) -> None:
    _title, fn = SCENARIOS[name]
    result: dict[str, Any] = fn(make(allow_forget=True, allow_restore=True))
    assert result["passed"], result


def test_run_bench_reports_every_scenario(tmp_path: Any) -> None:
    out = run_bench(workdir=tmp_path)
    assert set(out["scenarios"]) == set(SCENARIOS)
    assert out["passed"], out
