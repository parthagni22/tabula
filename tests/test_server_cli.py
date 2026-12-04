"""MCP contract (in-process and over stdio), HTTP auth, config and the CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp import Client

from tabula.cli import main as cli_main
from tabula.config import load_config
from tabula.errors import InvalidInputError
from tabula.memory import Tabula
from tabula.server import BearerAuth, create_server

from .conftest import new_root_key

EXPECTED_TOOLS = {
    "remember", "recall", "restore", "explain", "correct", "forget_preview", "forget",
    "verify_audit", "evidence", "status",
}
EMAIL = "asha.rao@example.in"


def _call(t: Tabula, steps: Callable[[Client], Any]) -> Any:
    async def run() -> Any:
        async with Client(create_server(t)) as client:
            return await steps(client)

    return anyio.run(run)


def _raw(result: Any) -> str:
    return json.dumps(result.structured_content) + "".join(getattr(x, "text", "") for x in result.content)


def test_tools_listed(locked: Tabula) -> None:
    async def steps(c: Client) -> set[str]:
        return {t.name for t in (await c.list_tools()).tools}

    assert _call(locked, steps) == EXPECTED_TOOLS


def test_tool_results_never_contain_originals(locked: Tabula) -> None:
    async def steps(c: Client) -> list[Any]:
        a = await c.call_tool("remember", {"text": f"Mail me at {EMAIL}, I like tea.", "user_id": "asha"})
        b = await c.call_tool("recall", {"query": EMAIL})
        d = await c.call_tool("explain", {"memory_id": a.structured_content["memory_id"]})
        e = await c.call_tool("status", {})
        return [a, b, d, e]

    results = _call(locked, steps)
    for r in results:
        assert not r.is_error, _raw(r)
        assert EMAIL not in _raw(r)
    assert results[1].structured_content["count"] >= 1


def test_restore_and_forget_are_off_by_default(locked: Tabula) -> None:
    async def steps(c: Client) -> list[Any]:
        await c.call_tool("remember", {"text": "I like tea.", "user_id": "asha"})
        p = await c.call_tool("forget_preview", {"user_id": "asha"})
        f = await c.call_tool("forget", {"user_id": "asha", "confirm": p.structured_content["manifest_hash"]})
        r = await c.call_tool("restore", {"text": "x"})
        return [p, f, r]

    p, f, r = _call(locked, steps)
    assert not p.is_error
    assert f.is_error and "DISABLED" in _raw(f)
    assert r.is_error and "DISABLED" in _raw(r)


def test_forget_over_mcp(tab: Tabula) -> None:
    async def steps(c: Client) -> list[Any]:
        await c.call_tool("remember", {"text": f"Mail me at {EMAIL}.", "user_id": "asha"})
        p = await c.call_tool("forget_preview", {"user_id": "asha", "identifiers": [EMAIL]})
        bad = await c.call_tool("forget", {"user_id": "asha", "identifiers": [EMAIL], "confirm": "0" * 64})
        ok = await c.call_tool("forget", {"user_id": "asha", "identifiers": [EMAIL],
                                          "confirm": p.structured_content["manifest_hash"]})
        v = await c.call_tool("verify_audit", {})
        return [bad, ok, v]

    bad, ok, v = _call(tab, steps)
    assert bad.is_error and "MANIFEST_MISMATCH" in _raw(bad)
    assert not ok.is_error and ok.structured_content["receipt"]["signature"]
    assert v.structured_content["ok"]


def test_stdio_server(tmp_path: Path) -> None:
    """Real subprocess over stdio: the entry point answers initialize, list_tools and a call."""
    from mcp import StdioServerParameters

    params = StdioServerParameters(
        command=sys.executable, args=["-m", "tabula", "serve"],
        env={"TABULA_DATA_DIR": str(tmp_path / "data"), "TABULA_ROOT_KEY": new_root_key()},
    )

    async def run() -> tuple[set[str], Any]:
        with anyio.fail_after(60):
            async with Client(params) as c:
                tools = {t.name for t in (await c.list_tools()).tools}
                out = await c.call_tool("remember", {"text": f"Mail {EMAIL} today.", "user_id": "a"})
                return tools, out

    tools, out = anyio.run(run)
    assert tools == EXPECTED_TOOLS
    assert not out.is_error and EMAIL not in _raw(out)


def test_http_requires_bearer_token() -> None:
    from starlette.testclient import TestClient

    async def app(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    client = TestClient(BearerAuth(app, "t" * 32))
    assert client.get("/mcp").status_code == 401
    assert client.get("/mcp", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/mcp", headers={"Authorization": "Bearer " + "t" * 32}).status_code == 200
    with pytest.raises(ValueError):
        BearerAuth(app, "short")


def test_config_from_env(tmp_path: Path) -> None:
    cfg = load_config({"TABULA_DATA_DIR": str(tmp_path), "TABULA_ALLOW_FORGET": "1",
                       "TABULA_PURPOSES": "support, billing", "TABULA_SUMMARY_WINDOW": "3"})
    assert cfg.allow_forget and not cfg.allow_restore
    assert cfg.purposes == ("support", "billing") and cfg.summary_window == 3
    with pytest.raises(InvalidInputError):
        load_config({"TABULA_SUMMARY_WINDOW": "zero"})
    (tmp_path / "c.json").write_text(json.dumps({"retention_days": 30, "purpose_retention": {"otp": 1}}))
    cfg = load_config({"TABULA_CONFIG": str(tmp_path / "c.json")})
    assert cfg.retention_for("otp") == 1 and cfg.retention_for("general") == 30
    (tmp_path / "bad.json").write_text(json.dumps({"nope": 1}))
    with pytest.raises(InvalidInputError):
        load_config({"TABULA_CONFIG": str(tmp_path / "bad.json")})


# ---------------------------------------------------------------- CLI


@pytest.fixture
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = tmp_path / "data"
    monkeypatch.setenv("TABULA_DATA_DIR", str(data))
    monkeypatch.setenv("TABULA_ROOT_KEY", new_root_key())
    for var in ("TABULA_ALLOW_FORGET", "TABULA_ALLOW_RESTORE", "TABULA_CONFIG", "TABULA_HTTP_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    return data


def _seed(data: Path) -> None:
    t = Tabula(load_config())
    t.remember(f"Mail me at {EMAIL}, I like tea.", user_id="asha")
    t.close()


def test_cli_init_prints_a_key(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["init"]) == 0
    assert len(capsys.readouterr().out.strip()) == 44


def test_cli_forget_then_verify(cli_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _seed(cli_env)
    assert cli_main(["verify", "--user", "asha", "--identifier", EMAIL]) == 1
    capsys.readouterr()
    assert cli_main(["forget", "--user", "asha", "--identifier", EMAIL]) == 0
    manifest = json.loads(capsys.readouterr().out)["manifest_hash"]
    assert cli_main(["forget", "--user", "asha", "--identifier", EMAIL, "--confirm", "0" * 64]) == 2
    assert cli_main(["forget", "--user", "asha", "--identifier", EMAIL, "--confirm", manifest]) == 0
    capsys.readouterr()
    assert cli_main(["verify", "--user", "asha", "--identifier", EMAIL]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]


def test_cli_scan_evidence_verify_pack(cli_env: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _seed(cli_env)
    assert cli_main(["scan"]) == 0
    assert cli_main(["status"]) == 0
    assert cli_main(["purge"]) == 0
    pack = tmp_path / "pack"
    assert cli_main(["evidence", str(pack)]) == 0
    assert cli_main(["verify-pack", str(pack), "--public-key", str(cli_env / "signing.pub.pem")]) == 0
    (pack / "MAPPING.md").write_text("changed", encoding="utf-8")
    assert cli_main(["verify-pack", str(pack)]) == 1
    assert EMAIL not in capsys.readouterr().out


def test_cli_scan_flags_a_leak(tmp_path: Path) -> None:
    import sqlite3

    data = tmp_path / "leaky"
    data.mkdir()
    db = sqlite3.connect(data / "memory.db")
    db.execute("CREATE TABLE notes (body TEXT)")
    db.execute("INSERT INTO notes VALUES (?)", (f"contact {EMAIL}",))
    db.commit()
    db.close()
    assert cli_main(["scan", str(data)]) == 1


def test_cli_http_needs_token(cli_env: Path) -> None:
    assert cli_main(["serve", "--http"]) == 2


def test_cli_bench(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["bench", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["passed"]


def test_module_version() -> None:
    out = subprocess.run([sys.executable, "-m", "tabula", "--version"], capture_output=True, text=True)
    assert out.stdout.startswith("tabula ")
