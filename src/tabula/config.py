"""Runtime configuration.

Sources, lowest priority first: built-in defaults, a JSON/TOML file named by
``TABULA_CONFIG``, then ``TABULA_*`` environment variables.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any

from tabula.errors import InvalidInputError

TRUST_LEVELS = ("system", "user", "agent", "tool", "document", "web")
"""Source trust, most trusted first."""


@dataclass(frozen=True)
class Config:
    data_dir: Path = field(default_factory=lambda: Path.home() / ".tabula")
    #: base64 root key; when empty a key file in ``data_dir`` is used (dev mode).
    root_key: str = ""
    policy: str = "dpdp,gdpr,secrets"
    engine: str = "pattern"  # pattern | ner | auto (ner/auto need gupt-mcp[ner])
    deny_list: tuple[str, ...] = ()
    allow_list: tuple[str, ...] = ()
    #: turns a small-window writer reads before it writes a summary.
    summary_window: int = 4
    allow_restore: bool = False
    allow_forget: bool = False
    default_purpose: str = "general"
    #: allowed purposes; empty means any purpose string is accepted.
    purposes: tuple[str, ...] = ()
    #: default retention in days (0 = keep until forgotten).
    retention_days: int = 0
    #: per-purpose retention in days, overriding ``retention_days``.
    purpose_retention: Mapping[str, int] = field(default_factory=dict)
    #: sources whose instruction-like writes are quarantined.
    quarantine_sources: tuple[str, ...] = ("agent", "tool", "document", "web")
    max_chars: int = 200_000
    audit_file: str = ""
    http_token: str = ""
    signing_key_path: str = ""

    def __post_init__(self) -> None:
        if self.summary_window < 1:
            raise InvalidInputError("summary_window must be at least 1")
        if self.retention_days < 0:
            raise InvalidInputError("retention_days cannot be negative")
        if self.engine not in ("pattern", "ner", "auto"):
            raise InvalidInputError("engine must be pattern, ner or auto")
        unknown = set(self.quarantine_sources) - set(TRUST_LEVELS)
        if unknown:
            raise InvalidInputError(f"unknown trust level(s) in quarantine_sources: {sorted(unknown)}")

    @property
    def key_mode(self) -> str:
        return "env" if self.root_key else "file"

    def retention_for(self, purpose: str) -> int:
        return int(self.purpose_retention.get(purpose, self.retention_days))


def _as_bool(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def _as_list(value: str | list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(str(v).strip() for v in value if str(v).strip())
    return tuple(v.strip() for v in value.split(",") if v.strip())


_ENV: dict[str, tuple[str, Any]] = {
    "TABULA_DATA_DIR": ("data_dir", Path),
    "TABULA_ROOT_KEY": ("root_key", str),
    "TABULA_POLICY": ("policy", str),
    "TABULA_ENGINE": ("engine", str),
    "TABULA_DENY_LIST": ("deny_list", _as_list),
    "TABULA_ALLOW_LIST": ("allow_list", _as_list),
    "TABULA_SUMMARY_WINDOW": ("summary_window", int),
    "TABULA_ALLOW_RESTORE": ("allow_restore", _as_bool),
    "TABULA_ALLOW_FORGET": ("allow_forget", _as_bool),
    "TABULA_DEFAULT_PURPOSE": ("default_purpose", str),
    "TABULA_PURPOSES": ("purposes", _as_list),
    "TABULA_RETENTION_DAYS": ("retention_days", int),
    "TABULA_QUARANTINE_SOURCES": ("quarantine_sources", _as_list),
    "TABULA_MAX_CHARS": ("max_chars", int),
    "TABULA_AUDIT_FILE": ("audit_file", str),
    "TABULA_HTTP_TOKEN": ("http_token", str),
    "TABULA_SIGNING_KEY": ("signing_key_path", str),
}


def _read_file(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".toml":
        try:
            import tomllib
        except ModuleNotFoundError as exc:  # Python 3.10
            raise InvalidInputError("TOML config needs Python 3.11+; use JSON instead") from exc
        return tomllib.loads(text)
    return json.loads(text)


def _coerce(name: str, value: Any) -> Any:
    if name == "data_dir":
        return Path(value).expanduser()
    if name in ("deny_list", "allow_list", "purposes", "quarantine_sources"):
        return _as_list(value)
    if name == "purpose_retention":
        return {str(k): int(v) for k, v in dict(value).items()}
    return value


def load_config(env: Mapping[str, str] | None = None, **overrides: Any) -> Config:
    """Build a :class:`Config` from file + environment (+ explicit overrides)."""
    env = os.environ if env is None else env
    known = {f.name for f in fields(Config)}
    values: dict[str, Any] = {}

    if env.get("TABULA_CONFIG"):
        raw = _read_file(Path(env["TABULA_CONFIG"]).expanduser())
        bad = set(raw) - known
        if bad:
            raise InvalidInputError(f"unknown config key(s): {sorted(bad)}")
        values.update({k: _coerce(k, v) for k, v in raw.items()})

    for var, (name, cast) in _ENV.items():
        if env.get(var, "") != "":
            try:
                values[name] = cast(env[var])
            except ValueError as exc:
                raise InvalidInputError(f"{var} is not valid") from exc

    values.update({k: _coerce(k, v) for k, v in overrides.items() if v is not None})
    return replace(Config(), **values)
