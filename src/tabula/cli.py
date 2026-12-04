"""The ``tabula`` command line.

    tabula init                          # print a new root key for TABULA_ROOT_KEY
    tabula serve                         # MCP over stdio (same as `tabula-mcp`)
    tabula serve --http --port 8766      # MCP over HTTP; needs TABULA_HTTP_TOKEN
    tabula status
    tabula forget --user asha --identifier asha@example.in            # preview only
    tabula forget --user asha --identifier asha@example.in --confirm <manifest_hash>
    tabula verify --user asha --identifier asha@example.in            # exit 1 if not erased
    tabula purge                         # erase memories past their retention
    tabula scan [DATA_DIR]               # leak scan for CI / pre-commit: exit 1 on findings
    tabula evidence ./pack               # write the evidence pack
    tabula verify-pack ./pack [--public-key key.pem]
    tabula bench [--json]                # run the canary benchmark (tabula-bench)
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from tabula import __version__
from tabula.config import Config, load_config
from tabula.errors import TabulaError


def _tabula(config: Config):  # type: ignore[no-untyped-def]
    from tabula.memory import Tabula

    return Tabula(config)


def _print(data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))


def _err(message: str) -> None:
    print(f"tabula: {message}", file=sys.stderr)


def cmd_init(args: argparse.Namespace, config: Config) -> int:
    from tabula.crypto import generate_root_key

    print(generate_root_key())
    _err("store this as TABULA_ROOT_KEY in your secret manager, never next to the data. "
         "Losing it makes every memory unreadable.")
    return 0


def cmd_serve(args: argparse.Namespace, config: Config) -> int:
    from tabula.server import create_server, http_app

    server = create_server(_tabula(config))
    if not args.http:
        server.run()
        return 0
    if not config.http_token:
        _err("error: --http needs TABULA_HTTP_TOKEN (a long random string); refusing to serve without it")
        return 2
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        _err(f"WARNING serving on {args.host}; use TLS in front of it and keep the token secret.")
    import uvicorn

    uvicorn.run(http_app(server, config.http_token, host=args.host), host=args.host, port=args.port,
                log_level="warning")
    return 0


def cmd_status(args: argparse.Namespace, config: Config) -> int:
    t = _tabula(config)
    try:
        _print(t.status())
    finally:
        t.close()
    return 0


def cmd_forget(args: argparse.Namespace, config: Config) -> int:
    t = _tabula(config)
    try:
        ids = args.identifier or ()
        if not args.confirm:
            _print(t.forget_preview(user_id=args.user, identifiers=ids))
            _err("preview only. Re-run with --confirm <manifest_hash> to erase.")
            return 0
        # The operator running the CLI is the human approval step, so the
        # TABULA_ALLOW_FORGET switch (which guards the MCP tool) does not apply.
        out = t.forget(confirm=args.confirm, user_id=args.user, identifiers=ids, requested_by="cli",
                       request_id=args.request_id, operator=True)
        _print(out)
        return 0
    finally:
        t.close()


def cmd_verify(args: argparse.Namespace, config: Config) -> int:
    t = _tabula(config)
    try:
        out = t.verify_erasure(user_id=args.user, identifiers=args.identifier or ())
        audit = t.verify_audit()
    finally:
        t.close()
    out = {**out, "audit_ok": audit["ok"]}
    out["ok"] = out["ok"] and audit["ok"]
    _print(out)
    return 0 if out["ok"] else 1


def cmd_purge(args: argparse.Namespace, config: Config) -> int:
    t = _tabula(config)
    try:
        _print(t.purge_expired())
    finally:
        t.close()
    return 0


def cmd_scan(args: argparse.Namespace, config: Config) -> int:
    from tabula.canary import leak_scan

    data_dir = Path(args.data_dir).expanduser() if args.data_dir else config.data_dir
    if not data_dir.exists():
        _err(f"error: {data_dir} does not exist")
        return 2
    findings = leak_scan(data_dir, policy=args.policy, min_score=args.min_score)
    if args.format == "json":
        _print({"data_dir": str(data_dir), "findings": findings})
    else:
        for f in findings:
            print(f"{f['where']:<40} {f['entity_type']:<24} {f['score']}")
        _err(f"scanned {data_dir}: {len(findings)} finding(s) in readable fields")
    return 1 if findings else 0


def cmd_evidence(args: argparse.Namespace, config: Config) -> int:
    from tabula.evidence import write_pack

    t = _tabula(config)
    try:
        _print(write_pack(t, args.out_dir))
    finally:
        t.close()
    return 0


def cmd_verify_pack(args: argparse.Namespace, config: Config) -> int:
    from tabula.evidence import verify_pack

    pem = Path(args.public_key).read_text(encoding="utf-8") if args.public_key else None
    out = verify_pack(args.pack_dir, pem)
    _print(out)
    return 0 if out["ok"] else 1


def cmd_bench(args: argparse.Namespace, config: Config) -> int:
    from tabula.canary import run_bench

    out = run_bench()
    if args.json:
        _print(out)
    else:
        for name, r in out["scenarios"].items():
            mark = "PASS" if r["passed"] else "FAIL"
            print(f"{mark}  {name:<28} {r['title']}")
            if not r["passed"]:
                print("      " + json.dumps({k: v for k, v in r.items() if k not in ("title", "passed")},
                                            sort_keys=True))
        _err("tabula-bench: " + ("all scenarios passed" if out["passed"] else "FAILED"))
    return 0 if out["passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tabula", description="Tabula: governed memory for AI agents.")
    parser.add_argument("--version", action="version", version=f"tabula {__version__}")
    parser.add_argument("--config", help="JSON/TOML config file (overrides TABULA_CONFIG)")
    parser.add_argument("--data-dir", help="data directory (overrides TABULA_DATA_DIR)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="print a new random root key").set_defaults(func=cmd_init)

    s = sub.add_parser("serve", help="run the MCP server")
    s.add_argument("--http", action="store_true", help="streamable HTTP instead of stdio (needs a token)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8766)
    s.set_defaults(func=cmd_serve)

    sub.add_parser("status", help="show configuration and counts").set_defaults(func=cmd_status)

    def person(p: argparse.ArgumentParser) -> None:
        p.add_argument("--user", help="user id of the person")
        p.add_argument("--identifier", action="append", help="identifier value (repeatable)")

    f = sub.add_parser("forget", help="preview, then erase, a person")
    person(f)
    f.add_argument("--confirm", help="manifest_hash from the preview; without it only a preview is shown")
    f.add_argument("--request-id")
    f.set_defaults(func=cmd_forget)

    v = sub.add_parser("verify", help="confirm a person's erasure; exit 1 on failure")
    person(v)
    v.set_defaults(func=cmd_verify)

    sub.add_parser("purge", help="erase memories past their retention").set_defaults(func=cmd_purge)

    sc = sub.add_parser("scan", help="leak-scan every readable field of a store; exit 1 on findings")
    sc.add_argument("data_dir", nargs="?")
    sc.add_argument("--policy", default="all")
    sc.add_argument("--min-score", type=float, default=0.5)
    sc.add_argument("--format", choices=("table", "json"), default="table")
    sc.set_defaults(func=cmd_scan)

    e = sub.add_parser("evidence", help="write the evidence pack")
    e.add_argument("out_dir")
    e.set_defaults(func=cmd_evidence)

    vp = sub.add_parser("verify-pack", help="verify an evidence pack offline; exit 1 on failure")
    vp.add_argument("pack_dir")
    vp.add_argument("--public-key", help="trusted public key PEM (otherwise the embedded one is used)")
    vp.set_defaults(func=cmd_verify_pack)

    b = sub.add_parser("bench", help="run the canary benchmark (tabula-bench)")
    b.add_argument("--json", action="store_true")
    b.set_defaults(func=cmd_bench)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        env = dict(os.environ)
        if args.config:
            env["TABULA_CONFIG"] = args.config
        if args.data_dir:
            env["TABULA_DATA_DIR"] = args.data_dir
        return int(args.func(args, load_config(env)))
    except (TabulaError, ValueError, OSError) as exc:
        _err(f"error: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
