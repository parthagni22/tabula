"""The Tabula MCP server: stdio by default, or streamable HTTP behind a bearer token.

A thin shell over :class:`tabula.memory.Tabula`. Each tool calls the service
and turns any :class:`TabulaError` into an MCP tool error, so a client sees
``isError`` and never a partial result. No tool result contains a raw
identifier, except ``restore``, which is off unless ``TABULA_ALLOW_RESTORE=1``.
"""

from __future__ import annotations

import hmac
import logging
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Annotated, Any, TypeVar

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import Field

from tabula import __version__
from tabula.errors import TabulaError
from tabula.memory import Tabula

log = logging.getLogger("tabula")

INSTRUCTIONS = """\
Tabula is long-term memory that never stores personal data in the clear.

- `remember` stores a message. Identifiers (phones, emails, Aadhaar, PAN, cards,
  secrets...) are replaced by tokens like <<EMAIL_ADDRESS#9f2c4e1a0b7d3c55>> before
  anything is stored; the same value always gets the same token. Pass the speaker
  as `user_id`, and `source` (user, agent, tool, document, web) honestly: instruction-
  like text from agent, tool, document or web sources is quarantined.
- `recall` searches memory and returns tokens with provenance. Keep tokens intact
  when you repeat them; you can pass a token back into `recall`.
- `explain` shows where a memory came from. `correct` replaces a wrong message and
  re-derives what was inferred from it.
- To erase a person: `forget_preview` first, show the user what will be erased,
  then `forget` with the preview's `manifest_hash` as `confirm`. `forget` and
  `restore` are off unless the operator enabled them.
- `verify_audit`, `evidence` and `status` are for audits; they hold no personal data.
"""

_T = TypeVar("_T")

UserArg = Annotated[str, Field(description="Id of the person speaking or being remembered")]
IdentifiersArg = Annotated[
    list[str] | None,
    Field(description="Identifier values of the person (email, phone, Aadhaar...), so erasure also "
                      "reaches what others wrote about them"),
]

_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True,
                             open_world_hint=False)
_WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False,
                         open_world_hint=False)
_DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False,
                               open_world_hint=False)


def _guard(fn: Callable[[], _T]) -> _T:
    try:
        return fn()
    except TabulaError as exc:
        raise ToolError(str(exc)) from exc


def create_server(tabula: Tabula | None = None) -> MCPServer:
    """Build the MCP server. Inject a :class:`Tabula` in tests; otherwise one is
    built from the environment."""
    t = tabula or Tabula()
    mcp = MCPServer(
        "tabula",
        title="Tabula: governed memory for AI agents",
        description="Agent memory that stores no personal data in clear text and proves erasure.",
        instructions=INSTRUCTIONS,
        version=__version__,
    )

    @mcp.tool(title="Remember", annotations=_WRITE)
    def remember(
        text: Annotated[str, Field(description="What to remember")],
        user_id: UserArg,
        session_id: Annotated[str | None, Field(description="Conversation id; turns are summarised per session")]
        = None,
        source: Annotated[str, Field(description="system | user | agent | tool | document | web")] = "user",
        purpose: Annotated[str | None, Field(description="Why this is kept, e.g. 'support'")] = None,
        retention_days: Annotated[int | None, Field(description="Override retention; 0 keeps it until forgotten")]
        = None,
        request_id: Annotated[str | None, Field(description="Your reference for this write")] = None,
    ) -> dict[str, Any]:
        """Redact identifiers, store the message, extract facts and window summaries.
        Returns ids, entity types and counts, never values."""
        return _guard(lambda: t.remember(text, user_id=user_id, session_id=session_id, source=source,
                                         purpose=purpose, retention_days=retention_days, request_id=request_id))

    @mcp.tool(title="Recall", annotations=_READ_ONLY)
    def recall(
        query: Annotated[str, Field(description="Words or tokens to search for")],
        user_id: Annotated[str | None, Field(description="Only memories written by this user")] = None,
        purpose: Annotated[str | None, Field(description="Only memories kept for this purpose")] = None,
        k: Annotated[int, Field(description="Maximum results (1-50)")] = 5,
    ) -> dict[str, Any]:
        """Search memory. Results hold tokens, not originals, with provenance.
        Expired, quarantined and erased memories are never returned."""
        return _guard(lambda: t.recall(query, user_id=user_id, purpose=purpose, k=k))

    @mcp.tool(title="Restore original values", annotations=_READ_ONLY)
    def restore(text: Annotated[str, Field(description="Text containing Tabula tokens")]) -> dict[str, Any]:
        """Put original values back in place of tokens. Off unless the operator set
        TABULA_ALLOW_RESTORE=1; it reveals personal data in this conversation."""
        return _guard(lambda: t.restore(text))

    @mcp.tool(title="Explain a memory", annotations=_READ_ONLY)
    def explain(memory_id: Annotated[str, Field(description="A memory id from remember or recall")]
                ) -> dict[str, Any]:
        """Source, parents, children, writer, trust level, purpose and expiry of a memory."""
        return _guard(lambda: t.explain(memory_id))

    @mcp.tool(title="Correct a memory", annotations=_DESTRUCTIVE)
    def correct(
        memory_id: Annotated[str, Field(description="The message to replace")],
        text: Annotated[str, Field(description="The corrected text")],
        request_id: Annotated[str | None, Field(description="Reference of the correction request")] = None,
    ) -> dict[str, Any]:
        """Replace a message; what was derived from it is erased and derived again."""
        return _guard(lambda: t.correct(memory_id, text, request_id=request_id))

    @mcp.tool(title="Preview an erasure", annotations=_READ_ONLY)
    def forget_preview(user_id: Annotated[str | None, Field(description="The person's user id")] = None,
                       identifiers: IdentifiersArg = None) -> dict[str, Any]:
        """List everything forget would erase, derived memories included, and the
        manifest_hash that forget must be confirmed with."""
        return _guard(lambda: t.forget_preview(user_id=user_id, identifiers=identifiers or ()))

    @mcp.tool(title="Forget a person", annotations=_DESTRUCTIVE)
    def forget(
        confirm: Annotated[str, Field(description="manifest_hash from forget_preview")],
        user_id: Annotated[str | None, Field(description="The person's user id")] = None,
        identifiers: IdentifiersArg = None,
        request_id: Annotated[str | None, Field(description="Reference of the erasure request")] = None,
    ) -> dict[str, Any]:
        """Erase a person from every layer, destroy their keys, re-derive what survives
        and return a signed receipt. Off unless TABULA_ALLOW_FORGET=1. Refuses if the
        data changed since the preview."""
        return _guard(lambda: t.forget(confirm=confirm, user_id=user_id, identifiers=identifiers or (),
                                       requested_by="mcp", request_id=request_id))

    @mcp.tool(title="Verify the audit log", annotations=_READ_ONLY)
    def verify_audit() -> dict[str, Any]:
        """Check the hash chain and the signature and anchoring of every receipt."""
        return _guard(t.verify_audit)

    @mcp.tool(title="Write an evidence pack", annotations=_WRITE)
    def evidence(out_dir: Annotated[str, Field(description="Empty or new folder to write the pack to")]
                 ) -> dict[str, Any]:
        """Write the audit chain, erasure register, receipts, DPDP/GDPR mapping and a
        signed manifest. Holds no personal data; verify with `tabula verify-pack`."""
        from tabula.evidence import write_pack

        def run() -> dict[str, Any]:
            try:
                return write_pack(t, out_dir)
            except OSError as exc:
                raise ToolError(f"[INVALID_INPUT] {exc}") from exc

        return _guard(run)

    @mcp.tool(title="Tabula status", annotations=_READ_ONLY)
    def status() -> dict[str, Any]:
        """Policy packs, key mode, whether restore and forget are on, and counts."""
        return _guard(t.status)

    return mcp


# ---------------------------------------------------------------------------
# HTTP: bearer-token gate in front of the streamable HTTP app
# ---------------------------------------------------------------------------

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class BearerAuth:
    """ASGI middleware: every HTTP request needs ``Authorization: Bearer <token>``."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        if len(token) < 16:
            raise ValueError("TABULA_HTTP_TOKEN must be at least 16 characters")
        self.app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            given = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(given, self._expected):
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"application/json"),
                                        (b"www-authenticate", b'Bearer realm="tabula"')]})
                await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
                return
        await self.app(scope, receive, send)


def http_app(server: MCPServer, token: str, host: str = "127.0.0.1") -> BearerAuth:
    return BearerAuth(server.streamable_http_app(host=host), token)


def main() -> None:
    """``tabula-mcp`` entry point: serve MCP over stdio."""
    logging.basicConfig(level=logging.WARNING, format="%(name)s: %(message)s")
    create_server().run()


if __name__ == "__main__":
    main()
