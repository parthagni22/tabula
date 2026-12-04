# Changelog

## 0.1.0 (unreleased)

First release.

- `Tabula` memory service on SQLite: the graph in `memory.db`, the vault in a separate
  `vault.db`. Both are opened in one connection, so one transaction spans both files,
  with `secure_delete` on and a VACUUM after each erasure.
- Gupt (`gupt-mcp`) as the write gate, with the DPDP, GDPR and secrets packs on by
  default. Tokens are deterministic (`<<TYPE#16hex>>`, the HMAC of the normalized value).
- Key hierarchy from one root key (HKDF); per-subject keys in the vault; each memory's
  content key is derived from its parents' keys and its subjects' keys.
- Writers that use rules, not a model: `FactWriter` (one message) and
  `WindowSummarizer` (4-turn windows, sound parent rule).
- `forget_preview` / `forget`: confirmed with the manifest hash; erases by subject;
  cascades to derived memories; re-derives summaries; garbage-collects orphaned
  values; returns an Ed25519-signed receipt.
- `correct`, `purge_expired`, purpose and retention on every memory, and quarantine
  of instruction-like writes from agent, tool, document and web sources.
- SHA-256 hash-chained audit log with an optional JSONL mirror; offline verification.
- Evidence pack with a DPDP/GDPR mapping and a signed manifest; `tabula verify-pack`.
- MCP server (MCP SDK 2.x) with 10 tools. `restore` and `forget` are off by default.
  Runs over stdio, or over HTTP behind a required bearer token.
- `tabula` CLI: serve, init, status, forget, verify, purge, scan, evidence,
  verify-pack, bench.
- `tabula-bench`: five canary scenarios that check for residue in every layer.
