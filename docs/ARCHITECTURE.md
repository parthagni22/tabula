# Tabula architecture

Tabula is one process with two SQLite files and no network calls. This page covers
what is stored where, how keys are derived, and what happens on each call.

## Write path

```text
text ─> poisoning guard (instruction-like? from a low-trust source? → quarantine)
     ─> Gupt gate ─> tokens: <<TYPE#hmac64>>  (same value → same token, any author)
          │
          ├─ originals ─> vault.originals, sealed under the subject's own key
          └─ tokenized text
               ├─> message memory           parents: none
               ├─> FactWriter ─> facts      parents: the message
               ├─> WindowSummarizer         parents: every turn of the window it read
               ├─> blind keyword index      HMAC(word) → memory, never the word
               └─> subject index            subject id → memory (author + every token)
```

Writers only ever see tokenized text. Their output goes through the gate again,
so a custom writer (an LLM extractor, say) cannot add values. Tokens it did not
read are defanged, so it cannot invent one either.

## Storage

| File | Tables | Holds |
| --- | --- | --- |
| `memory.db` | `memories`, `lineage`, `subjects`, `postings`, `audit`, `receipts`, `meta` | Opaque ids (`m_…`, `u:…`, `s:…`, `id:…`), predicates, entity-type counts, timestamps, purpose and expiry, AES-GCM ciphertext of the content, HMAC'd index terms, the audit chain, receipts |
| `vault.db` | `subject_keys`, `originals`, `object_secrets`, `meta` | Per-subject keys and per-memory secrets, both wrapped under the KEK, and original values sealed under their subject's key |

The vault is attached to the graph connection, so a single transaction covers both
files. It is still a separate file, so it can have its own (short) backup policy.
Both files have `secure_delete` on, and each erasure ends with a `VACUUM`.

## Keys

```text
root key (TABULA_ROOT_KEY, 32 bytes, kept outside the data dir)
  ├─ HKDF "kek"        wraps every subject key and every memory's object secret
  ├─ HKDF "token"      token tags and opaque user/session ids
  ├─ HKDF "index"      blind keyword index
  ├─ HKDF "sign-wrap"  wraps the Ed25519 receipt-signing key
  └─ HKDF "check"      detects a store opened with the wrong root key

memory key = HKDF( object_secret ‖ for each parent: id, parent's memory key
                                 ‖ for each subject: id, subject key )
```

Every input to the memory key is length-prefixed and sorted, so different parent sets
can never produce the same input. To compute the key of a summary, you need the key of
every turn it read and the key of every person those turns mention. Once one of those
is destroyed, no descendant's key can be computed again.

## Forget path

1. **Plan.** Subjects are the user's id plus the subject id of each identifier given.
   Seeds are every memory linked to those subjects in the subject index. The closure
   is the seeds plus every descendant in the lineage graph.
2. **Preview.** The counts and the forgetting radius, plus `manifest_hash` =
   SHA-256 of (subjects, memory ids, vault counts). Read-only.
3. **Confirm.** `forget(confirm=…)` builds the plan again under the store lock and
   refuses if the hash differs, so a person is never erased on stale information.
4. **Erase**, in one transaction: delete the closure from every table (memories,
   lineage, subjects, postings, object secrets); destroy the subject keys and their
   originals; re-derive each erased summary from the turns that survive; destroy
   subject keys and values that no memory references any more; append an audit entry;
   sign the receipt and store it.
5. **Compact.** VACUUM both files so no freed page holds old bytes.

The receipt holds counts per layer, the radius, the manifest hash and the audit head
it is anchored to. Subjects appear only as salted commitments, `SHA-256(nonce ‖
subject id)`. Anyone with the public key can verify a receipt. The operator can show
that it covers a given person without the receipt revealing who that is.

`correct` and `purge_expired` use the same erase-and-re-derive machinery.

## Why small windows

Under the sound parent rule, a summary depends on every turn it read. A writer that
reads a whole session therefore loses its summary when any single turn is forgotten.
Tabula summarises fixed windows of `TABULA_SUMMARY_WINDOW` turns (default 4), so
forgetting one turn erases only the one summary whose window included it. That summary
is then rebuilt from the other turns in the window, at the cost of one writer call.

## Audit chain

```text
entry_hash = SHA-256( prev_hash ‖ canonical_json({seq, ts, kind, ref, details}) )
```

Entries hold ids, entity types and counts, never values. Changing, removing or
inserting an entry breaks every hash after it. `verify_entries` checks a chain
offline, for example from an evidence pack's `audit.jsonl`.

## Evidence pack

`tabula evidence ./pack` writes `MAPPING.md` (DPDP Act 2023 and GDPR duties →
features), `status.json`, `audit.jsonl`, `audit_report.json`,
`erasure_register.json`, `receipts/*.json` and `public_key.pem`, plus `manifest.json`
listing the SHA-256 of every file, signed with the receipt key.
`tabula verify-pack ./pack --public-key trusted.pem` checks all of it offline.
