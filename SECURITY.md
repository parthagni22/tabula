# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub's **"Report a vulnerability"**
(Security → Advisories) on this repository. Do not open a public issue, and never
include real personal data in a report. Use synthetic examples.

We aim to acknowledge reports within 3 working days.

## Scope

In scope:

- original values readable from any layer (graph, index, vault, audit log, receipts,
  raw files) without the key material that should be required
- a memory that stays readable or recallable after `forget`, `correct` or `purge`
- forged or altered receipts, audit entries or evidence packs that still verify
- bypasses of the `forget` manifest check, the `restore` and `forget` switches, or
  the HTTP bearer token
- tokens planted in input that link text to someone else's identity
- ReDoS in the quarantine rules or the writers

## Threat model in brief

- The **root key** is the trust anchor. Anyone holding it together with `vault.db`
  can read every original value that has not yet been erased. Keep it outside the
  data directory (`TABULA_ROOT_KEY`, from a secret manager).
- Erasure is **crypto-shredding plus physical deletion**. A destroyed subject key
  cannot be recovered from the live files, but a backup taken before the erasure can
  bring it back. Keep the vault on a short-retention backup policy.
- The **lineage graph's shape** (opaque ids and parent links) is stored in clear.
- Detection is Gupt's. A value Gupt does not recognise is stored encrypted, but erasure
  by subject cannot find it.

## Guarantees and non-guarantees

Tabula reduces how much personal data an agent's memory holds, and makes erasure
checkable. It is not, by itself, compliance with the DPDP Act, GDPR or any other law.
The evidence pack's mapping is engineering documentation, not legal advice.
