# Strix logic borrows, pass 2 (2026-12-01)

Owner decision 2026-12-01: "Start F1/F2 but afterwards do the others". Source of the ideas:
`/home/user/usestrix/strix` skills (race conditions, business logic, IDOR, BFLA, GraphQL, auth
checklists). Ideas only; no text copied. Every check is deterministic, with held controls (a2),
off by default unless it corrects an existing check, and sends only through TargetTransport /
the safety gate.

| Batch | Contents | Brief | Wave |
|---|---|---|---|
| F | F1 old session id after rotation (correctness fix); F2 session adoption, incl. URL ids | `fixation-20261201/` | 1 |
| R1 | Synchronised burst (last-byte hold / single-packet) inside TargetTransport; race legs use it | `race-sync-20261201/` | 2 |
| A | Workflow misuse: run `workflow_engine` variants (skip, repeat, switch principal) with a read-back oracle | `workflow-misuse-20261201/` | 2 |
| B | Header-asserted identity; hidden owner filters on collections; duplicated / retyped ids on reads; `expand`/`include`/`fields` | `authz-reads-20261201/` | 2 |
| R2+R3 | Uniqueness race on creates; one-time credential reuse (TOTP, refresh tokens) | `race-unique-otc-20261201/` | 3 |
| R4 | Unenforced optimistic locking (If-Match / ETag / version field) | `optimistic-lock-20261201/` | 3 |
| C | GraphQL object-level authorization. A parsed `query` stays behind `allow_mutating_replay` unless the owner sets `validators.graphql_authz.query_as_read: true` | `graphql-authz-20261201/` | 3 |
| D | Retry a refused write in another encoding (JSON / form / multipart), judged by the owning check's read-back | `encoding-parity-20261201/` | 3 |

Waves run in order; batches inside a wave run in parallel worktrees and merge `--no-ff` into
`ccr-66c758a5-7lmduz`, with the pinned counts recomputed at each merge.
