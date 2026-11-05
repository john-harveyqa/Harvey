# PostgREST write eval-order — empirical basis for the free RLS write-attempt probe (#888)

The free RLS checker (`site/app/supabase-security-checker/page.tsx`) is a **public** tool people
point at their own live Supabase projects. Its write-attempt half (#888, split from #749) was
deferred because it carries **destructive-write risk against strangers' production databases** and
its safety rests on an empirical claim about PostgREST that had never been measured. Operator ruling
2026-07-26: **GO**, including the measurement. This file is that measurement.

## The claim under test

The probe's safety plan (issue #749 Part 1): send an INSERT that omits a required NOT-NULL column, so
the write is rejected by the not-null constraint (400) *without persisting a row*, and read the status
to tell **"would have been permitted"** from **"denied"**. That only works if PostgreSQL evaluates the
GRANT and the RLS `WITH CHECK` policy **before** the not-null constraint. If not, a denied write and a
would-be-permitted write could be indistinguishable, or worse, a row could persist.

## What was measured

MEASURED 2026-07-26 against a local throwaway stack — `postgres:16-alpine` (PostgreSQL 16.14) +
`public.ecr.aws/supabase/postgrest:v14.12`, the same PostgREST image the local Supabase CLI ships —
started via `docker run`, never a remote or client DB. Reproduction scripts: the two `run.sh`/`run2.sh`
harnesses used are ephemeral (scratchpad); the schema and probes are reproduced below.

Three tables, all with a `secret text NOT NULL` column and RLS enabled:

| table          | RLS policy                                | anon grant        |
|----------------|-------------------------------------------|-------------------|
| `open_writable`| `FOR ALL … USING(true) WITH CHECK(true)`  | select/ins/upd/del|
| `scoped`       | INSERT `WITH CHECK (tenant_id = jwt tenant)`; upd/del `USING(false)` | select/ins/upd/del |
| `nogrant`      | permissive, but **no** write grant to anon | select only       |

Each probe was sent **as the anon role**, always **omitting the NOT-NULL `secret` column**:

| probe                                             | HTTP | PostgREST `code` | message |
|---------------------------------------------------|------|------------------|---------|
| INSERT `open_writable` `{"tenant_id":999}`        | **400** | `23502` | null value in column "secret" … violates not-null constraint |
| INSERT `scoped` `{"tenant_id":999}`               | **401** | `42501` | new row violates row-level security policy for table "scoped" |
| INSERT `nogrant` `{"tenant_id":999}`              | **401** | `42501` | permission denied for table nogrant |
| UPDATE `open_writable?id=eq.1` `{"secret":null}`  | **400** | `23502` | (not-null) — and the row's `secret` was `a` before AND after |
| UPDATE `scoped?id=eq.1` `{"secret":null}`         | **200** | —       | `[]` — RLS `USING(false)` filtered the row out; nothing matched |
| DELETE `scoped?id=eq.1`                           | **200** | —       | `[]` — nothing matched, nothing deleted |

**Row counts and max ids after every probe: unchanged** (`open_writable`=2, `scoped`=2, `nogrant`=2,
max id 2 each). No probe persisted anything.

## Findings

1. **RLS `WITH CHECK` and the GRANT are evaluated BEFORE the not-null constraint.** A permissive
   policy that would have accepted the row returns `400 / 23502` (only the omitted column stopped it);
   a policy or grant that rejects the row returns `401|403 / 42501` and never reaches the not-null
   check. The two are cleanly distinguishable. **The claim the deferral demanded is confirmed.**
2. **The all-columns-omitted INSERT never persists** as long as the table has ≥1 NOT-NULL-without-default
   column (PostgREST lists exactly those in `definitions[table].required`). If `required` is empty we
   have **no** such guarantee, so the probe must SKIP that table rather than risk a stored row.
3. **`Prefer: tx=rollback` is NOT a usable safety net.** MEASURED: under default PostgREST config a
   VALID insert sent with `Prefer: tx=rollback` returned `201` and **the row persisted**. It only rolls
   back when the server sets `db-tx-end = commit-allow-override`, which Supabase does **not** enable by
   default. A public tool pointed at strangers' projects therefore cannot rely on it. Safety must come
   from the guaranteed-invalid payload, not from a server-side transaction mode.
4. **DELETE is not probed, for narrower reasons than first recorded** (corrected 2026-11-04,
   GitLab #1070). This finding originally treated DELETE as inherently destructive because it has no
   payload to invalidate. That overstated it: a filter that matches no row deletes
   nothing by construction. The measured DELETE row above stands (a restrictive policy returned
   `200 []`); the reasons DELETE stays unprobed are narrower, and are measured in
   [DELETE, re-measured](#delete-re-measured-gitlab-1070-2026-11-04) below: a zero-match DELETE carries
   only a grant-level signal, RLS `USING` makes a refused delete look exactly like a delete that
   matched nothing, and a zero-row DELETE still fires statement-level triggers. Delete authorization
   stays with the full M2 pentest, which tests a *copy* of the stack.

## The safe mechanism the probe ships with

- **INSERT only**, and only when `definitions[table].required` is non-empty. Body is `{}` (omit all
  columns) → guaranteed `23502` on any table with a NOT-NULL-without-default column → never 2xx →
  never persisted.
- Classification (`src/supabase-write-probe.ts`; it lived at `site/app/supabase-security-checker/write-probe.ts` until the pnpm-workspace move, GitLab #947 / GitHub-era #1597): `400/23502` → **writable**
  (a finding); `401|403` → **denied** (good); any `2xx` → **persisted** — impossible with an empty
  body, surfaced loudly as "a row may have been created (a default/trigger backfilled the column)",
  never treated as a pass; anything else → **inconclusive**.
- Tables with no required column are **skipped and disclosed** (a count in the output), never silently
  dropped.
- **No UPDATE and no DELETE request.** The browser checker runs against the client's live project,
  not a copy, so it does not send a statement whose side effects depend on schema objects the public
  OpenAPI description does not show. The reasoning and its falsifier live in the SAFETY block
  of `src/supabase-write-probe.ts`.

## DELETE, re-measured (GitLab #1070, 2026-11-04)

GitLab #1070 (GitHub-era #1775, found by the false-decline audit, GitLab #820) recorded finding 4 as
OVERSTATED: the conclusion (do not probe DELETE) was defensible, the reason given for it was not, and
the reason is what shipped to the client. The question it left open: a DELETE with a filter that
matches nothing changes no row, so is there a safe DELETE probe after all?

MEASURED 2026-11-04 with a reproducible harness, `tools/postgrest-delete-probe.mjs`, which replaces
the ephemeral `run.sh`/`run2.sh` approach above for DELETE. It stands up `postgres:16-alpine`
(pinned by digest; it reported PostgreSQL **16.15**, one patch release past the 16.14 measured in
July) and `public.ecr.aws/supabase/postgrest:v14.12` (pinned by digest; it reported 14.12) on a
private Docker network with only PostgREST published, on `127.0.0.1`, loads a fixed schema, sends the
exact PostgREST requests as `anon`, counts every table before and after each request, prints a
receipt with an integrity digest, and removes its containers and network. It has no URL option, so
it never reaches anything it did not create. The receipts from this measurement are committed in
`docs/design/postgrest-delete-probe-runs/`.

| arm | setup | request (as `anon`) | HTTP | body / code | rows before → after |
|---|---|---|---|---|---|
| 1 no DELETE grant | `SELECT` only, permissive policy | `DELETE /arm_nogrant?id=eq.<absent>` | **401** | `42501` permission denied for table | 2 → 2 |
| 2 grant + permissive `USING (true)` | nothing matches | `DELETE /arm_permissive?id=eq.<absent>` | **200** | `[]` | 2 → 2 |
| 2 (return=minimal) | same | same, `Prefer: return=minimal` | **204** | empty | 2 → 2 |
| 3 grant + restrictive `FOR DELETE USING (false)` | the named row EXISTS and is readable | `DELETE /arm_restrictive?id=eq.<victim>` | **200** | `[]` | 2 → 2 |
| 3 (return=minimal) | same | same, `Prefer: return=minimal` | **204** | empty | 2 → 2 |
| 4 grant + permissive + `AFTER DELETE FOR EACH STATEMENT` trigger | nothing matches | `DELETE /arm_stmt_trigger?id=eq.<absent>` | **200** | `[]` | target 2 → 2, **audit 0 → 1** |
| 5 grant + permissive, default config | valid, matching | `DELETE /arm_rollback?id=eq.<row>`, `Prefer: tx=rollback` | **200** | the deleted row | **3 → 2** |

What that establishes:

- **L1, signal.** Arm 1 is a real signal, but only about the table GRANT. Arms 2 and 3 return
  byte-identical responses under both `return` preferences, although arm 2's policy would allow the
  delete and arm 3's refuses it on a row that exists. RLS `USING` filters the row out silently, so an
  empty success is not a policy verdict.
- **L2, safety.** Arm 4 deleted no row and still wrote to another table, behind the same `200 []`.
  "Matches nothing" is not "changes nothing" on a schema whose triggers the public API does not show.
- **L3, no rollback net.** Arm 5 reproduces finding 3 for DELETE: under default configuration
  `Prefer: tx=rollback` did not roll back.

### Negative controls (each run 2026-11-04, exit codes from the harness)

| run | what changes | observation | exit |
|---|---|---|---|
| default | — | L1, L2 and L3 all observed | **1** (reason holds) |
| `--control no-statement-trigger` | arm 4 has no trigger | audit 0 → 0, L2 false; L1 still holds | **1** |
| `--control restrictive-arm-permits` | arm 3's policy is `USING (true)` | the victim row is deleted and returned (2 → 1), L1 false; L2 and L3 hold | **1** |
| both of the above | — | L1 false, L2 false | **0** (reason gone) |
| `--control rollback-override` | arm 5 also runs against a second PostgREST with `PGRST_DB_TX_END=commit-allow-override` | that server returned the row AND kept it (2 → 2); recorded with its config identity, `generalizes: false`, and never counted toward L3 | **1** |
| Docker unreachable (`DOCKER_HOST=unix:///nonexistent.sock`) | no stack | nothing measured | **127** |

The Supabase CLI 2.102.0 local stack was read the same day: its PostgREST container sets no
`PGRST_DB_TX_END` and the `authenticator` role carries no `pgrst.db_tx_end` setting, so it runs the
default (MEASURED). That hosted Supabase projects match is ASSUMED.

### Shapes the fixture does not cover

The fixture's absent id is known to be absent because the fixture wrote every row. A browser tool
pointed at a stranger's project has no such knowledge, and each of these shapes is a reason not to
probe rather than a case to special-case:

| shape | disposition |
|---|---|
| no primary key advertised | no column is known to be unique or non-null, so no value is known to match nothing (ASSUMED: by construction, not run) |
| composite key | a sentinel on one column can match rows that differ only in the other (ASSUMED) |
| nullable key / filter column | `eq.` never matches NULL, but the column's other values are unknown (ASSUMED) |
| integer / text / uuid key | an integer or text sentinel can collide with real data; a random uuid is unlikely to, not guaranteed (ASSUMED) |
| view | an updatable view or an `INSTEAD OF` trigger rewrites the DELETE into whatever its author wrote (ASSUMED) |
| trigger / rule | MEASURED for a statement trigger (arm 4); a `DO ALSO` rule with `NOTIFY` runs unconditionally per the PostgreSQL `CREATE RULE` documentation (ASSUMED, not run) |
| URL encoding | PostgREST filters are `column=op.value`; a sentinel with reserved characters changes the predicate if mis-encoded (ASSUMED) |
| HTTP 200 vs 204 | MEASURED: the preference changes the status, not the ambiguity (arms 2 and 3) |
| `return=minimal` vs `representation` | MEASURED: identical across arms 2 and 3 under each |
| concurrent create | a row created between choosing the sentinel and sending the DELETE can match it (ASSUMED) |

### The decision and its falsifier

**Decision (operator-adopted, GitLab #1070 execution contract): the public checker sends no DELETE.**
A grant-only signal does not justify a request whose side effects on a stranger's production schema
are unknowable from the public surface. Delete authorization stays with the M2 pentest's isolated
copy of the stack. The recorded reason, with `PROVENANCE`, `FALSIFIER` and `FALSIFIER-TIER: m2-stack`,
is the REASON block in `src/supabase-write-probe.ts`; `node tools/postgrest-delete-probe.mjs` exits 0
only when both L1 and the L2-with-L3 safety limit are gone on these engines.

That command re-tests the measured premises. The decision itself reopens only for a candidate
mechanism that meets all four conditions frozen in GitLab #1070: (1) it derives a predicate matching
no row for every advertised table/view shape, including missing, composite, nullable and non-uuid
keys and concurrent inserts; (2) it prevents every database side effect (row and statement triggers,
rules, updatable views, notifications, audit writes) without a server option ordinary Supabase
projects lack; (3) its response distinguishes the authorization fact the checker would report; and
(4) its safety control is exercised through the exact public PostgREST request and fails when the
rollback or the false predicate is removed. A random uuid, a preflight SELECT, `Prefer: tx=rollback`
under default configuration, an empty result, or a table-specific convention meets none of them.

The client-facing sentence on `/supabase-security-checker` says the same thing in plain language,
and `site/app/site-contract.test.ts` fails if the old risk-only wording returns, if the RLS reason
disappears, or if any DELETE request reaches the checker's import graph.
