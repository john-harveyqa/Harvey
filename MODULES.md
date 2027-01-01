# Harvey — the eleven modules, what each one finds, and how it runs

A single-page reference for the complete **M1–M11 security & codebase-health audit**.

**Scope authority is `briefs/audit-modules.md`** — this file summarises it and adds the run
commands. Where the two disagree, the brief wins.

> **All eleven modules carry equal weight.** None is "the lead," none is secondary. Running a
> security-only (or any ad-hoc) subset is a defect, not a scan. Security is the *wedge* that gets
> the meeting; the breadth is what makes the engagement worth buying.

---

## At a glance

This table says what each module answers and where it runs. It deliberately carries no detector
count: the number of detectors a module has is an inventory of Harvey's own code, and it says
nothing about how well the module detects. Two commands give the two different things:

- **Inventory** (how many detectors exist, per module): `pnpm detector-census`. M4 and M3 are small
  there because both mostly wrap external engines (jscpd, the `vitals` plugin), and M8's mutation
  engine (StrykerJS) is external and uncounted.
- **Effectiveness** (what was measured, per module and per tier): `tools/harvey-tsx
  src/cli/effectiveness-result.ts`. Every rate is printed with its numerator and denominator, and a
  module and tier with no measurement is listed as not assessed with its reason. Each module and
  tier also says how many of its registered detectors a planted defect scores, and names every one
  that none does with its own reason (`src/effectiveness-unscored.ts`); with one such detector it
  reads "partly scored", and a registered detector nobody has explained fails the command. The same
  result is carried into the `findings.json` of every fresh `run-audit` export (`effectiveness`) and
  rendered in that client report under "Detection effectiveness by module and tier". A report
  assembled from a recorded bundle carries the section the retained run produced; from a bundle
  retained without one, it states that it carries no effectiveness record.

Run the command and read its output; a number copied into this file goes stale with the next
detector that lands.

| # | Module | Tier | What it answers for the client |
|---|--------|------|--------------------------------|
| **M1** | Multi-tenant security | free → connected → paid-LLM | *Can one customer reach another's data?* |
| **M2** | Local penetration test | dynamic (live stack) | *Is that exposure actually reachable — show me the row.* |
| **M3** | Hotspot analysis | external plugin | *Where should remediation budget go?* |
| **M4** | Duplication | source-only | *Where will one fix miss three copies?* |
| **M5** | Slop / dead code | source-only | *How much of this codebase is dead weight?* |
| **M6** | Simplification / maintainability | free indicators → paid triage | *What was hand-rolled that a library already does?* |
| **M7** | Performance | source + connected + local-run | *What's slow, and what does it cost?* |
| **M8** | Test quality & intent | source + target test suite | *Is the coverage number lying to me?* |
| **M9** | Server→client boundary | source-only | *Is privileged data being shipped to the browser?* |
| **M10** | Data classification | connected or schema | *Which data is exposed — not just "data".* |
| **M11** | Delivery pipeline security | source-only | *Can someone outside the team tamper with what we ship?* |

**Stack coverage.** Every module from M1 to M10 is written against Supabase Postgres + RLS, but **Prisma/Postgres
is a first-class supported shape** (epic #756), and since #869/#901 `detectOrm` also resolves
Drizzle, Kysely, TypeORM, Sequelize, Knex, Mongoose and bare raw-SQL drivers. A non-Supabase target
does not silently lose the RLS detectors — an `M1-ARCH-<LAYER>` row names the layer read at the
audited root. Where the tree shows a sign of a Supabase project, that row says the database checks
did not run for it; otherwise it records them as **N/A-by-architecture**.

---

## M1 — Multi-tenant security

**Finds:** cross-tenant data exposure (permissive or missing RLS), service-role bypass,
single-layer isolation, per-route auth gaps, webhook replay, fail-open enforcement, unchecked
mutations, read-modify-write counter races, idempotency ordering, in-memory rate limits,
SSRF-via-URL, state-machine boundary violations, error disclosure.

**Three tiers, and they are different products:**

| Tier | Command | What it proves |
|---|---|---|
| Mechanical (free) | `pnpm quick-scan --dir <t>` | pattern-level defects, scored against a calibration corpus |
| Config (connected) | `tools/harvey-tsx src/cli/scan.ts --supabase <ref\|local>` | live RLS/policy state |
| Semantic (paid-LLM) | invoke the `vuln-scan` skill with `briefs/scan-extras.txt`, then the `triage` skill with `briefs/fp-rules.txt` | reasoning a pattern match cannot reach |
| Live policy review | `pnpm detect-deeper` | policy *quality*, not just presence |

**Prisma:** a Prisma app has **no database-level tenant enforcement at all** — there is no RLS to
audit — so every bit of isolation lives in application code, which is exactly where M1's
ORM-agnostic detectors already operate. `src/scan/prisma-tenant-scope.ts` flags the Prisma BOLA
equivalent: `prisma.<model>.update/delete/findFirst` filtered by `id` alone with no tenant column
anywhere in the `where`. Measured **zero RLS-detector false positives** against boxyhq, a real
Prisma app.

**Infrastructure as code (GitLab #3102):** Docker Compose files in the repository are checked
(`src/scan/compose-config.ts`): privileged containers, dangerous capabilities and disabled confinement,
host namespaces, the engine socket and sensitive host paths, data-store ports published on every
interface, root users, inline credentials and unpinned images, reported in a non-grading category
because a Compose file may be a local stack. What the file alone does not decide (interpolated values,
an `include` or `extends` outside the tree, an image's default user) is counted in `COMPOSE-SCOPE-00`.
Dockerfiles, Terraform, Kubernetes and Helm are still listed as found and not assessed by
`INFRA-SCOPE-00` (GitLab #3103). A client's live infrastructure is not probed.

**What it cannot see:** M1's tenant-isolation rules are JS/TS-only (every custom Semgrep rule and the
tenant-scope AST detectors); the third-party Semgrep packs M1 also runs cover some other languages for
generic issues, not for tenant scoping. Source in Python, Go, Ruby, Java, Kotlin, PHP, C#, Rust,
Elixir or Scala gets an `M1-LANG-00` row naming each language; source in another language (C or C++,
for example) does not yet get one, a gap tracked as GitLab #2897. When those files are at most 5% of the source files M1
recognises and at most 10 files, the row is a method note that names every file and M1 stays
assessed; above either bound M1 reads partial. Files the source loader cannot read
(`.svelte`/`.vue`/`.astro`) get a counted row (`M1-SFC-00`) under the same bounds.

---

## M2 — Local penetration test (dynamic)

**Finds:** what static review can't *prove* — actually reachable cross-tenant access, IDOR on API
routes, missing-auth endpoints, auth/role escalation, rate-limit bypass across instances, injection
that lands. **A proven finding is worth 10× a theoretical one.**

**Method:** stand up the target locally with a **seeded two-tenant dataset**, then run probes as
(a) anon key, (b) tenant-A user, (c) tenant-B user — and assert nobody crosses tenants.

**Run:** `tools/harvey-tsx src/cli/pentest.ts` against a local `supabase start` stack.

**Probe families:**

- PostgREST + `pg_graphql` cross-tenant matrices
- Session-lifecycle and auth-attack probes
- Invitation-state revoked-BOLA
- Soft-delete / restore / tenant-teardown data residue
- Share-link identity-class probes
- Supabase Storage object authorization
- API-token / service-account credential-store readability
- **Guest / cross-org-collaborator** — seeds a *third* auth user with a schema-resolved third role
  and proves whether a partially-privileged session reaches another tenant
- **Realtime** — subscribe-and-assert, opt-in behind `HARVEY_PROBE_REALTIME`, with Broadcast and
  Presence cross-identity reach; wire shape proven live against realtime v2.100.0

**Every probed run emits an `M2-SCOPE-RECONSTRUCTION` disclosure**: what was stood up, from which
schema, at which commit, and that **production config was NOT observed**. An unexercised access
path is a `not probed` row *with its reason* — never an absent row.

**Prisma:** no PostgREST and no DB-level RLS, so the Supabase matrix is recorded explicitly
**not-applicable** and isolation is tested through the app's own HTTP routes — including an
authenticated cross-tenant BOLA probe using a two-tenant Team/membership seed with minted sessions.

---

## M3 — Hotspot analysis

**Finds:** the files that are **both** frequently changed **and** complex — where bugs and
maintenance cost concentrate.

**Run:** `tools/harvey-tsx src/cli/hotspot-scan.ts <t>` (wraps the `vitals` plugin).

Delivers churn × complexity ranked by **ROI** (core > test, central > leaf), **co-change coupling**,
**knowledge risk** (truck-factor-1 / sole-author files), **AI-provenance** tracking, and health
trends across scans.

**The cross-reference is the value:** a hotspot that is *also* an M1 or M7 finding is the top
remediation priority. M3's `--hotspots-out` feeds M8's mutation targeting and M6's review packet, so
the hottest files get the deepest review.

**Fails loud, two ways:** the installed vitals version is asserted against a pinned expectation, so
upstream drift is caught rather than absorbed. If vitals is unavailable entirely, a Harvey-side
git-only churn×complexity **reduced tier** runs and is disclosed `partial`. An empty truck-factor
list emits `M3-KNOWLEDGE-00` stating whether it was *measured clean* or *never had authorship
history to read* — those are different facts.

---

## M4 — Duplication

**Finds:** copy-paste clones — a bug multiplier and a maintenance tax.

**Run:** `pnpm check:duplication` or `pnpm quality-scan <t>`.

Two passes, and the second is the interesting one:

1. **jscpd** across the source tree — % duplication and the worst clusters.
2. **Diverged-clone near-miss pass**, scoped to security-relevant files: function-level Type-3
   comparison that catches copy-pasted auth/tenant checks **that were then edited**. That is exactly
   the "patched one copy, missed the other" population jscpd's exact-token match *structurally
   cannot see*. Review tier, never a mechanical verdict.
   Copies that differ only in data (message or help text, routes, entity names) are reported as
   plain duplicates in M4's duplication class, not as diverged checks (GitLab #1804). A route that is the other copy's route minus a substituted part that scoped it stays a diverged check (GitLab #1806).

---

## M5 — Slop / dead code

**Finds:** AI-generated cruft and dead weight — narrating comments, single-use helpers, try/catch
that just re-throws, orphan TODOs, unused exports, unreachable branches, stub-shaped code.

**Two engines, and running only one is half the module:**

| Engine | Command | Needs |
|---|---|---|
| Dead code (knip) | `pnpm quality-scan <t>` | target deps installed for confirmed findings |
| Slop AST detectors | `pnpm detect-static <t>` | source only |

If the target's deps aren't installed and knip can't load its config, the run retries with all
plugins disabled and reports **review-tier** dead code, disclosed as an `M5-98` row — never a
silent downgrade.

Every slop class is gated by a **positive + negative fixture pair**, so a class that stops firing
fails the suite.

**Other languages:** Python, Go and Rust source is examined by a bounded rule set: `except` handlers
whose first statement is `pass` or `...` (Python), `panic(...)` outside package `main` (Go), and
`todo!`/`unimplemented!` stubs and `unsafe` blocks that call `.unwrap()` (Rust). Beyond it, M5 opens
those files only for the unused-CSS check's class-name lookups; dead or unused code, hardcoded
deployment values and every other construct are not read in them. Each such language gets an
`M5-SOURCE-COVERAGE-<LANGUAGE>` method note saying so, and M5 stays assessed on that account
(operator ruling 2026-12-19, GitLab #3135), unless a directory too wide to copy was left out unread
(`M1-WIDE-STATIC-00` then keeps M5 partial). C#, C and C++ source, which M5 has no classifier for
yet, gets the same row under M1's bounds, applied to the sum of those files against every product
source file M5 identified: at most 5% and at most 10 files is a method note, above either bound M5
reads partial. The hardcoded-deployment check reads JavaScript and TypeScript only: when the product source
holds files of another language M5 identifies (Python, Go, Rust, C#, C or C++), alone or beside JavaScript
and TypeScript, `M5-HARDCODED-SOURCE-COVERAGE-00` is a method note that counts the JavaScript and TypeScript
files the check read and, by language, the files of other languages outside it, and it does not make M5
partial (operator ruling 2026-12-19, GitLab #3151); a directory left out of the copy unread still keeps M5
partial. The dead-code engine (knip) reads JavaScript and TypeScript only, following their imports from the
entry points `package.json` names: on a target whose tree holds no JavaScript or TypeScript file at all, with
every folder readable and its source configuration resolved, `M5-00` is a method note naming the app's source
files by language, and M5 stays assessed on what its other checks examined (operator ruling 2026-12-19,
GitLab #3179); a knip failure on a target that holds JavaScript or TypeScript keeps `M5-00` a step that did
not run, and M5 partial.

---

## M6 — Simplification / reuse / maintainability

**Finds:** the supportability tax — hand-rolled implementations of things a stdlib primitive or a
well-known library already does; over-abstraction; inconsistent patterns that raise the bus factor.

**The free/paid split is load-bearing:**

- **Free** lists mechanically-recognisable hand-rolled shapes as **non-grading indicators** —
  *"this looks hand-rolled; may be worth investigating"* — and never names a replacement.
- **Paid** triages each and **names the replacement**. Naming the replacement *is* the asserted
  judgment, which is why the hedged free wording matters.

**Run:** `pnpm quick-scan --dir <t>` (indicators) + `pnpm detect-static <t>` + `pnpm simplify-scan <t>`
(assembles the brief + source into a review packet).

> **`simplify-scan` produces a review PACKET, not a verdict.** Printing source is not running M6.

**Two independent reviewers, mechanically compared.** Measured reviewer variance made single passes
*datapoints, not verdicts*. Two reviewers read the identical packet in fresh independent contexts;
`tools/harvey-tsx src/cli/m6-agreement.ts <a.json> <b.json>` computes agreement — never eyeballed.
Unanimous flags go to human triage, unanimous spares are spared, **a split goes to a human
adjudicator with both arguments and never straight into a report**, and a file reviewed by only one
pass is surfaced loudly as uncompared rather than defaulted to spare.

**Other languages:** M6 reads JavaScript/TypeScript only: its indicators and the `simplify-scan`
packet take those files alone. Python, Go, Rust, C#, C and C++ source each gets an
`M6-SOURCE-COVERAGE-<LANGUAGE>` row under the same bounds as M5's, applied to the sum of those files
against every product source file M6 identified: at most 5% and at most 10 files is a method note,
above either bound M6 reads partial. Whether to add a classifier for any of them is an open
question, tracked as GitLab #3076. Source in Ruby, Java, Kotlin, PHP, Elixir or Scala does not yet
get an M5 or M6 source-coverage row; that gap is tracked as GitLab #3174.

---

## M7 — Performance

**Finds:** N+1 and unindexed foreign-key queries, missing or unused indexes, RLS policies
re-evaluated per row (bare `auth.*` not wrapped in a subquery), over-fetching, missing pagination,
missing caching, oversized client bundles, poor Core Web Vitals, inefficient hot-loop algorithms.

**Four layers:**

| Layer | Command | Tier |
|---|---|---|
| Code | `pnpm detect-static <t>` + `pnpm quick-scan --dir <t>` | source |
| Database advisors | `pnpm perf-scan` | connected |
| Core Web Vitals | `pnpm lighthouse-scan` | local build + serve + browser |
| Capacity budgets | capacity-scan --out, then capacity-pass | opt-in, under an engagement contract |

**Prisma:** no Supabase performance advisor exists, so `src/scan/prisma-schema-perf.ts` statically
reviews `schema.prisma` for scalar FK columns with no covering index. Postgres does **not**
implicitly index a relation's FK column the way Prisma's MySQL connector does, so an uncovered FK
forces a sequential scan on every JOIN through that relation and every cascade UPDATE/DELETE on the
parent. Runs from source alone, no live DB.

---

## M8 — Test quality & intent

**Finds:** tests that **cannot fail when the logic changes** — the false-confidence layer.
Tautological and snapshot-only tests, tests that assert WHAT not WHY, high *line* coverage masking
low *mutation* coverage, and the precise code paths with no effective test.

**Three facets:**

1. **Mutation scan** — StrykerJS injects faults (flip `>` to `>=`, negate conditionals, swap
   returns, delete statements) and reports the **mutation score** = % of mutants the suite kills.
   Surviving mutants are the blind spots, located precisely.
2. **Tests-for-intent review** — read the high-value tests (auth, tenant isolation, payments, state
   machines) and flag the ones that would still pass if the behaviour they "cover" were broken.
3. **Journey Coverage** — grades the client's own end-to-end suites (Playwright, Cypress,
   WebdriverIO, Vitest Browser). Each client-confirmed journey is absent, present and not run,
   passing, failing, flaky, weakly asserted or not assessed, and so is each discovered test except
   that a discovered test is never absent; each status carries the run's original reason.
   Criticality is the client's to confirm: a discovered test stays an unconfirmed candidate until a
   confirmation file maps it to a journey. It assesses existing tests and is not Functional Proof.
   Suites run only under an operator grant; without one the tier plans the run, reports every
   discovered test as not run, and M8 records `partial` whenever a suite was discovered.

**Run:** `pnpm detect-static <t>` (test-intent) + `pnpm mutation-scan <t> --stub-check` (pre-Stryker
deletion survival) + `pnpm mutation-scan <t>` (full Stryker) + `pnpm grade-journeys --target <t>
--run-out <dir>` (journey tier; `run-audit` runs it and takes `--journey-authorization`,
`--journey-run` and `--journey-confirmation`).

**Run it over the whole repo.** With `coverageAnalysis: "perTest"`, `--concurrency` and
`--incremental`, a full-repo scan is a one-time batch job, not a reason to cut scope.

**No tests is a finding, not a skip** — it emits a zero-coverage finding. A scoped run records
`partial` with its scope; a failed dry run surfaces as a distinct env-fragile-suite verdict rather
than a clean zero.

**The pitch:** *your coverage number is lying to you, and here is exactly where.*

---

## M9 — Server→client boundary & rendering

**Finds:** framework boundary footguns that cross the security/perf line and that generic tools
miss — server→client data leaks (a full DB row passed to a `'use client'` prop, returned by a Server
Action, or put in a Pages Router loader's `props` is serialized to the browser), Server Actions with
missing auth or input validation (they are public POST endpoints),
missing or over-broad cache config (cost, or cross-user cache bleed), unbounded and self-calling
routes, SSR-only-API and hydration misuse.

**Run:** `pnpm detect-static <t>`.

**No longer Next-only.** A framework-agnostic boundary model routes **Remix, React Router 7 and
TanStack Start** to adapters. Astro, SvelteKit and Nuxt stay **disclosed not-assessed** pending the
SFC parse layer — and a target the model doesn't cover gets a not-assessed row **naming the
framework**, never a silent run on a false Next.js premise.

---

## M10 — Data classification (PII / PHI / PCI) — *detect, don't ask*

**Finds:** which tables and columns hold personal data, by matching **column names and types**
against standard taxonomies — Google Cloud DLP infoTypes, Microsoft Presidio, GDPR special
categories, HIPAA PHI, PCI cardholder data.

**Names only, never values** → no real PII is handled. Privacy-safe, and runs on the read-only
connection we already have.

**Why it isn't a client questionnaire:** data sensitivity is derivable from the schema, so we detect
it. Reserve the questionnaire for facts genuinely outside the repo.

**Run:** `pnpm pii-classify` with `SUPABASE_DB_URL=…` (live) or `--schema <path>` over a migrations
dir, a `.sql` file, discovered DDL, or a `schema.prisma`.

### What it unlocks — this is the differentiator

**Data-aware severity.** A cross-tenant gap on a table holding `email + date_of_birth +
passport_number` auto-escalates to Critical; a table with only a display name stays Low. Generic
tools say *"data exposed"* — Harvey says **which data**. The escalation records
`dataClass {table, categories, infotypes, escalatedFrom, reason}` on the finding, so it is legible
rather than a silently higher number. It only ever raises, never lowers.

**Compliance applicability** falls out of the same map: detected PHI → HIPAA checks apply;
cardholder data → PCI.

**Protection evidence (connected tier):** classifies names/types in the explicitly authorized
schema list and compares exact column grants with supported role/RLS semantics. Configure
`--schemas public,private` (or `PII_PRODUCT_SCHEMAS`); the default selects `public` and reports
other discovered schemas as unexamined. `M10-PROT-00` states examined and unexamined populations,
configuration provenance and remaining review. On a connected run it also states six protection
checks: views, functions callable as RPCs, the row policies on classified tables and Supabase Storage
buckets, read from the catalog in a transaction the database confirms read-only; and backups and key
management, read from a statement file the operator supplies (`--protection-statement <file>` or
`PII_PROTECTION_STATEMENT`) and reported as attested, not inspected. With no statement file those
two read not assessed in this run. Missing encryption metadata does not establish
plaintext storage. Source references bind a reviewed file/digest/line; they do not certify
cryptographic behavior, every read/write path or key management. The schema tier retains
sensitivity classification with protection explicitly unassessed.

See [M10 inputs](docs/runbooks/full-engagement-run.md#m10-catalog-and-protection-inputs)
and the [shared prerequisite contract](docs/runbooks/engagement-prerequisites.md).

**Known false-positive class, disclosed rather than hidden:** `email_category` is not an email,
`awaiting_dob_reprompt` is a boolean, "health" matches `vendor_health`. Hits carry a **confidence**
label and ambiguous names default to low/review.

---

## M11 — Delivery pipeline security

**Finds:** ways into the GitHub Actions pipeline that builds and releases the code: a workflow or job that
grants its token every permission (`permissions: write-all`), a workflow with no `permissions:` block (the
token takes the repository default), an action pinned to a mutable tag, a `pull_request_target` workflow
that checks out the pull request's code, untrusted input interpolated into a shell step, and a script piped
from the network into a shell. One further finding joins these for a single job: an event an outsider causes
(`pull_request_target`, `workflow_run` or `issue_comment`), a step that fetches the contributor's code, and a
token that can write or a secret in reach. It names each link by file and line, and the rows that report one
link on their own.

**Run:** `pnpm quick-scan --dir <t>` (`run-audit` runs it and delivers these rows under M11).

M11 findings are reported in full and counted in no grade; the report states why.

**Confidence of the joined finding:** firm only when every link is written in the workflow files, which in
practice means a job started by `issue_comment` that then runs a command known to run the checkout's files (a
package manager, a build tool, a script of the repository), outside any shell condition and before the base
branch is checked out again in one of the plain forms `briefs/audit-modules.md` lists (any other spelling is not
recognised), with nothing ahead of that command that may be an unread access check. A known
tool pointed at another directory is not checked. A `pull_request_target` or `workflow_run` chain is
review-level and names the repository setting that decides it.

**What it cannot see:** M11 reads workflow files directly inside `.github/workflows`, from source. A workflow
path there that the scan found and did not read is named in `M11-WORKFLOW-UNREAD-00` and M11 reads partial (not
assessed when no workflow file was read at all); YAML in a subfolder is named in `M11-WORKFLOW-NESTED-00` and is not counted as read, nor are local `action.yml` files. The
repository's GitHub settings (default token permissions, approval of runs from outside contributors, branch
protection) are not read, and the report says so. GitLab CI and other pipeline systems are not read. A
repository with no workflow file is recorded as not assessed. Dependency checks are M1. A job whose files do
not settle whose code it runs (a reusable workflow outside the repository, a third-party action, a ref
computed at run time), or that lies past the bound on the steps and text one run reads, is listed in one not-assessed row, `CI-GHA-OUTSIDER-00`, and M11 then reads partial. The
joined finding does not read jobs started by other events, or code fetched by `curl`, the archive download API
or a `github-script` step, and it lists a personal or app access token as a secret, not as write access; the
report says so.

---

## How the modules compose into one engagement

1. **Threat-model** — focus areas
2. **M10 data classification** — the data map runs *first*, because it weights every exposure
   finding's severity — plus **M1** static security
3. **M3 + M4 + M5 + M6 + M7 + M8 + M9 + M11** in parallel (full-repo Stryker with perTest + concurrency)
4. **M2 local pen test** to *prove* the high-severity M1/M9 findings
5. **Assemble** into the ranked report, cross-referencing hotspots and surviving mutants against
   findings
6. **Remediation plan** + retest offer

### Running it — one orchestrator, three modes

`pnpm run-audit <target>` drives all eleven modules and **derives** the coverage ledger from what each
probe actually reported. There is no parameter through which a caller can assert that a module ran.

| Mode | Command | Environment it assumes |
|---|---|---|
| **Free** | `run-audit <t>` | source only, mechanical |
| **Validation** | `run-audit <t> --llm --dynamic --artifacts-dir <dir>` | source + LLM passes + our own local stack, no client DB |
| **Paid** | add `--connected` | a live read-only client DB |

**The flags declare which environments the engagement HAS — not which modules to run.** Every mode
runs all eleven; a tier not in scope records `requires-live-run` or `partial` *with a reason*.

**Also available:**

- **Re-audit diff** — `--baseline <prior findings.json>` classifies each finding
  resolved / persistent / new against a prior engagement, for repeat customers.
- **SARIF export** — `--sarif-out <file>` for GitHub code-scanning / ASPM ingestion. The per-module
  coverage ledger travels with it as `toolExecutionNotifications`, so **a module that did not run
  cannot vanish into "no results."**
- **SBOM export** — `--sbom-out <file>` emits CycloneDX 1.5.

---

## The principle that runs through all eleven

**A module that cannot run is recorded as `partial` / `requires-live-run` WITH THE REASON — never
silently omitted. Fail loud.**

Silent omission is worse than a wrong status: a wrong status shows up in the tally, an absent row
does not. An unstated limitation reads as a clean bill of health.

This is why every module above has a "what it cannot see" clause, and why the disclosure-row family
(`M1-LANG-00`, `M1-EXT-00`, `M3-KNOWLEDGE-00`, `M10-PROT-00`, `INFRA-SCOPE-00`, `SUP-SCOPE-00`, …)
keeps growing. **Adding a new row is the normal response to finding something Harvey cannot
assess.** The defect is a silent gap, never a missing row id.

Two mechanisms enforce it beyond good intentions:

- **The conservation gate** — a planted finding per module, asserted both *produced by that module's
  own probe* and *present in the assembled deliverable*. Accounted-for is not delivered.
- **Typed probes** — a probe returns `Examined { findings, unitsExamined, scope }` or
  `NotAssessed { reason, provenance, falsifier }`. The silent-empty version **does not compile**.

---

## Packaging

| Offer | Modules | Position |
|---|---|---|
| **Security audit** | M1 + M2 + M11 + the M9 security items | the wedge — lower price, faster, gets the meeting |
| **Full codebase audit** | M1–M11 | the upsell — the reason the engagement is worth it |

Lead the pitch with the security depth; show the full report as the reason to buy the bigger
package. Do **not** market as generic code quality — that is the commoditized lane.

---

*This file carries no detector counts and no scores. `pnpm detector-census` prints the inventory
and `tools/harvey-tsx src/cli/effectiveness-result.ts` prints what was measured, with its
denominators. Run them; a stored number becomes an argument's premise long after it stops being
true.*
