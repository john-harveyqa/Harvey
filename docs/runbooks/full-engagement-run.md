# Full engagement run — the correct end-to-end sequence

Operator runbook for a real (monorepo) engagement: the eleven-module audit against a target that
was NOT built for Harvey (unlike `targets/calibration` or Harvey's own repo). Written after the
2026-07-17 ATC dry run (Harvey issue #511) got the ordering, per-app/per-DB fan-out, and M2
stand-up wrong; those gaps are now code (see the companion-issue list at the end), and this doc
is the human sequence that ties them together. It complements, not replaces:

- `docs/runbooks/engagement-access.md` — what to request from the client and when, and the
  delivery-gate coverage rules.
- `docs/design/audit-pass-artifacts.md` — the `<module>.pass.json` mechanism used throughout.
- `docs/design/portability-cold-target.md` — per-module dependency table for a cold (no
  ATC-style prior setup) target; read it if a module's provisioning step below is unclear.
- CLAUDE.md's module table — authoritative on which command runs which module; this doc is
  authoritative on the *order* and the *monorepo fan-out*.

All eleven modules carry equal weight in the deliverable — this sequence is not "security first,
quality later"; it interleaves because of real data dependencies (M3's hotspot ranking feeds the
M1 semantic pass and M6's verdict), not priority.

## 0. Enumerate the target

Before anything else, discover what the engagement is actually auditing:

```bash
tools/harvey-tsx src/cli/pentest.ts --mode=coverage --repo <target-dir> --tested "" 2>&1 | head -1
```

(or read `discoverTargets` output directly — `src/pentest/targets.ts`). This lists every
workspace **app**, every distinct **Supabase backend** (by env-var convention), and every
inter-service **seam**. Confirm the list against the client's own account of their topology
(`docs/runbooks/engagement-access.md` step 3) — a workspace or backend the target enumeration
misses is a target the whole audit silently skips.

`run-audit` (below) re-runs this enumeration itself for the per-app tiers (M4/M5/M9, M10
schema) and per-DB M7 advisors — you don't need to hand it the list, but you DO need to know it
going in so you can tell if `run-audit`'s own "Monorepo apps enumerated" line looks short.

## 1. Preflight — target install, binaries present

Two separate provisioning surfaces (`docs/design/portability-cold-target.md` §"Asset classes"):

**Operator-side tools** (install once, on the scanning machine, not per engagement):
`semgrep`, `trufflehog`, `gitleaks`, `osv-scanner` (M1 mechanical); the vitals plugin, discovered
via PATH or known plugin-install locations (#507; M3); Docker + the Supabase CLI (M2); Chrome or
Playwright's bundled chromium (M7 Lighthouse). A missing mechanical-tier binary makes the scan
**throw** — fail loud, don't run partially provisioned.

**Target-side install** (per engagement, in the cloned repo):

```bash
git clone --no-single-branch <repo-url> <target-dir>   # FULL history — a shallow/zip delivery
                                                         # silently voids M1 git-history secrets
                                                         # and M3 churn/co-change signal
cd <target-dir> && npm install --ignore-scripts         # (or pnpm/yarn install per the target's
                                                         # own lockfile) — unlocks M5 (knip needs
                                                         # the target's own node_modules to resolve
                                                         # config/plugin imports), M8 stub-check/
                                                         # Stryker candidacy, M7 Lighthouse/bundle
```

`--ignore-scripts` is the standard for an untrusted cold repo (install scripts of an unvetted
repo are the exact execution-vector class M1's supply-chain checks flag). **Measured 2026-07-18
(#531)** against `boxyhq/saas-starter-kit`: knip's output and the M8 stub-check's results were
identical with and without `--ignore-scripts`, even though it skips `@prisma/client`'s postinstall
codegen — see `docs/design/portability-cold-target.md`'s M5/M8 rows for the detail and the one
caveat (a target whose covered tests import a generated client, unlike this one, is unmeasured).
M7 Lighthouse/bundle builds under `--ignore-scripts` are also still unmeasured — a `next build`
can depend on postinstall codegen in ways M5/M8 did not here.

### A checkout you do not trust

Harvey runs on the operator's machine with the operator's environment. These parts of a run can still execute code or commands that the client's checkout supplies. Until each named issue is closed, run them against a checkout you do not trust only in a disposable environment that carries no engagement credentials:

- Steps that run the client's own code by design: on macOS, fix verification, the next-auth session mint, M10's run of the target's own Prisma CLI (GitLab #2523) and M8's suite runs (the stub check, Stryker, line coverage, the native vitest comparison and the workspace runner's vitest; GitLab #2448) run in the client-code sandbox (`src/client-sandbox.ts`, GitLab #2383), with no view of other processes and file reads limited to the checkout (for fix verification, Harvey's clone of it and the checkout's own `node_modules`), named toolchain and system folders, for M8 the `node_modules` folders and the `package.json` and browserslist files of the folders above the checkout and, for Stryker, above Harvey's copy of it (beside M8's output file when one is named, otherwise in the temporary folder), up to but not including the first folder that is the home folder or contains it, for the next-auth mint the folders of next-auth and the packages it depends on in a `node_modules` folder above, and for M10's Prisma CLI the folder that holds the schema (its parent when that folder is named `prisma`) in place of the checkout, with the folders of the `prisma` package and the packages it depends on, found there or in a `node_modules` folder above; the project's `.env` files, the contents of its `.git` folders (their ignore list apart) and the package manager's own state files stay unread. They get no network, except that M8's Stryker run may use one localhost port Harvey chooses and holds Stryker's own logging server to (operator ruling 2026-12-02), so its tests reach that one port and no other port on the machine or beyond; if Stryker's logging server does not take that port, mutation testing is recorded as not assessed. While Stryker runs, any program on the machine can connect to that port, add lines to Stryker's log, or stop Stryker with a malformed message, which leaves the run without a mutation result (GitLab #2510). A sandbox that fails to start refuses the step; only `HARVEY_CLIENT_SANDBOX=unavailable`, the operator's explicit choice, runs these steps with no sandbox on macOS. Writes go only to folders Harvey made for the step (for M8, the work folder holding its copy of the checkout) and, for fix verification, to Harvey's disposable clone; the step may not remove, rename or replace any of them itself, and a clone whose path is no longer a real folder at the path Harvey recorded is refused, so its check is recorded `not-verified-in-sandbox` (GitLab #2506). When a fix-verification command, one of M8's suite runs (the stub check, Stryker, line coverage, the native vitest comparison, the workspace runner's commands), a package install into a throwaway copy (M8's Stryker install, a stand-up's npm install), the build of a stand-up or of Lighthouse, a run of the Prisma stand-up's Prisma CLI, or the next-auth session mint ends, Harvey ends the processes it left in its process group (operator ruling 2026-12-04, GitLab #2510). M8 says so in its sandbox note and in the record of its install, or in its reason when that install failed. A stand-up says so in the scope statement of its M2 pass, in the reason or finding of a part that failed, or in the not-assessed reason when no pass was written. Lighthouse says so in its reason when its build or server failed; when the pages were then measured or the browser did not start, only the operator's log says it (GitLab #4157). The fix tier says so in the check's row of the fix evidence and pull request, for every run made for that check; a fix whose diff is refused before its checks run has no such row. When Harvey could not end one of those processes, the fix is not reported green (its checks still run), M8's or a stand-up's install, the build, the Prisma CLI run or the mint counts as failed, and an M8 suite run keeps its result with a sandbox note saying that processes may still be running. Each command of Stryker's command test runner runs in a process group of its own, which ends with the command and is not counted in that note. A stand-up's app server is stopped together with its process group, without a check that the group is then empty. When a run ends by itself, Harvey does not find a process that moved to a process group of its own. It also does not end what an install into the checkout itself (with no sandbox), a corpus preparation's package manager, M10's Prisma CLI, knip or Lighthouse's server leaves running (GitLab #4049), nor what the journey runner's suite, which runs outside the sandbox (GitLab #2451), leaves when it ends by itself. Such a process keeps the file access and network its step had: in the macOS sandbox, for an install, a build or the Prisma stand-up's CLI, port 443 on any host and the system's name resolver; with no sandbox, the operator's files and network. A fix-tier client check run by npm or pnpm that fails on the baseline inside the sandbox is compared with control runs of the same runner whose script shell does nothing (GitLab #2454): with no denial beyond theirs it is the client's own failure (`pre-existing-failure-on-baseline`, green allowed); otherwise, or when the sandbox reports are incomplete or cut short, or the check is a workflow step or a yarn or bun script, it is recorded `not-verified-in-sandbox` with the denied operation or the reason, and the fix is not reported green. A Stryker dry run that fails inside the sandbox is recorded as mutation testing not assessed, with no finding against the client's suite, and without a sandbox a dry run that fails in Harvey's copy is reported against the suite only once it fails in the checkout itself too. Harvey checks before each use that a folder it handed a sandboxed M8 step is still the folder it made, and a moved one ends M8's run with mutation testing recorded as not assessed. `HARVEY_CLIENT_SANDBOX_LOOPBACK=1` is the operator's explicit opt-in to the whole loopback interface for fix verification and M8's suite runs (the next-auth mint and M10's Prisma CLI never get network), and with it every service already listening on the machine, including ones bound to its local-network address. The journey runner (GitLab #2451), and every such step on Linux (GitLab #2368), still run outside the sandbox. Installs, the stand-ups, Lighthouse's build and server and M10's Prisma CLI run in the same sandbox on macOS; the run-audit skill's table gives the network each one gets. A sandboxed step in which Node starts npm, pnpm or another program by name fails with `EPERM` when one of two kinds of PATH folder comes ahead of the folder that holds a copy the sandbox opens: a link to an existing folder outside the toolchain folders the sandbox opens, or the `bin` folder, holding a program of that name, of a Node install that is neither the one Harvey runs on nor under `/opt/homebrew` or `/usr/local` (measured with npm 2026-12-05; operator decision 2026-12-30 to state the limit and open nothing more, GitLab #2575). A shell's own lookup goes on to the next folder, so a command a shell starts by name is found. Before such a run, put the `bin` folder of the Node that runs Harvey first in PATH, which settles it for npm; for a program kept elsewhere, such as a separately installed pnpm, also put its folder ahead of the closed one, and it must be a folder the sandbox opens.
- A relative or empty entry in PATH (`.`, or an empty entry such as `a::b`) lets an executable committed in the client's tree run in place of the real one when Harvey starts a child of that name inside the tree; this was measured with `git` in the M3 hotspot scan (GitLab #2353). Remove such entries from PATH before a run.

The M5 dead-code engine (knip) runs the client's configuration files as code, but since GitLab #2349 only inside a sandbox: on macOS, Seatbelt with no network, no credentials, writes only to a folder deleted after the run, and file reads limited to the client checkout, knip's own packages, the Node binary and its libraries, and named system folders, with nothing from the folders above the checkout and no view of another process's command line (GitLab #2371). On a host with no sandbox it runs no client configuration unless `--trusted-checkout` is given, which is for Harvey's own fixtures and pinned corpus only. A knip report the client's configuration writes can still spell another program's command line in M5 finding names (GitLab #2412), so do not run other engagements' tools beside an M5 run of a checkout you do not trust.

The Python helpers no longer run code from the client's checkout (GitLab #2321): every Python child runs `python3 -I` with a minimal environment, so a file in the client's tree named after a Python module is not imported, and `tools/harvey-tsx` names Harvey's own `tsconfig.json` instead of reading one from the directory it is started in. Start Harvey from the Harvey checkout, not from inside the client's tree, all the same.

If the target is a monorepo, `npm install` at the workspace root is normally sufficient (pnpm/npm
workspaces hoist), but confirm — a workspace with its own lockfile needs its own install.

**Detect the target's test environment** before any tier that runs the target's own tests
(M5 knip config resolution, M8 stub-check/Stryker). `src/mutation-scan.ts`'s `detectTestEnv`
already does this for M8 automatically — it reads `TZ`/`LANG`/`LC_ALL` out of the target's CI
workflow (`.github/workflows/*.yml`), `package.json` test scripts, and vitest/jest setup files,
and replicates the detected env when invoking Stryker or `--stub-check` (#503). You do not need
to hand-set these — `mutation-scan` and `--stub-check` do it themselves — but if a `--stub-check`
or Stryker dry run fails, check the emitted finding: it names the detected env var and its
source file (e.g. `TZ=Pacific/Honolulu (from ci.yml)`), which is almost always the actual root
cause (this is precisely the ATC failure mode this runbook exists to prevent repeating).

## 2. Free / mechanical pass

```bash
pnpm run-audit <target-dir>
```

> **On a credentialed run, invoke `tools/harvey-tsx src/cli/run-audit.ts <target-dir>` directly
> rather than the `pnpm run-audit` alias above.** The alias is convenient but routes through pnpm,
> which prints the whole inherited environment to stderr under `NODE_DEBUG=child_process` before
> any Harvey code runs. By then pnpm has already started the process, so the guard runs too
> late to stop it.
> See `engagement-access.md` → *Where client secrets live* (GitLab #1359).

This is `tools/harvey-tsx src/cli/run-audit.ts <target-dir>` (aliased in `package.json`). With no
flags it runs every module's **source-only** tier and derives a coverage ledger from what each
probe actually reported — it does not skip a module, it records `partial`/`requires-live-run`
with a reason for tiers that need an environment not yet in scope. On a monorepo it:

- enumerates the workspace apps (#506) and fans M4/M5/M9 (and M10's schema tier) out **once per
  app**, one ledger row each — a per-workspace hard timeout keeps one hung workspace (jscpd/knip
  stalling on a root it doesn't recognize, #505) from taking the whole run down; a workspace that
  times out records its own `partial`, the rest still complete;
- prints an **execution plan** (`buildExecutionPlan`, #502) naming every out-of-orchestrator pass
  in the correct dependency order — read it now, it is the answer to "what do I run next and in
  what order" for the rest of this doc.

Read the printed coverage table. Every module should show `ran` (mechanical scope), `partial`
(some classes ran, reason given), or `requires-live-run` (reason given) — never a missing row.

**Credential testing is off unless the client has agreed to it** (operator ruling 2026-12-24,
GitLab #2898). Without `--verify-credentials` no credential the scan finds is tested or sent to
any service: each is reported as "found, not tested", and the report's `SEC-SCOPE-00` row says
so. Pass `--verify-credentials` to `run-audit` only after the client has agreed to have found
credentials tested against live services; the flag is the record that they did. With it, the
full audit tests each found credential against the service it belongs to, including a database
or other host named in the client's code (GitLab #2909). `quick-scan` takes the same flag, and
on its default free tier still never contacts a host named in the scanned code.

## 3. Operator/LLM passes — in dependency order

`run-audit` cannot run these itself (they're operator/skill passes, not CLI subprocesses), but it
printed their correct order in step 2's execution plan. **Do not run the M1 semantic pass before
M3** — that silently un-prioritizes it (the ATC engagement's actual mistake). The chain:

### 3a. M3 vitals hotspots (first — everything downstream reads its ranking)

```bash
tools/harvey-tsx src/cli/hotspot-scan.ts <target-dir> --hotspots-out hotspots.txt --out M3.json
```

Wraps the external `vitals_cli.py report --json` plugin. If vitals isn't on PATH, pass
`--report <capture>` from wherever it did run (#314). Produces `hotspots.txt`, which both the M1
semantic focus brief and M6's `simplify-scan --hotspots` consume next.

### 3b. M1 semantic focus brief, then the LLM pass

```bash
pnpm scan-focus hotspots.txt --out focus.md
/vuln-scan --extra briefs/scan-extras.txt --extra focus.md
/triage --fp-rules briefs/fp-rules.txt
```

`scan-focus` must run after M3 (it reads `hotspots.txt`); `/vuln-scan` must run after
`scan-focus` (it reads `focus.md`). Running `/vuln-scan` without the hotspot focus still produces
findings, just un-prioritized against the hottest files — the exact ATC-run defect.

### 3c. M6 maintainability verdict (also depends on M3)

```bash
pnpm simplify-scan <target-dir> --hotspots hotspots.txt --out packet.md
```

This assembles a review **packet**, not a verdict — a human or LLM reviewer reads `packet.md`
and produces the actual triage (which indicators are genuine reinventions, and what to name as
the replacement). Printing the packet is not running M6 (#351); the reviewed verdict is the
thing that clears M6's `partial` status.

With `--out packet.md` the command also writes `packet.md.omissions.json` beside the packet: the
list of what the packet left out (files it could not read, files that are not regular files,
links it did not follow) and how many of the source files it takes it covered (step 3d says
which files those are). Always build the packet
with `--out`, keep that file beside `packet.md`, and do not edit or rebuild the packet after the
reviewers have read it: step 3d hands the file to `record-pass`, which refuses it when the packet
beside it is not the one it was written with (GitLab #2942).

### 3d. Bank each pass as evidence

Every out-of-orchestrator pass above needs to leave a `<module>.pass.json` so a later `run-audit`
run can derive `ran` from evidence instead of staying honestly not-run:

```bash
pnpm record-pass --module M1 --target <target-dir> --pass semantic --out <artifacts-dir> \
  --findings vuln-scan-findings.json --summary "42 findings, 7 high" --hotspot-focus
pnpm record-pass --module M6 --target <target-dir> --pass verdict --out <artifacts-dir> \
  --summary "reviewed packet.md — 3 confirmed reinventions" \
  --packet-omissions packet.md.omissions.json
```

`--target` must equal the exact path string `run-audit` will be given (`docs/design/
audit-pass-artifacts.md`); a mismatched, stale (>30 days), or far-future (>5 minutes ahead of the evaluation clock) artifact is rejected, not silently
accepted.

An M6 verdict recorded without `--packet-omissions` still counts, but M6 then reads `partial`
and the report says that what the reviewed packet left out is not known. M6 also reads `partial`
when the file names something the packet left out, or when the packet covered only part of the
source files; the report then names what was not put before the reviewers. M6 also reads `partial` when a source file the packet held has different text now (any change counts), or when the record was made before file contents were recorded. Rebuild the packet, have it reviewed and record the verdict again.

The packet step 3c builds is scoped with `--hotspots`, so it covers only the hotspot files and M6
reads `partial` unless the hotspots match every file the packet takes. For a wider M6, build a
second packet without `--hotspots` (`pnpm simplify-scan <target-dir> --out packet-full.md`), have
the reviewers read that packet, and record the verdict with
`--packet-omissions packet-full.md.omissions.json`. That packet holds every source file the free
M6 indicator layer examines (GitLab #3876): `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.mts`
and `.cts` files that are not tests, outside `node_modules` and `.git`. A file counts as a test
only when its name ends in `.test.` or `.spec.` plus a source extension. From folders named `dist`,
`build`, `.next` and `coverage` the packet takes what the indicator layer reads: no configured
build output, no minified or generated files, and in a git work tree only what git lists. When such
a folder is present and git will not list the tracked files of the target, or of a submodule or
repository kept below it, the command builds no packet, prints the reason (`NOT ASSESSED`), and M6
reads `partial`. Name the repository in `HARVEY_REVIEWED_REPOSITORY` (a linked worktree's
repository, or the target itself for its submodules), or audit a clean clone, and run the command
again. A healthy target can meet this stop too (GitLab #3984, #3991). It costs more review time than
the hotspot packet.

## 4. Dynamic M2 — stand up Harvey's own two-tenant stack

M2 needs nothing from the client beyond the repo — Harvey stands up its **own** local Supabase
stack, it never touches the client's database:

```bash
pnpm dynamic-validate <target-dir>              # GO/NO-GO assessment, no side effects
pnpm dynamic-validate <target-dir> --execute     # supabase start → db reset → build → pentest,
                                                  # writes M2.pass.json only on success
```

`--execute` runs the full stand-up-and-probe cycle and only banks the pass artifact on success —
a failed stand-up is a reasoned failure with a non-zero exit, never a silent pass. See
`docs/runbooks/m2-pentest-ops.md` for the manual stand-up steps, safe-scope rules (local-only by
default, `--allow-non-local` needs separate written authorization, destructive probes need
`--allow-destructive` and run only against the disposable seed), and how to interpret
explore/verify output.

**Bank the dynamic scorecard, and attach the verdicts to their M1 rows.** A verify pass that
writes neither leaves M2 as a set of rows nobody can point at later. Both flags were built and
neither was ever passed by anything (#1310/#1312), so pass them explicitly:

```bash
tools/harvey-tsx src/cli/pentest.ts --mode=verify <id,id,...> \
    --app-dir <target-dir> --allow-destructive \
    --scorecard dry-run/dynamic-scorecard.json \        # the durable per-probe caught/cleared/
                                                        # not-applicable/not-run record (#347)
    --findings-doc <m1-findings.json> \                 # attach each verdict to the M1 finding
    --findings-out <findings.annotated.json>            # it confirms (#5) — use the annotated
                                                        # document downstream, not the input
```

`--scorecard` is what lets a `requires-live-run` deferral resolve against a real recorded outcome
instead of a memory: `src/cli/dry-run-scorecard.ts` reads `dry-run/dynamic-scorecard.json` by
default, so a banked run drops those rows to a real caught/missed verdict on the next regeneration.
`--findings-doc` is what makes a proven exploit and the static finding it proves the SAME row in
the deliverable rather than two unrelated ones — `--findings-out` is the document to carry forward.

Once every enumerated app/backend/seam has a recorded test result, confirm completeness:

```bash
tools/harvey-tsx src/cli/pentest.ts --mode=coverage --repo <target-dir> --tested <id,id,...>
```

This throws, naming any enumerated target `--tested` didn't cover — the M2-specific version of
the coverage guard.

### 4a. External targets — an app Harvey did not provision (#965)

When the engagement gives you a **running** app rather than a repo Harvey can stand up — a
non-Supabase API, another language, a staging URL — use the external runner instead of
`dynamic-validate`:

```bash
tools/harvey-tsx src/cli/pentest.ts --mode=external \
  --app-url <origin> \
  --openapi <spec.json> \            # or --routes <routes.json>; at least one must yield a route
  --victim-token <jwt> --attacker-token <jwt> \
  --victim-id <scope-value> --attacker-id <scope-value> \
  [--admin-token <jwt>] [--victim-object-id <id>]... [--id-key <name>]... [--scope-key <name>]... \
  [--allow-destructive] [--allow-non-local] [--out <file>]
```

**Every flag above the optional block is REQUIRED — the run throws before it sends a single request
if any is missing.** Two real identities are genuinely needed: a BOLA cannot be proven with one.

- `--victim-token` / `--attacker-token` — a live bearer token for each of two real accounts on the
  target. The attacker is the identity that must NOT be able to reach the victim's objects.
- `--victim-id` / `--attacker-id` — each identity's **owning-scope value as it appears in the
  target's RESPONSES** (crAPI: the user's email; a tenant app: the tenant uuid), not an internal row
  id. This is what the leak-confirmation predicate matches on, so a value that never appears in a
  response body makes every verdict unprovable.
- `--openapi` **or** `--routes` — the run needs at least one route. `--openapi` ingests a spec;
  `--routes` takes a hand-written `DiscoveredRoute[]` JSON file for a target with no spec. Supplying
  both merges them.
- `--admin-token` is genuinely optional: pass it to add a third, privileged identity so BFLA-ADMIN
  has a real admin to compare against; omit it and that class simply reports not-applicable.
- `--victim-object-id` seeds the foreign ids directly when the victim's own collection routes do not
  expose them; `--id-key` / `--scope-key` name the target's own identity/ownership fields (crAPI's
  `carId`, VAmPI's `username`) so the confirmation predicate can see them. All three are repeatable.

It adapts an OpenAPI spec into routes (templated params keep their domain names; per-path `servers`
become per-route origins, so a multi-service topology works), and it obtains the victim object ids
IDOR needs without a PostgREST oracle — operator seed (`--victim-id`) first, then the victim's own
authenticated self-read. Leak confirmation walks the response body rather than matching a fixed
Supabase key list.

**Read the scope rows before writing any sentence about this run.** An external run probes the
**route-adaptive tier only**: the DB oracle, every Supabase platform surface, and every
schema-derived probe are disclosed as not-probed rows, never as coverage. MASS-ASSIGNMENT reports
not-applicable off-Supabase rather than a false clean, because it needs a read-back oracle an
external target does not expose (#995).

## 5. Connected tiers — per backend

Only after the client has granted read-only DB access and (for the advisor/auth-config surface) a
scoped Supabase Management API token per backend (`docs/runbooks/engagement-access.md` steps
4/4a, `docs/runbooks/connected-access-hardening.md` for the credential ladder). Run once **per
enumerated Supabase backend** — a monorepo with more than one project needs one pass each, not one
for the repo:

```bash
SUPABASE_DB_URL=<backend-1-conn-string> pnpm detect-deeper                    # M1 live, per backend
SUPABASE_ACCESS_TOKEN=<backend-1-token> pnpm perf-scan <backend-1-project-ref> # M7 advisors, per backend
SUPABASE_DB_URL=<backend-1-conn-string> pnpm pii-classify                     # M10 live, per backend
```

`run-audit --supabase <ref>` (repeatable, once per project — #506) fans M7's advisor tier out
over every ref you pass it and folds each into its own ledger row; `SUPABASE_ACCESS_TOKEN` still
comes from the environment. `--connected` alone (no ref) records `partial` — a flag declares
intent, the ref is what lets the advisor call actually reach a project.

M10's **live** tier is per-DB too (#520): the orchestrator classifies EACH `--supabase` project
against its own connection string, read from a per-project env var `SUPABASE_DB_URL_<REF>` — the ref
uppercased with every non-alphanumeric char turned into `_` (e.g. ref `proj-rag` →
`SUPABASE_DB_URL_PROJ_RAG`). The first `--supabase` ref also falls back to the plain
`SUPABASE_DB_URL`, so a single-project engagement needs no new var. A project with no URL supplied
keeps its own honest `requires-live-run` row — never a silent skip. So a two-backend run sets:

```bash
SUPABASE_DB_URL_<BACKEND_1_REF>=<backend-1-conn-string> \
SUPABASE_DB_URL_<BACKEND_2_REF>=<backend-2-conn-string> \
SUPABASE_ACCESS_TOKEN=<token> \
tools/harvey-tsx src/cli/run-audit.ts <target-dir> --connected \
  --supabase <backend-1-ref> --supabase <backend-2-ref> --findings-out engagement-findings.json
```

For M10's **schema** tier, a target whose SQL is not at `supabase/migrations` is probed at the
conventional locations (`prisma/migrations`, `drizzle/`, `db/`, `schema.sql`) automatically (#529);
pass `--schema <path>` to point at an unconventional one. `--schema` is repeatable and, on a
monorepo, takes a per-app form (#538): `--schema <app-name>=<path>`, keyed by the app name run-audit
discovers (printed at startup as "Monorepo apps enumerated" — see below). Each app without its own
`--schema <app-name>=<path>` still falls back to the conventional-location probe, so a two-backend
run where only one app has an unconventional layout sets:

```bash
tools/harvey-tsx src/cli/run-audit.ts <target-dir> \
  --schema apps/rag=packages/rag-db/sql --findings-out engagement-findings.json
```

The bare `--schema <path>` form only applies on a single-target run (≤1 app enumerated) — it is
never smeared across a monorepo's per-app fan-out.

## 6. Full M8 mutation run — correct env, full scope, every app

Now that the target's test env is known (step 1) and its apps are enumerated (step 0), run the
real mutation scores:

```bash
pnpm mutation-scan <app-1-path> --hotspots hotspots.txt --out M8-app1.json
pnpm mutation-scan <app-2-path> --hotspots hotspots.txt --out M8-app2.json --install   # if Stryker
                                                                                         # isn't
                                                                                         # already
                                                                                         # installed
```

Retain each output JSON and its raw Stryker sidecar outside the scanned source directory. To
compare repeated mutation results, run the same source, selection and tool versions again with
`--compare-run <retained-first-M8.json>` and a separate `--out` path. The comparison validates
both command receipts and reports every changed mutant status. A mismatch or unstable result
remains partial; a single invocation explicitly leaves stability unassessed. Keep both raw
sidecars with the artifacts so offline receipt validation remains possible.

Run once per app — not once for the whole monorepo. A target that ships its own Stryker config
runs under it; one that doesn't gets a config scaffolded for its detected runner
(vitest/jest/mocha, #513). Missing Stryker packages install with `--no-save` **only** under
`--install` — an implicit install runs the target's package lifecycle scripts, so this needs
explicit operator consent, never a default (open follow-up: the orchestrator's own M8 probe
cannot yet pass `--install` through, #523 — run `mutation-scan` directly for the full pass, as
above). Every step that runs the target's own code (its suite, Stryker, installs, build, start,
Prisma CLI, the next-auth mint) gets only an allowlisted environment (`src/client-child-env.ts`),
not the operator's. Nothing passes by default: a variable the target's suite or build genuinely
needs (a proxy, a client database URL, a registry token) must be named in
`HARVEY_CLIENT_ENV_PASSTHROUGH=NAME1,NAME2` (GitLab #2350, #2392). When the target's Prisma CLI
fails under that environment, the M10 row says the data map came from Harvey's own schema parser
and names this setting (GitLab #2391). A scoped run (covering less than the configured mutate globs) records `partial` with the
scope named, never gets banked as the module's full measurement (#504); a suite that fails its
own unmutated dry run surfaces as a distinct env-fragile-suite verdict rather than a generic void
(#503). Bank the result:

```bash
pnpm record-pass --module M8 --target <app-1-path> --pass mutation --out <artifacts-dir> \
  --summary "mutation score 78%, 12 surviving on hotspots"
```

## 7. Execute or assemble the deliverable

### 7a. Execute the orchestrator with banked passes

This command performs fresh orchestration, including scanner and mutation work. The tier
flags express execution intent; permission to read existing evidence does not authorize
those tiers. Use the bound assembly mode below when the task is to rebuild exports.

```bash
tools/harvey-tsx src/cli/run-audit.ts <target-dir> \
  --connected --dynamic --llm \
  --artifacts-dir <artifacts-dir> \
  --supabase <backend-1-ref> --supabase <backend-2-ref> \
  --findings-out engagement-findings.json \
  --meta engagement-meta.json \
  --out coverage.json
```

- `--artifacts-dir` supplies the `<module>.pass.json` evidence banked in steps 3–6 to
  supported probes. Coverage must still describe the assessed surface: a PostgREST-only
  pass does not establish application-route coverage, and an advisor pass does not establish
  browser measurements.
- `--findings-out` assembles ONE engagement findings document: every captured module's findings
  plus the derived coverage ledger, in the shape `report-template/` and `pnpm validate:findings`
  consume. Omit `--meta` and the file still writes, but with a placeholder meta and a loud warning
  — client/health/headline/scope are human judgement, not derivable.
- `--baseline <prior-findings.json>` compares complete findings documents, including with
  `--assemble`. A source-change comparison requires distinct client engagements, changed target
  revisions, identical producer/schema versions and complete matching assessed scope. Unknown
  provenance, same-run checkpoints, unchanged source and tool/scope changes retain unmatched
  observations as unresolved. Read the comparison reason and prior/current/comparable/unresolved
  denominators beside the counts before describing progress.
- Re-run **after** every operator pass artifact is banked — a stale re-derivation just re-reports
  the same `partial`s.

Validate before it ships:

```bash
pnpm validate:findings engagement-findings.json
```

### Finding review and comparison provenance (#2127, #2136)

An optional finding `assessment` records disposition, evidence kind, review status, source
scope and a reason. Confirmed findings require current source/runtime evidence plus a named
reviewer and evidence references; false-positive decisions require review. Superseded findings
require historical scope and a replacement artifact with a reason. These are attributable
operator records, not independent authentication of a review. Scanner confidence alone does
not confirm an M1 finding. Legacy M1 observations remain pending review, M10 classification
remains inventory, and current M2–M9 health findings retain their severity and priority.

`auditContext` records engagement identity/kind, target identity/revision, producer versions,
schema version and assessed scope/completeness. Assembly derives target, producer and assessed-scope fields from verified
receipts. Engagement identity and kind use retained metadata. Optional `identityMigrations` bind
one unique prior content key to one unique current content key with `reviewedBy` and `reason`.
Ambiguous mappings stay unresolved. Display IDs and line-number churn alone do not establish
new or resolved findings; SARIF fingerprints use the version-3 semantic/occurrence identities.

The delivered JSON/SARIF and rendered report keep review, inventory and historical populations
separate from current actions. Raw occurrence accounting and reasons for non-delivery travel
with the document, including duplicate occurrences; the baseline comparison preserves the
current population. A successful coverage ledger alone is not proof of that delivery.

### 7b. Retain a fresh run and assemble its exports offline (#2126, #2128)

For a newly authorized run, add `--retain-artifacts <new-bundle-dir>` to retain its module
results and owning-run outputs. Keep the bundle outside the target tree. Choose execution
tiers using the engagement's existing capability permissions; the retention option grants
no additional execution authority.

The legacy `--artifacts-dir` pass bank lacks the original execution binding needed for
strict retention, so it cannot be combined with `--retain-artifacts`. An explicit historical
import preserves those older receipts with partial provenance instead of declaring a new run.

```bash
tools/harvey-tsx src/cli/run-audit.ts <target-dir> \
  --retain-artifacts <new-bundle-dir> \
  --meta engagement-meta.json \
  --findings-out fresh-findings.json --out fresh-coverage.json

tools/harvey-tsx src/cli/run-audit.ts <target-dir> \
  --assemble <new-bundle-dir> \
  --findings-out engagement-findings.json --out coverage.json \
  --sarif-out engagement.sarif --sbom-out sbom.json \
  --html-out report.html --pdf-out report.pdf \
  --conservation-out conservation.json
```

Assembly reads retained local evidence. It checks target, engine, configuration, timestamps
and artifact digests before delivery, and rejects execution flags such as `--llm`,
`--dynamic`, `--connected` and `--allow-target-install`. PDF rendering uses the report
renderer’s offline browser process. Export paths must be distinct, with existing parent
directories, outside the source and bundle trees.

Review current scope and limitations in the rendered report, alongside conservation and
owning-run receipts. Historical imports carry their original target and engine identity plus
explicit limitations for missing execution-time bindings; importing them does not establish
a fresh audit of the current target.

## 8. Coverage-ledger completeness check — the last gate before delivery

`run-audit` exits non-zero on any coverage gap, never-run module, or crashed runner — a clean exit
(the final line reads `COVERAGE PASS — all 11 modules accounted for, derived from actual
execution.`) is the honest-degrade-aware completeness proof: every module is `ran`, `partial`
with a reason, or `requires-live-run` with a reason. None is silently absent.

Read the printed table (or `coverage.json`) module by module against
`docs/runbooks/engagement-access.md`'s delivery-gate definitions:

- **ran** — all in-scope classes executed. "No tests exist" is a *ran* M8 result (the finding
  itself), not a skip.
- **partial** — some classes ran, others didn't, with a reason. Disclosed, doesn't block delivery,
  never counts as full coverage.
- **requires-live-run** — a prereq (an environment tier: `--connected`/`--dynamic`/`--llm`) was
  absent, with a reason.

A bare skip, or a `partial`/`requires-live-run` with no reason, is a gap and the tool throws
naming it — that is the honest-degrade path this whole sequence protects: an environment the
engagement doesn't have is a recorded, reasoned gap in the client-facing report, never a silent
clean bill of health.

## Companion issues — harness gaps this sequence works around today

This is the human-run version of what `run-audit` should eventually orchestrate on its own.
Tracked gaps, current as of this sweep:

**All five gaps this section used to list are now CLOSED** (verified against the tracker
2026-07-24) and are recorded here only so a reader who remembers them knows where they went:

- **#523 CLOSED** — `run-audit` now threads mutation-install consent to the M8 probe as
  `--allow-target-install`. Without it, M8 degrades to the loud "re-run with `--install`" partial
  rather than installing into a client target silently. You no longer need to run `mutation-scan
  --install` out of band.
- **#159 / #161 CLOSED** — the seam probes and the NO-RATE-LIMIT loop have both been exercised
  live to a finding-producing verdict; `dynamic-validate --execute` provisions its own stack with
  no operator step. It is still driven as its own command (step 4) and banks an `M2.pass.json` for
  `--artifacts-dir`, which is the intended shape, not a gap.
- **#508 CLOSED** — M2 discovers and applies migrations per-DB across a monorepo's Supabase
  projects (#610).
- **#514 CLOSED** — M2 stands up its own stack and seeds a generic two-tenant fixture, inferring
  per-user owner columns from the FK-to-`auth` graph (#617/#1001). Nothing ATC-specific remains in
  the path.

Older items closed and reflected above rather than listed as a gap: #502 (M3→M1 sequencing),
#503 (M8 target test-env detection/replication), #504 (scoped mutation runs), #505 (M4/M5
per-workspace + timeout), #506 (monorepo target enumeration), #507 (M3 vitals plugin-location
discovery), #509 (report completeness derived from the coverage ledger), #513 (M8 Stryker config
scaffolding + gated install).

### M10 catalog and protection inputs

M10 uses an explicit authorized product-schema allowlist. `--schemas public,private` or `PII_PRODUCT_SCHEMAS=public,private` selects catalog names/types to classify; omitted configuration explicitly selects public and reports other discovered schemas as unexamined. No production row sampling is requested or enabled by these options.

The deployed API schema list is separate. Supply `--exposed-schemas public,private` or `PII_EXPOSED_SCHEMAS` from effective deployment configuration. Without an explicit list, M10 reads the connection's `pgrst.db_schemas` setting when available. Both sources carry a provenance label; external PostgREST reload/configuration state requires separate review. Schema exposure, column grants and readable rows are separate observations.

Optional source-reference evidence uses `--source-root <checkout> --encryption-boundaries <manifest.json>`. The manifest is an array of non-secret references: `[{"schema":"private","table":"patient","column":"ssn","path":"src/encrypt.ts","sha256":"<64 lowercase hex characters>","line":12}]`. Files must resolve within the authorized checkout and match both the supplied digest and line bounds. This establishes reference integrity only; complete encryption behavior, write/read coverage, key access and decrypting views/RPCs remain explicit review requirements; on a connected run, backups and key management are also read from the operator's protection statement (below), as attested, not inspected.

**Protection checks (connected run, GitLab #3099).** On a connected run (a direct, read-only database connection) `M10-PROT-00` states six checks. Four are read from the catalog in a transaction the database confirms read-only: views and materialized views in the authorized schemas (security mode, owner, client-role SELECT and the classified columns they read), functions callable as RPCs (SECURITY DEFINER flag, owner, client-role EXECUTE and the classified columns they reach), the row policies on classified tables (whether each compares the signed-in user's id or e-mail, or an `app_metadata` claim), and Storage buckets with their public flag and the storage object policies. Each reads examined with a count, not applicable where the catalog shows the layer is absent, partly read where some objects' text was not fully read, or not run where the read failed or was refused; each result is a review question, not a conclusion. The role must read `pg_catalog`. For the storage check it also needs BYPASSRLS, USAGE on schema storage and SELECT on storage.buckets (id, public), with no SELECT on application tables, and neither a superuser nor the table owner: the check reads storage.buckets with row security off, which PostgreSQL refuses to a role row security applies to. Without those grants the storage check reads not run and the other three are unaffected. Do not give that role to a run that also uses `--value-sampling`: under BYPASSRLS the sampling would read rows past row policies, so use a separate role for sampling. A run with no database connection makes none of these checks.

**Operator protection statement.** Backups and key management are not in the database. On a connected run they are read from a statement file the infrastructure owner writes, attributed by name and date with evidence references and no key material. Pass it to `pii-classify` with `--protection-statement <file>`, or set `PII_PROTECTION_STATEMENT=<file>` in the environment; `run-audit` has no flag for it and passes its environment to the M10 child. A file given to a run with no connection is not read. The file is JSON of at most 64 KiB with no top-level keys but these: `schemaVersion` (1), `kind` (`"harvey-m10-protection-statement"`), `attestedBy` (who attests, at most 200 characters), `attestedOn` (a real `YYYY-MM-DD` date no later than one calendar day after the run's UTC date), `scope` (the deployment it covers, at most 500 characters), and optionally `backups` and `keyManagement`. Each section holds exactly `status` (`in-place`, `not-in-place` or `not-requested`), `statement` (at most 2000 characters) and `evidence` (at most 20 references of at most 500 characters each, and at least one unless the status is `not-requested`). A stated control reads examined, and one stated as not in place also produces a finding; `not-requested` reads not requested for this engagement; with no file both checks read not assessed in this run; a refused file, or a section it leaves out, reads not run. Harvey reports the statement as attested: it does not inspect the infrastructure or check the references. The statement's text reaches the report after secret redaction, with the file's SHA-256. `targets/sample-app/supabase/protection-statement.sample.json` is a synthetic example.

The [shared prerequisite contract](engagement-prerequisites.md) is generated from the same records used in M10 reports and the existing website access matrix. Regenerate it with `node --import tsx tools/render-engagement-requirements.mjs > docs/runbooks/engagement-prerequisites.md`.
