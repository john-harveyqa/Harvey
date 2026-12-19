# Tideboard (sample app)

Tideboard is a small multi-tenant work tracker (Next.js 14, Supabase, TypeScript): tenants own projects, tasks,
invoices, orders and subscriptions, files go to Supabase Storage, and a payment provider calls back over webhooks.

**It is deliberately vulnerable, and it runs unsafe code on purpose.** Harvey builds its public sample report from this
app (GitLab #2984, phase A is #2986). Every defect is planted on purpose and listed in [`ANSWER-KEY.md`](ANSWER-KEY.md).
The app runs shell commands built from a request, evaluates request text as code and reads files named by a request, and
its `next.config.js` inlines whatever service key the caller's environment holds into the client bundle. So:

- **Never install, build, test or start it by hand in your own shell or with your own environment, and never in place.**
  Binding it to the loopback address does not make a start safe: any web page you visit can send requests to
  `127.0.0.1`, and DNS rebinding lets it read the answers.
- The only ways it is run are the two below, neither with your environment. The proof script works on a temporary copy.
  The stand-up works on a run copy where Harvey's client-code sandbox exists (macOS), and installs and builds in this
  directory itself where it does not, so start it only on a machine that has the sandbox.
- All credentials, keys, hosts and e-mail addresses in it are synthetic placeholders; none is live.

Unlike `targets/calibration`, which is a detector answer key and not an app, this one is built to be run through those two
paths: it installs from a committed lockfile (`package-lock.json`), `next build` succeeds, its migrations apply to a local
Supabase stack, it has a real test suite under one runner (vitest) and a Stryker config over every source file it lists
(`mutation-scope.json` gives the reason for each file left out), and it is
TypeScript and JavaScript only, so no module has to report a language it cannot read.

## Prove it installs, builds and passes its tests (no server)

```bash
node tools/sample-app-proof.mjs
```

Copies the tracked files into a temporary directory and runs `npm ci --ignore-scripts`, `npm run build`, a load of every
built route module (a route whose top level throws fails the proof) and `npm test` there, each with an environment built from nothing (no credential, no inherited variable, a fresh HOME). It starts no
server and removes the copy afterwards.

## Boot it and probe it live (the sandboxed stand-up)

```bash
colima start default --memory 4 --cpu 4      # macOS; a Docker daemon is needed
tools/harvey-tsx src/cli/dynamic-validate.ts targets/sample-app --execute --out "$TMPDIR/tideboard-m2" \
  --service-credential-contract targets/sample-app/harvey-service-credential-contract.json
```

Harvey's own stand-up grants the app only stand-up values, installs with `--ignore-scripts`, applies `supabase/migrations`
and the seed to a Harvey-owned local Supabase stack, and builds and serves a copy of the app in the client-code sandbox.
`tools/harvey-tsx src/cli/dynamic-validate.ts` is the only supported way to start the server. Stop the Docker daemon
afterwards (`colima stop default`). `harvey-service-credential-contract.json` is a calibration input, not part of the app: the
reviewed contract that names the integration API's key (header, table and column, routes) so the M2 tier seeds and presents one
key per tenant; without it the service-credential session does not run.

## A git history of its own

The app is a sub-folder of Harvey's repository, so a scan of it has no history for the git-history secret scan or the
churn and knowledge-risk analysis. `tools/sample-app-history.mjs <dir> [--end YYYY-MM-DD]` writes the tracked files into
a fresh directory with a deterministic history: the same tracked tree and end date give the same commit ids, and the hotspot
analysis and M3's AI-authorship window read only the last 90 days, so build it on the audit date and run the audit within 54 days. It reads only what git tracks (an untracked
local file never reaches the output), refuses a modified tracked file or a symbolic link, and starts git with an
environment built from nothing. Thirteen of its 26 commits are a fixture for M3's AI-authorship read: they grow `lib/mongo.ts` and nothing else (eight carry AI attribution, one is a CI bot and one a person named
after a tool, neither counted), and `ANSWER-KEY.md` states the expected counts and results. A scan of the generated directory reads it like a client repository and removes the
sub-folder path-base problem of GitLab #2982.

```bash
node tools/sample-app-history.mjs "$TMPDIR/tideboard-history"
tools/harvey-tsx src/cli/run-audit.ts "$TMPDIR/tideboard-history" --findings-out findings.json
```

For the public sample itself, the audit runs under the neutral root that `report-template/sample-manifest.json` declares
(`/harvey-sample/`), so the paths a sealed Audit Readiness block records are none of a machine's.
`tools/sample-neutral-root.mjs` builds a container for it (the image GitLab's heavy jobs use, with its toolchain under that
root), copies this commit's tracked files in, and runs each step there as an unprivileged user with an environment built from
nothing; its header lists the commands. It needs a Docker daemon whose own host holds `/harvey-sample/` (on macOS, colima's VM).

The history carries one synthetic credential on purpose, for the git-history secret scan: a deployment file committed early
and removed a few commits later. The generator writes it at run time; it is in the generated repository's history and
nowhere in this folder or in the generated working tree. The audit does not report it (the history pass runs TruffleHog
with `--only-verified`, and a synthetic value cannot verify), and `ANSWER-KEY.md` says so.

## Compose files that are read and never started

`deploy/docker-compose.yml`, `deploy/docker-compose.data.yml` and `deploy/docker-compose.tools.yml` are planted examples for Harvey's Docker Compose check
(GitLab #3139): between them one of each kind it reports (a privileged container, the engine socket, an exposed database port,
an inline password and so on), beside services written correctly. **Never run `docker compose` on them**; they are settings
a host would not want, and no command in this README, no CI job and no capture step starts them. Harvey reads them as text.
The two stand-up paths above never read them: the proof script runs `npm` only, and the stand-up builds its own stack. The
planted problems, with file, line and severity, are in `ANSWER-KEY.md` ("Compose plants").

## Outside Harvey's own measurements

`targets/**` is excluded from Harvey's lint, vitest and coverage census, and nothing in `src/scan/calibration*` reads this
folder, so `validate-calibration` is unchanged by it. `src/sample-app-imports.test.ts` keeps every import in the app
pointing at a file, an exported binding and a declared package.
