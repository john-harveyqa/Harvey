# Corpus mechanical phase cache

Issue #1864 reduces the required corpus gate's indivisible `carbon` floor without sampling a
target or weakening a baseline. The cache is an optimization of execution only: every target,
module, finding, disclosure row, and baseline assertion still flows through `corpus-drift`.

## Measured boundary

Local provenance is deliberately separate from CI provenance. On 2026-08-11, from the
pre-change `origin/main`, this command ran the real pinned `carbon` commit without `--install`:

```sh
pnpm corpus-drift --target carbon --json /tmp/harvey-1864-carbon-before.json
```

It took 274s total; the formerly opaque free-tier mechanical call took 202.9s (74.0%). The same
real target after phase instrumentation took 278s total, with mechanical work split into Semgrep
94.0s, dependency/advisory 63.9s, structural/AST 30.8s, secrets/history 11.7s,
normalization 2.3s, and configuration 0.3s. The run intentionally omitted `--install`, so its
M5-knip baseline drifted; that known setup difference is not a scanner or cache result and no
baseline was changed.

After the exact registry-YAML materialization was in place, the first candidate implementation's
fresh cold run took 272s and its warm successor took 127s (145s / 53.3% lower wall clock). The
mechanical portion fell from 200.5s to 54.5s: Semgrep, secrets/history, structural/AST, and
configuration were hits, while dependency/advisory (52.3s) and normalization (2.2s) were re-earned.
Both runs reproduced every scored corpus baseline except the same expected no-`--install` M5-knip
row. Review then falsified one of those four hits: TruffleHog uses `--only-verified`, whose provider
verification is live state and has no reproducible identity. The corrected implementation therefore
re-earns secrets/history too. The 272s/127s pair remains the measured history of the candidate, not
a performance claim for the corrected head; only the PR's real corrected-head workflow can supply
that evidence.

The pre-change CI wall-clock reference is corpus run `31539577747`: its `carbon` shard took
11m34s. A post-change CI run ID and its total runner-minute cost must come from the PR's real
three-shard `--install` run. Local single-target measurements do not honestly supply either
number; the PR supervisor records them after update-branch rather than projecting a local ratio.

The first PR retry falsified the original identity contract before it could support that
performance claim. Run `31545576498` attempt 1 used Node `24.18.0` and wrote Semgrep,
configuration, and structural/AST keys beginning `182e38546022`, `9474383ad85a`, and
`d9b9b9b780b5`. Attempt 2 successfully restored that exact Actions cache, but `.nvmrc`'s major-only
`24` resolved to Node `24.19.0`; configuration and structural/AST moved to `3bb4c982aada` and
`4974b95b4151`. Semgrep independently re-downloaded live registry packs and moved to
`c6e8aba4e3f4`. The retry had zero deterministic hits and its 729s carbon shard remained slower
than the 694s pre-change reference. That is defect evidence, not corrected-head performance
evidence. `.nvmrc` is now exact, and criterion 6 remains pending a new cold/warm CI pair.

## Cache contract

`runMechanicalScanDetailed` records exactly six typed phases. The registry is exhaustive at
compile time and the runner rejects a missing or duplicate phase at runtime.

| Phase | Reused? | Reproducible identity |
|---|---:|---|
| secrets/history | no | TruffleHog `--only-verified` consults live provider state with no reproducible response identity |
| dependency/advisory | no | OSV and npm registry responses have no immutable response identity on this path |
| Semgrep | yes | pinned commit/tree, exact downloaded registry YAML bytes, local rules, phase implementation closure, Semgrep and Node versions, dependency lock, scan options |
| configuration | yes | pinned commit/tree, implementation closure, Node version, dependency lock, scan options |
| structural/AST | yes | pinned commit/tree, detector implementation closure, Node version, dependency lock, scan options |
| normalization | no | cheap composition of this run's deterministic and live advisory outputs |

Semgrep's initial proposed identity (`semgrep show dump-config`) was rejected during the real
carbon measurement: consecutive resolutions were not byte-stable, and one exceeded the command's
output buffer. On workflow attempt 1, the shipped path downloads the registry YAML, hashes those
exact bytes, writes them under that content address, atomically records a validated `current.json`
snapshot pointer, and passes those same local files to Semgrep. A GitHub retry restores and
revalidates that exact pointer and every pack byte instead of consulting the live registry again.
The retry requests attempt 1's exact Actions-cache key and requires `cache-hit=true`; an older
rolling-prefix fallback can still contribute independently content-addressed phase artifacts, but
its registry pointer is marked unavailable because it has no lineage to this run. If a retry's
exact snapshot is absent, malformed, incomplete, or hashes differently, Semgrep logs the reason
and becomes explicitly non-cacheable for that run; it never uses newly downloaded bytes under the
prior attempt's identity.

Implementation identities are dependency closures discovered from the imports actually referenced
by each cacheable `runPhase` callback, followed transitively across relative imports. A new helper
joins its phase key automatically; an unresolved helper fails loud. Phase-specific closure keeps an
auth-guard helper edit on the Semgrep key, a Supabase/config helper on configuration, and a detector
helper on structural/AST, without falsely moving unrelated keys.

Artifacts are written atomically and contain schema version, phase, full content key, target
revision/tree, normalized findings, positive examined-scope metadata, and the component digests
that formed the key: target revision, target tree, implementation closure, and each named external
input (`node`, `toolchain`, `options`, `registryPacks`, and scanner version). Implementation file
labels are repository-relative, so identical source in a different checkout path has the same
identity. A miss searches prior same-phase provenance and names the moving components (for example,
`identity changed: externalInputs.node`) rather than collapsing every cause to “no artifact.”
Every cached finding is
revalidated through the canonical `validateFindings` schema, not a smaller cache-local subset. A
missing artifact is a miss and executes the phase. A malformed, partial, zero-scope, or
wrong-identity artifact logs `CACHE REJECT`, is removed, and is recomputed on the ordinary
read/write path. The optional `force_cold_cache` input first validates matching seeds for every
selected target's mechanical phases and Semgrep families, including planned rule ownership and
routing. This population pass uses disposable pinned preparations and the execution consumers'
identity builders and full artifact validators. It reads seeds without deleting or repairing them;
an absent, incompatible, malformed, or disabled component names its target and exact missing or
changed identity before any target scans. Execution replans and checks the same content addresses.

Eligible scanner seeds use the scanner runner's own eligibility and identity plan. Without
installation, source-scanner identities can also be checked in the population pass. With
`--install`, eligibility and the quality preparation key require the real installation receipt:
root scanners are checked after that preparation, before the target's mechanical scan; a scoped
quality invocation is checked at its own later preparation boundary. Installations remain
per-target and are not duplicated by the population pass. Non-cacheable scanners stay fresh and
disclose their concrete cache-eligibility exclusions.

Only after readiness succeeds does fresh execution compare every eligible family, phase, and
scanner. Changed findings, semantic diagnostics, examined scope, or producer receipts still fail
the existing strict verification. A cache miss that writes an artifact remains a miss for that
comparison; read/write execution is the seeding mode. Live provider checks and dependency
installation are not cache-equivalence proof.

The Actions cache is transport, not trust. Per-shard rolling keys avoid matrix legs overwriting
one another; inner artifacts remain content addressed. The bare required context still gates on
the aggregate result of every shard on full-corpus events. Pull requests proven irrelevant by the
dependency classifier report an explicit no-op without allocating a producer shard.

## Falsifiers

## Cross-run transport, scanner families, and deterministic hosted state

The `corpus-phase-run-v7` and `corpus-phase-main-v7` transports carry a context-bound provenance
manifest. Scheduled/manual retries can use their exact run family; a rolling-prefix lookup is
restricted to the trusted default-branch family. Relevant pull requests and merge groups use
an earlier attempt of their exact run/ref/head/event family and may restore compatible trusted-main
seeds; classified no-op runs use neither transport. The key encodes family, platform, shard namespace, run,
attempt, and head SHA. The validator reconstructs that key, checks the matched source key/current
namespace, then checks the source event/ref/SHA trust relationship before any inner artifact is
read. Missing, corrupt, forged, mismatched, or untrusted transport is deleted visibly.

Cache eligibility uses `completed-scoring-v1`: successful scoring with a complete validated
scorecard and byte inventory, independently of the producer job's eventual conclusion. The scorer
invalidates any prior completion receipt before changing a restored namespace, then writes
`scoring-complete.json` only after every check passes. Publication and admission reconstruct the
expected baseline/free-tier check population from the corpus manifest, require exactly the owner's
target evidence maps, and bind the receipt and byte inventory to the scope, event/ref, run, attempt,
checkout head SHA, workflow-run head SHA, and numeric GitHub producer job ID. For pull requests,
the jobs API head is the PR branch head while the tested/cache-key head is the merge checkout. Failed/incomplete scoring, absent or corrupt receipts,
stale owners, and untrusted refs cause visible rejection and recomputation. Legacy transports have
no such proof and are not eligible.

A complete seed saved before a later failure, timeout, or cancellation remains reusable. It is
evidence of completed scoring and intact cache bytes, never proof that main or the final job passed.
The deterministic late-cancellation control in `src/corpus-cache-transport.test.ts` terminates its
producer after manifest generation/publication and restores through the shipping CLI. The workflow
controls separately execute the required aggregate and reject cancelled scorers and required replays
even when scorecard/cache files exist. Run these controls with:

```bash
pnpm exec vitest run src/corpus-cache-transport.test.ts src/corpus-phase-cache-workflow.test.ts
```

Default-branch pushes use four producer shards and four independent replay shards. Each eligible
main producer leg saves only its corresponding trusted namespace after scoring, and the aggregate
compares the two executions. Relevant pull requests and merge groups use the same snapshot
producer/replay proof. Only changes classified as irrelevant use the required aggregate's
declared-no-op path and read or write no corpus phase transport.
Scheduled/manual validation uses the same four canonical owners as other full-population runs,
while retaining live provider verification and the existing timeout ceilings. Each scorer reads
and writes only its own phase-cache namespace. The shared preparation job seeds and verifies the
complete pinned clone cache before partitioning; scorer legs only restore it. The aggregate checks
all scorecard fields and the complete live target population before publishing the canonical
scorecard. It also assembles the raw advisory observations, checks their run, pin, registry and
committed snapshot identities, and preserves interrupted observations as explicitly incomplete.
Artifact assembly precedes the final liveness and alert checks, so real drift retains diagnostics.
Validation is warm by default; an explicit `force_cold_cache` dispatch input requests
cold-versus-restored equivalence only if the preflight finds matching seeds. A trusted main
transport proves its origin, not its compatibility: main's snapshot-mode options differ from
manual `live-verify` options, and a source, runtime, target, rule/config, or planned-ownership change
also invalidates affected keys. Such a transport is rejected by this optional preflight before
scans. A separate manual run's warm artifact is not an accepted hosted seed transport; no new
cross-run trust path is introduced here. Default full-population live verification, its canonical
scorecard and raw OSV observations, liveness checks, and protected producer/replay remain unchanged.

For a supported **local** seed/fresh pair, provision the existing pinned tools, keep one immutable
Harvey checkout and target pin set, and materialize the registry snapshot once. From that checkout:

```bash
export HARVEY_CORPUS_PHASE_CACHE_DIR="$PWD/.harvey-local-cold-cache"
export HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR="$PWD/.harvey-local-cold-registry"
pnpm materialize:current-semgrep --dir "$HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR" --out "$HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR/receipt.json"
export HARVEY_SEMGREP_REGISTRY_SNAPSHOT_MODE=reuse
export HARVEY_CORPUS_EXTERNAL_STATE_MODE=live-verify
pnpm corpus-drift --install --target proposit --json local-seed.json
pnpm corpus-drift --install --target proposit --json local-fresh.json --force-cold-cache
```

Keep the same source bytes, target selection/pins, runtime/tools, environment, effective options,
installation policy and registry bytes for both commands. Omitting `--target proposit` from both
commands uses the full population. Both commands still perform normal baseline and live-provider
validation; a successful cache comparison does not excuse a separate failed observation. This
local path does not establish hosted equivalence or authorize foreign-run artifact reuse.

The local pair above, and every snapshot-mode lane (`HARVEY_CORPUS_EXTERNAL_STATE_MODE=snapshot`,
which `HARVEY_CURRENT_MECHANICAL_READINESS=1` requires, and `pnpm replay:current-mechanical`), read
each target's committed advisory snapshot (`src/scan/__fixtures__/corpus-advisories/manifest.json`).
A snapshot past its `expiresAt` stops the run at the first target, after that target's checkout and
before its scan, with `corpus advisory snapshot for <slug> expired at <time>`
(`loadCorpusAdvisorySnapshot`, `src/corpus-advisory-snapshot.ts`). None of these lanes produces a
result until the snapshots are recaptured (`docs/runbooks/corpus-advisory-refresh.md`); only
`HARVEY_CORPUS_EXTERNAL_STATE_MODE=live` skips the snapshot. To replay one target with
`replay:current-mechanical`, pass a `--shard i/n` whose shard holds that target (the partition is
`shardTargets` in `src/scan/corpus-shards.ts`): that CLI has no `--target` flag.

Every saved transport now carries a measured payload receipt. Authoring or restoring fails if the
tree contains any symlink, if the remeasured byte count differs, or if the payload exceeds 6 GiB.
That ceiling prevents the rejected 8.66 GiB combined prototype shape from recurring silently; the
authoritative measured rejected value was 9,082,124 KiB (`du -sk`). A pre-correction local Carbon
transport measured 2,149,804,255 bytes and zero links, but that is one shard rather than the
required all-shard cache-size measurement. `node_modules` is never transported.

Corpus scanners write three independent artifacts: `detect-static`, `quality-scan`, and mutation
`--detect-only`. Their keys cover the pinned target tree, discovered implementation closure,
Node/toolchain versions, normalized effective invocation flags, any named external build/report
artifact bytes, and target configuration. Checkout roots are tokenized in stored findings and
rehydrated on read. Scope is not inferred from a shared target census. Each scanner emits a
structured receipt from inside its own process: detect-static records the exact `loadSources`
path digest plus product/config/test partitions; quality records compared jscpd lines, Knip's
discovered/completed/reduced/incomplete workspace identities, and each diverged-clone surface;
mutation records the exact test-file path digest and the package/config/workspace suite signals it
consumed. A computed dynamic implementation import without a statically resolvable local path keeps that scanner
fresh instead of writing an under-keyed artifact.

Quality cache reuse additionally requires a complete dependency-preparation receipt. Preparation
returns installation evidence with or without a phase cache. Schema-3 receipts bind the target
pin/tree, lockfile and recursive install configuration, observed manager entry point/hash/version
and Node runtime, platform/architecture, install flags, and every value in the bounded execution
environment. That environment retains `CI`, `HOME`, `PATH`, `TMPDIR`, and the supported Corepack,
pnpm, XDG and platform selector settings enumerated by `SELECTOR_ENVIRONMENT` in
`src/corpus-dependency-preparation.ts`. The target-cwd version probe is installation setup: it can
provision a manager. Later attempts invoke that selected entry point and record the actual command,
identity and outcome; a changed or unobserved selection rejects preparation. A hit still performs
a frozen offline materialization into the disposable clone. Cached and uncached failures carry
the concrete install reason into M5 output, including reduced-Knip and quality-child failures. Corrupt/incomplete receipts or stores reject visibly
and retry clean; a final failure removes every partial `node_modules` tree and forces quality-scan
to bypass every target Knip/framework/provider config and attempt Knip directly in its all-plugins-
disabled, Harvey-inferred-entry source tier. Success preserves review-tier M5 findings and emits
M5-98; Remix/React Router route-contract globs replace the disabled framework plugin's dynamic
entries. Resolver-contingent workspace imports from config/type-only source remain visible but
informational, while ordinary runtime imports and source-local exports remain actionable. Failure
of that safe tier emits M5-00. A rejected installed tree is never consumed. The
receipt proves dependency materialization; it does not make arbitrary target code reproducible.
Install lifecycle scripts and executable configuration can read time, network, or file contents
outside the keyed tree even when every named environment value is unchanged. After each clean or
offline materialization, preparation reads the physical installed package manifests (including
pnpm's backing store layout) and the npm/pnpm lockfile lifecycle markers. Any dependency lifecycle
hook, implicit `binding.gyp` install, unreadable manifest, or mismatch between the resolved and
enumerable installed package sets returns `cacheable: false`. Package metadata is read; installed
modules and target providers are not imported for this decision.
The same lifecycle evidence separately governs the source-only scanner caches: when an install may
have rewritten target-owned source/configuration, detect-static and mutation detect-only execute
fresh. Conflicting package-manager evidence, declared-version mismatches, and failed or unobserved
selector setup return incomplete preparation. An explicit corpus installation policy can resolve
undeclared conflicting locks for the exact target revision and original install inputs it names.
Flori at `908eaff6fcf598c0fe1043faaaecb6a4083c90d5` uses the operator-approved
`pnpm@11.1.3` and `pnpm-lock.yaml` for installation. Both original lockfiles remain audit inputs;
the preparation records their conflict and the operator's choice and disables cache reuse.
A different revision, changed original inputs, mismatched manager identity, or failed installation
returns incomplete preparation. This installation choice does not select an OSV matching policy.
Missing or non-reproducible locks may use a
non-cacheable legacy installation; successful fallback requires the same observed selected manager,
the bounded environment, explicit dependency-store arguments, and a successful install outcome.
npm aliases, pnpm catalogs/workspaces, and Yarn install configuration are part of the recursive
preparation identity.

Quality cacheability therefore comes from Harvey's installed Knip version, not a Harvey-maintained
framework filename list. Preparation imports Knip's live plugin catalog in a trusted child, selects
every plugin that loads configuration (`resolveConfig`), resolves that catalog's own config globs
with Knip's glob implementation across the package-manager and static Knip workspace roots, and
adds executable custom paths declared by `knip.json`, `knip.jsonc`, their dot-prefixed forms, or
`package.json#knip`. Package-manager workspace declarations are parsed from JSON/YAML and passed
unchanged to that same Knip glob implementation, including brace/extglob shapes; an unparseable or
non-enumerable declaration makes quality fresh. Knip's own executable control configs are included
too. A matching
`.js`/`.jsx`/`.mjs`/`.cjs`/`.ts`/`.tsx`/`.mts`/`.cts` input makes quality non-cacheable; so does any
catalog, workspace, static-config, or glob shape whose enumeration fails. The preparation receipt
and frozen offline install may still hit, but quality executes fresh and the scanner event records
the concrete paths or uncertainty. Static JSON/JSONC/YAML/TOML configuration remains cacheable
when it names no executable input: its tracked bytes are already bound by the pinned target tree.
This is intentionally fail-safe for new Knip plugins while retaining caching for targets proven
free of executable/dynamic configuration. npm, pnpm, and Yarn are all exercised through their real
clients from two checkout paths.

pnpm is forced to `enableGlobalVirtualStore=false`. pnpm 10/11 still writes a versioned `projects`
symlink to the current checkout, and a target can otherwise produce a versioned `links` installed
graph. Sanitation removes those trees from the explicit canonical dependency content store after
successful frozen/offline materialization and after attempted legacy installations. A real pnpm
cold-to-offline test with an actual package verifies the second checkout succeeds after that
sanitization, then asserts the store has no symlink and no `node_modules` path. Manager provisioning
state is separate and potentially shared: no per-shard isolation is claimed for Corepack or native
pnpm manager state. Binding the selected entry point after setup prevents native pnpm from
provisioning another manager under the dependency-store argument. The cache retains portable
content-store data rather than an archive of the installed tree.

Semgrep is partitioned into the six exact materialized registry packs and ten individual local YAML
files. Each family stores only the deterministic result/error/path/rule envelope (not profiling
timings), tokenizes both target and cache roots, and is independently keyed by its exact rule bytes.
The merge canonicalizes generated registry namespaces, deduplicates overlapping-pack matches, and
restores deterministic order. The scheduled forced-cold control re-executes every family and the
legacy monolithic scan; on the real pinned `saas-lite` target all family artifacts verified and the
normalized partition/monolith parity assertion passed. The command later exited 1 only for the
independent pre-existing M5 baseline movement (expected 38, measured 39); no baseline was changed.

The PR lane sets `HARVEY_CORPUS_EXTERNAL_STATE_MODE=snapshot`: OSV reads six committed, digested,
expiry-checked gzip snapshots through the current parser, secret candidates come from the exact
Gitleaks rules/version and pinned tree, and live registry/provider fallbacks are disabled. Schedule
and manual dispatch use `live-verify`, rerun OSV and provider verification, and fail on snapshot
drift. The default client scanner path sets neither mode and remains live.

A pre-correction local Carbon candidate on 2026-08-12 used `--install`, snapshot external state, a
fresh shard cache, and the pinned Carbon target. Cold was 417.75s wall / 397s phase-timed
(install 43.5s, quality 51.4s, detect-static 21.7s); restored was 49.21s wall / 32s phase-timed
(offline install 25.6s, quality 0.7s, detect-static 0.1s). Those are traceable local observations,
not final-design acceptance evidence: hosted run `31614708026` then showed that the relative cache
root was interpreted under each target cwd and M4 scanned cached package sources. The corrected
design canonicalizes that root before any child cwd change and has not yet produced a hosted
cold/warm pair.

The same pre-correction exercise recorded per-shard phase-timed sums of 32s, 84s, and 111s. Their
sum (227s) is not aggregate runner wall time, and their maximum (111s) is not the workflow critical
path; neither is claimed as such. Baseline conservation is outstanding because the cache-root
defect caused unrelated M4 drift. Two exact-base comparisons remain useful diagnostic
facts, not a conservation verdict: Rallly M5 expected 147 and measured 155 (+8), while Documenso M5
expected 1801 and measured 1800 (-1), identically at base `a157ff9`. Final cold/warm install totals,
runner critical path, aggregate runner wall time, all-shard cache size, and full baseline
conservation remain outstanding until the corrected hosted design runs.

The focused tests exercise both sides of every guard:

```sh
pnpm exec vitest run src/scan/mechanical-phase-cache.test.ts src/scan/mechanical-phase-identity.test.ts src/scan/mechanical-phase-cross-process.test.ts src/scan/semgrep.test.ts src/scan/mechanical.test.ts src/corpus-phase-cache-workflow.test.ts src/corpus-cache-transport.test.ts src/corpus-dependency-preparation.test.ts src/corpus-scanner-cache.test.ts src/corpus-scanner-identity.test.ts
HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run src/corpus-scanner-cross-process.test.ts
```

They prove cold/warm finding and scope equivalence, full-schema corruption rejection and
recomputation, discovery-backed helper closure, phase-granular invalidation, all-cacheable-phase
target-pin invalidation, live advisory and live-provider secret non-reuse, forced-cold mismatch and
all-miss failure, cache-miss execution, restored-registry validation/refusal, the required-context
aggregate, and the scheduled forced-cold path. The scanner cross-process guard creates two physical
Harvey checkout copies (only the tool installation is shared) and invokes the production corpus
scanner runner twice against matching tracked fixtures and a relative phase-cache root. Dependency
preparation and all three scanner families must miss then hit one external artifact directory while
preserving findings and examined scope; cache-only duplicate sources must remain invisible to M4.
The scale fixture contains 6,125 real TypeScript modules split between product and test source.
Receipts are emitted inside each scanner process from the input it actually consumed: detect-static
reports 6,131 loaded source/config files, quality reports 3,066 product sources read by its source
passes, and mutation detect-only reports the 3,063 test files it opened. A tracked `.fixture` and a
generic JSON file are adversarial controls: neither may inflate these scanner-specific receipts.
The three values are deliberately different; a shared source-like census is not the examined scope
examined scope of all three scanners.
The quality identity is separately falsified by changing its preparation key and each execution
environment value. Physical copies of real helpers in all three scanner families are mutated to
prove only the dependent implementation identity moves; a computed dynamic import proves the
unprovable-closure path stays fresh. A flag-only change and a byte change in an external artifact
each move the invocation identity. The incomplete-preparation controls prove
all three directions across both failing corpus shapes: an incomplete receipt routes around the
partial provider, preserves source-only findings with M5-98 at both a package root and a nested
`nextjs/` scan root, and emits M5-00 if that safe tier itself fails; the same provider executes when
preparation is complete. The executable-config controls cover the live
Knip catalog's Vite default, a non-Vite provider in a declared workspace, a custom executable path
named only by static Knip configuration, an unenumerable configuration, and a static JSON/JSONC
direction that remains cacheable. The heavy Vite falsifier installs a local npm package named
`vite` and has `vite.config.js` choose its library entry from an external file under an unchanged
`HOME`, inside a real npm workspace declared by `packages/{app,lib}`: preparation reports miss then
hit/hit, all three quality runs are fresh, and changing only that external file moves M5-01 from
`packages/app/src/b.ts` to `packages/app/src/a.ts`.
The dependency-lifecycle falsifier packs a local tarball whose postinstall reads an unchanged
`HOME` path and rewrites the target's `knip.json`: the content store may hit and re-materialize, but
both preparation results remain non-cacheable, both quality runs are fresh, and the unused-file row
moves from `src/b.ts` to `src/a.ts`. Its paired no-script installed dependency stays cacheable.
The install-failure control also reproduces multi-tenant-starter's no-lockfile shape. The reduced
source tier retains its two source-reliable unused-export findings and the `M5-98` limitation. Its
dependency, optional-peer/catalog, and binary candidates remain visible as informational review
rows because there is no lockfile-backed resolved package surface. Inferred file rows retain the
established countable review posture: their source graph still exists, and their uncertainty is
already expressed by `confidence: Review`. The degraded React Router control proves
framework-registered route modules and their imports stay reachable without executing rejected
config, while a genuinely unreachable file still surfaces and a source-local unused export stays
counted. A workspace resolver control proves the other evidence boundary in both directions:
workspace-internal config/type-only unlisted imports are informational without resolver context,
whereas an ordinary runtime import remains a counted, confirmed finding. Automatic config-load fallback and lockfile-backed
install failure retain that same established reduced-tier posture rather than treating every
all-plugins-disabled result as equally unreliable.
