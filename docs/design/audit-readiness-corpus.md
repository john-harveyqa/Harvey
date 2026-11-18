# Audit Readiness corpus evidence

`src/cli/audit-readiness-corpus.ts` prepares and validates retained evidence. It
does not acquire targets, install dependencies, run target commands, manufacture
stage authorizations, or authenticate imported execution. The owning execution
path remains `run-audit.ts` and the upstream readiness admission/receipt contracts.

## Complete population and preparation

The generated `src/audit-readiness-corpus-manifest.json` enumerates every current
pin in `EXTERNAL_CORPUS`, sorted by slug. Its population digest includes revision,
repository, all requested stage kinds, and any historical installation policy.
Runtime validation compares the complete population with that owning registry.
Removing failures, adding duplicate identities, replacing revisions with branches,
or changing policy/pins without regenerating the population is refused.

Generate the preparation file with:

```sh
tools/harvey-tsx src/cli/audit-readiness-corpus.ts prepare --out NEW_MANIFEST
```

Every target initially carries explicit unobserved source, toolchain, platform,
lockfile and script constraints. That file is preparation evidence only. Unknown
constraints cannot qualify a cold measurement. Historical installation policy is
context, not a readiness grant; in particular, the Flori corpus policy does not
silently resolve the readiness planner's mixed-lock refusal.

Before an authorized attempt, the supervisor freezes a separate admission
manifest. Preserve every target. Each target is either `prepared`, with concrete
source/plan/cold/tool/command observations, or `unavailable`, with the original
failure evidence, reason, provenance and falsifier. Do not select the targets
that installed successfully. An unavailable target remains in the target count;
its unknown workspace and stage populations remain unknown.

The frozen manifest binds one clean Harvey revision, source-content digest,
entrypoint digest and controller identity. A `prepared` target binds exact source
sentinel and original exported plan bytes, a clean Git head equal to its corpus
pin, the intended tokenized producer command and its admission timestamp. Use
`--meta` on the owning audit command to retain the full target revision in the
engagement's `meta.commit`. The producer command must request both readiness
execution and the full engagement carrier.

Contained readiness installation uses `--readiness-allow-target-install` together
with the original plan-bound stage grants. The global `--allow-target-install`
also authorizes M8 provisioning in the original target. A readiness-only cold
command leaves that global permission disabled and retains the actual M8 command
receipts to prove that its mutation invocation omitted `--install`.

Raw bytes are represented uniformly as `{encoding:"base64",data,bytes,sha256}`.
`retainCorpusBytesV1(readFileSync(path))` creates these records from actual retained
files. Do not regenerate JSON text to stand in for missing primary bytes. The
manifest/observation digests must also be retained outside the result and supplied
again during validation. Digests establish consistency, not authenticity.

## Cold and tool observations

The retained `cold` JSON records `sourceRoot`, `sourceContentSha256`, `freshSource`,
`reusedReadinessOutputs`, `reusedDependencyOutputs`, `targetNetwork`, `packageCache`,
`acquisitionNetwork`, `limitations`, and `provenance`. Admission requires a fresh
source, no reused readiness/dependency output, and no target networking. State
whether the immutable image contained package caches and whether acquisition
networking was enabled, disabled or unobserved. Nonempty limitations disclose
runtime provisioning and network restrictions; they are never inferred away.

An independently authorized pre-attempt version probe binds the exact immutable
image ID, daemon/API version, in-image Node version, PATH, executable and controller.
Retain its actual argv, cwd, start/end times, exit or signal, and stdout/stderr bytes.
`scopeEvidence` retains those same scope fields plus `probeStdoutSha256` and
`probeStderrSha256`. The probe must finish before admission and its successful
stdout must match the exact admitted manager version. A failed probe remains
`toolchain.status:"not-assessed"` with evidence and a diagnostic; it never qualifies
an executed process.

Upstream receipts currently disclose `observedVersion.status:"not-assessed"`
because the runner does not probe manager versions. Preserve that receipt. The
separate scoped probe supplies the corpus observation without changing the
receipt's claim. Any executed process with an unknown or mismatched image,
runtime, controller, executable or PATH refuses measurement. No fallback to an
unscoped host executable is provided.

## Retaining an attempt

The observer's capture record contains `slug`, `state`, `tool`, `interval`, and
`producer`. The producer contains exact `argv`, `cwd`, `interval`, `outcome`,
`stdout`, and `stderr`. Its outcome is `exited` with the actual code, `signalled`
with the actual signal, or `not-started` with a full diagnostic. It is independent
of the stage receipt timing. Capture the actual wrapper command that owns the
audit invocation, including failure, and preserve its log bytes at execution time.

For `state:"delivered"`, collect actual file bytes:

```sh
tools/harvey-tsx src/cli/audit-readiness-corpus.ts collect \
  --manifest FROZEN_MANIFEST --manifest-sha256 MANIFEST_DIGEST \
  --capture CAPTURE_JSON --capture-sha256 CAPTURE_DIGEST \
  --source-after SOURCE_SENTINEL_JSON --descriptor VALIDATION_JSON \
  --execution EXECUTION_JSON --carrier ENGAGEMENT_JSON --out NEW_ATTEMPT
```

Source before/after, original plan, descriptor, execution and complete carrier
must agree. The upstream paired-artifact parser and delivery validator enforce
workspace, stage, workspace/stage edge, receipt and artifact populations; the
full engagement also passes `validateFindings`. Raw-plan export must have been
cleared by the producer. A withheld raw plan is retained as an explicit failure
or not-assessed attempt rather than copied past its export boundary.

For `state:"failed"` or `"not-assessed"`, the capture additionally carries
`reasonCode`, `reason`, `provenance` and `falsifier`. Supply `--evidence` with the
original failure record and all output files that actually exist. Missing file
slots become explicit `null` entries, not missing target rows. Existing malformed
outputs remain retained even though their receipts cannot be counted as validated
delivery. A prepared plan's entire workspace/stage population then receives an
explicit not-assessed delivery count. This does not replace the target failure.

`freeze --input FILE --input-sha256 DIGEST --out NEW_FILE` checks and writes a
reviewed frozen manifest. `collect` validates one attempt. Neither mode executes
anything or upgrades its observer's authority. Every output uses exclusive
creation and exact readback, refusing existing files and input/output aliases.

## Measurement and independent recomputation

Combine every attempt in manifest order into a version 1
`harvey-audit-readiness-corpus-observations` object with `manifestSha256`, the raw
batch `interval`, and `attempts`. The batch interval must contain each target's
interval, which must contain the producer interval and all retained stage work.

```sh
tools/harvey-tsx src/cli/audit-readiness-corpus.ts measure \
  --manifest FROZEN_MANIFEST --manifest-sha256 MANIFEST_DIGEST \
  --observations OBSERVATIONS_JSON --observations-sha256 OBSERVATIONS_DIGEST \
  --out NEW_RESULT
tools/harvey-tsx src/cli/audit-readiness-corpus.ts validate \
  --result RESULT_JSON --manifest-sha256 MANIFEST_DIGEST \
  --observations-sha256 OBSERVATIONS_DIGEST --out NEW_VALIDATED_RESULT
```

The result retains both original input byte streams. Validation replays all
upstream checks and recomputes every derived field. It refuses changed byte
pins, omitted or duplicate attempts, unknown schema/tool identities, and changed
statuses, populations, costs or interpretation fields.

Measurements are counts, not pass-rate or quality scores:

| Quantity | Independent calculation |
| --- | --- |
| Plan coverage | Targets with a validated retained plan / all manifest targets |
| Executable-stage coverage | Planned stages with observed `targetWork:"begun"` / planned executable stages in known plans; list targets with unknown plans alongside it |
| Status distributions | Target, workspace and unique-stage counts for passed, failed and not-assessed |
| Batch wall time | Batch end minus batch start |
| Target wall sum | Sum of target end minus start; overlapping work is counted independently |
| Producer runner time | Sum of actually started audit producer intervals |
| Readiness runner time | Sum of the original process-receipt intervals |
| Readiness wall union | Union of process-receipt intervals across targets |

Install-lifecycle receipts retain their linkage and do not add a second process
or cost interval. A failed audit producer remains a failed target even when its
readiness subset passed. Missing plans have no invented stages. If every plan is
unknown or no executable-stage denominator exists, retain the raw attempts but
refuse an admissible measurement rather than divide by zero or report a clean
population. No failed or not-assessed target may be removed to make it admissible.

All UTC-derived costs depend on the recorded clocks. Original upstream monotonic
duration fields remain in the retained execution bytes and are not substituted
for wall intervals. Independent review should recompute sums/unions from those
raw intervals and inspect the original producer outcomes and logs.

## Acceptance boundary

Required verification covers preparation/measurement separation, complete pin populations,
moving or dirty source/tool refusal, independent tool scopes, malformed and
missing output populations, zero denominators, actual CLI file output, and
recomputation from raw intervals. Physical production inverses must retain the
original and mutated production bytes, execution-time patch, exact command and
revision/dirty state, runtime, real exit, full log digest, unchanged assertions,
and restored source. They must fail when the guarded production behavior is
removed. Test fixtures are synthetic contract evidence, never the cold corpus.

The actual cold-target wave is separately reviewed and owned by the supervisor.
This implementation makes no claim that it has run. Any future product ruling
must cite the complete measured population and its limitations. This schema
defines no score, pass-rate threshold, or marketing claim.
