# Sweep digests

One committed file per completed issue sweep: what the operator approved, what was
closed, what was filed, and the `instruction_updates` executors raised against the
instruction files.

## Why these are in git

The 2026-10 sweep's ledger lived at `.git/issue-sweep-ledger.json`. A clone does not
carry `.git/`, nothing backed it up, and it was deleted. MEASURED 2026-10-18 (#1428):
the only complete copy of 25 batches, 74 closures and 9 instruction updates survived
as a side effect of the operator's raw-output capture rule — a tee written for
drill-down evidence turned out to be the sole backup of the operator's own rulings.

Operator rulings 2026-10-18: the live ledger belongs at the **repository root** as
`issue-sweep-ledger.json` (gitignored working state), and a digest of each completed
sweep is **committed** here. The decisions travel with the repository; the bulk does
not, and the digest does not depend on the working file surviving.

## What is here and what is not

Kept: approval text verbatim, closed/filed issue numbers, instruction updates, counts,
and the sha256 of the ledger each digest came from.

Not kept: dispatch mechanics, per-batch scheduling, transition events, briefs. Those
have no value once the sweep ends, and they are most of the bytes — the 2026-10 ledger
is 67 KB against an 11 KB digest, and its GitHub-era predecessor was 9.4 MB.

Full ledger bodies live outside this repository, in the issue archive at
`~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/`.
Each digest names its source file and that file's sha256, so re-deriving a digest from
an archived body is a byte comparison rather than a judgement call.

## Generating one

From the repository root, against the live ledger:

```
pnpm sweep-digest --ledger issue-sweep-ledger.json --out sweeps/<date>-round-<n>.json
```

**In an environment carrying secrets** (engagement credentials, `HARVEY_*` tokens), use the
guarded launcher instead. The root `.pnpmfile.mjs` refuses unsafe Node diagnostics inside
`pnpm` in the root workspace (GitLab #1459), but only `tools/harvey-tsx` refuses before Node
starts. These are not guarded at all: a `pnpm` run with its pnpmfile skipped, `pnpm` in
`epic-builder-web/` (its own workspace root), and `npm run`/`npx` (GitLab #1359):

```
tools/harvey-tsx src/cli/sweep-digest.ts --ledger issue-sweep-ledger.json --out sweeps/<date>-round-<n>.json
```

`--print` writes nothing and shows the digest instead. Pass a path under the archive to
re-derive a digest from an older body; run it from that directory so the recorded source
stays a bare filename rather than an absolute path.

**This runs BEFORE the sweep's working ledger is deleted at wrap-up**, which is the whole
point: `~/.claude/commands/issue-sweep.md` ends a sweep by deleting the ledger, and until
2026-10-18 nothing preserved what that destroyed.

It refuses to emit a digest with zero closures, zero filings and zero instruction
updates: a committed record that reads as "this sweep decided nothing" is durable
misinformation, and is worse than no record at all.

`src/sweep-digest.test.ts` checks every committed digest against its own counts.
