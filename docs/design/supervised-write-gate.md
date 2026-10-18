# The supervised-write gate

`CLAUDE.md` states the rule in prose:

> The approval gate covers `MEMORY.md`, `MEMORY-INDEX.md`, `MEMORY-INDEX-ARCHIVE.md`, `CLAUDE.md`,
> and `docs/runbooks/**`: the supervisor proposes the exact replacement wording, the operator
> approves it, and only then is it written.

Nothing re-tested that sentence, so it held exactly as well as each agent's memory of having read
it. This is the mechanism under it.

Operator ruling 2026-10-17 set two parameters, both at the strict end:

- the gate rides **inside `pnpm verify`**, so it blocks before commit and again in CI's
  `light:verify` job — no `.gitlab-ci.yml` change was needed for the CI half
- approval pins **exact wording**: approving one sentence never authorizes a different one

A third point is the operator's own amendment to the original design. The proposal does not land on
the operator as an edit. They approve; the agent applies. Nobody is asked to hand-carry a sentence
into a file.

## The flow

```
agent                                   operator
  │
  ├─ pnpm doctrine propose …  ──────────▶  reads the claim, provenance and exact wording
  │     (writes doctrine/queue.json only)
  │                                           │
  │  ◀─────────────────────────────────────── "approve DD-0021"
  │
  ├─ pnpm doctrine approve DD-0021 --by operator
  │     (pins approvedWording := recommended)
  │
  └─ pnpm doctrine apply DD-0021
        (edits the file, updates doctrine/baseline.json)
```

Any supervised content that does not match `doctrine/baseline.json` fails the gate. `apply` is the
only writer of that baseline, and it runs only for an entry the operator approved whose wording has
not changed since.

## Commands

| | |
|---|---|
| `pnpm validate:doctrine` | the gate; also runs inside `pnpm verify` |
| `pnpm doctrine scan` | staleness report (checkout drift, aged dated claims, undeclared `gh`) |
| `pnpm doctrine list [--status S]` | the queue |
| `pnpm doctrine propose --file --anchor --recommended --claim --provenance` | record a finding |
| `pnpm doctrine approve <id> --by <who>` | pin the exact approved wording |
| `pnpm doctrine reject <id> --reason R` | close it with the reason on the record |
| `pnpm doctrine apply <id>` | edit the file, update the baseline |
| `pnpm doctrine adopt --file F --reason R` | record current content as approved |
| `pnpm doctrine selftest` | negative control |

## What it enforces, and what it does not

It makes an unapproved edit **fail loud and leave a diff**. Resolving each baseline row back to an
approved queue entry means a hand-edited `baseline.json` does not launder a change on its own: the
forger has to produce an approval too, in a diff somebody reads.

It is a discipline gate, the same kind as the coverage guard, and it carries that kind's limit. An
agent with write access and intent still has routes around it. What it removes is the **silent**
route, which is the one that has actually caused damage here.

`adopt` is the deliberate escape hatch for content nobody approved line by line — the bootstrap, or
a merge that brings supervised files in from elsewhere. It demands `--reason`, writes a queue entry
with status `adopted`, and shows up in the diff. Silence was the alternative, and it is worse.

## Measurements, 2026-10-17

Both directions, on disk, not only in memory:

| | exit |
|---|---|
| clean tree | 0 |
| one line appended to `CLAUDE.md`, unapproved | **1**, naming the file and both hashes |
| same line reverted | 0 |
| `apply` on a `proposed` entry | **1**, refused; file untouched |

`pnpm doctrine selftest` runs the real `auditSupervised` over a seeded tree and insists on a
violation, then over the clean tree and insists on none. 20 supervised files resolved from the
patterns at the time of writing; 19 after `SESSION.md` left the gate on 2026-10-18 (#1428).

The unapproved-append row originally measured `SESSION.md`, which was gated when the table was
written. Re-measured against `CLAUDE.md` on 2026-10-18 because `SESSION.md` no longer produces that
violation — the same append to it now exits 0, correctly.

## The staleness scan

`pnpm doctrine scan` reports; it never blocks. A gate that reddens with the passage of time gets
muted, and a muted gate is worse than none.

**Checkout drift** asks whether the newest commit touching each supervised file on `origin/main` is
reachable from `HEAD`. Content comparison was the first cut and was wrong: "differs from
origin/main" is true of every file a feature branch legitimately touches, and on the branch that
introduced this gate it called four supervised files stale when all four held changes the operator
had just approved. Behind is the finding; ahead, diverged, or edited in the working tree is not.

MEASURED 2026-10-17, both directions: **0** findings on this branch (ahead of `main`, four approved
edits in the tree), **11** in a worktree checked out to the stale branch, each naming the commit it
lacks — including `c06ede05`, the CLAUDE.md rebuild the originating session missed.

It exists
because of a failure it would have caught: a session opened on a branch 232 commits behind `main`,
loaded that branch's 167-line `CLAUDE.md` as its standing instructions, and reported careful
measurements about a file the repo had already replaced — `c06ede05` had rebuilt it to 153 lines and
moved the history to `docs/runbooks/agent-doctrine.md`. Every number was right about the bytes read
and wrong about the repository. CI would have seen nothing: in CI the checkout is correct by
construction, and the staleness lived in the agent's tree.

**Aged claims** flags dated claims past `--max-age-days` (**default 180**, operator ruling
2026-10-17). A date in an instruction file is a claim about the past. 90 days was the first cut; it
reported 16, all in runbooks ported from ATC whose dates are provenance rather than decaying
claims — `slop-detection.md` carries four from May. 180 keeps the genuinely stale in scope and
would still have reported nothing in `CLAUDE.md` itself, which was the original concern.

**Undeclared dead-host commands** is a declaration check rather than a classifier, and that was a
measurement, not a preference. Over the whole population — 11 `gh` references across 5 supervised
files, hand-classified — the split does not fall along any vocabulary a line-level rule can read:

| | |
|---|---|
| `false-decline-audit.md:52` — "run as `gh api graphql …`" | history (method record) |
| `acceptance-check-recovery.md:194` — "Also record `gh pr checks`" | instruction |

Same imperative shape, opposite meaning, separated by the document's purpose, which sits in its
opening paragraph rather than near the command. A rule guessing between them would have produced
roughly 10 false positives in 11. So the check asks the document to say which it is, once, in a
marker a grep can read:

```
<!-- host-era: github-history -->     a record of GitHub-era work, correct as written
<!-- host-era: gitlab-current -->     live instructions, so these need porting to glab
<!-- host-era: mixed -->              both
```

It reports the file, not the line, while that stays unsaid — 11 line-hits collapse to 4 file
findings, each with a one-line fix. A declaration suppresses the finding, never the count: the scan
prints what each declaration accounts for, so a file that declared itself history and later grew a
live instruction stays visible.

Writing that declaration is what surfaces the substantive finding. `acceptance-check-recovery.md`
opens "Use this runbook when … GitHub's required-check rollup is still failing" — prescriptive
instructions driving `gh pr checks` against a host that no longer runs this project's CI, and whose
`acceptance` workflow lives in the dead `.github/workflows/` tree.

## Registry and prose are cross-checked

`DECLARED_SUPERVISED` in `src/doctrine.ts` is checked against the `approval gate covers …` sentence
in `CLAUDE.md` on every run, in both directions. Editing the prose without the registry fails, and
so does the reverse. Two readings of one rule that disagree is the defect the gate exists to remove,
so it refuses to be the second reading.

## Two rules, two sentences, and why they are not one (2026-10-18, #1428)

`CLAUDE.md` carries a second, wider sentence: the supervisor is the **sole writer** of the gated
files plus `SESSION.md`. That is the delegation ban — no executor edits them, it returns a proposal
(`.claude/agents/sweep-executor.md`) — and it is a different rule from "needs operator approval".

Until 2026-10-18 one sentence carried both, and this parser read it, which welded the two together:
`SESSION.md` could not leave the approval gate without also losing its protection from concurrent
executors. The operator ruled that `SESSION.md` should be ungated — it is last-write-wins handoff
state refreshed at every milestone, so an approval round-trip per refresh buys nothing — and the
sentence was split rather than shortened.

The guard is the **difference** between the two sets, not either list:
`src/doctrine.test.ts` asserts the sole-writer set minus the gated set is exactly `["SESSION.md"]`,
and that the gated set minus the sole-writer set is empty. Both failure directions were exercised
when the split landed: putting `SESSION.md` back into the gate sentence turns it red, and dropping
it from the sole-writer sentence turns it red. Neither failure announces itself any other way — one
would add silent friction, the other would silently let three parallel executors clobber handoff
state — which is why it is a test and not a comment.
