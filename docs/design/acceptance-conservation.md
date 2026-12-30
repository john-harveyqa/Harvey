# Conservation of acceptance criteria (Gate 1 + Gate 2 of #1320)

`docs/design/conservation-of-findings.md` records the gate one layer down: a detector can work while
its finding never reaches the deliverable, so `validate-conservation` asserts `produced == delivered`.

**The issue tracker has the identical defect one layer up.** `Closes #N` fires on merge with nothing
verifying #N's acceptance criteria. Same shape, different layer: *stated is not met*. An audit of 562
closed issues on 2026-07-27 found ~60 closed with unmet criteria — and in almost every case **the
executor was honest in the PR body and the merge happened anyway**. #1206's PR body was headed
`## Does NOT close #1206`; two comments after the close still said the issue stayed open; it closed on
merge and the bug recurred in CI two hours later. #743's closing PR contained a section headed *"Why
this stays open (not 'Closes #743')"*. Honesty in a PR body is not a gate. This is the gate.

## The mechanism

`pnpm validate-acceptance --pr <n>` (`src/cli/validate-acceptance.ts`, logic in
`src/acceptance-conservation.ts`) reads the PR body, finds every closing keyword, and requires each
acceptance bullet of each issue it would close to be mapped to exactly one disposition:

| disposition | requires |
|---|---|
| `met` | evidence — a command, a `file.ts:line`, a quoted test name, or a commit sha |
| `split` | a remainder issue that **exists, is OPEN, and is cross-linked from the original** |
| `relayed` | a question recorded **as a comment on the issue**, not in the PR body |
| `ruled-unmet` | `operator @<login> — <the terminal ruling>`; accounted for, explicitly **not delivered** |

An unmapped bullet fails. A `met` reading "done" fails — it is an unmapped bullet wearing a label.
An issue that states **no** criteria does not pass silently: it needs an explicit
`ACCEPTANCE #<issue> no-stated-criteria: <what the bar was>`, because that is where closing with an
unmet bar is easiest.

`relayed` is first-class because the audits found *"supervised path"* terminating issues rather than
producing a question, while **no executor has ever recorded "asked the operator, was refused"** and
grants are demonstrably routine (#1141 carries a verbatim *"Workflow changed approved"*). A blocker
the operator could clear must become a question, not a silent close.

### A terminal operator ruling is not delivery (#1791)

`relayed` used to have no honest terminal form when the operator declined the requested work. `met`
was false, `split` invented a remainder after the decision was final, and leaving the relay open
made the relay census report decided work forever. The exact terminal grammar is:

```
ACCEPTANCE #<issue>.<n> ruled-unmet: operator @<login> — <the ruling>
```

The attribution is deliberately structural: `operator @<login>` must lead the detail, followed by
an em dash, en dash or hyphen and a substantive ruling. A free-prose claim that “the operator
declined” is not machine-checkable attribution and fails. This proves that a ruler was named; it
does not authenticate that the named account wrote or approved the line, which remains a review
responsibility.

`ruled-unmet` counts as dispositioned so conservation can close, but its disposition remains
`ruled-unmet` in the report and API—it is never rewritten or tallied as `met`. The rendered row says
`NOT DELIVERED`. One `ruled-unmet` over one earlier `relayed` retires the relay under the same
single-terminal-line rule as `met`/`split`; duplicates and three-line combinations still fail.

### Completing a relay supersedes the `relayed` line (#1753)

The relay flow *ends* with two live lines for one criterion: the executor's `relayed`, then the
completing party's `met`/`split` once the operator has ruled and the edit has landed—or the terminal
`ruled-unmet` when the operator declines it. Until
2026-07-31 that state was a DUPLICATE — clearing it took three attempts on PR #1700, with the
superseded line hand-neutralised in place — and it recurs every time the flow works as designed. So
a **single `met`, `split` or `ruled-unmet` recorded over a single `relayed` for the same criterion
resolves to the terminal line**, and the report names the retired one (`ℹ RELAY COMPLETED (#1753)`
for delivered/split work or `ℹ RELAY TERMINATED AS RULED-UNMET (#1791)` for a declined criterion),
including the `relayed` line's venue and line number, so the retirement is visible rather than silent. The
duplicate diagnostic names the exception too, since the person hitting it is mid-fix and reasoning
about their own line rather than the older one.

Direction is fixed by **type, not time**: the venues carry no comparable timestamps (a PR body is
edited at any point after a comment), so a `relayed` never wins over a completion whichever was
written first — a reader who believes the relay should still govern neutralises the completing line
instead, which the ℹ row makes findable. Everything else stays a duplicate: same-verdict copies,
`met`+`split`, `met`+`ruled-unmet`, three or more lines, and two `relayed` copies (a repeat paste is not a completion).
The superseding `met` is still held to the evidence bar, and a superseded `relayed` no longer
requires a question on the issue — the relay is over.

Sized before it was built (MEASURED 2026-07-31, census over the 48 PRs and 61 issues whose venues
carry the word "relayed", read with the gate's own parser): **12** `relayed` dispositions were live
across the gate's venues, **5** on CLOSED issues, **3** of them completed-but-unsuperseded
(#1345.1, #1424.4, #1461.3) plus the hand-neutralised #1700 incident. A small population is why the
mechanism is a resolution rule inside the existing duplicate check rather than a new `supersedes`
grammar form nobody would learn for three cases a month.

### Gate 2 — remainder liveness (#1316)

`split` is worthless unless the remainder is alive, so every `remainder: #X` and every `split` target
is checked on three conditions **reported separately**: exists / OPEN / cross-linked from the
original. #715 deferred its live proof to #161, which had closed **nine minutes earlier** (verified
2026-07-27: #161 closed `2026-07-22T01:46:54Z`, #715 at `01:55:56Z`) — and #161's own closing comment
had deferred the same work back to #715. Each handed it to the other; both closed; the work vanished
for 16 days. That class **cannot be caught by reading the PR**: the deferral text is perfectly
correct, and only the target's state is wrong.

A `follow-up: #N` line (GitLab #1048) is checked on exists and OPEN; cross-linked is disclosed as not
assessed, because a follow-up is new work found en route, not work split out of a closed issue. The
Gate 2 header names each deferral by kind.

## Deliberate, disclosed bounds

This list is meant to be **complete**, and the file header of `src/acceptance-conservation.ts` points
here rather than restating a subset. Gate 4 (#1317) ships the rule that *a bound recorded in a comment
must appear in the finding it bounds*; a gate owes its own design doc the same.

**Every bound below was re-tested on 2026-07-27 by the #1320 bounds audit, which asked the only
question that matters about a list like this: is each one really a limitation?** Three were not, and
are struck through with the mechanism that replaced them. The audit's own standing rule applies to
what remains: a bound stated as an assertion closes the file, so an untested one is now a question.

- ~~The evidence check proves the **shape** of evidence, not its truth … it cannot tell a real
  command from an invented one.~~ **FALSIFIED 2026-07-27.** Three of the five shapes name something
  whose existence is a lookup, and the gate now performs it (`EvidenceWorld` in
  `src/acceptance-conservation.ts`): a cited repo-relative path is stat'd, a `pnpm <script>`
  reference is checked against `package.json`, and a quoted span counts as a test name only when the
  suite contains that title or a title begins with it.

  **The numbers, re-measured 2026-07-27 by replaying the gate's own parser and filters over the
  `met` lines of the last 60 merged PRs** — 11 such lines, across 2 PRs, because every other merged
  body predates the convention:
  **11** cited repo paths, **0** missing; **3/3** `pnpm <script>` names are real scripts; **8/9**
  quoted spans name a real test. The earlier *16/16* was the RAW `FILE_PATH` regex count before the
  gate's own "contains a `/` and its first segment is a top-level entry" filter — 17 raw matches
  today, 11 after it — so it counted foreign trees and bare filenames the gate deliberately never
  stats. Quote the filtered number; the conclusion (nothing invented, and an invention would show)
  is unchanged. The earlier *6/9* undercounted for a different reason: 6 quoted spans match a title
  exactly and **2 more are correct citations of real titles quoted by PREFIX**, truncated at the
  title's em-dash (`"NEGATIVE CONTROL: a remainder pointing at a CLOSED issue fails"`, whose title
  continues `— the #715 → #161 shape`). Exact set membership scored both as misses, so the check has
  been given prefix tolerance (`namesATest`) — a span counts when a title starts with it at a word
  boundary. The remaining one, the bare word `"cross-linked"`, is correctly not a test name.

  What survives is narrower and true: a `met` naming a command with no `pnpm` script (`node …`,
  `docker …`, a shell pipeline) is still checked for shape only, and no shape check reads a
  command's OUTPUT. The gate raises the floor; it is still not a reviewer.
- **The `pnpm` truth check accepts explicit commands outside backticks (#2051).** Backticked
  commands, unbackticked `pnpm run <script>`, and unbackticked script names containing `:` or `-`
  are checked against the repository manifest. This covers the unbackticked `pnpm verify:changed`
  reference in PR #2048 that falsified the previous backtick-only population claim.

  Bare unbackticked words remain ambiguous: treating every token after `pnpm` as a script would
  reject prose such as "ran pnpm and it worked". A bare unbackticked `pnpm verify` therefore
  remains shape-only. Commands with `--filter`/`-r`/`-C` remain outside the manifest lookup because
  they can select another package, and pnpm's own subcommands pass through. Backticks or an
  explicit `pnpm run` make a simple script name eligible for the truth check.

  The measuring CLI scans unbackticked references independently of that eligibility rule and
  subtracts the commands handled by the shipping extractor. A real simple script still skipped
  by the checker makes its falsifier exit 0; narrowing the checker does not remove that script
  from the measured population.

  <!--
  REASON: the pnpm evidence truth check leaves bare unbackticked simple script names shape-only to avoid interpreting ordinary prose as commands; this bound would under-serve a real case if a genuine simple-script citation appears among the skipped references
  KIND: empirical
  PROVENANCE: MEASURED 2026-10-21 — re-founded on GitLab merged MRs after the GitHub host was suspended; `glab api` returns 49 merged MR descriptions (all non-empty), and the measurement finds 0 unbackticked-but-real script references among them, so the falsifier exits 1 (blocker holds). Population is now 49 GitLab merged MR descriptions, NOT the up-to-200 GitHub PR bodies of the 2026-09-12 figure: the GitHub-era PR bodies are unrecoverable because the durable issue archive holds 0 PR captures (GitHub issues only), so this is a smaller, differently-sourced population under the same bound, not a like-for-like port. The corrected checker still covers an unbackticked qualified script; the falsifier measures all still-skipped real script references, including bare simple names: exit 0 when one exists, exit 1 when none exists, and exit 127 when the population cannot be read. The owning tests exercise handled qualified/explicit commands, an unhandled bare simple script, and unreadable input; re-run the command below for the current merged-MR population.
  FALSIFIER: test -f src/cli/measure-pnpm-evidence.ts || exit 127; command -v glab >/dev/null 2>&1 || exit 127; glab api 'projects/:id/merge_requests?state=merged&per_page=100' 2>/dev/null | jq '[.[] | {number: .iid, body: .description}]' > /tmp/harvey-pnpm-evidence.json 2>/dev/null || exit 127; pnpm exec tsx src/cli/measure-pnpm-evidence.ts < /tmp/harvey-pnpm-evidence.json
  TOUCHES: src/acceptance-conservation.ts, src/cli/measure-pnpm-evidence.ts
  -->

- **A closing reference whose form this gate cannot resolve gets a NOT ASSESSED row, and the run
  continues.** `Closes https://github.com/orgs/acme/projects/1/issues/5` has more than two path
  segments before `/issues/`; it used to THROW out of `closingRef`, killing the CLI with a Node
  stack trace at exit 1 (*"the gate failed"*) rather than its documented exit 2 (*"the gate could
  not run"*) — a crash where a disclosure belongs. It is now named in the output, and the Gate 1
  header says so rather than reporting *"no closing keyword"*, which would be false.

  <!--
  REASON: an unresolvable closing reference is disclosed as a NOT ASSESSED row rather than failing the gate — a product ruling about how the gate should degrade on a form it cannot parse, not a claim that no such form could ever be resolved (the cross-repo/URL form right below this WAS resolved once someone looked, #1320)
  KIND: decisional
  PROVENANCE: MEASURED 2026-07-27 (the ruling recorded in this document and in Gate 1's header text since the #1320 bounds audit fixed the crash-on-exit-1 shape)
  OWNER: operator
  DECISION: #1315 (Gate 1 design); #1320 (bounds audit — fixed the crash, kept the disclose-not-fail ruling)
  -->
- **The shape-only `NOT ASSESSED` row is a property of the LIBRARY, not of the CLI.**
  `checkAcceptance` called without an `EvidenceWorld` says evidence was checked for shape only,
  rather than looking like a verified run. `validate-acceptance.ts` builds that world
  unconditionally out of the checkout it is running from, so the CLI never takes that branch: if
  `src/` or `package.json` were missing it would throw, not disclose. Do not read the row as a
  degraded-CLI mode; there is no flag that reaches it.
- **Per-shape looseness, and what the 2026-07-27 narrowing changed.** Three of the five shapes were
  found accepting plain prose; two were narrowed and one was left loose and has since been closed:
  - ~~**The quoted shape** accepts any 8+ characters between double quotes … Nothing mechanical
    distinguishes a quoted test name from a quoted sentence.~~ **FALSIFIED 2026-07-27** — the suite
    is a list of test names, so asking it is mechanical. A quoted span now counts as *a quoted test
    name* only when the suite contains that title; `"it all looks great"` does not, and a real test
    title does. A quote that is not a test name does not fail the line by itself — the line simply
    has to carry one of the other four shapes, which every `met` line measured already did. The
    original objection (*requiring a nearby word like "test" would reject a bare, correct test
    name*) was right about that mechanism and was generalised to all of them.
  - **The backticked shape** was `` `[^`]{4,}` ``, which accepted `` `all good` ``. It now requires the
    span to be a single token (a path, a flag, an identifier) **or** to contain a character English
    prose does not use, so a backticked English phrase no longer passes. A single backticked English
    *word* of 4+ characters still does, if the rest of the line pushes the line past 12 characters.
  - **The commit-sha shape** was `` \b[0-9a-f]{7,40}\b ``, which matched ordinary English —
    *defaced*, *accede*, *facade* are words spelt entirely in `[a-f]` — and any 7-digit number, so
    `run 90131391124 was green` read as a commit reference. It now requires the run to mix digits
    **and** hex letters. The cost: a short sha prefix that happens to be all digits or all `[a-f]`
    is no longer recognised as a sha. Cite it in backticks, or name the command, instead.
- **The gate rewards formatting in both directions, and errs toward refusing.** Good evidence phrased
  as plain prose is rejected — `measured: 5 of 5 criteria dispositioned, 0 unmapped` fails, and so
  does an unquoted test name. This is deliberate: a false ACCEPT lets an unmet criterion close an
  issue silently, which is the #1206 shape the gate exists for, while a false REJECT is loud, names
  every accepted shape in the error, and is fixed by adding backticks.

  <!--
  REASON: the gate errs toward refusing — good evidence phrased as plain prose is rejected rather than accepted on trust — trading author friction (fixed by adding backticks) for never letting an unmet criterion close silently
  KIND: decisional
  PROVENANCE: MEASURED 2026-07-27 (the ruling recorded in this document; the asymmetry — false ACCEPT is the #1206 shape the whole gate exists to prevent, false REJECT is merely loud — is the stated rationale)
  OWNER: operator
  DECISION: #1315 (Gate 1 design — conservation of acceptance criteria)
  -->

- Only bullets at the **shallowest indent** of the acceptance section are criteria. Deeper bullets
  read as elaboration — counted and reported in the output, never silently dropped.

  <!--
  REASON: only bullets at the shallowest indent of the acceptance section count as criteria; a deeper bullet is elaboration, not a separate bar to meet
  KIND: decisional
  PROVENANCE: MEASURED 2026-07-27 (the convention recorded in this document and enforced by checkAcceptance's section parser since Gate 1 shipped)
  OWNER: operator
  DECISION: #1329 (Gates 1+2: acceptance-criteria conservation and remainder liveness)
  -->

- The section runs from the acceptance heading to the next heading **at or above its own level**. A
  standalone bold line (`**Like this.**`) and a deeper `###` sub-heading do **not** end it. They used
  to: `## Acceptance / - one / **This one matters.** / - two / - three` parsed as **one** criterion
  and reported nothing, so two bullets were dropped with no row in the output — silent omission inside
  the gate whose subject is silent omission. Measured against the 200 most recent issues on
  2026-07-27, 156 of which carry an acceptance section, the change moved **zero** of them; it closes a
  latent gap rather than reinterpreting real bodies. (Re-run the same afternoon by the bounds audit:
  **159** of 200 — the tracker moved by three issues in a day, which is the reason a stored number is
  not an argument's premise. `gh issue list --state all --limit 200` is the input.) The residual bound: a genuine sub-section under
  the acceptance heading now contributes its bullets as criteria, which fails LOUD rather than
  dropping them. When the acceptance heading is itself bold, the next bold line still ends it. An issue with more
  than one Acceptance list has every list read, numbered on in order; a list in a code block beside one
  outside it is not graded and is reported (GitLab #3573).

  <!--
  REASON: the acceptance section is bounded by "the next heading at or above its own level" (a standalone bold line or a deeper sub-heading does NOT end it) — a section-boundary convention choice about how an issue body is structured, not an empirical claim about how many real bodies it affects (measured as zero moved out of 156/200, then 159/200 a day later)
  KIND: decisional
  PROVENANCE: MEASURED 2026-07-27 (the #1320 bounds audit fixed the silent-drop bug this convention exists to close and re-measured its blast radius twice the same day)
  OWNER: operator
  DECISION: #1320 (bounds audit — fixed the standalone-bold/sub-heading silent-drop shape)
  -->
- **A green `cross-linked` row proves the remainder number is discoverable from the original — nothing
  more.** The condition is satisfied by **any** mention of that number anywhere in the original's body
  or comments, in any sentence. Demonstrated live on 2026-07-27: re-pointing #1316.3's `split` at
  #1260 — unrelated M2 work that #1316's body names only in a historical aside (*"Recovered only by
  this audit, 16 days later, as #1260"*) — satisfies exists, OPEN and cross-linked, and the gate
  prints `✓ cross-linked: #1316 references #1260` and exits 0. So a reader **can** conclude the
  number appears on the
  original and a human following the issue would see it; they **cannot** conclude the sentence around
  it describes this deferral, or that the remainder covers the split-out work.

  ~~Tightening it would mean parsing intent from prose.~~ **Mischaracterised — corrected
  2026-07-27.** The obvious tightening is not intent-parsing, it is *vocabulary*: require the mention
  to sit in a sentence carrying a deferral word. Measured against five real pairs, that rule is right
  on **3 of 5** — it correctly refuses the recorded false accept (#1316 → #1260, a historical aside)
  and correctly passes #1317 → #1330 and #1307 → #1328, but wrongly refuses #1317 → #1342, whose
  cross-link reads *"Gate 4a residual filed as #1342"* — deferral vocabulary the list did not happen
  to contain. That is the identical defect #1342 records against Gate 4's own `BOUND_MARKERS`: a
  check whose coverage turns on which words an engineer reached for. So the bound is real, and the
  reason is a **measured false-refusal rate**, not a category boundary. The open question, rather
  than an assertion: *is there a rule that refuses the #1260-style aside without depending on a
  vocabulary list?* Nobody has tested one.

  That bound is now a **registry block** beside `checkRemainder` in `src/acceptance-conservation.ts`,
  not doc prose — `pnpm validate-reasons --revalidate` re-runs its falsifier, which is the pinned
  test `a historical aside satisfies cross-linked` and exits 0 the day a tighter rule makes that test
  fail. Exercised in both directions 2026-07-27: exit 1 as committed, exit 0 with a deferral-word
  rule spliced into `checkRemainder`.

  The fifth pair was a live finding, not a hypothetical: **#1315 → #1341 failed the condition** —
  `gh issue view 1315` mentioned #1341 nowhere in its body or comments, so Gate 1's own remainder was
  not discoverable from the issue it was split out of. Fixed the same day by commenting the
  cross-link on #1315, so re-reading this paragraph will no longer reproduce it; the finding is
  recorded here because the shape (#715 → #161, one level up) is the point, not the row.
- The parser is **negation-blind, exactly as GitHub is**: `does not close #19` closes #19. A gate that
  read the negation would wave through the exact PR bodies the audit found. Re-verified 2026-07-27:
  `gh api repos/:owner/:repo/issues/1206/timeline` shows `closed 2026-07-27T12:00:24Z` on a PR whose
  body was headed *"## Does NOT close #1206"*. (It shows `reopened 2026-07-27T20:31:22Z` too, so a
  reader checking the issue today finds it OPEN — the close is in the timeline, not the state.)

  <!--
  REASON: the closing-keyword parser is deliberately negation-blind, matching GitHub's own merge-time behaviour ("does not close #19" still closes #19) rather than trying to out-parse GitHub's negation-blindness — a gate that read the negation would wave through the exact PR bodies (#1206, #743) the #1315 audit found
  KIND: decisional
  PROVENANCE: MEASURED 2026-07-27 (re-verified against #1206's real timeline: `closed` fired on a body headed "Does NOT close #1206")
  OWNER: operator
  DECISION: #1315 (Gate 1 design — conservation of acceptance criteria)
  -->
- ~~A cross-repo or URL-form closing reference cannot be resolved by a repo-scoped lookup. It gets a
  named `NOT ASSESSED` row, not silence.~~ **FALSIFIED 2026-07-27** — near-circular, and the
  circularity was hiding a choice: the lookup was repo-scoped because it was written that way.
  `gh issue view 2196 --repo OWASP/CheatSheetSeries` exits 0, and so does the URL form (both run
  2026-07-27). `owner/repo#N` and `https://…/issues/N` now resolve to an owner and a number, are
  fetched with `--repo`, and are held to their own acceptance criteria; a cross-repo form naming
  *this* repo is normalised so one issue is not fetched twice. The `NOT ASSESSED` row is gone
  because there is nothing left unassessed. Population at the time of the change: **0** of the last
  60 merged PRs carried such a reference — the row was disclosing a limit nobody had hit, which is
  precisely how a false one survives.
- ~~The gate reads the PR **body**. A criterion met by a bare click — closing the issue in the GitHub
  UI or from the Development sidebar, with no closing keyword to parse — never reaches it.~~
  **SETTLED 2026-07-28 by #1341**, and the reason block that used to sit here was deleted on
  2026-07-31 by #1422. `.github/workflows/acceptance-close.yml` runs `validate-acceptance
  --closed-issue` on `issues: [closed]`, so both non-PR paths now reach a gate: the bare click, and
  the Development-sidebar link, which was MEASURED 2026-07-28 against a live probe (issue #1384 /
  PR #1386, a PR carrying no keyword) to populate `closedByPullRequestsReferences` — the field the
  CLI already read — so the sidebar path is covered by the same code as the keyword path. The
  disposition venue for a non-PR close is an issue COMMENT in the `ACCEPTANCE` format.

  The block's falsifier — `gh issue view 1341 … grep -qix closed` — fired on 2026-07-28 exactly as
  designed and then sat unremoved for three days, which is worth recording because of WHY nobody saw
  it: `reasons-drift`'s own check step piped into `tee` under `bash -e`, so it printed `✗ STALE` and
  exited 0 (#1422). A self-retiring falsifier only retires anything if the job reading it can fail.

  The falsifier's earlier life is the other half of the lesson. It shipped in a form that could never
  fire: it read the state through `gh api …/issues/1341 --jq .state`, which returns lowercase
  `closed`, and tested it with a case-sensitive `grep -q CLOSED`. Exercised in both directions on
  2026-07-27 the broken form exits 1 against the OPEN #1341 **and** exits 1 against the CLOSED
  #1340 — so it sat inside a green `--revalidate` run re-testing nothing, which is the exact #1246
  shape this document's own bounds list cites. `gh issue view --json state` returns `CLOSED`
  uppercase; the `-i` made the check independent of which of the two APIs answers. Every falsifier
  written for this program was then re-run against a state where its blocker is GONE, because one
  case-sensitivity bug getting through is evidence about the batch, not about the line.

## Negative control

`--selftest` scores a hermetic scenario (`SELFTEST_BODY` / `SELFTEST_ISSUES`): one healthy body that
must PASS and eight seeded violations — a dropped disposition, a `met` hollowed out to "done", a
remainder pointing at a CLOSED issue, a remainder pointing at one that does not exist, a `met` whose
only sha-shaped evidence is English words spelt in hex letters, an acceptance section whose
bullets sit below a standalone bold line, a `met` citing a repo path that does not exist, and a
`met` citing a `pnpm` script that is not in `package.json` — that must each FAIL. Count the cases
from `selftestCases()`, not from this sentence. It needs no network, so CI's proof
that the gate can fail does not depend on whichever PR is under test. `--seed-drop-disposition`,
`--seed-bare-evidence` and `--seed-remainder <n>` plant the first three into a real body, mirroring
`validate-conservation.ts`'s `--seed-*` flags; the last two are hand-written bodies, because a seeder
that mutates a healthy body can only plant what that body already contains. The same scenario is
scored by `src/acceptance-conservation.test.ts` under `pnpm verify`, so there is one fixture rather
than two that can drift apart.

Each of the three rules narrowed on 2026-07-27 was proven to fail in isolation by reverting the fix
and watching exactly its own control go red: the sha shape (`NEGATIVE CONTROL: English words spelt in
hex letters are not a commit sha`), the backtick shape (`NEGATIVE CONTROL: backticking a phrase of
plain English does not make it a command`) and the section parser (`NEGATIVE CONTROL: a standalone
bold line does NOT end the section`).

The four rules changed the same day by the #1345 acceptance verifier's findings carry their own,
each proven by reverting the fix and watching only that control redden: the `pnpm` over-refusal
(`NEGATIVE CONTROL: a flag is not a script name, and a workspace command is not an invention` and
`NEGATIVE CONTROL: prose mentioning pnpm is not a script reference`, with `SCOPE CONTROL: a
genuinely invented script inside backticks still fails` holding the other direction), prefix
tolerance (`NEGATIVE CONTROL: prefix tolerance does not accept a quote that no title starts with`),
the unresolvable closing reference (`NEGATIVE CONTROL: an issue URL with extra path segments no
longer kills the run`) and the lookup sentinel (`NEGATIVE CONTROL: a repository that does not
resolve is UNREADABLE, not absent`).

**Where this program's bounds live.** Every EMPIRICAL bound of the six gates is a registry block —
`REASON:`/`KIND:`/`PROVENANCE:`/`FALSIFIER:` — rather than prose here, so
`pnpm validate-reasons --revalidate` re-tests it on the daily cadence: the two Gate 4 bounds and the
semgrep-only scope in `src/disclosure-venue.ts`, Gate 3's `ignoreExportsUsedInFile` blind spot in
`src/test-only-exports.ts`, Gate 2's cross-linked condition beside `checkRemainder`, and — since
#1349, narrowed by #2051 — the cost of skipped unbackticked simple script names,
inline above (`src/cli/measure-pnpm-evidence.ts`). Every one was exercised in BOTH directions — run
as committed, then run again against a state where its blocker is gone — because a falsifier nobody
has watched exit 0 is indistinguishable from one that cannot. **The remaining bounds are DECISIONAL**
(the refuse-on-plain-prose asymmetry, the shallowest-indent convention, the section-boundary rule,
the unresolvable-closing-reference disclosure, negation-blindness) — re-testing a product ruling by
command is a category error and the reason gate refuses it, so each is instead a `KIND: decisional`
block, inline above, naming its `OWNER` (operator) and the `DECISION` record.

`tools/harvey-tsx src/cli/validate-reasons.ts --census` reports this file's current claim-shaped lines
outside reason blocks. The population is derived on each run through the same matcher and scope
exclusions as the ratchet, not a stored count or line-number inventory here. Historical falsified
text, prose lead-ins and testing doctrine can match the vocabulary too; a census row needs triage,
not automatic promotion into a live blocker. In particular, #1341's former pre-merge trigger bound
has been retired by the dated evidence in **Wiring and live proof** below (#1410). It does not become
a new reason block whose falsifier already succeeds.

Exit codes are three-valued on purpose: `0` pass or green no-op, `1` gate failed, `2` gate could not
run. A control that accepted any non-zero code would go green on exit 2 — the #1246 shape, where five
recorded falsifiers died on a shell input-redirect and were read as "the blocker still holds".

## Wiring

`.github/workflows/acceptance.yml`, job `acceptance`, check context
**`every closed issue's acceptance criteria are accounted for`**. No `paths:` filter and no job-level
`if:`, because a required context that never reports deadlocks every PR outside its filter (#1107).
The relevance test lives **inside the CLI** — a PR is in scope if its *body* carries a closing keyword
or a `remainder:` line, which no file diff can answer — so the short-circuit uses the same parser the
gate uses instead of a second copy in YAML that could disagree with it. `edited` is in the trigger
list because the input is the PR body.

### Scoping, and why both gates share one context

GitHub's required-checks list is **branch-level only** — there is no per-PR-type requirement — so all
the scoping has to live in the job's own relevance test. Each gate states its verdict on its own line,
first, every run:

```
● Gate 1 (acceptance criteria, #1315): 2 closing reference(s) — #1315, #1316.
○ Gate 2 (remainder liveness, #1316): NO-OP — no `remainder:` line and no `split` disposition …
```

Gate 1 is in scope iff the body carries a closing keyword; Gate 2 iff it declares a remainder or a
`split`. Either can no-op while the other runs. **An unexplained green is indistinguishable from a
check that did nothing because it was broken**, so a no-op always names its reason.

They share one job and one context deliberately. Splitting them would add a second required context
for a 16-second check, and would let a `split` disposition be accepted by a green Gate 1 while Gate 2
— the only thing that makes `split` mean anything — sat red on the same PR. They are one assertion.

## A GitHub pull request whose issues are on GitLab (GitLab #2724)

After the move of review and merging to GitHub (GitLab #2721) the change under test is a pull request on
`john-harveyqa/Harvey` and every issue it names is a GitLab issue. `--forge gitlab --mr` reads a GitLab MR and
`--forge github --pr` reads GitHub issues, so neither reads both sides. The mode for it:

```
tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --repo harvieux-enterprises-group/Harvey \
  --github-repo john-harveyqa/Harvey --github-pr <number>
```

- **What it reads.** The pull request (head, body, merge time) from GitHub's REST API; each issue, every page of its
  non-system notes and every page of its related merge requests from GitLab's REST API, through the unchanged
  `src/acceptance-gitlab.ts` tracker served over HTTP (`src/acceptance-github-pr.ts`, because a GitHub runner has
  no `glab`); and every page of the repository's closed pull requests, of which the merged ones that disposition an
  issue are linked venues beside its merged MRs, ordered by merge time like them. GitLab's `related_merge_requests`
  never lists a GitHub pull request, so without that read an earlier pull request's line would go unseen. A list
  longer than 50 pages of 100, or more than 2,000 GitLab reads in one run, stops the run (exit 2) rather than
  scoring part of it.
- **The host rule.** On GitHub a bare `#N` links GitHub's own issue or pull request N, and so does `GitLab #N` with a
  space; `GitLab#N` is left as text (MEASURED 2026-12-09 with GitHub's Markdown API in the context of the
  repository). So in a pull request body a GitLab issue is written `GitLab#N`: `ACCEPTANCE GitLab#N.k met: ...`,
  `follow-up: GitLab#N`, `split: remainder GitLab#N`. The gate rewrites `GitLab#N` to the `#N` the parser reads.
  A line the parser counts that still carries any other `#N` outside a backtick code span is refused, blanked so its
  number is never read as a GitLab issue, and fails the gate; so does every closing keyword the body carries,
  because GitHub would act on it against its own N. GitLab issue notes and MR descriptions keep the bare `#N`.
  `.github/pull_request_template.md` carries the grammar in this form; `src/acceptance-grammar-drift.test.ts` holds
  it to the executor profiles, and `src/issue-references.test.ts` states the spelling.
- **Evidence at the head.** `met` evidence (a path, a `pnpm` script, a quoted test title) is checked against the
  pull request's head, read from GitHub as data: its git tree for paths and top-level entries, its
  `package.json` for scripts, and its test files under `src/` (`src/**/*.test.ts`) for test titles; a title from
  a test file elsewhere is not looked up. A title is looked up only for a line with no other evidence shape. A
  head test file whose git blob id equals that of a checkout test file has the same bytes and is not requested.
  Only when none of those holds the title are the other head test files read from the head's archive (GitHub's
  tarball route), one request however many they are (GitLab #4026). A title is taken only from bytes that hash
  to a blob id the git tree names for a test file; a symlinked test file is not asked for. A title that none of
  them holds is not evidence, and its line fails (exit 1). In Actions the checkout is `main`'s tip at event time
  (below), which lacks whatever the pull request adds. A truncated tree, a differing test file over 1 MB or of
  no stated size, an archive over 256 MiB, over 512 MiB unpacked or not readable to its end, a title not found
  while the archive lacks one of those test files byte for byte, or a `package.json` GitHub serves without
  content stops the run (exit 2).
- **Pre-flight and the close check.** Before the pull request exists, `--forge gitlab --repo <project> --body-file
  <path> --github-body --github-repo <owner/name>` holds a file to the same rule, reads GitLab through `glab` and the
  repository's merged pull requests from GitHub. Before a GitLab issue is closed by hand, `--forge gitlab --repo
  <project> --closed-issue <issue> --github-repo <owner/name>` reads the same venues as the pull request gate, the
  merged pull requests among them, so an issue delivered by a GitHub pull request scores alike on both paths
  (522-R1-2).
- **Credentials.** `GITLAB_TOKEN` (a GitLab token with `read_api`, sent as a Bearer token) is required: without it
  the run exits 2 before any read. `GH_TOKEN` or `GITHUB_TOKEN` is used for GitHub when set. PRECONDITION, an
  operator action: in GitHub Actions it is `HARVEY_GITLAB_READ_TOKEN`, an environment secret (not a repository
  secret) of the GitHub Environment `acceptance-gate`, whose deployment branches are set to `main` only. It is a
  token of a dedicated GitLab user with the Reporter role on `harvieux-enterprises-group/Harvey` only and the
  `read_api` scope, never a personal token of the project's owner (GitLab Free has no project access tokens).
- **Exit codes.** A read on either host that fails, before or during scoring, and the read cap, end the run with
  exit 2 (could not run), never a verdict (522-R1-1). A body whose every grammar line is refused or malformed scores
  nothing: it fails (exit 1) on those lines and ends on that reason, with no liveness record (522-R1-3).
- **Event binding.** On a `pull_request` or `pull_request_target` event the pull request's head must equal the
  event's head, and the head, body and close set are read again after scoring, as on the other modes. A pull request
  whose head branch lives in another repository, or whose base branch is not the repository's default branch, is
  refused before any read (exit 2).
- **A public log.** The GitLab project is private and the GitHub repository is public, so in GitHub Actions
  (`GITHUB_ACTIONS=true`) the report prints issue and criterion numbers, dispositions and condition verdicts and
  parse errors read from the pull request body, never criterion text or notes, and `--json` is refused. The last
  line names the local command for the full report.
- **Wiring: two workflows, because one of them holds a secret (522-S1-1, 522-S2-1).**
  `.github/workflows/acceptance.yml`, job `acceptance`, runs the gate on `pull_request_target` (`opened`, `edited`,
  `synchronize`, `reopened`, `ready_for_review`) for a pull request into `main` only, and checks out
  `github.sha`, `main`'s tip when the event was raised (GitLab#3883; a re-run keeps it), credentials not persisted.
  The event's `base.sha` is not used: it can be older than `main`, and for a pull request stacked on another branch
  it is that branch's unreviewed code. Two layers keep the job to pull requests into `main`, each enough on its own
  for a pull request into another branch: the trigger's `branches: [main]`; and a first step that fails (not skips,
  since a skipped job satisfies a required check) a pull request whose base branch is not the default branch or
  whose head branch lives in another repository, refused again by the gate before any read. The GitHub Environment
  `acceptance-gate`, which holds the secret with deployment branches set to `main` only, is a third layer against
  something else: it does not stop a pull request into another branch, and is there to refuse the secret to a run
  on any other ref (below). So every piece
  of code that runs beside the token (the prepare action, the lockfile install, tsx, the gate) is `main`'s, and the
  pull request reaches it only as data read over the API. What the environment's branch rule is evaluated against
  under `pull_request_target` is ASSUMED, not measured: GitHub's changelog of 2025-11-07 says that since 2025-12-08
  such a run takes its workflow and ref from the default branch and evaluates environment rules against it, so the
  rule would not stop a stacked pull request (the other two layers do) but would refuse the secret to any run on
  another ref, such as a `pull_request` or `push` workflow a branch adds. To measure on the first real pull request:
  the deployment the run creates names its ref, and a `pull_request` run of a scratch workflow that names the
  environment must be refused the secret. The token is in the env of the one gate step only; the pull request
  number and branch names arrive through env and the gate validates the number; permissions are `contents: read`
  and `pull-requests: read`; the image is pinned by digest. The consequence: a pull request that changes the gate is
  checked by the gate already on `main`. `.github/workflows/acceptance-selftest.yml`, job `selftest`, on
  `pull_request`, runs the pull request's own gate through `--selftest` (the negative control: hermetic bodies that
  must pass and planted violations that must fail) and holds no secret. `src/acceptance-workflow-contract.test.ts`
  pins both files value for value (the branch filter, the environment and the refusal among them), refuses a
  workflow file that is not on its reviewed list (the "unknown workflow
  file" half of GitLab #2733), allows a secret at that one step only, and refuses `${{ }}` in any `run:` script.
  Making both checks required is a branch protection setting on GitHub.
- **`priority-census.ts --github-repo <owner/name> --github-pr <number>`** reads the same body from GitHub and holds
  its `follow-up: GitLab#N` lines to an open GitLab issue with exactly one priority label, through `glab`.

## The close path — an issue that closes with no PR body to read (#1341)

Everything above reads a **PR body**, which is #1315's stated scope and covers the audits' cases. It
leaves a residual: an issue can close with no PR body to read, and then the gate never runs at all.

Two paths, both measured live on 2026-07-28 rather than reasoned about:

- **A bare click in the GitHub UI.** It touches no PR and no merge. Over the last 120 closed issues,
  **11** closed this way. Seven were bot-opened alert-path drill issues (#1287); the other four were
  opened by a human, and **#1130 and #1155 state acceptance criteria with no disposition anywhere**.
- **The Development sidebar.** Linking a PR to an issue closes it on merge with **no closing keyword
  in the body**, so a body-reading gate sees a PR that closes nothing. The worse of the two, because
  it looks like a normal PR-driven close. Zero instances in that 120-issue window — so this is a
  measured *mechanism*, not a measured *population*.

### Where the disposition lives on a non-PR close

**An issue comment, in the same `ACCEPTANCE #<issue>.<n> <met|split|relayed|ruled-unmet>: <detail>` format.** It
is the only venue that exists on *every* close path — there is no PR at all on a bare click — it is
where the operator already reads, and it survives the close, which a PR body archived at merge does
not.

So `checkClosedIssue` reads **one union**: every PR GitHub links to the issue, plus every comment on
the issue, filtered to disposition-bearing lines and held to exactly the rules a PR body is held to.
A PR that already carries its dispositions passes here unchanged; nothing is written twice. Only
those lines cross over — a whole PR body would drag its *other* closing keywords into a check scoped
to one issue.

The sidebar path is covered by the same field as the keyword path: `closedByPullRequestsReferences`.
That the sidebar link **alone** populates it — with no keyword in the body — is MEASURED, not
assumed: issue #1384 and PR #1386, opened on 2026-07-28 as a throwaway probe with the keyword
deliberately absent, and the field listed the PR.

### Venue parity — the two gates evaluate the same thing (#1562)

For two days they did not, and the gap was a **pure false negative in a merge gate**: the PR-level
check read the PR body alone, the close-time check read every venue cumulatively, and a criterion may
be dispositioned exactly once. A PR whose dispositions lived in **both** the PR body and an issue
comment therefore mapped each criterion twice — invisible to the PR check, fatal to the close check.

**MEASURED 2026-07-30.** PRs #1517 and #1519 passed the PR check, merged, and the close gate then
re-opened all four issues they closed (#1305, #825, #1469, #1280). The failure surfaces *after* the
merge, which is the most expensive moment for it to surface, and it cost a supervisor six rejected
closes in one session.

The parity was achieved by **tightening the PR check, never by loosening the close check**:

- `checkAcceptance` reads the issue's own comments **and every linked closing PR's body** as venues,
  for every issue the PR closes, through the same `IssueLookup` both paths already use.
  `checkClosedIssue` collects neither itself: it names the issue, and `venuesOf()` builds the surface
  set for both gates. **One collection point** is what makes the verdicts agree by construction
  rather than by two lists being kept in step, which is exactly what failed.
- The PR under test is EXCLUDED from its own linked-PR venues (`selfPr`), because an open PR
  carrying a closing keyword is already in its issue's `closedByPullRequestsReferences` — without
  the exclusion every criterion of a correct PR would read as mapped twice.
- A duplicate names **both venues and both line numbers** (`#1305.1 is mapped 2 times — the PR body,
  line 82; #1305 comment 5, line 7`). A line number alone leaves the author guessing which copy to delete.
- `--pr` also reads GitHub's own `closingIssuesReferences`, so a **Development-sidebar** close with
  no keyword in the body is checked before the merge instead of only after it — the same false
  negative reached by a different route.
- `--body-file` runs before the PR exists, so there is no `closingIssuesReferences` to read, and it
  says so in its output rather than looking like a full run.
  It does read the issues and their comments over `gh`, so the one-disposition-per-criterion rule is
  fully checked on the pre-flight.

Two negative controls hold it: `--selftest` carries the double-venue body, the sidebar close and the
two-linked-PR shape, and `src/acceptance-conservation.test.ts` asserts the **invariant** rather than
one instance of it — over ten arrangements of the venues, `checkAcceptance(...).ok ===
checkClosedIssue(...).ok`, with a control proving the assertion can still fail.

**#1581 — the same divergence one field over.** The invariant's arrangement space varied body and
comment arrangements over ONE linked PR, so an issue closed by TWO linked PRs was *beside* the guard
rather than inside it, and the `--pr` path passed none of the linked PR bodies while the close path
passed all of them. Reproduced 2026-07-31 before the fix: one criterion dispositioned identically in
PR A's body and PR B's body, both closing the same issue — `PR-check ok = true | CLOSE-check ok =
false`. Population, re-measured 2026-07-31 over the WHOLE closed-issue history rather than a
100-issue window (`gh api graphql`, `closedByPullRequestsReferences(includeClosedPrs: true)`):
**13 of 850 closed issues (1.5%)** carry two or more — #7, #126, #275, #370, #773, #825, #1063,
#1200, #1201, #1206, #1212, #1222, #1237. Note the correction: #1581 recorded "2 of the last 100
(#1212, #1222)", and that same *last-100* window measures **0** today, because 100 further issues
have closed since and both named instances have fallen out of it. A window that moves is not a
population. The arrangement space now names the PR under test and the full linked-PR set, and
`src/cli/validate-acceptance.test.ts` drives the real CLI against a stub `gh` so the FETCH of that
set has a failing direction too (#1407's class).

### What it does on failure

One terminal state for a failed close, whatever failed and however many times (#1696):

| Situation | Action | Demonstrated |
| --- | --- | --- |
| Fails — first time or repeat | comment naming the unaccounted criteria, add `acceptance-unaccounted`, **re-open** | first-failure branch: #1384 went `CLOSED` → commented, labelled, `OPEN` (2026-07-28). Repeat-failure branch: CLI-layer proof against a stub `gh` (`src/cli/validate-acceptance.test.ts`); live workflow drill EXECUTED 2026-07-31: [run 30674282482](https://github.com/jharvieux/Harvey/actions/runs/30674282482) (gate exit 1, `RE-OPENED` log line, #1348 reopened with label intact) — #1750 |
| Passes, label present | **remove** the label | label removed, issue stayed `CLOSED`, exit 0 (#1384, 2026-07-28) |
| Bot-opened issue | `NOT ASSESSED`, with the reason | #1340 (a `ci-heavy-cli-alert` drill) |

Until 2026-07-31 the gate re-opened only ONCE — "the label is the memory": a repeat failure was
commented and re-labelled but stood CLOSED, on the theory that a human who closed deliberately
should not fight a bot, with the label as the standing record. #1696 measured that theory against
its population: **all 10** closed issues carrying `acceptance-unaccounted` on 2026-07-31 had reached
exactly that closed-and-labelled state, **every one still failing the gate** when re-run read-only —
including one "re-dispositioned by hand" whose repair double-mapped two criteria and left a
malformed third. None was a deliberate override; all were bookkeeping that stayed defective, and the
standing record had reached nobody, because a closed issue looks completed to `gh issue list` and to
every reader not on its page. So the once-rule traded a loud nuisance (a re-open) for a silent one
(a phantom completion), which is the wrong direction for this repo. The way out of a re-open costs
one disposition line per criterion — cheaper than the fight the once-rule feared. The decision is
`closeActions()` in `src/acceptance-conservation.ts`, pure, so the suite fails if the divergent
terminal state is reintroduced. A passing run still removes the label, because a label asserting an
unaccounted criterion on an accounted-for issue is a false statement about the issue.

Bot-opened issues are the one exemption and it is disclosed, not silent: the #1287 alert drills open,
comment on and close a tracking issue under the job token, and seven of the eleven bare-click closes
measured above were exactly that. They state no criteria and are not work items.

### Wiring and live proof

`.github/workflows/acceptance-close.yml`, `on: issues: [closed]` plus `workflow_dispatch` with an
`issue` input, so it is re-provable on demand:

```
gh workflow run "acceptance on close" -f issue=1155
```

Step 1 is the negative control (`--selftest-close`, with the case set defined by
`closeSelftestCases()` rather than duplicated as a stale number here): each close path runs in both
directions, alongside partial, malformed, duplicate, relay-completion and ruled-unmet controls. A
green run therefore means the gate passed **and can still fail** even on a close it had nothing to
object to. Step 2 runs the check with `--act`.

**The former pre-merge trigger bound is retired (#1410).** Its replacement is dated evidence,
not a new `REASON:` block. The proof chain distinguishes the sidebar lookup, manual dispatch and
event delivery:

- **2026-07-28 — sidebar lookup:** [issue #1384](https://gitlab.com/harvieux-enterprises-group/Harvey/-/issues/823)
  and GitHub PR #1386 (unlinked: pull requests did not migrate — the local archive holds 0 PR
  captures and the GitHub host answers 403) establish that a Development-sidebar
  link populates the closing-reference field without a closing keyword. The issue's gate comments
  record the linked PR being read; its disposition records the probe's result.
- **2026-07-31 — live repeat-failure action:** the `workflow_dispatch`
  [run 30674282482](https://github.com/jharvieux/Harvey/actions/runs/30674282482) exited 1 at the
  acceptance step, logged `RE-OPENED — the one terminal state of a failed close (#1696)` for #1348,
  and passed the liveness assertion. [#1053](https://gitlab.com/harvieux-enterprises-group/Harvey/-/issues/1053)
  records the post-run issue state and label. This proves the dispatched action path, not the
  `issues` event transport.
- **2026-07-31 — scoring receipts:** the successful `workflow_dispatch`
  [run 30640273614](https://github.com/jharvieux/Harvey/actions/runs/30640273614) emitted measured
  receipts for both `acceptance-close-selftest` and `acceptance-close`, as recorded in
  [the gate-liveness design](ci-gate-liveness.md#every-new-gate-id-measured-on-a-real-run-1568-criterion-3).
- **2026-08-26 UTC — event delivery:** [run 32920912279](https://github.com/jharvieux/Harvey/actions/runs/32920912279)
  has `event: issues` at `61c51165cd5f9f279140c4253d870baceeac3270`. It assessed the close of #1870,
  emitted both measured receipts and succeeded. This is direct event-path evidence rather than an
  inference from a manual dispatch.

These are dated observations, not a promise that every future run passes. The liveness assertion
continues to distinguish a job that assessed a close from one that only started.
