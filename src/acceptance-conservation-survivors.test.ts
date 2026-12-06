// #1237 — discriminating assertions for guard-mutation survivors in src/acceptance-conservation.ts.
//
// The guard census (src/cli/guard-mutation-census.ts) reported hundreds of mutants of this file as
// surviving: nothing in the suite failed when they were applied. They fell into a few mechanical
// families, each pinned here at the seam that consumes the changed behavior:
//   - allowlist members (pnpm subcommands, package-selecting flags): one case per member, so
//     removing any member changes a verdict;
//   - the hermetic self-test corpus the CI negative control scores: it is evidence only if each
//     "fail" case fails for ITS OWN reason and each "pass" case carries no problem at all, and a
//     fixture issue that silently changed shape would leave the control green while testing nothing;
//   - the rendered gate report: the text a contributor reads when the gate fails.

import { describe, expect, it } from "vitest";
import {
  checkAcceptance,
  checkClosedIssue,
  closeSelftestCases,
  evidenceProblems,
  formatAcceptance,
  parseAcceptanceCriteria,
  selftestCases,
  SELFTEST_LOOKUP,
  SELFTEST_WORLD,
  unbacktickedPnpmReferences,
  type IssueLookup,
  type IssueRecord,
} from "./acceptance-conservation.js";

const world = {
  topLevelEntries: new Set(["src"]),
  pathExists: (p: string) => p === "src/acceptance-conservation.ts",
  scripts: new Set(["verify"]),
  testNames: new Set<string>(),
};

// Written out rather than imported: the module does not export the list, and the point of a case per
// member is that the list is the specification. A member added to the module without a case here is
// caught by the count assertion below.
const PNPM_SUBCOMMANDS = [
  "exec", "dlx", "install", "i", "add", "remove", "rm", "uninstall", "un", "update", "up", "why",
  "list", "ls", "link", "unlink", "audit", "outdated", "init", "create", "store", "config", "patch",
  "dedupe", "rebuild", "prune", "fetch",
];
const PACKAGE_SELECTORS = ["-r", "--recursive", "-F", "--filter", "--filter-prod", "-C", "--dir"];

describe("pnpm's own subcommands are never read as a package.json script name (#1237)", () => {
  it.each(PNPM_SUBCOMMANDS)("`pnpm %s <argument>` cites no script, backticked or not", (sub) => {
    // A bare word after `pnpm` is a script citation only inside backticks, so the unbackticked form is
    // read through the reference parser directly and the backticked one through the evidence check.
    expect(unbacktickedPnpmReferences(`pnpm ${sub} left-pad`)).toEqual([]);
    expect(evidenceProblems(`\`pnpm ${sub} left-pad\` — ok`, world)).toEqual([]);
  });

  it("still holds `pnpm run <subcommand>` to the scripts table, because `run` makes the word a script name", () => {
    for (const sub of PNPM_SUBCOMMANDS) {
      expect(evidenceProblems(`\`pnpm run ${sub}\` — ok`, world), sub).toEqual([expect.stringContaining(`\`pnpm ${sub}\`, which is not a script in package.json`)]);
    }
  });

  it("holds an ordinary hyphenated word to the scripts table, so the cases above are not blanket acceptance", () => {
    expect(evidenceProblems("`pnpm left-pad` — ok", world)).toEqual([expect.stringContaining("not a script in package.json")]);
  });
});

describe("a package-selecting flag leaves the script to another package's manifest (#1237)", () => {
  it.each(PACKAGE_SELECTORS)("`pnpm %s site build` is left unchecked, not reported as an invented script", (flag) => {
    expect(unbacktickedPnpmReferences(`pnpm ${flag} site build`)).toEqual([]);
    expect(evidenceProblems(`\`pnpm ${flag} site build\` — ok`, world)).toEqual([]);
  });

  it("reads the `--flag=value` form of a selector the same way", () => {
    expect(evidenceProblems("`pnpm --filter=site build` — ok", world)).toEqual([]);
  });

  it("does not treat a flag outside the set as a selector: its next word is still a script", () => {
    expect(evidenceProblems("`pnpm --silent left-pad` — ok", world)).toEqual([expect.stringContaining("not a script in package.json")]);
  });
});

describe("the self-test corpus the CI negative control scores is discriminating (#1237)", () => {
  // The PR-body cases. Each failing case must fail for the rule it is named after: a fixture that
  // fails for an unrelated reason (a typo'd issue number, an emptied body) would keep the control
  // green while it stopped testing the rule at all.
  const PR_REASON: Record<string, string[]> = {
    "the healthy body passes": [],
    "the same dispositions in the PR body AND an issue comment — the #1517/#1519 shape": ["#9005.1 is mapped 2 times — the PR body, line 3; #9005 comment 1, line 1", "#9005.2 is mapped 2 times — the PR body, line 4; #9005 comment 2, line 1"],
    "a Development-sidebar close GitHub records and the body does not mention": ["#9001.1", "#9001.2", "#9001.3"].map((n) => `UNMAPPED — no disposition. Add \`ACCEPTANCE ${n} <met|split|relayed|ruled-unmet>: <detail>\``),
    "an issue closed by TWO linked PRs that both disposition it — the #1581 shape": ["#9006.1 is mapped 2 times — linked PR #9200, line 3; linked PR #9201, line 3", "#9006.2 is mapped 2 times — linked PR #9200, line 4; linked PR #9201, line 4"],
    "a dropped disposition leaves a bullet unmapped": ["UNMAPPED — no disposition. Add `ACCEPTANCE #9001.3 <met|split|relayed|ruled-unmet>: <detail>`"],
    "a `met` hollowed out to a bare assertion": ["`met` carries a bare assertion (\"done\")"],
    "a remainder pointing at a CLOSED issue": ["open: #9003 is CLOSED", "cross-linked: none of #9001 references #9003"],
    "a remainder pointing at an issue that does not exist": ["exists: #9999 does not exist — the deferral points at nothing"],
    "a follow-up pointing at a live issue": [],
    "a follow-up pointing at an open issue with no priority label (#2592)": ["priority: #9090 carries no priority label"],
    "a follow-up pointing at a CLOSED issue": ["open: #9003 is CLOSED"],
    "a follow-up pointing at an issue that does not exist": ["exists: #9999 does not exist — the deferral points at nothing"],
    "a `met` whose only sha-shaped evidence is English words spelt in hex letters": ["`met` evidence names none of"],
    "an acceptance section whose bullets sit below a standalone bold line": ["UNMAPPED — no disposition. Add `ACCEPTANCE #9004.2 <met|split|relayed|ruled-unmet>: <detail>`", "UNMAPPED — no disposition. Add `ACCEPTANCE #9004.3 <met|split|relayed|ruled-unmet>: <detail>`"],
    "a `met` citing a repo path that does not exist": ["`met` cites `src/definitely-not-here.ts`, which does not exist in this checkout"],
    "a `met` citing a `pnpm` script that is not in package.json": ["`met` cites `pnpm validate-everything`, which is not a script in package.json"],
    "a `met` over an earlier `relayed` — completing a relay supersedes it (#1753)": [],
    "a `relayed` repeated instead of completed — still a duplicate (#1753)": ["#9007.1 is mapped 2 times — the PR body, line 3; #9007 comment 2, line 1"],
    "an attributed `ruled-unmet` over an earlier `relayed` — terminal but not delivered (#1791)": [],
    "an unattributed `ruled-unmet` over an earlier `relayed` — structurally invalid (#1791)": ["`ruled-unmet` needs a machine-checkable operator attribution and ruling"],
  };

  const problemsOf = (report: ReturnType<typeof checkAcceptance>): string[] => [
    ...report.parseErrors,
    ...report.issues.flatMap((i) => [...i.problems, ...i.criteria.flatMap((c) => c.problems)]),
    ...report.remainders.flatMap((rm) => rm.conditions.filter((c) => c.status === "fail").map((c) => `${c.name}: ${c.detail}`)),
  ];

  it("names exactly the cases this table expects, so a new or renamed case is classified deliberately", () => {
    expect(selftestCases().map((c) => c.name).sort()).toEqual(Object.keys(PR_REASON).sort());
  });

  it("every case states its expectation as exactly `pass` or `fail`, and names itself uniquely", () => {
    const cases = selftestCases();
    for (const c of cases) {
      expect(["pass", "fail"], c.name).toContain(c.expect);
      expect(c.name.trim().length, "blank case name").toBeGreaterThan(0);
    }
    expect(new Set(cases.map((c) => c.name)).size).toBe(cases.length);
  });

  // Keyed by the table's own names, not by calling selftestCases() while collecting (#1490): a throw at
  // collection leaves no test to fail, so a mutant of the guard would be scored Survived.
  it.each(Object.keys(PR_REASON))("%s — fails for its own reason, or carries no problem at all", (name) => {
    const c = selftestCases().find((x) => x.name === name)!;
    const report = checkAcceptance(c.body, SELFTEST_LOOKUP, undefined, SELFTEST_WORLD, c.extras);
    const found = problemsOf(report);
    const expected = PR_REASON[c.name]!;
    expect(report.ok).toBe(c.expect === "pass");
    expect(found).toHaveLength(expected.length);
    expected.forEach((fragment, i) => expect(found[i]).toContain(fragment));
  });

  // The close-path cases, scored the same way: the PROBLEM each failing close raises, and nothing
  // for a passing one.
  const CLOSE_REASON: Record<string, string[]> = {
    "BARE CLICK, no disposition anywhere — the #743 shape": ["UNMAPPED", "UNMAPPED", "UNMAPPED"],
    "BARE CLICK with the dispositions recorded as issue comments": [],
    "DEVELOPMENT SIDEBAR — a linked PR whose body carries no closing keyword and no dispositions": ["UNMAPPED", "UNMAPPED", "UNMAPPED"],
    "DEVELOPMENT SIDEBAR with the dispositions in the linked PR's body": [],
    "a partial record — one criterion mapped, two left unaccounted": ["UNMAPPED", "UNMAPPED"],
    "a `met` hollowed out to a bare assertion in an issue comment": ["`met` carries a bare assertion"],
    "the same dispositions in BOTH the linked PR body and an issue comment": ["is mapped 2 times", "is mapped 2 times", "is mapped 2 times"],
    "a near-miss separator — `met —` instead of `met:` in an issue comment": ["#9001 comment 3, line 1: malformed ACCEPTANCE line", "UNMAPPED"],
    "a relay completed by a later `met` comment — supersession, not a duplicate (#1753)": [],
    "a relay terminated by an attributed `ruled-unmet` comment — dispositioned but not delivered (#1791)": [],
    "an unattributed `ruled-unmet` comment — an author cannot retire their own criterion (#1791)": ["`ruled-unmet` needs a machine-checkable operator attribution"],
    "a bot-opened tracking issue is not assessed": [],
  };

  it("names exactly the close cases this table expects", () => {
    expect(closeSelftestCases().map((c) => c.name).sort()).toEqual(Object.keys(CLOSE_REASON).sort());
  });

  it.each(Object.keys(CLOSE_REASON))("close: %s — fails for its own reason, or carries no problem at all", (name) => {
    const c = closeSelftestCases().find((x) => x.name === name)!;
    const result = checkClosedIssue(c.input, c.lookup, undefined, SELFTEST_WORLD);
    expect(["pass", "fail"], c.name).toContain(c.expect);
    expect(result.ok).toBe(c.expect === "pass");
    const found = result.report ? problemsOf(result.report) : [];
    const expected = CLOSE_REASON[c.name]!;
    expect(found).toHaveLength(expected.length);
    expected.forEach((fragment, i) => expect(found[i]).toContain(fragment));
    expect(result.notAssessed !== undefined).toBe(c.input.authorIsBot);
  });

  // The fixture issues themselves. Every case above leans on these shapes; one that quietly lost a
  // bullet, a comment or a linked PR would change what the control proves without failing anything.
  it("serves the fixture issues the cases depend on, in the shapes their comments describe", () => {
    const shape = (n: number) => {
      const r = SELFTEST_LOOKUP(n)!;
      return { state: r.state, criteria: parseAcceptanceCriteria(r.body).criteria.length, comments: r.comments.length, linkedPrs: r.linkedPrs?.length ?? 0 };
    };
    expect(shape(9001)).toEqual({ state: "OPEN", criteria: 3, comments: 2, linkedPrs: 0 });
    expect(shape(9002)).toEqual({ state: "OPEN", criteria: 0, comments: 0, linkedPrs: 0 });
    expect(shape(9003)).toEqual({ state: "CLOSED", criteria: 0, comments: 0, linkedPrs: 0 });
    expect(shape(9004)).toEqual({ state: "OPEN", criteria: 3, comments: 0, linkedPrs: 0 });
    expect(shape(9005)).toEqual({ state: "OPEN", criteria: 2, comments: 2, linkedPrs: 0 });
    expect(shape(9006)).toEqual({ state: "OPEN", criteria: 2, comments: 0, linkedPrs: 2 });
    expect(shape(9007)).toEqual({ state: "OPEN", criteria: 2, comments: 2, linkedPrs: 0 });
    expect(SELFTEST_LOOKUP(9008)).toBeUndefined();
    expect(SELFTEST_LOOKUP(9001, "other/repo")).toBeUndefined();
  });

  it("gives every fixture issue its comment permalink, so a flagged comment can name where it is", () => {
    const urls = SELFTEST_LOOKUP(9001)!.comments.map((c) => c.url);
    expect(urls).toEqual(["https://example.invalid/selftest#comment-1", "https://example.invalid/selftest#comment-2"]);
  });
});

describe("the rendered gate report — the text a contributor reads when the gate fails (#1237)", () => {
  const rec = (o: Partial<IssueRecord> & { number: number }): IssueRecord => ({ state: "OPEN", body: "", comments: [], ...o });
  const records: IssueRecord[] = [
    rec({
      number: 10,
      body: [
        "## Acceptance",
        "- the first criterion, stated at a length that runs well past the one hundred and ten characters the report keeps, so the slice shows",
        "  - nested elaboration",
        "- second",
        "- third",
        "- fourth",
        "- fifth",
      ].join("\n"),
      comments: [{ body: "ACCEPTANCE #10.5 met: `pnpm verify` — 25 files, 0 failures", url: "https://example.invalid/c1" }],
    }),
    rec({ number: 11, body: "Remainder of #10." }),
    rec({ number: 12, state: "CLOSED", body: "closed" }),
    rec({ number: 20, body: "no criteria here at all" }),
  ];
  const lookup: IssueLookup = (n, repo) => (repo ? undefined : records.find((r) => r.number === n));

  // A line is compared whole unless the expectation is `{ starts }`, which is for the one diagnostic
  // that runs to several hundred characters of guidance after the part that identifies it.
  const expectRendered = (actual: string, expected: (string | { starts: string })[]): void => {
    const lines = actual.split("\n");
    expect(lines).toHaveLength(expected.length);
    expected.forEach((want, i) => {
      if (typeof want === "string") expect(lines[i], `line ${i + 1}`).toBe(want);
      else expect(lines[i]!.startsWith(want.starts), `line ${i + 1}: ${lines[i]!.slice(0, 120)}`).toBe(true);
    });
  };

  it("names every gate, venue, criterion, remainder and verdict, in order, for a PR that fails several ways at once", () => {
    const body = [
      "Closes #10",
      "Closes #20",
      "Closes #99",
      "",
      "ACCEPTANCE #10.1 met: `pnpm verify` — 25 files, 0 failures",
      "ACCEPTANCE #10.2 split: #11",
      "ACCEPTANCE #10.3 relayed: should the gate read commit messages?",
      "ACCEPTANCE #10.4 ruled-unmet: operator @jharvieux — declined",
      "ACCEPTANCE #20 no-stated-criteria: a docs tidy-up",
      "ACCEPTANCE #10.1 met: dup",
      "remainder: #12",
      "remainder: #404",
    ].join("\n");
    expectRendered(formatAcceptance(checkAcceptance(body, lookup)), [
      "● Gate 1 (acceptance criteria, #1315): 3 closing reference(s) — #10, #20, #99.",
      "● Gate 2 (remainder liveness, #1316): 3 deferral reference(s) — remainder #12, remainder #404, remainder #11.",
      "",
      "ℹ 2 venues supplied disposition lines and are read CUMULATIVELY — the PR body, #10 comment 1. A criterion may be dispositioned exactly once ACROSS ALL of them.",
      "ℹ NOT ASSESSED  no checkout supplied, so `met` evidence was checked for SHAPE only — a cited path, `pnpm` script or test title was not confirmed to exist.",
      "✗ #10: 4/5 criteria dispositioned (from the acceptance-section)",
      "    ℹ 1 nested bullet(s) folded into their parent criterion — read as elaboration, not separately dispositioned",
      "    ✗ 10.1 [—] the first criterion, stated at a length that runs well past the one hundred and ten characters the report keep",
      { starts: "        ✗ #10.1 is mapped 2 times — the PR body, line 5; the PR body, line 10 — and a criterion takes exactly one disposition." },
      "    ✓ 10.2 [split] second",
      "    ✗ 10.3 [relayed] third",
      "        ✗ `relayed` but #10 carries no comment containing a question — record the question ON THE ISSUE, where the operator reads it, not in this PR body",
      "    ✗ 10.4 [ruled-unmet] fourth",
      "        ℹ OPERATOR-RULED UNMET (#1791): dispositioned for conservation, explicitly NOT DELIVERED and never counted as `met`",
      "        ✗ `ruled-unmet` carries a ruling of 8 characters — state what the operator declined or retired, not only who ruled",
      "    ✓ 10.5 [met] fifth",
      "✓ #20: 0/0 criteria dispositioned (from the issue's absent criteria)",
      "    no-stated-criteria: a docs tidy-up",
      "✗ #99: #99 does not exist — a closing keyword pointing at nothing",
      "✗ remainder #12",
      "    ✓ exists: #12 exists",
      "    ✗ open: #12 is CLOSED — deferring to a closed issue is indistinguishable in outcome from not deferring at all (#715 → #161, which had closed nine minutes earlier)",
      "    ✗ cross-linked: none of #10, #20, #99 references #12 in its body or comments — comment the cross-link on the original so the deferral is discoverable from the issue, not only from this PR",
      "✗ remainder #404",
      "    ✗ exists: #404 does not exist — the deferral points at nothing",
      "    ℹ open: cannot read the state of an issue that does not exist",
      "    ℹ cross-linked: cannot cross-link to an issue that does not exist",
      "✗ remainder #11 (split out of #10)",
      "    ✓ exists: #11 exists",
      "    ✓ open: #11 is OPEN",
      "    ✗ cross-linked: none of #10 references #11 in its body or comments — comment the cross-link on the original so the deferral is discoverable from the issue, not only from this PR",
      "",
      "✗ acceptance conservation FAILED — an issue would close with a criterion this PR did not account for; and a deferral points at an issue that is closed or does not exist, which is indistinguishable in outcome from not deferring at all.",
    ]);
  });

  it("states a green no-op's reason for each gate", () => {
    expectRendered(formatAcceptance(checkAcceptance("Fixes https://github.com/o/r/pull/3\n", lookup)), [
      "○ Gate 1 (acceptance criteria, #1315): NO-OP — this PR body carries no closing keyword, so no issue closes on merge and there are no criteria to conserve.",
      "○ Gate 2 (remainder liveness, #1316): NO-OP — no `remainder:` line, no `follow-up:` line and no `split` disposition, so nothing is deferred to another issue.",
      "✓ nothing for either gate to assert on this PR.",
    ]);
  });

  it("reports a near-miss line by line number and quoted text, and an unmapped criterion with the line to add", () => {
    expectRendered(formatAcceptance(checkAcceptance("Closes #10\nACCEPTANCE #10.1 split\nACCEPTANCE #10.2 met —  bad", lookup)), [
      "● Gate 1 (acceptance criteria, #1315): 1 closing reference(s) — #10.",
      "○ Gate 2 (remainder liveness, #1316): NO-OP — no `remainder:` line, no `follow-up:` line and no `split` disposition, so nothing is deferred to another issue.",
      "",
      "✗ the PR body, line 2: malformed ACCEPTANCE line — `ACCEPTANCE #10.1 split` carries no detail after the colon, and an empty detail is an unmapped bullet with a label on it. Got: ACCEPTANCE #10.1 split",
      "✗ the PR body, line 3: malformed ACCEPTANCE line — the verdict is separated from its evidence by a dash (`—`); the grammar needs a COLON and nothing else. Write `ACCEPTANCE #10.2 met: bad`. Got: ACCEPTANCE #10.2 met —  bad",
      "ℹ NOT ASSESSED  no checkout supplied, so `met` evidence was checked for SHAPE only — a cited path, `pnpm` script or test title was not confirmed to exist.",
      "✗ #10: 1/5 criteria dispositioned (from the acceptance-section)",
      "    ℹ 1 nested bullet(s) folded into their parent criterion — read as elaboration, not separately dispositioned",
      "    ✗ 10.1 [—] the first criterion, stated at a length that runs well past the one hundred and ten characters the report keep",
      "        ✗ UNMAPPED — no disposition. Add `ACCEPTANCE #10.1 <met|split|relayed|ruled-unmet>: <detail>`",
      "    ✗ 10.2 [—] second",
      "        ✗ UNMAPPED — no disposition. Add `ACCEPTANCE #10.2 <met|split|relayed|ruled-unmet>: <detail>`",
      "    ✗ 10.3 [—] third",
      "        ✗ UNMAPPED — no disposition. Add `ACCEPTANCE #10.3 <met|split|relayed|ruled-unmet>: <detail>`",
      "    ✗ 10.4 [—] fourth",
      "        ✗ UNMAPPED — no disposition. Add `ACCEPTANCE #10.4 <met|split|relayed|ruled-unmet>: <detail>`",
      "    ✓ 10.5 [met] fifth",
      "",
      "✗ acceptance conservation FAILED — a disposition line is malformed or refused; and an issue would close with a criterion this PR did not account for.",
    ]);
  });
});
