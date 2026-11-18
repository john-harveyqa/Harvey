// #1237 — the seams between the parser, the verdict and the report in src/acceptance-conservation.ts.
//
// The grammar file pins what each line shape means; this one pins what the gate does with the parse:
// which dispositions belong to which issue, how duplicate references and remainders collapse, what a
// criterion's problem says, and what the close-path report reports. Each case is an input on which
// the neighbouring behavior (a dropped filter, an inverted comparison, a lost separator) produces a
// visibly different verdict, count or sentence.

import { describe, expect, it } from "vitest";
import {
  checkAcceptance,
  checkClosedIssue,
  closeSelftestCases,
  evidenceProblems,
  formatAcceptance,
  formatClosedIssue,
  issueDoesNotExist,
  parseAcceptanceCriteria,
  parseBody,
  seedBareEvidence,
  seedDropDisposition,
  selftestCases,
  supersedingAcceptanceComments,
  SELFTEST_LOOKUP,
  SELFTEST_WORLD,
  unbacktickedPnpmReferences,
  type IssueLookup,
  type IssueRecord,
} from "./acceptance-conservation.js";

const rec = (o: Partial<IssueRecord> & { number: number }): IssueRecord => ({ state: "OPEN", body: "", comments: [], ...o });
const cmt = (...bodies: string[]) => bodies.map((body, i) => ({ body, url: `https://example.invalid/c${i + 1}` }));
const lookupOf = (...records: IssueRecord[]): IssueLookup => (n, repo) => (repo ? undefined : records.find((r) => r.number === n));
const TWO = "## Acceptance\n- first\n- second\n";

describe("which dispositions belong to which issue (#1237)", () => {
  const lookup = lookupOf(rec({ number: 10, body: TWO }), rec({ number: 11, body: TWO }));

  it("maps a disposition only to the issue it names, so a neighbour's line never satisfies a criterion", () => {
    const body = "Closes #10\nCloses #11\nACCEPTANCE #11.1 met: src/a.ts:1 now throws\nACCEPTANCE #11.2 met: src/b.ts:2 now throws";
    const [ten, eleven] = checkAcceptance(body, lookup).issues;
    expect(ten!.criteria.map((c) => c.disposition)).toEqual([undefined, undefined]);
    expect(ten!.ok).toBe(false);
    expect(eleven!.criteria.map((c) => c.disposition)).toEqual(["met", "met"]);
    expect(eleven!.ok).toBe(true);
  });

  it("refuses criterion number 0 and one past the end, naming the criteria it parsed truncated at 90 characters", () => {
    const long = "x".repeat(120);
    const l = lookupOf(rec({ number: 10, body: `## Acceptance\n- ${long}\n- second\n` }));
    for (const index of [0, 3]) {
      const [problem] = checkAcceptance(`Closes #10\nACCEPTANCE #10.${index} met: src/a.ts:1 now throws`, l).issues[0]!.problems;
      expect(problem).toContain(`disposition names criterion #10.${index}, but #10 states 2.`);
      expect(problem).toContain(`1. ${"x".repeat(90)}  |  2. second`);
      expect(problem).not.toContain("x".repeat(91));
    }
    expect(checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: src/a.ts:1 now throws\nACCEPTANCE #10.2 met: src/b.ts:2 now throws", l).issues[0]!.problems).toEqual([]);
  });

  it("a malformed line alone fails the whole report even when every issue verdict is clean", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- only\n" }));
    const report = checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: src/a.ts:1 now throws\nACCEPTANCE #10.1 met:", l);
    expect(report.issues.every((i) => i.ok)).toBe(true);
    expect(report.parseErrors).toHaveLength(1);
    expect(report.ok).toBe(false);
    // 254-R2-1: every issue verdict is clean here, so the cause is the malformed line, not an unaccounted criterion.
    expect(formatAcceptance(report).split("\n").at(-1)).toBe("✗ acceptance conservation FAILED — a disposition line is malformed or refused.");
  });

  it("an issue with no criteria and a too-short declared bar fails with the count, and an adequate bar passes", () => {
    const l = lookupOf(rec({ number: 20, body: "no criteria here" }));
    const short = checkAcceptance("Closes #20\nACCEPTANCE #20 no-stated-criteria: eleven char", l).issues[0]!;
    expect(short.problems).toEqual(["#20 no-stated-criteria names a bar of 11 characters — say what the bar actually was"]);
    expect(short.ok).toBe(false);
    expect(short.noStatedCriteria).toBe("eleven char");
    const padded = checkAcceptance("Closes #20\nACCEPTANCE #20 no-stated-criteria:   twelve chars!   ", l).issues[0]!;
    expect(padded.problems).toEqual([]);
    expect(padded.ok).toBe(true);
    expect(checkAcceptance("Closes #20", l).issues[0]!.problems[0]).toContain("#20 states no acceptance criteria");
  });

  it("an issue that does not exist reports an empty criteria source and says so", () => {
    const issue = checkAcceptance("Closes #404", lookupOf()).issues[0]!;
    expect(issue).toMatchObject({ exists: false, source: "none", criteria: [], nestedFolded: 0, supersedingComments: [], ok: false });
    expect(issue.problems).toEqual(["#404 does not exist — a closing keyword pointing at nothing"]);
  });

  it("a split that names no number is Gate 1's failure and Gate 2's disclosed no-op, counted correctly", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- a\n- b\n- c\n" }), rec({ number: 11, body: "r" }));
    const rendered = (splits: string[]) => formatAcceptance(checkAcceptance(["Closes #10", ...splits].join("\n"), l)).split("\n")[1];
    expect(rendered(["ACCEPTANCE #10.1 split: moved elsewhere"])).toBe("○ Gate 2 (remainder liveness, #1316): NO-OP — 1 `split` disposition(s) yield no remainder issue (none names one, or the rule in the error below refuses the row), so there is no remainder whose liveness could be checked. The error below fails them.");
    expect(rendered(["ACCEPTANCE #10.1 split: moved elsewhere", "ACCEPTANCE #10.2 split: moved too"])).toContain("— 2 `split` disposition(s) yield no remainder issue");
    // A numbered split is not counted as numberless, and a bare remainder line is not a split.
    expect(rendered(["ACCEPTANCE #10.1 split: #11", "ACCEPTANCE #10.2 split: moved elsewhere"])).toBe("● Gate 2 (remainder liveness, #1316): 1 deferral reference(s) — remainder #11.");
    expect(rendered(["remainder: #11", "ACCEPTANCE #10.2 split: moved elsewhere"])).toBe("● Gate 2 (remainder liveness, #1316): 1 deferral reference(s) — remainder #11.");
    // A declared follow-up (#1048) is a deferral reference too, named by its kind.
    expect(rendered(["follow-up: #11", "ACCEPTANCE #10.2 split: moved elsewhere"])).toBe("● Gate 2 (remainder liveness, #1316): 1 deferral reference(s) — follow-up #11.");
    expect(rendered(["ACCEPTANCE #10.1 met: src/a.ts:1 now throws"])).toContain("no `remainder:` line, no `follow-up:` line and no `split` disposition");
  });
});

describe("closing references and remainders collapse the way the merge would (#1237)", () => {
  it("keeps references to different repositories apart even when the issue number is the same", () => {
    expect(parseBody("Closes a/b#5\nCloses c/d#5\nCloses a/b#5").closes.map((c) => c.ref)).toEqual(["a/b#5", "c/d#5"]);
    expect(parseBody("Closes a/b#5\nCloses A/B#5").closes).toHaveLength(1);
    expect(parseBody("Closes #5\nCloses a/b#5").closes).toHaveLength(2);
  });

  it("merges a Development-sidebar close with a keyword close of the same issue, once", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- only\n" }));
    const report = checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: src/a.ts:1 now throws", l, undefined, undefined, { linkedCloses: [{ number: 10, ref: "#10" }] });
    expect(report.closes).toHaveLength(1);
    expect(report.issues).toHaveLength(1);
    const another = checkAcceptance("Closes #10", l, undefined, undefined, { linkedCloses: [{ number: 10, repo: "o/r", ref: "o/r#10" }] });
    expect(another.closes).toHaveLength(2);
  });

  it("reads one remainder repeated in two venues as one, and a split and a bare line for the same number as two", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- a\n", comments: cmt("remainder: #11 as well, see #11") }), rec({ number: 11, body: "r" }));
    const same = checkAcceptance("Closes #10\nremainder: #11\nACCEPTANCE #10.1 met: src/a.ts:1 now throws", l);
    expect(same.remainders.map((r) => [r.remainder, r.original])).toEqual([[11, undefined]]);
    const both = checkAcceptance("Closes #10\nremainder: #11\nACCEPTANCE #10.1 split: #11", l);
    expect(both.remainders.map((r) => [r.remainder, r.original])).toEqual([[11, undefined], [11, 10]]);
  });

  it("a `met` that mentions an issue number does not become a remainder, only a `split` does", () => {
    expect(parseBody("ACCEPTANCE #1.1 met: fixed in #5 and #6").remainders).toEqual([]);
    expect(parseBody("ACCEPTANCE #1.1 relayed: see #5").remainders).toEqual([]);
    expect(parseBody("ACCEPTANCE #1.1 split: #5").remainders).toHaveLength(1);
  });

  it("the wrap hint attaches to the line BEFORE the prose, not the line after it, and a disposition carries no hint key at all without one", () => {
    const [d] = parseBody("prose before\nACCEPTANCE #1.1 met: x").dispositions;
    expect(d).toBeDefined();
    expect("wrappedInto" in d!).toBe(false);
    expect("wrappedInto" in parseBody("ACCEPTANCE #1.1 met: x\nmore prose").dispositions[0]!).toBe(true);
  });

  it("trims the trailing spaces of a malformed line out of the quoted text, and of a good one out of its detail", () => {
    expect(parseBody("ACCEPTANCE #1.1 met —   ").parseErrors[0]!.endsWith("Got: ACCEPTANCE #1.1 met —")).toBe(true);
    expect(parseBody("  - ACCEPTANCE #1.1 met: detail here   ").dispositions[0]!.detail).toBe("detail here");
    expect(parseBody("ACCEPTANCE #1 no-stated-criteria:   the bar   ").noCriteria[0]!.bar).toBe("the bar");
  });

  it("reads multi-digit issue and criterion numbers in every near-miss diagnostic", () => {
    expect(parseBody("ACCEPTANCE #10.12 no-stated-criteria: x").parseErrors[0]).toContain("`#10.12` cannot carry it. Write `ACCEPTANCE #10 no-st");
    expect(parseBody("ACCEPTANCE #10.12 done: x").parseErrors[0]).toContain("`done` is not a disposition");
    expect(parseBody("ACCEPTANCE  #10  .12 done: x").parseErrors[0]).toContain("expected `ACCEPTANCE #<issue>.<n>");
    expect(parseBody("ACCEPTANCE   #1.1   done: x").parseErrors[0]).toContain("`done` is not a disposition");
    expect(parseBody("ACCEPTANCE #1.1 met by - hand: x").parseErrors[0]).toContain("must be followed by `: <detail>` with nothing between the verdict and the colon");
    expect(parseBody("ACCEPTANCE #1.1 met by hand:").parseErrors[0]).toContain("must be followed by `: <detail>`");
    expect(parseBody("ACCEPTANCE #1.1 met  (note) :  detail").parseErrors[0]).toContain("Write `ACCEPTANCE #1.1 met: detail` and fold \"note\" into the detail");
    expect(parseBody("ACCEPTANCE #1.1 met (note)detail").parseErrors[0]).toContain("Write `ACCEPTANCE #1.1 met: detail`");
    expect(parseBody("ACCEPTANCE #1.1 met (note) : ").parseErrors[0]).toContain("Write `ACCEPTANCE #1.1 met: <detail>` and fold");
    expect(parseBody("ACCEPTANCE #1.1 met (a)(b): x").parseErrors[0]).toContain('fold "a" into the detail');
  });

  it("explains an unmapped bullet's wrapped evidence only when the evidence failed", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- one\n" }));
    const wrappedFail = checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: done\nand then some more words on a second line", l).issues[0]!.criteria[0]!.problems;
    expect(wrappedFail).toHaveLength(2);
    expect(wrappedFail[1]).toBe('the evidence was TRUNCATED AT A LINE BREAK — the PR body, line 2 is read to its end and line 3 ("and then some more words on a second line") is NOT joined to it. Put the whole disposition on one line');
    const long = `${"w".repeat(100)}`;
    const trunc = checkAcceptance(`Closes #10\nACCEPTANCE #10.1 met: done\n${long}`, l).issues[0]!.criteria[0]!.problems[1]!;
    expect(trunc).toContain(`("${"w".repeat(70)}")`);
    expect(checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: src/a.ts:1 now throws\nand a trailing prose line", l).issues[0]!.criteria[0]!.problems).toEqual([]);
  });

  it("states a ruled-unmet ruling's length trimmed, and reads a bare `issueDoesNotExist` phrase in either article form", () => {
    expect(issueDoesNotExist("Could not resolve to an issue with the number 5")).toBe(true);
    expect(issueDoesNotExist("could not resolve to a pull request with the number 5")).toBe(true);
    expect(issueDoesNotExist("Could not resolve to an Issue")).toBe(true);
    expect(issueDoesNotExist("Could not resolve to an issues")).toBe(false);
  });
});

describe("evidence checking edge cases that decide a verdict (#1237)", () => {
  const world = { topLevelEntries: new Set(["src", "package.json"]), pathExists: (p: string) => p === "src/real.ts", scripts: new Set(["verify"]), testNames: new Set(["a real title that is quoted here"]) };

  it("holds only slash-bearing paths under a known top-level directory to the checkout, and a root file is left alone", () => {
    expect(evidenceProblems("package.json:5 now has the field", world)).toEqual([]);
    expect(evidenceProblems("src/real.ts:5 now has the field", world)).toEqual([]);
    expect(evidenceProblems("src/gone.ts:5 now has the field", world)).toEqual([expect.stringContaining("`src/gone.ts`, which does not exist")]);
    expect(evidenceProblems("elsewhere/gone.ts:5 now has the field", world)).toEqual([]);
  });

  it("lists every shape by name in the refusal, with the world's own qualifier only when a world was supplied", () => {
    const shapes = "a backticked command, path or identifier, a command, a file path, a quoted test name, a commit sha";
    expect(evidenceProblems("twelve chars", undefined)[0]).toContain(`names none of: ${shapes}. An assertion`);
    expect(evidenceProblems("twelve chars", world)[0]).toContain(`names none of: ${shapes} (a quoted span counts only when the suite contains that test title). An assertion`);
  });

  it("matches a quoted title against a real one only as a whole or up to a word boundary", () => {
    expect(evidenceProblems('see "a real title that is quoted here" ok', world)).toEqual([]);
    expect(evidenceProblems('see "a real title that is" for it', world)).toEqual([]);
    expect(evidenceProblems('see "a real title that is quo" for it', world)).toEqual([expect.stringContaining("names none of")]);
    const two = { ...world, testNames: new Set(["unrelated title one", "a real title that is quoted here"]) };
    expect(evidenceProblems('see "a real title that is" for it', two)).toEqual([]);
    expect(evidenceProblems('see "a real title that is quoted here" for it', { ...world, testNames: new Set(["a real title that is quoted here"]) })).toEqual([]);
  });

  it("splits a backticked command on any run of whitespace and a prose citation from the pnpm word onward", () => {
    const w = { ...world, scripts: new Set(["verify"]) };
    expect(evidenceProblems("`pnpm  nope-script` — done", w)).toEqual([expect.stringContaining("`pnpm nope-script`, which is not a script")]);
    expect(evidenceProblems("`pnpm\tnope-script` — done", w)).toEqual([expect.stringContaining("`pnpm nope-script`")]);
    expect(evidenceProblems("first we ran things then pnpm run nope-script today", w)).toEqual([expect.stringContaining("`pnpm nope-script`")]);
    expect(evidenceProblems("pnpm  run  nope-script  today ok", w)).toEqual([expect.stringContaining("`pnpm nope-script`")]);
    expect(unbacktickedPnpmReferences("see this. pnpm run missing-one then pnpm run missing-two")).toEqual([
      { name: "missing-one", explicitRun: true },
      { name: "missing-two", explicitRun: true },
    ]);
  });

  it("does not throw on a pnpm invocation that ends in flags, and reads only well-formed script tokens", () => {
    const w = { ...world };
    expect(evidenceProblems("`pnpm --silent` — ran it ok", w)).toEqual([]);
    expect(evidenceProblems("`pnpm -r` — ran it ok today", w)).toEqual([]);
    expect(unbacktickedPnpmReferences("pnpm --silent")).toEqual([]);
    expect(evidenceProblems("`pnpm ?bad` — ran it ok today", w)).toEqual([]);
    expect(evidenceProblems("`pnpm !!x` — ran it ok today", w)).toEqual([]);
    expect(unbacktickedPnpmReferences("pnpm missing-x.y")).toEqual([]);
    expect(unbacktickedPnpmReferences("pnpm missing-x..")).toEqual([{ name: "missing-x", explicitRun: false }]);
    expect(unbacktickedPnpmReferences("pnpm run missing-y;;")).toEqual([{ name: "missing-y", explicitRun: true }]);
  });
});

describe("what the report says for the rest of the verdict shapes (#1237)", () => {
  it("pins the verdict line of a clean PR, so a green run says why it is green", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- only\n" }));
    const out = formatAcceptance(checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: src/a.ts:1 now throws", l));
    expect(out.split("\n").at(-1)).toBe("✓ every acceptance bullet of every issue this PR closes is mapped, and every remainder is live.");
    expect(out).toContain("✓ #10: 1/1 criteria dispositioned (from the acceptance-section)");
    expect(out).toContain("    ✓ 10.1 [met] only");
  });

  it("discloses a closing reference no lookup can read, without calling it a no-op", () => {
    const url = "https://github.com/orgs/acme/projects/1/issues/5";
    const lines = formatAcceptance(checkAcceptance(`Closes ${url}`, lookupOf())).split("\n");
    expect(lines[0]).toBe("● Gate 1 (acceptance criteria, #1315): 1 closing reference(s), none of which resolve to an issue this gate can read — see the NOT ASSESSED row(s) below.");
    expect(lines.some((l) => l.startsWith(`ℹ NOT ASSESSED  closing reference \`${url}\` resolves to neither`))).toBe(true);
  });

  it("joins the problems of an issue that does not exist with a semicolon and renders a criterion's problems under it", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- one\n" }));
    const out = formatAcceptance(checkAcceptance("Closes #10\nClosed #404\nACCEPTANCE #10.1 met: done", l)).split("\n");
    expect(out).toContain("✗ #404: #404 does not exist — a closing keyword pointing at nothing");
    expect(out.some((line) => line.startsWith("        ✗ `met` carries a bare assertion"))).toBe(true);
  });

  it("renders a superseded relay, a ruled-unmet retirement, and a moved bar with the retired line quoted to 70 characters", () => {
    const longRelay = `${"relay detail ".repeat(8)}?`;
    const l = lookupOf(
      rec({
        number: 10,
        body: "## Acceptance\n- one\n- two\n",
        comments: cmt(`ACCEPTANCE #10.1 relayed: ${longRelay}`, `Question: is this fine?`, "## Revised acceptance\n- new one\n- new two"),
      }),
    );
    const out = formatAcceptance(checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: src/a.ts:1 now throws\nACCEPTANCE #10.2 ruled-unmet: operator @jharvieux — declined for good reasons", l));
    expect(out).toContain(`        ℹ RELAY COMPLETED (#1753): this \`met\` supersedes the \`relayed\` line at #10 comment 1, line 1 ("${longRelay.slice(0, 70)}") — the older line is retired, not a duplicate, and this is the`);
    expect(out).not.toContain(longRelay.slice(0, 71));
    expect(out).toContain("        ℹ OPERATOR-RULED UNMET (#1791): dispositioned for conservation, explicitly NOT DELIVERED and never counted as `met`");
    expect(out).toContain('    ⚠ THE BAR MAY HAVE MOVED (#1603): #10 carries a comment with its own acceptance list — 2 bullet(s) under "Revised acceptance" — at https://example.invalid/c3');
    expect(out).toContain("        The 2 criteria graded above come from the issue BODY and nothing else. The convention (#1603): a revision belongs in the issue BODY, which is the graded surface — edit it there. If you cannot, disposition against the revised list and say in the PR body which list you graded. Falsifier for the convention: `tools/harvey-tsx src/cli/superseded-acceptance-census.ts` — any NEW flagged comment on an issue closed after 2026-07-31 is the convention not being followed.");
    const terminated = checkAcceptance("Closes #10\nACCEPTANCE #10.1 ruled-unmet: operator @jharvieux — the relay is ruled out entirely\nACCEPTANCE #10.2 met: src/a.ts:1 now throws", l);
    expect(formatAcceptance(terminated)).toContain(`        ℹ RELAY TERMINATED AS RULED-UNMET (#1791): this operator ruling supersedes the \`relayed\` line at #10 comment 1, line 1 ("${longRelay.slice(0, 70)}")`);
  });

  it("indents each problem under its issue, and checks every remainder condition's mark", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- one\n" }), rec({ number: 11, body: "see #10" }));
    const out = formatAcceptance(checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: src/a.ts:1 now throws\nACCEPTANCE #10.1 met: src/b.ts:2 again", l)).split("\n");
    expect(out.some((line) => line.startsWith("        ✗ #10.1 is mapped 2 times"))).toBe(true);
    const nested = checkAcceptance("Closes #404", lookupOf(rec({ number: 10, body: "## Acceptance\n- x\n" })), undefined, undefined);
    expect(formatAcceptance(nested)).toContain("✗ #404: #404 does not exist");
  });
});

describe("remainder liveness — status, detail and cross-link wording (#1237)", () => {
  const withCloses = (body: string, ...records: IssueRecord[]) => checkAcceptance(body, lookupOf(...records));

  it("a remainder that does not exist leaves the other two conditions not assessed, with the reason for each", () => {
    const [rem] = withCloses("remainder: #404").remainders;
    expect(rem!.conditions.map((c) => [c.name, c.status])).toEqual([["exists", "fail"], ["open", "not-assessed"], ["cross-linked", "not-assessed"]]);
    expect(rem!.conditions[1]!.detail).toBe("cannot read the state of an issue that does not exist");
    expect(rem!.conditions[2]!.detail).toBe("cannot cross-link to an issue that does not exist");
    expect(rem!.ok).toBe(false);
  });

  it("a bare remainder on a PR that closes nothing is not assessed for the cross-link, and says why", () => {
    const [rem] = withCloses("remainder: #11", rec({ number: 11, body: "x" })).remainders;
    expect(rem!.conditions.map((c) => [c.name, c.status])).toEqual([["exists", "pass"], ["open", "pass"], ["cross-linked", "not-assessed"]]);
    expect(rem!.conditions[2]!.detail).toBe("this PR closes no issue, so there is no original to cross-link from");
    expect(rem!.ok).toBe(true);
  });

  it("finds the remainder number in the original's body, and in a comment, and not across the join between them", () => {
    const body = "Closes #10\nremainder: #5";
    const hit = (original: IssueRecord) => withCloses(body, original, rec({ number: 5, body: "r" })).remainders[0]!.conditions[2]!;
    expect(hit(rec({ number: 10, body: "see #5 for the rest" })).status).toBe("pass");
    expect(hit(rec({ number: 10, body: "x", comments: cmt("tracked in #5") })).status).toBe("pass");
    // A body ending in `#5` followed by a comment starting `6` is `#5\n6`, not `#56`; the other way round is also two things.
    expect(hit(rec({ number: 10, body: "ends with #5", comments: cmt("6 is next") })).status).toBe("pass");
    expect(hit(rec({ number: 10, body: "x", comments: cmt("#50 is unrelated") })).status).toBe("fail");
    expect(hit(rec({ number: 10, body: "x", comments: cmt("see #5x") })).status).toBe("fail");
  });

  it("names every original that references the remainder, comma-separated", () => {
    const l = lookupOf(rec({ number: 10, body: "mentions #5" }), rec({ number: 11, body: "also mentions #5" }), rec({ number: 12, body: "nothing" }), rec({ number: 5, body: "r" }));
    const [rem] = checkAcceptance("Closes #10\nCloses #11\nCloses #12\nremainder: #5", l).remainders;
    expect(rem!.conditions[2]).toEqual({ name: "cross-linked", status: "pass", detail: "#10, #11 references #5" });
    const [lone] = checkAcceptance("Closes #12\nCloses #13\nremainder: #5", lookupOf(rec({ number: 12, body: "nothing" }), rec({ number: 13, body: "none" }), rec({ number: 5, body: "r" }))).remainders;
    expect(lone!.conditions[2]!.detail).toContain("none of #12, #13 references #5 in its body or comments");
  });
});

describe("the close-path report and the self-test fixtures' own plumbing (#1237)", () => {
  it("reports exactly which surfaces each close case read and which supplied a disposition", () => {
    const surfaces: Record<string, { read: string[]; contributed: string[] }> = {
      "BARE CLICK, no disposition anywhere — the #743 shape": { read: ["#9001 comment 1", "#9001 comment 2"], contributed: [] },
      "BARE CLICK with the dispositions recorded as issue comments": { read: ["#9001 comment 1", "#9001 comment 2", "#9001 comment 3", "#9001 comment 4", "#9001 comment 5"], contributed: ["#9001 comment 3", "#9001 comment 4", "#9001 comment 5"] },
      "DEVELOPMENT SIDEBAR — a linked PR whose body carries no closing keyword and no dispositions": { read: ["linked PR #9100", "#9001 comment 1", "#9001 comment 2"], contributed: [] },
      "DEVELOPMENT SIDEBAR with the dispositions in the linked PR's body": { read: ["linked PR #9100", "#9001 comment 1", "#9001 comment 2"], contributed: ["linked PR #9100"] },
      "a partial record — one criterion mapped, two left unaccounted": { read: ["#9001 comment 1", "#9001 comment 2", "#9001 comment 3"], contributed: ["#9001 comment 3"] },
      "a `met` hollowed out to a bare assertion in an issue comment": { read: ["#9001 comment 1", "#9001 comment 2", "#9001 comment 3", "#9001 comment 4", "#9001 comment 5"], contributed: ["#9001 comment 3", "#9001 comment 4", "#9001 comment 5"] },
      "the same dispositions in BOTH the linked PR body and an issue comment": { read: ["linked PR #9100", "#9001 comment 1", "#9001 comment 2", "#9001 comment 3", "#9001 comment 4", "#9001 comment 5"], contributed: ["linked PR #9100", "#9001 comment 3", "#9001 comment 4", "#9001 comment 5"] },
      "a near-miss separator — `met —` instead of `met:` in an issue comment": { read: ["#9001 comment 1", "#9001 comment 2", "#9001 comment 3", "#9001 comment 4", "#9001 comment 5"], contributed: ["#9001 comment 4", "#9001 comment 5"] },
      "a relay completed by a later `met` comment — supersession, not a duplicate (#1753)": { read: ["#9001 comment 1", "#9001 comment 2", "#9001 comment 3", "#9001 comment 4", "#9001 comment 5", "#9001 comment 6"], contributed: ["#9001 comment 3", "#9001 comment 4", "#9001 comment 5", "#9001 comment 6"] },
      "a relay terminated by an attributed `ruled-unmet` comment — dispositioned but not delivered (#1791)": { read: ["#9001 comment 1", "#9001 comment 2", "#9001 comment 3", "#9001 comment 4", "#9001 comment 5", "#9001 comment 6"], contributed: ["#9001 comment 3", "#9001 comment 4", "#9001 comment 5", "#9001 comment 6"] },
      "an unattributed `ruled-unmet` comment — an author cannot retire their own criterion (#1791)": { read: ["#9001 comment 1", "#9001 comment 2", "#9001 comment 3", "#9001 comment 4", "#9001 comment 5", "#9001 comment 6"], contributed: ["#9001 comment 3", "#9001 comment 4", "#9001 comment 5", "#9001 comment 6"] },
      "a bot-opened tracking issue is not assessed": { read: ["#9001 comment 1", "#9001 comment 2"], contributed: [] },
    };
    for (const c of closeSelftestCases()) {
      const r = checkClosedIssue(c.input, c.lookup, undefined, SELFTEST_WORLD);
      expect({ read: r.surfacesRead, contributed: r.contributed }, c.name).toEqual(surfaces[c.name]);
      expect(r.issue).toBe(9001);
    }
  });

  it("serves the fixture lookup per case: only #9001 gains comments or linked PRs, every other issue is the plain record", () => {
    for (const c of closeSelftestCases()) {
      for (const n of [9002, 9003, 9004, 9005, 9006, 9007]) {
        const plain = SELFTEST_LOOKUP(n)!;
        expect(c.lookup(n), `${c.name} #${n}`).toEqual(plain);
      }
      expect(c.lookup(9999), c.name).toBeUndefined();
    }
    const sidebar = closeSelftestCases().find((c) => c.name.startsWith("DEVELOPMENT SIDEBAR —"))!;
    expect(sidebar.lookup(9001)!.linkedPrs).toEqual([{ ref: "#9100", body: "Refactors the seeder. refs #9001" }]);
    const bare = closeSelftestCases().find((c) => c.name.startsWith("BARE CLICK, no"))!;
    expect(bare.lookup(9001)!.linkedPrs).toBeUndefined();
    expect(bare.lookup(9001)!.comments).toHaveLength(2);
  });

  it("the sidebar self-test case names its closing reference in the report, and the fixture world accepts what it should", () => {
    const sidebar = selftestCases().find((c) => c.name.startsWith("a Development-sidebar close"))!;
    expect(sidebar.extras).toEqual({ linkedCloses: [{ number: 9001, ref: "#9001" }] });
    expect(formatAcceptance(checkAcceptance(sidebar.body, SELFTEST_LOOKUP, undefined, SELFTEST_WORLD, sidebar.extras)).split("\n")[0]).toBe("● Gate 1 (acceptance criteria, #1315): 1 closing reference(s) — #9001.");
    expect(evidenceProblems("`pnpm verify` — 25 files, 0 failures", SELFTEST_WORLD)).toEqual([]);
    expect(evidenceProblems('the test "a dropped disposition leaves an UNMAPPED bullet" passes', SELFTEST_WORLD)).toEqual([]);
    expect(evidenceProblems('the test "a different title that is not in the suite" passes', SELFTEST_WORLD)).toEqual([expect.stringContaining("names none of")]);
    expect(evidenceProblems("`pnpm nope-script` — ran it", SELFTEST_WORLD)).toEqual([expect.stringContaining("not a script in package.json")]);
  });

  it("renders the close report for a bare click and for a close that read surfaces, naming them", () => {
    const bare = formatClosedIssue(checkClosedIssue({ issue: 7, authorIsBot: false }, lookupOf(rec({ number: 7, body: "## Acceptance\n- one\n" })), undefined, undefined));
    expect(bare.split("\n")[0]).toBe("Acceptance conservation on close (#1341) — #7");
    expect(bare).toContain("○ No disposition record on any of the 0 surface(s) read — this issue closed with no linked PR and no comments, i.e. a bare click.");
    const commented = formatClosedIssue(checkClosedIssue({ issue: 7, authorIsBot: false }, lookupOf(rec({ number: 7, body: "## Acceptance\n- one\n", comments: cmt("just prose", "more prose") })), undefined, undefined));
    expect(commented).toContain("○ No disposition record on any of the 2 surface(s) read (#7 comment 1, #7 comment 2).");
    const read = formatClosedIssue(checkClosedIssue({ issue: 7, authorIsBot: false }, lookupOf(rec({ number: 7, body: "## Acceptance\n- one\n", comments: cmt("ACCEPTANCE #7.1 met: src/a.ts:1 now throws") })), undefined, undefined));
    expect(read).toContain("● Surfaces read: #7 comment 1.");
    expect(checkClosedIssue({ issue: 7, authorIsBot: false }, lookupOf(), undefined, undefined).surfacesRead).toEqual([]);
    expect(checkClosedIssue({ issue: 7, authorIsBot: true }, lookupOf(), undefined, undefined)).toMatchObject({ contributed: [], surfacesRead: [], ok: true });
    expect(checkClosedIssue({ issue: 7, authorIsBot: false }, lookupOf(rec({ number: 7, body: TWO })), undefined, undefined).report!.closes).toEqual([{ number: 7, ref: "#7" }]);
  });

  it("the seeders find the disposition line through decoration and trailing spaces, and quote the line trimmed", () => {
    const body = "Closes #1\n\n  - ACCEPTANCE #1.1 met: `pnpm verify` — all green   \n- ACCEPTANCE #1.2 split: #2  \nACCEPTANCE #1.3 relayed: asked?   ";
    expect(seedDropDisposition(body)).toEqual({ body: "Closes #1\n\n  - ACCEPTANCE #1.1 met: `pnpm verify` — all green   \n- ACCEPTANCE #1.2 split: #2  ", dropped: "ACCEPTANCE #1.3 relayed: asked?" });
    const hollowed = seedBareEvidence(body);
    expect(hollowed.replaced).toBe("- ACCEPTANCE #1.1 met: `pnpm verify` — all green");
    expect(hollowed.body.split("\n")[2]).toBe("ACCEPTANCE #1.1 met: done");
    const upper = seedBareEvidence("ACCEPTANCE #4.1 MET: `pnpm verify` — all green");
    expect(upper.body).toBe("ACCEPTANCE #4.1 met: done");
  });
});

describe("the remaining seams: boundaries, mixed outcomes and fixture plumbing (#1237)", () => {
  const mapped = "ACCEPTANCE #10.1 met: src/a.ts:1 now throws";
  const one = lookupOf(rec({ number: 10, body: "## Acceptance\n- only\n" }));

  it("accepts a declared bar of exactly twelve characters and refuses eleven, counted after trimming", () => {
    const l = lookupOf(rec({ number: 20, body: "no criteria here" }));
    expect(checkAcceptance("Closes #20\nACCEPTANCE #20 no-stated-criteria: twelve chars", l).issues[0]!.problems).toEqual([]);
    expect(checkAcceptance("Closes #20\nACCEPTANCE #20 no-stated-criteria: eleven char", l).issues[0]!.problems).toHaveLength(1);
  });

  it("an issue that states criteria and ALSO declares none is not ok even with every criterion mapped, and says so under the issue", () => {
    const report = checkAcceptance(`Closes #10\n${mapped}\nACCEPTANCE #10 no-stated-criteria: the bar was something else`, one);
    const issue = report.issues[0]!;
    expect(issue.criteria.every((c) => c.problems.length === 0)).toBe(true);
    expect(issue.problems).toEqual(["#10 declares `no-stated-criteria` but the issue states 1 — the escape hatch is for issues that have none"]);
    expect(issue.ok).toBe(false);
    expect(report.ok).toBe(false);
    expect(formatAcceptance(report)).toContain("    ✗ #10 declares `no-stated-criteria` but the issue states 1 — the escape hatch is for issues that have none");
  });

  it("renders a live remainder with a tick and a dead one with a cross, and each failing gate alone says only its own half", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- only\n", comments: cmt("tracked in #11") }), rec({ number: 11, body: "r" }), rec({ number: 12, state: "CLOSED", body: "r" }));
    const live = formatAcceptance(checkAcceptance(`Closes #10\n${mapped}\nremainder: #11`, l));
    expect(live).toContain("✓ remainder #11\n");
    expect(live.split("\n").at(-1)).toBe("✓ every acceptance bullet of every issue this PR closes is mapped, and every remainder is live.");
    const gate2Only = formatAcceptance(checkAcceptance(`Closes #10\n${mapped}\nremainder: #12`, l));
    expect(gate2Only.split("\n").at(-1)).toBe("✗ acceptance conservation FAILED — a deferral points at an issue that is closed or does not exist, which is indistinguishable in outcome from not deferring at all.");
    const gate1Only = formatAcceptance(checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: done", l));
    expect(gate1Only.split("\n").at(-1)).toBe("✗ acceptance conservation FAILED — an issue would close with a criterion this PR did not account for.");
    const both = formatAcceptance(checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: done\nremainder: #12", l));
    expect(both.split("\n").at(-1)).toContain("did not account for; and a deferral points at");
  });

  it("collapses a remainder named by two different originals into two rows, and the same one repeated into one", () => {
    const l = lookupOf(
      rec({ number: 10, body: "## Acceptance\n- a\n" }),
      rec({ number: 12, body: "## Acceptance\n- b\n" }),
      rec({ number: 11, body: "r" }),
    );
    const report = checkAcceptance("Closes #10\nCloses #12\nACCEPTANCE #10.1 split: #11\nACCEPTANCE #12.1 split: #11", l);
    expect(report.remainders.map((r) => [r.original, r.remainder])).toEqual([[10, 11], [12, 11]]);
  });

  it("keeps a linked close in another repository apart from a same-numbered one in the PR body", () => {
    const report = checkAcceptance("Closes a/b#5", lookupOf(), undefined, undefined, { linkedCloses: [{ number: 5, repo: "c/d", ref: "c/d#5" }] });
    expect(report.closes.map((c) => c.ref)).toEqual(["a/b#5", "c/d#5"]);
  });

  it("never reads a linked-PR venue off a record that has none, even when a PR under test is named", () => {
    const report = checkAcceptance(`Closes #10\n${mapped}`, one, undefined, undefined, { selfPr: "#99" });
    expect(report.ok).toBe(true);
    expect(report.venuesContributing).toEqual(["the PR body"]);
  });

  it("stops at the FIRST heading that announces a moved bar, rather than the last", () => {
    const flagged = checkAcceptance("Closes #10\nACCEPTANCE #10.1 met: src/a.ts:1 now throws", lookupOf(rec({
      number: 10,
      body: "## Acceptance\n- only\n",
      comments: cmt("## Acceptance\n- a\n- b\n\n## Revised acceptance\n- c\n- d\n- e"),
    }))).issues[0]!.supersedingComments;
    expect(flagged).toEqual([{ url: "https://example.invalid/c1", heading: "Acceptance", bullets: 2 }]);
  });

  it("reads a bare `**` verdict with spaces and a banner only at the start of a line, and a box only at the start of a line", () => {
    const flaggedOf = (body: string) => checkAcceptance("Closes #10", lookupOf(rec({ number: 10, body: "## Acceptance\n- only\n", comments: cmt(body) }))).issues[0]!.supersedingComments.length;
    expect(flaggedOf("## Acceptance\n- one ** done\n- two ** done")).toBe(0);
    expect(flaggedOf("## Acceptance\n- one ** nope\n- two ** nope")).toBe(1);
    expect(flaggedOf("see Acceptance conservation (#9) for context\n- [ ] a\n- [ ] b")).toBe(1);
    expect(flaggedOf("** Acceptance conservation (#9) banner\n- [ ] a\n- [ ] b")).toBe(0);
    expect(flaggedOf("text - [ ] a\ntext - [ ] b")).toBe(0);
    expect(flaggedOf("-  [ ]  a\n-  [ ]  b")).toBe(1);
  });

  it("explains an unclosed parenthetical in a near-miss without throwing, and any dash-led rest as the dash defect", () => {
    expect(parseBody("ACCEPTANCE #1.1 met (unclosed: x").parseErrors[0]).toContain("a parenthetical sits between the verdict and the colon, and the grammar allows nothing there. Write `ACCEPTANCE #1.1 met: <detail>`. Got:");
    expect(parseBody("ACCEPTANCE #1.1 met —x").parseErrors[0]).toContain("Write `ACCEPTANCE #1.1 met: x`");
  });

  it("holds a next line of indented structure, or prose merely CONTAINING a disposition or closing word, to the right side of the wrap hint", () => {
    const wrapped = (next: string) => parseBody(`ACCEPTANCE #1.1 met: x\n${next}`).dispositions[0]!.wrappedInto;
    for (const structure of ["  > indented quote", "  | indented table", "   ```", "  # indented heading"]) {
      expect(wrapped(structure), structure).toBeUndefined();
    }
    for (const prose of ["see ACCEPTANCE #1.2 met: inside prose", "also ACCEPTANCE #1.2 mentioned", "first remainder: #4 inside prose"]) {
      expect(wrapped(prose), prose).toBe(prose);
    }
    for (const closing of ["ACCEPTANCE  #1.2 met: x", "close #9", "fix #9", "fixed #9", "fixes #9", "resolve #9", "resolves #9", "resolved #9", "closed #9", "Closes a.b-c/d_e#9", "closes : #9", "FIXES #9"]) {
      expect(wrapped(closing), closing).toBeUndefined();
    }
    // The closing pattern is deliberately unanchored (GitHub acts on a keyword anywhere), so prose containing one is structure too.
    expect(wrapped("and then closes #9 later")).toBeUndefined();
    expect(wrapped("fixer #9")).toBe("fixer #9");
    expect(wrapped("closes9")).toBe("closes9");
    expect(wrapped("closes:#9")).toBe("closes:#9");
  });

  it("reads a command shape separated by several spaces, a pnpm word glued to a code span, and a pnpm token ending a span", () => {
    expect(evidenceProblems("we ran pnpm  foo today")).toEqual([]);
    expect(evidenceProblems("we ran git\tstatus today")).toEqual([]);
    expect(unbacktickedPnpmReferences("pnpm`x`missing-z")).toEqual([{ name: "missing-z", explicitRun: false }]);
  });

  it("serves fixture issues whose bodies carry the structure the controls need", () => {
    const folded = (n: number) => SELFTEST_LOOKUP(n)!.body;
    expect(folded(9001)).toContain("\n  - a nested bullet");
    expect(folded(9004)).toMatch(/^\*\*This one matters\.\*\*$/m);
    expect(SELFTEST_LOOKUP(9007)!.comments.some((c) => c.body.includes("?"))).toBe(true);
    expect(SELFTEST_LOOKUP(9001)!.comments.some((c) => c.body.includes("?"))).toBe(true);
    for (const n of [9001, 9004, 9005, 9006, 9007]) expect(folded(n), `#${n}`).toContain("## Acceptance");
    expect(SELFTEST_LOOKUP(9003)!.state).toBe("CLOSED");
  });

  it("no self-test case is a green no-op: each one closes at least one issue, and each remainder case names its remainder", () => {
    for (const c of selftestCases()) {
      const report = checkAcceptance(c.body, SELFTEST_LOOKUP, undefined, SELFTEST_WORLD, c.extras);
      expect(report.noop, c.name).toBe(false);
      expect(report.closes.length > 0 || report.remainders.length > 0, c.name).toBe(true);
    }
    const closes = (name: string) => {
      const c = selftestCases().find((x) => x.name.startsWith(name))!;
      return checkAcceptance(c.body, SELFTEST_LOOKUP, undefined, SELFTEST_WORLD, c.extras).closes.map((x) => x.number);
    };
    expect(closes("the healthy body passes")).toEqual([9001]);
    expect(closes("a `met` over an earlier `relayed`")).toEqual([9007]);
    expect(closes("an attributed `ruled-unmet`")).toEqual([9007]);
    expect(closes("an unattributed `ruled-unmet`")).toEqual([9007]);
    expect(closes("a `relayed` repeated")).toEqual([9007]);
    expect(closes("the same dispositions in the PR body")).toEqual([9005]);
    expect(closes("a `met` citing a repo path")).toEqual([9001]);
    expect(closes("a `met` citing a `pnpm` script")).toEqual([9001]);
    expect(closes("a `met` whose only sha-shaped")).toEqual([9001]);
    expect(closes("an acceptance section whose bullets")).toEqual([9004]);
    expect(closes("an issue closed by TWO linked PRs")).toEqual([9006]);
  });
});

describe("the neighbours of each grammar expression — one input a loosened expression would wrongly take (#1237)", () => {
  const texts = (body: string) => parseAcceptanceCriteria(body).criteria.map((c) => c.text);

  it("a bold line ends a bold-opened section only when the WHOLE line is bold", () => {
    expect(texts("**Acceptance**\n- one\ntext **x**\n- two")).toEqual(["one", "two"]);
    expect(texts("**Acceptance**\n- one\n**x** tail\n- two")).toEqual(["one", "two"]);
    expect(texts("**Acceptance**\n- one\n**x**tail\n- two")).toEqual(["one", "two"]);
    expect(texts("**Acceptance**\n- one\n**x**\n- not")).toEqual(["one"]);
    expect(texts("**Acceptance**\n- one\n**x**:\n- not")).toEqual(["one"]);
  });

  it("a plain label must be the whole line, with the colon allowed after spaces", () => {
    expect(texts("## Acceptance\n- one\nprose, see: Scope:\n- two")).toEqual(["one", "two"]);
    expect(texts("## Acceptance\n- one\nScope :\n- not")).toEqual(["one"]);
    expect(texts("## Acceptance\n- one\nScope:   \n- not")).toEqual(["one"]);
  });

  it("a bullet starts the line, and tolerates several spaces after its marker and after a checkbox", () => {
    expect(texts("## Acceptance\nsome prose - not a bullet\n- real")).toEqual(["real"]);
    expect(texts("## Acceptance\n-  two spaces")).toEqual(["two spaces"]);
    expect(texts("## Acceptance\n- [ ]  boxed")).toEqual(["boxed"]);
    expect(texts("## Acceptance\n1.  numbered twice spaced")).toEqual(["numbered twice spaced"]);
  });

  it("a checklist item starts the line and tolerates several spaces", () => {
    expect(texts("prose - [ ] not an item\n- [ ] real")).toEqual(["real"]);
    expect(texts("-  [ ]  spaced")).toEqual(["spaced"]);
    expect(texts("  *  [x]  starred")).toEqual(["starred"]);
  });

  it("a no-stated-criteria line starts the line, and takes a bar glued to the colon", () => {
    expect(parseBody("see ACCEPTANCE #7 no-stated-criteria: the bar was this").noCriteria).toEqual([]);
    expect(parseBody("ACCEPTANCE #7 no-stated-criteria:the bar was this").noCriteria[0]!.bar).toBe("the bar was this");
    expect(parseBody("ACCEPTANCE #7 no-stated-criteria:   the bar was this").noCriteria[0]!.bar).toBe("the bar was this");
  });

  it("a ruled-unmet attribution tolerates repeated spaces around its parts and a digit-led login", () => {
    const l = lookupOf(rec({ number: 10, body: "## Acceptance\n- one\n" }));
    const problems = (detail: string) => checkAcceptance(`Closes #10\nACCEPTANCE #10.1 ruled-unmet: ${detail}`, l).issues[0]!.criteria[0]!.problems;
    expect(problems("operator  @jharvieux — the ruling is long enough")).toEqual([]);
    expect(problems("operator @jharvieux  — the ruling is long enough")).toEqual([]);
    expect(problems("operator @jharvieux —  the ruling is long enough")).toEqual([]);
    expect(problems("operator @9lives — the ruling is long enough")).toEqual([]);
    expect(problems("operator @a1b2c — the ruling is long enough")).toEqual([]);
    expect(problems("operator @a-1-b — the ruling is long enough")).toEqual([]);
    expect(problems("operator @a!b — the ruling is long enough")).toEqual([expect.stringContaining("machine-checkable operator attribution")]);
    expect(problems("operator @a b — the ruling is long enough")).toEqual([expect.stringContaining("machine-checkable operator attribution")]);
    expect(problems("operator @jharvieux — the ruling is long enough and goes on")).toEqual([]);
  });

  it("a per-criterion no-stated-criteria is diagnosed through repeated spaces, and only at the start of the line", () => {
    expect(parseBody("ACCEPTANCE  #10.2 no-stated-criteria: x").parseErrors[0]).toContain("`#10.2` cannot carry it");
    expect(parseBody("ACCEPTANCE #10.2  no-stated-criteria: x").parseErrors[0]).toContain("`#10.2` cannot carry it");
    expect(parseBody("see ACCEPTANCE #10.2 no-stated-criteria: x").parseErrors).toEqual([]);
  });

  it("names a moved bar by its heading text without the spaces after the hashes", () => {
    const [hit] = supersedingAcceptanceComments([{ body: "##   Revised acceptance  \n- a\n- b" }]);
    expect(hit!.heading).toBe("Revised acceptance");
  });

  it("a remainder keeps the line number of the line that named it", () => {
    expect(parseBody("a\nb\nremainder: #12").remainders).toEqual([{ kind: "remainder", remainder: 12, line: 3, venue: "the PR body" }]);
    expect(parseBody("a\nb\nfollow-up: #12").remainders).toEqual([{ kind: "follow-up", remainder: 12, line: 3, venue: "the PR body" }]);
    expect(parseBody("a\nACCEPTANCE #1.1 split: #5").remainders[0]).toMatchObject({ remainder: 5, original: 1, line: 2 });
  });

  it("strips a checkbox and its spacing from a disposition line before a comment is judged a disposition record", () => {
    const flagged = (line: string) => supersedingAcceptanceComments([{ body: `## Acceptance\n- a\n- b\n${line}` }]).length;
    expect(flagged("- [x] ACCEPTANCE #1.1 met: src/a.ts:1 now throws")).toBe(0);
    expect(flagged("- [x]  ACCEPTANCE #1.1 met: src/a.ts:1 now throws")).toBe(0);
    expect(flagged("> * [ ] ACCEPTANCE #1.1 met: src/a.ts:1 now throws")).toBe(0);
    // No space after the checkbox is still decoration: the record is read, so the comment is skipped.
    expect(flagged("- [x]ACCEPTANCE #1.1 met: src/a.ts:1 now throws")).toBe(0);
    expect(flagged("- [x] not a record")).toBe(1);
  });

  it("names every surface read, comma-separated, when several were read", () => {
    const l = lookupOf(rec({ number: 7, body: "## Acceptance\n- one\n", comments: cmt("prose", "ACCEPTANCE #7.1 met: src/a.ts:1 now throws") }));
    expect(formatClosedIssue(checkClosedIssue({ issue: 7, authorIsBot: false }, l, undefined, undefined))).toContain("● Surfaces read: #7 comment 1, #7 comment 2.");
  });

  it("the relay self-test cases resolve their first criterion through the completing line, not by accident", () => {
    const criterion = (prefix: string) => {
      const c = selftestCases().find((x) => x.name.startsWith(prefix))!;
      return checkAcceptance(c.body, SELFTEST_LOOKUP, undefined, SELFTEST_WORLD, c.extras).issues[0]!.criteria[0]!;
    };
    expect(criterion("a `met` over an earlier `relayed`")).toMatchObject({ disposition: "met", superseded: { by: { disposition: "met" } } });
    expect(criterion("an attributed `ruled-unmet`")).toMatchObject({ disposition: "ruled-unmet", superseded: { by: { disposition: "ruled-unmet" } } });
    expect(criterion("a `relayed` repeated").disposition).toBeUndefined();
    const unattributed = criterion("an unattributed `ruled-unmet`");
    expect(unattributed.disposition).toBe("ruled-unmet");
    expect(unattributed.problems).toEqual([expect.stringContaining("machine-checkable operator attribution")]);
  });
});
