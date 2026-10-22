import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  agedClaims,
  applyRefusal,
  applyToContent,
  auditSupervised,
  deadHostCommands,
  declaredDeadHost,
  DECLARED_SUPERVISED,
  nextEntryId,
  sha256,
  supervisedFiles,
  supervisedPathsFromProse,
  checkoutDrift,
  supervisedRegistryDrift,
  undeclaredDeadHost,
  type Baseline,
  type DoctrineEntry,
} from "./doctrine.js";

const approved = (over: Partial<DoctrineEntry> = {}): DoctrineEntry => ({
  id: "DD-0001",
  file: "CLAUDE.md",
  anchor: "four required checks",
  recommended: "the checks GitLab reports as required",
  claim: "the count is quoted from a dead GitHub API",
  provenance: "MEASURED 2026-10-17 — glab api …/protected_branches",
  reportedBy: "claude-code",
  reportedAt: "2026-10-17",
  status: "approved",
  approvedWording: "the checks GitLab reports as required",
  approvedBy: "operator",
  approvedAt: "2026-10-17",
  ...over,
});

const baselineFor = (path: string, content: string, entryId = "DD-0001"): Baseline => ({
  [path]: { sha: sha256(content), entryId, at: "2026-10-17" },
});

const appliedEntry = (id = "DD-0001", appliedHash = sha256("# doctrine\n")): DoctrineEntry => approved({ id, status: "applied", appliedHash, appliedAt: "2026-10-17" });

/** The OTHER sentence: the delegation ban, which names a wider set than the gate. */
const soleWriterPaths = (claudeMd: string): string[] => {
  const sentence = /sole writer of\s+([^:]+):/i.exec(claudeMd);
  return sentence?.[1] ? [...sentence[1].matchAll(/`([^`]+)`/g)].map((m) => m[1] as string) : [];
};

describe("the supervised registry agrees with the sentence that states it", () => {
  // The live cross-check, not a fixture: editing CLAUDE.md's "approval gate covers" sentence
  // without updating DECLARED_SUPERVISED turns this red, and so does the reverse. Two readings of
  // one rule that disagree is the defect the whole gate exists to remove.
  it("matches CLAUDE.md's own list", () => {
    const claudeMd = readFileSync("CLAUDE.md", "utf8");
    const drift = supervisedRegistryDrift(claudeMd);
    expect({ ...drift, parsed: supervisedPathsFromProse(claudeMd) }).toEqual({
      onlyInProse: [],
      onlyInRegistry: [],
      parsed: [...DECLARED_SUPERVISED],
    });
  });

  it("resolves the patterns to real git-tracked files", () => {
    const files = supervisedFiles(process.cwd());
    expect(files).toContain("CLAUDE.md");
    expect(files.some((f) => f.startsWith("docs/runbooks/"))).toBe(true);
  });

  // #1428. The two sentences are deliberately different sets, and the difference is exactly one
  // file. Asserting the DIFFERENCE rather than either list turns a future edit that reunites them
  // into a red test instead of a silent one: dropping SESSION.md from the sole-writer sentence would
  // silently let delegated executors clobber handoff state, and adding it to the gate sentence
  // would silently put an approval round-trip in front of every milestone refresh. Neither failure
  // announces itself, which is why this is a test and not a comment.
  it("gates a strictly narrower set than it forbids delegates to write, differing only by SESSION.md", () => {
    const claudeMd = readFileSync("CLAUDE.md", "utf8");
    const soleWriter = soleWriterPaths(claudeMd);
    const gated = supervisedPathsFromProse(claudeMd);

    expect(soleWriter, "CLAUDE.md's sole-writer sentence is missing or reworded past recognition").not.toEqual([]);
    expect(soleWriter).toContain("SESSION.md");
    expect(gated, "SESSION.md is ungated by operator ruling 2026-10-18 — see #1428").not.toContain("SESSION.md");
    expect(
      soleWriter.filter((p) => !gated.includes(p)),
      "the only file written by the supervisor alone yet exempt from approval should be SESSION.md",
    ).toEqual(["SESSION.md"]);
    expect(gated.filter((p) => !soleWriter.includes(p)), "a gated path that delegates may still write is a hole").toEqual([]);
  });

  it("reports a reworded sentence as drift rather than silently scoping the gate to nothing", () => {
    expect(supervisedPathsFromProse("no such sentence here")).toEqual([]);
    expect(supervisedRegistryDrift("no such sentence here").onlyInRegistry).toEqual([...DECLARED_SUPERVISED]);
  });
});

describe("the gate", () => {
  const files = [{ path: "CLAUDE.md", content: "# doctrine\n" }];

  it("passes when content matches an approved baseline backed by an applied entry", () => {
    const violations = auditSupervised(files, baselineFor("CLAUDE.md", "# doctrine\n"), [appliedEntry()], undefined);
    expect(violations).toEqual([]);
  });

  it("fails on content that no approval accounts for", () => {
    const edited = [{ path: "CLAUDE.md", content: "# doctrine\nsnuck in\n" }];
    const violations = auditSupervised(edited, baselineFor("CLAUDE.md", "# doctrine\n"), [appliedEntry()], undefined);
    expect(violations.map((v) => v.kind)).toEqual(["unapproved"]);
    expect(violations[0]?.file).toBe("CLAUDE.md");
  });

  it("fails on a supervised file absent from the baseline", () => {
    expect(auditSupervised(files, {}, [], undefined).map((v) => v.kind)).toEqual(["unadopted"]);
  });

  // A hand-edited baseline.json is the obvious way around a hash comparison. Resolving each row
  // back to an approved queue entry means the forger has to produce the approval too.
  it("fails when the baseline cites an entry the queue does not hold", () => {
    const violations = auditSupervised(files, baselineFor("CLAUDE.md", "# doctrine\n", "DD-9999"), [appliedEntry()], undefined);
    expect(violations.map((v) => v.kind)).toEqual(["orphan-baseline"]);
  });

  // The 2026-10-21 hole: a hand-edited row kept its entryId and only had its sha swapped to match edited
  // content, and the gate passed because it never compared the sha with what the entry recorded.
  it("fails when the baseline sha is not the hash the cited entry recorded", () => {
    const edited = [{ path: "CLAUDE.md", content: "# doctrine\nsnuck in\n" }];
    const violations = auditSupervised(edited, baselineFor("CLAUDE.md", "# doctrine\nsnuck in\n"), [appliedEntry()], undefined);
    expect(violations.map((v) => v.kind)).toEqual(["orphan-baseline"]);
    expect(violations[0]?.detail).toContain("appliedHash");
  });

  it("fails when the cited entry records no appliedHash at all", () => {
    const entry = { ...appliedEntry(), appliedHash: undefined };
    const violations = auditSupervised(files, baselineFor("CLAUDE.md", "# doctrine\n"), [entry], undefined);
    expect(violations[0]?.detail).toContain("(none)");
  });

  it("fails when the baseline cites an entry that was never applied", () => {
    const violations = auditSupervised(files, baselineFor("CLAUDE.md", "# doctrine\n"), [approved()], undefined);
    expect(violations.map((v) => v.kind)).toEqual(["orphan-baseline"]);
    expect(violations[0]?.detail).toContain("approved");
  });
});

describe("approval pins exact wording (operator ruling 2026-10-17)", () => {
  const content = "intro four required checks outro";

  it("applies an approved entry whose wording is unchanged", () => {
    expect(applyRefusal(approved(), content)).toBeUndefined();
    expect(applyToContent(approved(), content)).toBe("intro the checks GitLab reports as required outro");
  });

  // THE rule the operator chose. Approving one sentence never authorizes a different one, including
  // a reworded version of the same idea.
  it("refuses when the recommended text changed after approval", () => {
    const drifted = approved({ recommended: "the checks GitLab currently reports as required" });
    expect(applyRefusal(drifted, content)).toMatch(/re-approval required/);
  });

  it("refuses an entry the operator has not approved", () => {
    expect(applyRefusal(approved({ status: "proposed", approvedWording: undefined }), content)).toMatch(/needs operator approval/);
  });

  it("refuses a rejected entry, naming the reason", () => {
    const refusal = applyRefusal(approved({ status: "rejected", rejectedReason: "wording is wrong" }), content);
    expect(refusal).toMatch(/wording is wrong/);
  });

  it("refuses to apply twice", () => {
    expect(applyRefusal(appliedEntry(), content)).toMatch(/already applied/);
  });

  it("refuses when the file moved underneath the proposal", () => {
    expect(applyRefusal(approved(), "the file was rewritten")).toMatch(/anchor text is absent/);
  });

  it("refuses an anchor that matches more than once", () => {
    expect(applyRefusal(approved(), "four required checks and four required checks")).toMatch(/more than once/);
  });

  // #1433: the anchor excludes its own trailing newline, so a block ending in one used to add a blank line per apply.
  it("adds no blank line when the recommended block ends in a newline", () => {
    const doc = "intro\n\nOLD\n\nouter\n";
    expect(applyToContent(approved({ anchor: "OLD", recommended: "NEW\n" }), doc)).toBe("intro\n\nNEW\n\nouter\n");
    expect(applyToContent(approved({ anchor: "OLD", recommended: "NEW" }), doc)).toBe("intro\n\nNEW\n\nouter\n");
    expect(applyToContent(approved({ anchor: "OLD", recommended: "A\n\nB\n" }), doc)).toBe("intro\n\nA\n\nB\n\nouter\n");
  });

  it("keeps replacement patterns in the wording literal", () => {
    expect(applyToContent(approved({ anchor: "OLD", recommended: "x $& y" }), "a OLD b")).toBe("a x $& y b");
  });

  it("appends when the entry carries no anchor", () => {
    const entry = approved({ anchor: "", recommended: "a new line" });
    expect(applyToContent(entry, "existing\n")).toBe("existing\na new line\n");
  });
});

describe("entry ids", () => {
  it("increments past the highest recorded id rather than counting rows", () => {
    expect(nextEntryId([])).toBe("DD-0001");
    expect(nextEntryId([approved({ id: "DD-0007" }), approved({ id: "DD-0003" })])).toBe("DD-0008");
  });
});

describe("staleness", () => {
  const now = new Date("2026-10-17T00:00:00Z");

  it("flags a dated claim past the age limit and spares a fresh one", () => {
    const text = "measured 2026-05-01\nmeasured 2026-10-10\n"; // 169d and 7d before `now`
    expect(agedClaims("CLAUDE.md", text, now, 90).map((f) => f.line)).toEqual([1]);
    expect(agedClaims("CLAUDE.md", text, now, 365)).toEqual([]);
  });

  it("flags dead-host commands, inside fences and out", () => {
    const text = "run `gh api repos/x` for this\n```\ngh run view 123\n```\nglab api projects/y\n";
    const found = deadHostCommands("CLAUDE.md", text);
    expect(found.map((f) => f.line)).toEqual([1, 3]);
    expect(found[1]?.detail).toContain("fenced block");
  });

  it("leaves glab alone", () => {
    expect(deadHostCommands("CLAUDE.md", "glab api projects/z\nglab mr list\n")).toEqual([]);
  });
});

describe("the era declaration (MEASURED: a line-level classifier would have been ~10 FPs in 11)", () => {
  const withGh = "intro\nrun `gh api repos/x`\nmore\n`gh pr checks` again\n";

  it("reports one file-level finding naming every line, not one finding per line", () => {
    const found = undeclaredDeadHost("docs/runbooks/x.md", withGh);
    expect(found).toHaveLength(1);
    expect(found[0]?.detail).toContain("lines 2, 4");
  });

  it("goes quiet once the document says which era it is recording", () => {
    for (const era of ["github-history", "gitlab-current", "mixed"]) {
      expect(undeclaredDeadHost("docs/runbooks/x.md", `<!-- host-era: ${era} -->\n${withGh}`)).toEqual([]);
    }
  });

  // A declaration suppresses the FINDING, never the COUNT: a file that declared itself history and
  // then grew a live instruction is still visible in the scan's own disclosure line.
  it("still counts what a declaration accounts for", () => {
    expect(declaredDeadHost("docs/runbooks/x.md", `<!-- host-era: github-history -->\n${withGh}`)).toEqual({
      file: "docs/runbooks/x.md",
      era: "github-history",
      hits: 2,
    });
  });

  it("counts nothing for a file with no gh references at all", () => {
    expect(declaredDeadHost("docs/runbooks/x.md", "<!-- host-era: gitlab-current -->\nglab mr list\n")).toBeUndefined();
    expect(undeclaredDeadHost("docs/runbooks/x.md", "glab mr list\n")).toEqual([]);
  });

  it("ignores a malformed marker rather than treating it as a declaration", () => {
    expect(undeclaredDeadHost("docs/runbooks/x.md", `<!-- host-era: whenever -->\n${withGh}`)).toHaveLength(1);
  });
});

describe("checkout drift asks about reachability, not equality", () => {
  // The first cut compared CONTENT, which is true of every file a feature branch legitimately
  // touches — on the branch that introduced this gate it called four supervised files stale while
  // all four held changes the operator had just approved. A check that fires on ordinary work gets
  // muted. This asserts the no-false-positive direction against the real repository; the firing
  // direction is exercised in docs/design/supervised-write-gate.md's recorded measurement, where a
  // genuinely stale worktree produced 11 findings naming the commits it lacked.
  it("reports nothing when every upstream commit touching a supervised file is already merged", () => {
    expect(checkoutDrift(process.cwd(), "origin/main")).toEqual([]);
  });

  it("reports nothing for a ref that does not exist rather than throwing", () => {
    expect(checkoutDrift(process.cwd(), "origin/no-such-branch-here")).toEqual([]);
  });
});
