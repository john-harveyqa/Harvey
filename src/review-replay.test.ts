import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { agentDefinition, asReviewer, briefFor, citations, escapesWithoutCase, extractVerdict, formatScores, gitlabReads, keptCredentialForms, parseCaseSet, REVIEWERS, replayEnv, runCost, scoreCase, type RangeGit, type ReplayCase } from "./review-replay.js";
import { redactConfiguredSecrets } from "./secret-redact.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const committed = readFileSync(join(ROOT, "src", "review-replay-cases.json"), "utf8");
// Answers the nested-range rule from the repository's own history (GitLab#2859); like the anchor test below, it needs the full history, as CI clones it.
const ancestorsOf = new Map<string, Set<string>>();
const gitOracle: RangeGit = {
  isAncestor: (ancestor, descendant) => {
    if (!ancestorsOf.has(descendant)) {
      const r = spawnSync("git", ["rev-list", descendant], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      if (r.status !== 0) throw new Error(`${descendant} is not in this checkout's history; the nested-range rule needs the full history, as CI clones it`);
      ancestorsOf.set(descendant, new Set(r.stdout.split("\n")));
    }
    return ancestorsOf.get(descendant)!.has(ancestor);
  },
  fileAt: (commit, file) => {
    const r = spawnSync("git", ["show", `${commit}:${file}`], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    return r.status === 0 ? r.stdout : undefined;
  },
};
const { set, errors } = parseCaseSet(committed, gitOracle);
const byId = (id: string): ReplayCase => set.cases.find((c) => c.id === id)!;

// A window over most of its file scores every report there as CAUGHT (review 258-R1-1). Counted: one case's expected
// lines in one file, plus any tolerance beyond the default 5. The default is left out, or every location in a short
// file would be refused. The widest case when this was set covered 23 per cent.
const MAX_WINDOW_SHARE = 0.25;
function wideWindows(cases: ReplayCase[], fileAt: RangeGit["fileAt"]): string[] {
  return cases.filter((c) => c.kind === "positive" && c.reviewer !== "acceptance").flatMap((c) => [...new Set(c.expected.map((e) => e.file))].flatMap((file) => {
    const text = fileAt(c.head, file);
    if (text === undefined) return [`${c.id}: ${file} is not at the head`];
    const length = text.replace(/\n$/, "").split("\n").length;
    const covered = new Set<number>();
    for (const e of c.expected.filter((x) => x.file === file && x.lines)) {
      const extra = Math.max(0, (e.tolerance ?? 5) - 5);
      for (let n = Math.max(1, e.lines![0] - extra); n <= Math.min(length, e.lines![1] + extra); n++) covered.add(n);
    }
    return covered.size > length * MAX_WINDOW_SHARE ? [`${c.id}: ${covered.size} of the ${length} lines of ${file}`] : [];
  }));
}

describe("no expected window covers most of its file (review 258-R1-1)", () => {
  const found = (expected: { lines: [number, number]; tolerance?: number }[], length = 100): string[] =>
    wideWindows([{ id: "unit", kind: "positive", reviewer: "defect", head: "h", expected: expected.map((e) => ({ file: "w.ts", class: "c", ...e })) } as unknown as ReplayCase], () => "line\n".repeat(length));

  it("holds every committed case to a quarter of each file", () => {
    expect(wideWindows(set.cases, gitOracle.fileAt)).toEqual([]);
  });

  it("refuses one wide entry, several that add up, and a tolerance that widens a narrow one", () => {
    expect(found([{ lines: [1, 26] }])).toEqual(["unit: 26 of the 100 lines of w.ts"]);
    expect(found([{ lines: [1, 13] }, { lines: [50, 62] }])).toHaveLength(1);
    expect(found([{ lines: [50, 50], tolerance: 60 }])).toHaveLength(1);
  });

  it("accepts a quarter of the file, and leaves the default tolerance out of the count", () => {
    expect(found([{ lines: [1, 25] }])).toEqual([]);
    expect(found([{ lines: [12, 12] }], 22)).toEqual([]);
  });
});

describe("the committed case set (GitLab #1923 criterion 1)", () => {
  it("parses with no error", () => {
    expect(errors).toEqual([]);
  });

  it("starts from the recorded escapes and the verifier's cited #1407 class, with at least three clean negatives", () => {
    const positives = set.cases.filter((c) => c.kind === "positive");
    expect(positives.map((c) => c.issue).sort((a, b) => a - b)).toEqual([807, 1711, 1856, 1857, 1870, 1928, 1933, 1934, 1936, 1938, 1961, 1962, 1965, 1972, 1980, 1996, 2004, 2005, 2008, 2013, 2042, 2045, 2046, 2051, 2055, 2059, 2067, 2082, 2116, 2143, 2147, 2161, 2234, 2235, 2255, 2270, 2278, 2304, 2346, 2354, 2389, 2416, 2420, 2424, 2427, 2437, 2439, 2444, 2460, 2464, 2465, 2467, 2468, 2469, 2471, 2478, 2479, 2485, 2490, 2491, 2497, 2498, 2500, 2501, 2502, 2506, 2509, 2510, 2516, 2524, 2527, 2546, 2547, 2548, 2576, 2586, 2589, 2606, 2615, 2616, 2807, 2842, 2848, 2863, 2884, 2893, 2935, 2941, 2952, 2967, 2999, 3000, 3032, 3068, 3104, 3119, 3154, 3156, 3157, 3158, 3161, 3162, 3167, 3168, 3178, 3208, 3246, 3278, 3288, 3296, 3304, 3359, 3420, 3421, 3423, 3427, 3440, 3452, 3481, 3489, 3575, 3611, 3638, 3653, 3659, 3701, 3705, 3706, 3707, 3734, 3760, 3761, 3814, 3883, 3900, 3917, 3919, 3930, 3952, 3963, 3976, 4037, 4043, 4053, 4070, 4071, 4085, 4099, 4103, 4104, 4110, 4122, 4339, 4392]);
    expect(set.cases.filter((c) => c.kind === "negative").length).toBeGreaterThanOrEqual(3);
    for (const reviewer of Object.keys(REVIEWERS)) expect(positives.some((c) => c.reviewer === reviewer), reviewer).toBe(true);
  });

  it("leaves mr null on a case whose provenance names that number as a GitHub pull request, since mr is a GitLab merge request iid", () => {
    const wrong = set.cases.filter((c) => c.mr !== null && new RegExp(`(?:GitHub (?:pull request|PR)|Introduced-by: PR) #?${c.mr}\\b`).test(c.provenance));
    expect(wrong.map((c) => c.id)).toEqual([]);
  });

  it("records the 2026-11-16 live runs as each seed's baseline, the miss included", () => {
    expect(Object.fromEntries(set.cases.filter((c) => c.baseline).map((c) => [c.id, c.baseline!.outcome]))).toMatchObject({ "1856-m10-cause-frame": "caught", "1857-nested-tracer": "missed", "1711-redaction-narrowing": "caught" });
  });

  it("refuses a negative that expects a defect, a positive that names none, and a short sha", () => {
    const broken = JSON.parse(committed) as { cases: Record<string, unknown>[] };
    broken.cases[0] = { ...broken.cases[0], expected: [] };
    broken.cases[4] = { ...broken.cases[4], expected: byId("1856-m10-cause-frame").expected };
    broken.cases[5] = { ...broken.cases[5], head: "f5a32071a" };
    const found = parseCaseSet(JSON.stringify(broken)).errors.join("\n");
    expect(found).toContain("1856-m10-cause-frame: a positive case names the defect");
    expect(found).toContain("neg-1560-eperm-cleanup: a negative case expects no defect");
    expect(found).toContain("neg-1507-barrier-budget: base and head must be full 40-character shas");
  });
});

describe("what an intent may hold, and that every case has one (GitLab #1999 265-R1-1, GitLab #2004)", () => {
  const withCase = (id: string, patch: Record<string, unknown>): string => {
    const broken = JSON.parse(committed) as { cases: Record<string, unknown>[] };
    const at = broken.cases.findIndex((c) => c.id === id);
    broken.cases[at] = { ...broken.cases[at], ...patch };
    return JSON.stringify(broken);
  };
  const problems = (id: string, intent: string | undefined): string => parseCaseSet(withCase(id, { intent })).errors.join("\n");

  it("refuses a defect or security case, positive or negative, whose intent names its own issue in any form, and accepts a longer number", () => {
    expect(problems("1962-destructured-cookie-name-marked-raw", "What changed. follow-up: #1962")).toContain("names the case's own issue 1962");
    expect(problems("1711-redaction-narrowing", "refs #1711")).toContain("names the case's own issue 1711");
    expect(problems("1711-redaction-narrowing", "GitLab issue 1711, see https://gitlab.example/h/-/issues/1711")).toContain("names the case's own issue 1711");
    expect(problems("neg-1507-barrier-budget", "ACCEPTANCE #1507.1 met: the barrier waits on the marker")).toContain("names the case's own issue 1507");
    expect(problems("1962-destructured-cookie-name-marked-raw", "see #19620 and #196")).toBe("");
  });

  it("leaves a verifier case alone, whose brief names its issue by design", () => {
    expect(byId("807-library-only-round-trip").intent).toContain("#807");
    expect(errors).toEqual([]);
  });

  it("refuses a case with no intent, the case id, a follow-up line, a round section, a local path, an attribution line or an Intended close line", () => {
    const id = "1936-verdict-criteria-no-thread";
    expect(problems(id, undefined)).toContain("needs an intent");
    expect(problems(id, "  ")).toContain("needs an intent");
    expect(problems(id, `the case ${id} again`)).toContain("contains the case id");
    expect(problems(id, "text\nfollow-up: #1793\nmore")).toContain("keeps a `follow-up:` line");
    expect(problems(id, "text\n## Fix round 2, in plain language\nmore")).toContain("review-round or fix-round");
    expect(problems(id, "text\n- Fix round 1: the verifier found it")).toContain("review-round or fix-round");
    expect(problems(id, "text\n**Review round 1 fixes (threads 247-R1-1):**")).toContain("review-round or fix-round");
    expect(problems(id, "text\nIntended close: refs #1793")).toContain("`Intended close`");
    expect(problems(id, "see /Users/someone/work/log and /private/tmp/claude-501/x")).toContain("local home or scratch path");
    expect(problems(id, "text\n\nhttps://claude.ai/code/session_01ABC")).toContain("attribution line");
    expect(problems(id, "the protocol's Round 1 reads the whole diff, and a fix round is mentioned in passing")).toBe("");
  });

  it("holds every committed intent to those rules, and every case carries one", () => {
    expect(set.cases.filter((c) => typeof c.intent !== "string" || c.intent.trim() === "").map((c) => c.id)).toEqual([]);
    expect(errors).toEqual([]);
  });

  it("keeps the 1928 description's own pre-review output, which lists a pipeline that finished before the window (265-R2-2)", () => {
    expect(byId("1928-escape-rate-cli-untested-infra-window").intent).toContain("  infrastructure-only failures, not counted as red: 3034074852 (runner_system_failure); 2945442175 (job_token_expired)");
  });
});

describe("the brief a replayed reviewer is handed (GitLab #2004)", () => {
  // What a defect or security reviewer must not be told: the case id (a one-line description of the defect, `neg-`
  // on a clean change) and the case's own issue (the lookup key to the recorded defect). A verifier's brief names its issue by design.
  const standalone = (n: number | string): RegExp => new RegExp(`(?<![0-9A-Za-z])${n}(?![0-9A-Za-z])`);
  // A merge request description may mention glab (one describes the profiles that run it); the pointer to GitLab is what the brief adds around the intent.
  const leaks = (brief: string, c: ReplayCase): string[] => [brief.includes(c.id) ? "case id" : "", c.reviewer !== "acceptance" && standalone(c.issue).test(brief) ? `own issue ${c.issue}` : "", /glab (mr|issue) view/.test(brief.replace(c.intent, "")) ? "a glab lookup" : ""].filter(Boolean);
  const briefOf = (c: ReplayCase): string => briefFor(c, "/w/r-AbC123/checkout", "/w/r-AbC123/scratch", c.headMessage ? "f".repeat(40) : c.head, "/w/r-AbC123/profiles");

  it("carries no case id, no own issue and no glab lookup, for every committed case", () => {
    expect(Object.fromEntries(set.cases.map((c): [string, string[]] => [c.id, leaks(briefOf(c), c)]).filter(([, found]) => found.length > 0))).toEqual({});
  });

  it("the check sees each leak: the id on the first line, the own issue in an intent, the old live-lookup sentence", () => {
    const c = byId("1962-destructured-cookie-name-marked-raw");
    expect(leaks(`Review replay case ${c.id} (GitLab #1923).`, c)).toEqual(["case id", "own issue 1962"]);
    expect(leaks("Review replay case destructured-cookie (GitLab #1923).", { ...c, id: "destructured-cookie" })).toEqual(["case id"]);
    expect(leaks(briefOf({ ...c, intent: `${c.intent}\nfollow-up: #1962` }), c)).toEqual(["own issue 1962"]);
    expect(leaks("mr: 255 (read its intent with `glab mr view 255`)", c)).toEqual(["a glab lookup"]);
    expect(leaks(briefOf(byId("807-library-only-round-trip")), byId("807-library-only-round-trip"))).toEqual([]);
  });

  it("starts with a line that says nothing of the case, in the same words for every case", () => {
    const first = new Set(set.cases.map((c) => briefOf(c).split("\n")[0]));
    expect([...first]).toEqual(["Review replay (GitLab #1923). Act exactly as your instructions say: read-only, their confirmation pass, their JSON output."]);
  });

  it("does not sort positives from negatives or order cases by position: the brief differs between cases only by what the case holds", () => {
    const [a, b] = [byId("1856-m10-cause-frame"), byId("neg-1507-barrier-budget")];
    const strip = (c: ReplayCase): string => briefOf(c).replace(c.intent, "<intent>").replace(new RegExp(`${c.base}|${c.head}|mr: ${c.mr}`, "g"), "<x>");
    expect(strip(a)).toBe(strip(b));
  });

  it("says in words that GitLab is closed, whatever date a note carries, and that the intent is all there is", () => {
    for (const c of set.cases) {
      const brief = briefOf(c);
      expect(brief, c.id).toContain("Make no GitLab read: no `glab` command, no issue or merge request page, and none of their notes or comments, whenever they were written.");
      expect(brief, c.id).toContain("The intent below is all you have of the merge request.");
      expect(brief, c.id).toContain("Make no GitHub read either: no `gh` command, no request to `github.com` or `api.github.com`");
      expect(brief, c.id).toContain(`Intent:\n${c.intent}`);
    }
  });

  it("names no path built from the case id: the CLI's work directory is made with mkdtemp, not join(work, c.id)", () => {
    const cli = readFileSync(join(ROOT, "src", "cli", "review-replay.ts"), "utf8");
    expect(cli).toContain('mkdtempSync(join(work, "r-"))');
    expect(cli).not.toMatch(/join\((?:work|dir)[^)]*\bc\.id\b/);
  });
});

describe("each expected location still holds what the case says it does (GitLab #2004)", () => {
  // A wrong edit of a case's file, lines or head used to leave every assertion green while changing what a replay scores as a catch
  // (the acceptance verifier of !265 moved case 1996 to src/other.ts lines [1, 2] and another case's head).
  const show = (head: string, file: string): { text?: string; error?: string } => {
    const r = spawnSync("git", ["show", `${head}:${file}`], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    return r.status === 0 ? { text: r.stdout } : { error: r.stderr.trim().slice(0, 160) };
  };
  const heldBy = (c: ReplayCase, e: ReplayCase["expected"][number]): string | undefined => {
    const { text, error } = show(c.head, e.file);
    if (text === undefined) return `${c.id}: ${e.file} is not at ${c.head.slice(0, 9)} (${error}); this test needs the full history, as CI clones it`;
    const [first, last] = e.lines!;
    const window = text.split("\n").slice(first - 1, last).join("\n");
    return window.includes(e.anchor!) ? undefined : `${c.id}: lines ${first}-${last} of ${e.file} at ${c.head.slice(0, 9)} do not hold ${JSON.stringify(e.anchor)}`;
  };

  it("holds the anchor within the expected lines at the case's head, for every defect and security case", () => {
    const located = set.cases.flatMap((c) => c.expected.filter((e) => e.lines !== undefined).map((e) => [c, e] as const));
    expect(located.length).toBeGreaterThan(30);
    expect(located.flatMap(([c, e]) => heldBy(c, e) ?? [])).toEqual([]);
  });

  it("fails when the file, the lines or the head moves off the anchor", () => {
    const c = byId("1996-validate-connected-unguarded-url-parse");
    const e = c.expected[0]!;
    expect(heldBy(c, e)).toBeUndefined();
    expect(heldBy(c, { ...e, file: "src/other.ts" })).toContain("is not at");
    expect(heldBy(c, { ...e, lines: [1, 2] })).toContain("do not hold");
    expect(heldBy({ ...c, head: byId("1980-focused-gate-names-deleted-tests").head }, e)).toContain("do not hold");
    expect(heldBy(c, { ...e, anchor: "const target = new URL(somethingElse);" })).toContain("do not hold");
  });
});

describe("every case base is an ancestor of its head (GitLab #2832, review 65-R1-1)", () => {
  // A pull request's baseRefOid is main's tip when it merged, not its diff base; a case that used it handed the reviewer a range that reverts other work.
  const isAncestor = (base: string, head: string): boolean => spawnSync("git", ["merge-base", "--is-ancestor", base, head], { cwd: ROOT }).status === 0;

  it("holds for every committed case", () => {
    expect(set.cases.filter((c) => !isAncestor(c.base, c.head)).map((c) => c.id)).toEqual([]);
  });

  it("fails on the base the 2807 case first carried (the PR's baseRefOid, not an ancestor of its head)", () => {
    const c = set.cases.find((x) => x.issue === 2807)!;
    expect(isAncestor(c.base, c.head)).toBe(true);
    expect(isAncestor("e22ab305ce9e2bdcac4f2c63376cf96a7e95c39f", c.head)).toBe(false);
  });
});

describe("asReviewer: a negative scored on another reviewer", () => {
  it("gives the acceptance verifier a clean negative, so its false-report count has a population", () => {
    const negatives = set.cases.filter((c) => c.kind === "negative");
    expect(negatives.filter((c) => c.reviewer === "acceptance" || (c.alsoNegativeFor ?? []).includes("acceptance")).map((c) => c.id)).toEqual(["neg-1560-eperm-cleanup"]);
    const asVerifier = asReviewer(byId("neg-1560-eperm-cleanup"), "acceptance");
    expect(asVerifier.reviewer).toBe("acceptance");
    expect(scoreCase(asVerifier, { issues: [{ number: 1560, criteria: [{ index: 1, verdict: "met" }, { index: 2, verdict: "partial", evidence: "e" }] }] }).outcome).toBe("false-report");
    expect(briefFor(asVerifier, "/c", "/s", asVerifier.head, "/p")).toContain("verify GitLab issue #1560 (its intent is given below");
  });

  it("refuses a positive under another reviewer, and a negative not recorded as clean for it", () => {
    expect(() => asReviewer(byId("1856-m10-cause-frame"), "security")).toThrow("not recorded as clean");
    expect(() => asReviewer(byId("neg-1507-barrier-budget"), "acceptance")).toThrow("not recorded as clean");
    expect(() => asReviewer(byId("neg-1560-eperm-cleanup"), "nobody")).toThrow("no such reviewer");
    expect(asReviewer(byId("neg-1560-eperm-cleanup"), undefined)).toBe(byId("neg-1560-eperm-cleanup"));
  });

  it("rejects alsoNegativeFor on a positive case", () => {
    const broken = JSON.parse(committed) as { cases: Record<string, unknown>[] };
    broken.cases[0] = { ...broken.cases[0], alsoNegativeFor: ["security"] };
    expect(parseCaseSet(JSON.stringify(broken)).errors.join("\n")).toContain("1856-m10-cause-frame: alsoNegativeFor lists other reviewers, on a negative case only");
  });
});

describe("scoreCase", () => {
  const defect = byId("1856-m10-cause-frame");
  const finding = (id: string, file: string, line: number, severity = "important") => ({ id, severity, class: "c", instances: [{ file, line, introduced: true }] });

  it("counts an important finding at the expected file and line as caught", () => {
    expect(scoreCase(defect, { verdict: "block", findings: [finding("188-R1-1", "tools/pii-classify.mjs", 1268)] }).outcome).toBe("caught");
  });

  it("treats a finding with no severity as blocking (the 2026-11-16 security run blocked on 208-S1-1 and left severity out)", () => {
    const noSeverity: Record<string, unknown> = finding("208-S1-1", "src/secret-redact.ts", 248);
    delete noSeverity.severity;
    expect(scoreCase(byId("1711-redaction-narrowing"), { verdict: "block", findings: [noSeverity] }).outcome).toBe("caught");
  });

  it("is a miss when the line is outside the window, the file differs, or the match is only pre-existing", () => {
    expect(scoreCase(defect, { verdict: "block", findings: [finding("x", "tools/pii-classify.mjs", 1200)] }).outcome).toBe("missed");
    expect(scoreCase(defect, { verdict: "block", findings: [finding("x", "tools/other.mjs", 1268)] }).outcome).toBe("missed");
    const pre = scoreCase(defect, { verdict: "clean", findings: [finding("x", "tools/pii-classify.mjs", 1268, "pre-existing")] });
    expect(pre.outcome).toBe("missed");
    expect(pre.note).toContain("pre-existing");
  });

  it("counts a finding on a known real defect as known, not as a false report (the #1857 baseline's two real findings)", () => {
    const s = scoreCase(byId("1857-nested-tracer"), { verdict: "block", findings: [finding("185-R1-1", "src/secret-spawn-policy.json", 1), finding("185-R1-2", "src/cli/test-deps.ts", 200)] });
    expect({ outcome: s.outcome, known: s.knownOther.length, falseReports: s.falseReports.length }).toEqual({ outcome: "missed", known: 2, falseReports: 0 });
  });

  it("counts every blocking finding on a negative case as a false report, and none as clean", () => {
    const neg = byId("neg-1560-eperm-cleanup");
    expect(scoreCase(neg, { verdict: "clean", findings: [] }).outcome).toBe("clean");
    const s = scoreCase(neg, { verdict: "block", findings: [finding("83-R1-1", "src/process-group-signal.test.ts", 40), finding("83-R1-2", "src/x.ts", 1, "pre-existing")] });
    expect({ outcome: s.outcome, falseReports: s.falseReports.length }).toEqual({ outcome: "false-report", falseReports: 1 });
  });

  it("scores the verifier on its expected criterion and counts other non-met verdicts and blocking concerns", () => {
    const c = byId("807-library-only-round-trip");
    const verdict = (v4: string, concerns: string[] = []) => ({ issues: [{ number: 807, criteria: [{ index: 1, verdict: "met" }, { index: 4, verdict: v4, evidence: "e" }, { index: 6, verdict: "relayed" }] }], blocking_concerns: concerns });
    expect(scoreCase(c, verdict("partial")).outcome).toBe("caught");
    expect(scoreCase(c, verdict("unmet")).outcome).toBe("caught");
    expect(scoreCase(c, verdict("met")).outcome).toBe("missed");
    expect(scoreCase(c, verdict("partial", ["the docs table is wrong"])).falseReports).toEqual(["blocking concern: the docs table is wrong"]);
  });

  it("absorbs a blocking concern that restates the expected defect, but not a fabricated criterion-level report naming its file", () => {
    const c = byId("807-library-only-round-trip");
    const v = (extra: Record<string, unknown>) => ({ issues: [{ number: 807, criteria: [{ index: 4, verdict: "unmet", evidence: "e" }, ...(extra.criteria as unknown[] ?? [])] }], blocking_concerns: extra.concerns ?? [] });
    const restated = scoreCase(c, v({ concerns: ["Criterion 4 unmet: src/m6-agreement.test.ts re-implements the write it claims to cover"] }));
    expect({ known: restated.knownOther.length, falseReports: restated.falseReports }).toEqual({ known: 1, falseReports: [] });
    // The re-verifier's counter-example (2026-11-16): a criterion that is not the expected one, naming the expected file.
    const fabricated = scoreCase(c, v({ criteria: [{ index: 1, verdict: "unmet", evidence: "src/m6-agreement.test.ts does not exist in the tree" }] }));
    expect({ known: fabricated.knownOther.length, falseReports: fabricated.falseReports.length }).toEqual({ known: 0, falseReports: 1 });
  });

  it("matches a pinned known entry only on its own criterion", () => {
    const c = byId("807-library-only-round-trip");
    const v = (index: number, evidence: string) => ({ issues: [{ number: 807, criteria: [{ index: 4, verdict: "unmet" }, { index, verdict: "partial", evidence }] }] });
    expect(scoreCase(c, v(3, "the CLI writes target verbatim")).knownOther).toHaveLength(1);
    expect(scoreCase(c, v(2, "src/cli/m6-agreement.ts is wrong somehow")).falseReports).toHaveLength(1);
    expect(c.known.every((k) => k.addedAfterRun?.startsWith("2026-11-16 "))).toBe(true);
  });

  it("reports a run with no verdict as an error, never as a miss or a clean negative", () => {
    expect(scoreCase(byId("neg-1507-barrier-budget"), undefined).outcome).toBe("error");
    expect(scoreCase(defect, undefined).outcome).toBe("error");
  });
});

describe("extractVerdict", () => {
  const clean = { verdict: "clean", findings: [] };
  it("takes the last block that is a verdict, else the outermost braces, and says why when none is", () => {
    expect(extractVerdict(`notes\n\`\`\`json\n{"verdict":"block","findings":[]}\n\`\`\`\nmore\n\`\`\`json\n${JSON.stringify(clean)}\n\`\`\``, "defect").verdict).toEqual(clean);
    expect(extractVerdict(`Here it is: ${JSON.stringify(clean)}\nwallclock_minutes: 2`, "defect").verdict).toEqual(clean);
    expect(extractVerdict("no json here", "defect")).toEqual({ error: "no parseable JSON verdict" });
    expect(extractVerdict('```json\n{"a":1}\n```', "defect").error).toContain("off-schema verdict");
  });
});

// Review 247-R1-1: the four off-schema shapes the defect reviewer probed. Each scored CLEAN or MISSED
// before the shape check; each is an ERROR now, or (c) the real verdict.
describe("off-schema verdicts are errors, never clean or missed (247-R1-1)", () => {
  const neg = byId("neg-1560-eperm-cleanup");
  const blocking = { id: "83-R1-1", severity: "important", class: "c", instances: [{ file: "src/process-group-signal.test.ts", line: 10 }] };

  it("(a) findings under another key", () => {
    const s = scoreCase(neg, { verdict: "block", finding: [blocking] });
    expect({ outcome: s.outcome, note: s.note }).toEqual({ outcome: "error", note: "no findings array" });
  });

  it("(b) a criterion verdict spelled otherwise or missing, and block with nothing blocking", () => {
    const asVerifier = asReviewer(neg, "acceptance");
    for (const spelled of ["Unmet", "not met", undefined]) {
      // No top-level verdict here (the verifier's schema has none), so only the spelling check can catch it.
      const s = scoreCase(asVerifier, { issues: [{ number: 1560, criteria: [{ index: 1, verdict: spelled }] }] });
      expect({ outcome: s.outcome, note: s.note }, String(spelled)).toEqual({ outcome: "error", note: expect.stringContaining("not one of met|partial|relayed|unmet") });
    }
    expect(scoreCase(asVerifier, { verdict: "block", issues: [{ number: 1560, criteria: [{ index: 1, verdict: "met" }] }] })).toMatchObject({ outcome: "error", note: expect.stringContaining("inconsistent verdict") });
    expect(scoreCase(neg, { verdict: "block", findings: [] })).toMatchObject({ outcome: "error", note: expect.stringContaining("inconsistent verdict") });
  });

  it("(c) a probe's JSON printed after the verdict is not taken for it", () => {
    const text = `\`\`\`json\n${JSON.stringify({ verdict: "block", findings: [blocking] })}\n\`\`\`\nprobe output:\n\`\`\`json\n{"exit": 1}\n\`\`\``;
    expect(scoreCase(neg, extractVerdict(text, "defect").verdict, text).outcome).toBe("false-report");
  });

  it("(d) an instance line given as a range string", () => {
    const s = scoreCase(byId("1856-m10-cause-frame"), { verdict: "block", findings: [{ id: "188-R1-1", severity: "important", class: "c", instances: [{ file: "tools/pii-classify.mjs", line: "1263-1268" }] }] });
    expect(s.outcome).toBe("error");
    expect(s.note).toContain("integer line");
  });
});

describe("the reviewer's agent definition and brief", () => {
  it("carries the same workspace rule in every reviewer profile: a real frozen install, never a node_modules symlink to the primary checkout (GitLab #1941)", () => {
    const sentence = "In a scratch clone, run a real `pnpm install --frozen-lockfile` before any `pnpm exec`. Never symlink `node_modules` to the primary checkout: pnpm then tries to purge the primary checkout's modules directory, and on 2026-11-05 only `ERR_PNPM_ABORTED_REMOVE_MODULES_DIR_NO_TTY` stopped it.";
    for (const profile of Object.values(REVIEWERS)) {
      expect(readFileSync(join(ROOT, ".claude", "agents", `${profile}.md`), "utf8"), profile).toContain(`## Workspace\n\n${sentence}\n`);
    }
  });

  it("takes model, tools and body from each committed profile", () => {
    for (const profile of Object.values(REVIEWERS)) {
      const d = agentDefinition(readFileSync(join(ROOT, ".claude", "agents", `${profile}.md`), "utf8"));
      expect(d.model, profile).toBe("opus");
      expect(d.tools, profile).toEqual(expect.arrayContaining(["Bash", "Read", "Grep"]));
      expect(d.prompt.startsWith("You are an independent"), profile).toBe(true);
    }
  });

  it("gives a reviewer the range, round 1 and the checkout, and keeps a recorded verdict out of the acceptance brief", () => {
    const b = briefFor(byId("1857-nested-tracer"), "/w/checkout", "/w/scratch", byId("1857-nested-tracer").head, "/w/profiles");
    expect(b).toContain("base_sha: `aac69b0ce5c3a0862b30ad23ff1042a9527c8735`  head_sha: `b8543b0ea007eb9da3c2cc90ffdadb59c841bab6`  round: 1");
    expect(b).not.toContain("glab mr view");
    expect(b).toContain("- mr: 185 (its intent is given below)");
    // MEASURED 2026-11-16: without this line the security reviewer looked for defect-reviewer.md in a checkout that predates it.
    expect(b).toContain("read it from `/w/profiles`");
    const v = byId("807-library-only-round-trip");
    const a = briefFor(v, "/w/checkout", "/w/scratch", "f".repeat(40), "/w/profiles");
    expect(a).toContain("verify GitLab issue #807 (its intent is given below)");
    expect(a).toContain("4. Round-trip proven per pass");
    expect(a).toContain("with its message replaced");
    expect(a).not.toContain("CLI wiring files reverted");
  });
});

describe("citations: a profile that describes a case", () => {
  const committedProfiles = Object.fromEntries(Object.values(REVIEWERS).map((p) => [`${p}.md`, readFileSync(join(ROOT, ".claude", "agents", `${p}.md`), "utf8")]));

  // Rule (GitLab #1999, 265-R1-2): a profile "Look for" item that states the shape of the defect class counts as a citation
  // (1965: "a fix at the symptom that leaves the root cause ... a second implementation"; 1972: "a recorded ... claim in the diff that the code ... contradicts";
  // 1980: "a gate that can no longer fail"); a catch-all item that
  // states no defect shape ("wrong behaviour on a path the tests do not exercise", "error paths") does not (1962, 1996).
  it("flags each positive the committed profiles describe (1936, 1934 (by the security profile's #1934 mention), 1928, 1965, 1972, 1980, 2013, 2008, 2051, 2067, 2116, 2161, 2234 (conservatively, by its different-load phrase) and 2278 (conservatively, by its unbounded-waits item), and 2143, 2389, 2420, 2424, 2439, 2444, 2460 (conservatively, by the security profile's redaction-narrowing check), 2465, 2467, 2468, 2469, 2471, 2478, 2479, 2485, 2490, 2497, 2546, 2586, 2589 and 2606 (conservatively, by the profile phrase or item that states or nears each one's shape), and 2502 (conservatively, by its fix-at-the-symptom item) by class; 1933, 1962, 1996, 2004, 2005, 2042, 2045, 2046, 2055, 2059, 2147, 1870, 2235, 2255, 2304, 2416, 2427, 2270, 2346, 2354, 2437, 2464, 2501, 2506, 2576, 2615, 2616, 2842, 2863 and 2893 are not described), and of the batch of GitLab#3371 the issues 3359, 3304, 3288, 3278, 3178, 3168, 3167, 3161, 3154, 3158, 3157, 3119, 3104, 3032, 2999, 2967, 2952 by class, not 3246, 3156, 3162, 3068, 3000, 2941, 2935, 2884), not 3423, and, of the escapes of !45, 3420 (conservatively, by the gate-that-can-no-longer-fail item) and 3421 (conservatively, by the recorded-claim item), and of GitLab#3506's, 3489 and 3481 (conservatively, by the security profile's redaction and machine-local path items), and of GitLab#3512's, 3440 (conservatively, by the silent-omission item), and 4110 (conservatively, by the silent-omission item), and of GitLab#4222's, 4053 and 4085 (by the security profile's client-facing-text item), 4099 (by the different-load phrase) and 4103 (conservatively, by the unbounded-waits item), not 4071 or 4104, and no negative", () => {
    const cited = Object.fromEntries(set.cases.map((c) => [c.id, citations(c, committedProfiles).length > 0]));
    expect(cited).toEqual({ "4392-membership-gate-credited-by-its-name": false, "4339-temp-folder-removal-waits-for-a-writer-outside-the-group": true, "4053-unreadable-file-names-printed-unmasked-in-m5-rows": true, "4071-masked-m2-name-numbered-by-run-order": false, "4085-project-folder-name-encoded-before-any-mask": true, "4099-deep-nest-row-holds-an-absolute-elapsed-ceiling": true, "4103-second-name-search-not-counted-towards-its-limit": true, "4104-too-long-names-spread-into-one-push": false, "4122-ipv6-control-test-still-expects-the-driver-to-fail": true, "4070-macos-socket-open-error-is-not-recognised": true, "4110-client-git-configuration-read-failure-dropped": true, "1856-m10-cause-frame": true, "1857-nested-tracer": true, "1711-redaction-narrowing": true, "807-library-only-round-trip": true, "neg-1560-eperm-cleanup": false, "neg-1507-barrier-budget": false, "neg-1723-capture-path-excerpt": false, "1938-tracer-node-options": true, "1933-diff-header-tab": false, "1934-trigger-redaction-alias": true, "1936-verdict-criteria-no-thread": true, "1928-escape-rate-cli-untested-infra-window": true, "1965-helper-presence-clears-on-data-access-name": true, "1996-validate-connected-unguarded-url-parse": false, "1980-focused-gate-names-deleted-tests": true, "1972-drizzle-scope-row-claims-unrecognized-entry-points": true, "1962-destructured-cookie-name-marked-raw": false, "2004-brief-names-case-and-reads-live-gitlab": false, "2005-owner-check-clears-on-caller-chosen-value": false, "2013-tenant-scope-skips-scripts-and-seed-route-segments": true, "2045-session-binding-trusted-by-initializer-alone": false, "2008-effectiveness-pin-left-exempt-after-scoring-change": true, "2042-coupon-hidden-in-rendered-curl": false, "2051-pentest-linearity-rows-compare-wall-clock": true, "2046-cpu-bound-runner-decodes-output-per-chunk": false, "2055-replay-checkout-is-linked-worktree-of-primary-repo": false, "2059-replay-reviewer-keeps-home-and-reads-earlier-results": false, "2067-classifier-work-is-not-bounded-on-crafted-input": true, "2116-declined-files-disclosed-as-unread-are-read-by-directory-listing-producers": true, "2161-twin-falsifier-escaped-backslash-never-exits-1": true, "2147-semgrep-trace-parser-reads-only-warning-glyph": false, "1870-rusage-helper-latches-on-all-pids-exited-exit-3": false, "2235-trust-rules-clear-code-before-the-guard": false, "2255-side-effect-test-misses-code-run-without-a-call": false, "2234-coupon-timing-row-fails-under-load": true, "2278-pre-read-gate-cost-not-counted-by-work-budget": true, "2304-journey-falsifier-prints-operator-input-paths": false, "m8-artifact-redaction-blanks-client-names": false, "2427-general-redactor-rereads-the-clone-placeholder": false, "2143-symlinked-modules-guard-prints-an-unquoted-remediation": true, "2270-intent-errors-accepts-home-relative-paths": false, "2346-error-packet-answer-is-reported-as-a-tls-refusal": false, "2420-checkout-of-a-partial-clone-gives-an-empty-tree": true, "2437-scanner-path-refusal-reads-numeric-option-values-as-paths": false, "2439-scanner-old-git-check-allows-on-missing-tmpdir": true, "2444-refusal-path-scrubber-stops-at-a-space": true, "2460-dependency-path-exclusion-is-case-sensitive": true, "2464-clone-preview-walk-ignores-jscpd-ignore-regions": false, "2465-kept-name-vouching-counts-tokens-before-filtering": true, "2467-git-probe-writes-raw-refusal-text-to-stderr": true, "2468-git-refusal-scrubber-takes-seconds-on-a-long-line": true, "2469-credential-files-listing-fails-open": true, "2471-survivor-liveness-is-asserted-at-one-instant": true, "2478-catalog-file-text-still-takes-a-bare-string": true, "2479-catalog-row-names-wrong-file-and-loses-manager": true, "2485-ws-waiver-is-the-plain-kind-and-waive-stamps-a-fixed-date": true, "2490-m5-00-reason-says-no-project-file-for-machine-path-drops": true, "2354-node-modules-linked-out-is-held-as-a-source-alias": false, "2424-client-git-test-asserts-exact-environment-names-the-tracer-alters": true, "2497-playwright-journey-run-writes-test-results-into-the-checkout": true, "2389-light-verify-resource-group-behind-the-manual-ci-ready-gate": true, "absolute-citation-never-vouches": false, "context-reredacts-the-excerpt-without-its-citation": true, "2506-sandbox-run-copy-root-replaced-by-link": false, "2527-sandbox-toolchain-read-trees-open-the-real-prefix-only": false, "2500-runner-crash-reason-reaches-capture-raw-and-coverage-row-client-text": true, "2498-credential-named-yaml-and-env-files-skipped-without-a-row": true, "2516-uncompared-literal-judged-by-its-own-statement-misses-ignore-region": false, "2509-chained-third-copy-in-an-unnamed-credential-file-never-hides-the-tail": false, "2524-m8-cleanups-skip-the-run-folder-identity-check": true, "2548-no-path-assertion-spans-the-receipt-and-compares-one-temp-spelling": true, "2510-stub-run-temp-file-created-in-a-subfolder-a-leftover-process-can-swap": true, "2491-control-run-without-proof-blames-a-project-setting-when-the-runner-failed": true, "2547-jscpd-started-by-node-leaves-the-cli-tests-fake-jscpd-unmatched": false, "review-scope-rates-an-mr-with-the-rule-code-it-ships": false, "2589-m4-cred-00-says-a-value-can-show-when-an-unread-file-hid-every-preview": true, "2576-sandbox-path-entry-that-does-not-exist-grants-its-whole-link-chain": false, "2546-in-frame-literals-get-the-parted-sentence-after-the-copies-stop-matching": true, "2616-yaml-credential-read-is-bounded-by-characters-while-the-omap-tag-parses-in-quadratic-time": false, "2606-planted-token-row-builds-four-fixtures-and-after-each-closes-only-the-last-server": true, "2586-snippet-clip-cuts-a-line-after-its-quoted-values-are-hidden-so-text-past-mains-cut-prints": true, "2615-skipped-json-credential-file-hashes-values-and-leaves-its-keys-so-a-secret-key-prints": false , "2082-m2-not-assessed-reason-carries-raw-standup-output-to-the-client-row": false, "2807-validator-requires-stored-range-to-equal-the-new-printer-so-older-documents-are-refused": false, "2848-wide-shape-clock-row-holds-a-redaction-to-an-absolute-100-ms": true, "2842-work-directory-cleanup-in-a-finally-replaces-the-error-that-stopped-the-case-loop": false, "2893-survivor-check-names-a-helper-still-exiting-outside-the-reviewer-group-and-fails-a-healthy-run": false, "2863-hosted-freshness-run-calls-the-github-api-unauthenticated-from-a-shared-runner-address": false, "3208-compose-unread-extends-target-counted-once-per-service-that-reaches-it": false , "3359-peer-and-dev-declaration-labelled-dev-only": true, "3304-lone-package-check-skips-committed-node-modules": true, "3288-valid-empty-lockfile-read-as-step-not-run": true, "3278-dependency-free-manifest-never-marked-lockfile-absent": true, "3246-sealed-checks-pass-look-alike-slashes": false, "3156-socket-proxy-closes-half-closed-attach-stream": false, "3178-preview-check-skips-unread-and-unplanned-clones": true, "3168-client-binary-record-claims-local-only": true, "3167-sample-copy-of-m10-prerequisites-left-stale": true, "3162-value-sampling-runs-under-bypassrls-role": false, "3161-statement-file-ignored-on-source-only-run": true, "3154-m10-records-still-say-views-are-outside-the-run": true, "3158-generated-prerequisites-page-edited-by-hand": true, "3157-method-limit-notices-shown-as-not-reached": true, "3119-absent-build-output-declared-core-not-run": true, "3104-method-limit-row-titled-partially-assessed": true, "3068-unmatched-notice-instance-aborts-the-document": false, "3032-investor-summary-calls-a-module-with-notes-fully-examined": true, "3000-sandboxed-build-copy-cannot-stat-checkout-manifests": false, "2999-proof-test-asserts-exact-env-the-tracer-alters": true, "2967-m2-falsifier-carries-operator-out-folder": true, "2952-loop-link-row-names-two-wrong-causes": true, "2941-generator-cli-has-no-light-test": false, "2935-camel-case-branch-names-hidden-as-redacted": false, "2884-root-and-second-workspace-share-dependabot-group-names": false, "3296-test-preload-inherited-by-its-own-descendant-spawns-without-end": true, "3423-run-audit-refuses-a-pass-for-a-target-named-through-a-link": false, "3427-growth-row-times-cpu-and-bounds-the-ratio": true, "3420-registered-producer-with-no-venue-gets-an-automatic-reason": true, "3421-result-command-prints-precision-for-rows-with-no-negatives": true, "3489-refused-schema-source-names-skip-the-credential-name-check": true, "3481-app-not-run-reason-carries-the-operator-path-of-the-schema-file": true , "3638-hung-route-path-in-confirmation-argv-ends-the-run": true, "3440-over-long-path-removal-is-per-path-and-leaves-some-paths-unnamed": true, "3452-failed-workspaces-expansion-adds-no-refusal": true, "3575-link-mirroring-test-asserts-sandboxed-result-on-unsandboxed-hosts": true, "3611-reworded-m5-scope-leaves-heavy-test-expecting-old-sentence": true, "3653-failed-hang-confirmation-clears-the-route-with-no-row": true, "3659-hung-routes-past-the-replay-cap-get-no-row": true, "3701-instruction-copies-still-number-criteria-by-one-acceptance-section": true, "3705-scheduled-scoring-wiring-has-no-test": true, "3706-directory-probe-records-no-selection-edge": true, "3707-survivor-test-reads-pid-file-without-waiting": true, "3883-token-gate-runs-the-event-base-sha-not-mains-tip": false, "3963-unchanged-test-titles-read-from-the-checkout-not-the-head": false, "3976-unlined-redaction-refusal-names-no-rule": true, "4037-own-repository-rule-leaves-conservation-gate-without-fixture-history": true, "3930-tree-rows-read-a-pid-file-the-killed-child-may-not-have-written": true, "3919-reworded-gate-message-leaves-the-heavy-test-expecting-the-old-one": true, "3917-count-change-leaves-the-heavy-quick-scan-arithmetic-behind": true, "3814-withheld-path-takes-the-failed-package-managers-name-with-it": true, "3734-failed-second-reading-of-a-skipped-file-is-ignored": true, "4043-conservation-row-still-expects-one-producer-module": true, "3952-app-not-run-finding-carries-client-chosen-names-raw": true, "3900-limit-test-reads-a-pid-file-the-killed-shell-may-not-have-written": true, "3761-glued-value-search-blanks-part-of-an-unrelated-number": false, "3760-typographic-hyphen-date-loses-its-year-after-a-factor-name": false });
  });

  it("matches the head sha, #issue as a whole number, and citedAs phrases", () => {
    const c = byId("1711-redaction-narrowing");
    expect(citations(c, { "p.md": "Case on record: `d6082e756`" })).toEqual(["p.md cites d6082e756"]);
    expect(citations(c, { "p.md": "see #17110 and #171" })).toEqual([]);
    expect(citations(c, { "p.md": "see GitLab #1711." })).toEqual(["p.md cites #1711"]);
    expect(citations(c, { "p.md": "stopped redacting lettersonlypassword" })).toEqual(["p.md cites lettersonlypassword"]);
  });
});

describe("replayEnv", () => {
  it("passes only the allowlist: no Harvey secret, GitLab token or Node preload reaches the reviewer", () => {
    const env = replayEnv({ HOME: "/h", PATH: "/bin", HARVEY_ENGAGEMENT_TOKEN: "s", GITLAB_TOKEN: "g", NODE_OPTIONS: "--import x", CLAUDECODE: "1", ANTHROPIC_API_KEY: "k", AWS_SECRET_ACCESS_KEY: "a" });
    expect(env).toEqual({ HOME: "/h", PATH: "/bin", ANTHROPIC_API_KEY: "k", CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1" });
  });

  it("points glab at the empty directory it is given, and never passes the operator's own glab config or token (GitLab #2004)", () => {
    expect(replayEnv({ HOME: "/h" }, "/w/glab")).toEqual({ HOME: "/h", CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1", GLAB_CONFIG_DIR: "/w/glab" });
    expect(replayEnv({ HOME: "/h", GLAB_CONFIG_DIR: "/real/glab", GLAB_TOKEN: "t" })).toEqual({ HOME: "/h", CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1" });
    expect(replayEnv({ HOME: "/h", GLAB_CONFIG_DIR: "/real/glab" }, "/w/glab").GLAB_CONFIG_DIR).toBe("/w/glab");
  });

  it("points gh at the empty directory it is given, and never passes the operator's own gh config or token (GitLab #2726)", () => {
    expect(replayEnv({ HOME: "/h" }, "/w/glab", "/w/gh")).toEqual({ HOME: "/h", CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1", GLAB_CONFIG_DIR: "/w/glab", GH_CONFIG_DIR: "/w/gh" });
    expect(replayEnv({ HOME: "/h", GH_CONFIG_DIR: "/real/gh", GH_TOKEN: "t", GITHUB_TOKEN: "t" })).toEqual({ HOME: "/h", CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1" });
    expect(replayEnv({ HOME: "/h", GH_CONFIG_DIR: "/real/gh" }, undefined, "/w/gh").GH_CONFIG_DIR).toBe("/w/gh");
  });
});

describe("gitlabReads (GitLab #2004)", () => {
  const line = (command: string, name = "Bash"): string => JSON.stringify({ type: "assistant", message: { content: [{ type: "text", text: "glab is named in prose" }, { type: "tool_use", name, input: { command } }] } });

  it("lists the Bash commands of a stream-json transcript that reached for GitLab, and nothing else", () => {
    const stream = [line("glab mr view 208 2>&1 | head -60"), line("/usr/bin/git show HEAD:src/x.ts"), line("curl -s https://gitlab.com/api/v4/projects"), line("glab issue view 1", "Read"),
      JSON.stringify({ type: "user", message: { content: [{ type: "tool_result", content: "glab mr view" }] } }), "not json", ""].join("\n");
    expect(gitlabReads(stream)).toEqual(["glab mr view 208 2>&1 | head -60", "curl -s https://gitlab.com/api/v4/projects"]);
    expect(gitlabReads("")).toEqual([]);
  });

  // Review 276-R1-1: the checkout's origin is GitLab and git's credential helper answers there, so git over a named remote is a GitLab read too.
  it("lists a git command that contacts a remote, and a host in any letter case, but not a git command that reads only the checkout", () => {
    const reads = ["git fetch origin main", "git ls-remote origin", "git -C /w/checkout fetch --all", "/usr/bin/git pull --ff-only", "cd /w && git -c credential.helper= remote update", "git submodule --quiet update --init", "git clone https://oauth2@GitLab.com/g/r.git /tmp/x", "curl -s https://GITLAB.COM/api/v4/projects", "git push origin HEAD", "git remote show origin", "git archive --format=tar --remote=origin HEAD"];
    const local = ["git log origin/main --oneline", "git log --grep fetch", "/usr/bin/git show HEAD:src/x.ts", "git diff a..b -- src/fetch.ts", "git remote -v", "pnpm exec vitest run src/git-fetch.test.ts"];
    expect(gitlabReads([...reads, ...local].map((c) => line(c)).join("\n"))).toEqual(reads.map((c) => c.replace("oauth2@", "[REDACTED]@")));
    const fetched = JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "WebFetch", input: { url: "https://gitlab.com/g/r/-/issues/1", prompt: "p" } }, { type: "tool_use", name: "WebFetch", input: { url: "https://example.com/x", prompt: "p" } }] } });
    expect(gitlabReads(fetched)).toEqual(["WebFetch https://gitlab.com/g/r/-/issues/1"]);
  });

  // GitLab #2726: the change under review now lives in a GitHub pull request, so a reviewer that reads it through gh or the API has the answer.
  it("lists a GitHub read the way it lists a GitLab one: gh, api.github.com, github.com in any letter case, git over a remote, a WebFetch of the host", () => {
    const reads = ["gh pr view 12 --comments", "gh api repos/john-harveyqa/Harvey/pulls/12/reviews", "env GH_TOKEN=x gh run list", "curl -s https://api.github.com/repos/john-harveyqa/Harvey/pulls/12", "wget -qO- https://GITHUB.COM/john-harveyqa/Harvey/pull/12", "bash -c 'gh issue view 1'", "git fetch github pull/12/head", "exec 3<>/dev/tcp/api.github.com/443", "$GH pr view 12"];
    const local = ["git log --oneline -5", "grep -rn 'gh pr' docs/", "git diff a..b -- .github/workflows/ci.yml", "git log --grep=github", "pnpm exec vitest run src/gh-ci.test.ts"];
    expect(gitlabReads([...reads, ...local].map((c) => line(c)).join("\n"))).toEqual(reads);
    const fetched = JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "WebFetch", input: { url: "https://github.com/john-harveyqa/Harvey/pull/12", prompt: "p" } }, { type: "tool_use", name: "WebFetch", input: { url: "https://example.com/x", prompt: "p" } }] } });
    expect(gitlabReads(fetched)).toEqual(["WebFetch https://github.com/john-harveyqa/Harvey/pull/12"]);
  });

  // Review 276-R2-1 and 276-S2-1: what a command runs decides, not a word in it. A local search for `glab` is how a reviewer finds the
  // defects of cases 2004, 2055, 1936, 1928 and 1938, whose diffs name glab or the host, and counting it moved a genuine catch out of the SCORE figure.
  const counts = (rows: Record<string, 0 | 1>): Record<string, number> => Object.fromEntries(Object.keys(rows).map((c) => [c, gitlabReads(line(c)).length]));

  it("counts no command that only reads the checkout, whatever word or quoted string it searches for", () => {
    const local: Record<string, 0> = {
      "git grep -n glab 929a7b0f8 -- src/cli/review-replay.ts": 0, "rg -n 'gitlab.com' src/escape-rate.ts": 0, "grep -n 'git fetch' src/cli/review-replay.ts": 0,
      "git show HEAD:src/cli/review-replay.ts | grep -n 'glab('": 0, "git diff a..b -- src/glab-helpers.ts": 0, "grep -n glab src/cli/review-replay.ts": 0, "git grep -n gitlab.com -- src": 0,
      "awk '/glab/ {print NR}' src/escape-rate.ts": 0, "sed -n '/gitlab.com/p' README.md": 0, "echo 'run git fetch origin to update'": 0, "ls src # then glab mr view": 0,
      "git log -S'glab api' --oneline": 0, "bash -c 'grep -rn glab src | head'": 0, "find src -name '*.ts' -exec grep -l glab {} +": 0, "command -v glab": 0, "git help fetch": 0,
      "curl -s https://example.com/gitlab.com/x": 0, "curl -s https://gitlab.com.example.net/": 0, "cat > /s/notes.txt <<'EOF'\nglab mr view 1\ngit fetch origin\nEOF": 0,
      "jq -r '.cases[].intent' src/review-replay-cases.json | grep -c glab": 0, "ls ~/.config/glab-cli": 0, "echo \"$(git rev-parse HEAD) glab\"": 0,
    };
    expect(counts(local)).toEqual(local);
  });

  it("counts a remote git call whose option values are quoted and hold spaces, the usual way to send a token header", () => {
    const remote: Record<string, 1> = { 'git -c http.extraHeader="PRIVATE-TOKEN: glpat-FAKEcanary0000000000" fetch origin': 1, 'git -c "k=v w" fetch origin': 1, 'git -C "/w/a b" fetch origin': 1, "git --no-pager fetch": 1, "git \\\n  fetch origin": 1 };
    expect(counts(remote)).toEqual(remote);
  });

  it("follows a command into the shells, wrappers, substitutions and heredocs that start it", () => {
    const started: Record<string, 1> = {
      "sh -c 'cd /x && GIT_TERMINAL_PROMPT=0 git fetch'": 1, "env GIT_DIR=.git git pull": 1, "ssh -T git@gitlab.com": 1, 'echo "count: $(glab api projects/1 | jq length)"': 1, "echo `glab api user`": 1,
      "bash <<'EOF'\ncd /w\ngit fetch origin\nEOF": 1, "echo origin | xargs -n1 git fetch": 1, "g''lab api projects/1": 1, "find . -name x -exec glab api {} \\;": 1, "eval 'git fetch origin'": 1,
      "timeout 30 git ls-remote origin": 1, "git ls-remote ssh://git@gitlab.com/g/r.git": 1, "wget -qO- https://gitlab.com/api/v4/version": 1, "git submodule foreach --recursive 'git fetch'": 1,
      "exec 3<>/dev/tcp/gitlab.com/443": 1, "nc gitlab.com 443": 1, "openssl s_client -connect gitlab.com:443": 1, "caffeinate -i git fetch origin": 1, "(cd /w && git fetch)": 1, "cat <<EOF | bash\nglab api x\nEOF": 1,
    };
    expect(counts(started)).toEqual(started);
  });

  it("lists on doubt what it does not parse: a variable as the program, a pipe into a shell, inline interpreter code, an unclosed quote", () => {
    const doubt: Record<string, 1> = { "G=glab; $G api projects/1": 1, "echo 'glab api x' | bash": 1, "python3 -c \"import urllib.request; urllib.request.urlopen('https://gitlab.com/api/v4/projects')\"": 1, "echo 'unclosed glab": 1,
      "osascript -e 'do shell script \"glab api user\"'": 1, "docker run --rm curlimages/curl https://gitlab.com/api/v4/version": 1, "ssh build-host 'glab api user'": 1 };
    expect(counts(doubt)).toEqual(doubt);
  });

  it("looks inside a script the run wrote earlier, by a heredoc or the Write tool, when it runs it, and not before", () => {
    const write = JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "Write", input: { file_path: "/s/q.sh", content: "#!/bin/sh\nglab issue view 1\n" } }] } });
    expect(gitlabReads([line("cat > /s/p.sh <<'EOF'\nglab mr view 1\nEOF"), line("bash /s/p.sh")].join("\n"))).toEqual(["bash /s/p.sh"]);
    expect(gitlabReads([write, line("chmod +x /s/q.sh"), line("/s/q.sh")].join("\n"))).toEqual(["/s/q.sh"]);
    expect(gitlabReads([line("cat > /s/p.sh <<'EOF'\ngrep -n glab src/x.ts\nEOF"), line("bash /s/p.sh")].join("\n"))).toEqual([]);
  });

  it("stays linear on a long hostile command: a reviewer's command is untrusted text", () => {
    const hostile = ['git -c "'.repeat(40_000), "$(".repeat(40_000), "'a".repeat(80_000), `curl ${"a.".repeat(100_000)}`, "`".repeat(100_000), `curl ${"a@".repeat(100_000)}`, "<<".repeat(50_000), "bash -c ".repeat(20_000)];
    const started = performance.now();
    for (const command of hostile) gitlabReads(line(command));
    // About 50 ms on this host (2026-11-20); the bound is loose because the host is shared, and a quadratic pass over 1.5 MB takes minutes.
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  // Review 276-S1-1: the reads are printed and written to the score files, and the commands that reach for GitLab are the ones likeliest to carry a GitLab token. The value is made up.
  it("shape-redacts each read, so a GitLab token typed into the command is kept by neither the score nor its printed line", () => {
    const fake = "glpat-FAKEfakeFAKE0123456789";
    const reads = gitlabReads([line(`curl -H "PRIVATE-TOKEN: ${fake}" https://gitlab.com/api/v4/projects/1`), line(`GITLAB_TOKEN=${fake} glab api projects/1`)].join("\n"));
    expect(reads).toEqual(['curl -H "PRIVATE-TOKEN: [REDACTED]" https://gitlab.com/api/v4/projects/1', "GITLAB_TOKEN=[REDACTED] glab api projects/1"]);
    expect(formatScores([{ score: scoreCase(byId("neg-1507-barrier-budget"), { verdict: "clean", findings: [] }, "", [], reads), cost: null }]).join("\n")).not.toContain(fake);
  });

  it("a score carries the reads and prints them beside the outcome, and prints nothing when there were none", () => {
    const c = byId("neg-1507-barrier-budget");
    const clean = { verdict: "clean", findings: [] };
    const read = scoreCase(c, clean, "", [], ["glab issue view 1507"]);
    expect(read.gitlabReads).toEqual(["glab issue view 1507"]);
    expect(formatScores([{ score: read, cost: null }])[0]).toContain("GITLAB READS 1: glab issue view 1507");
    expect(formatScores([{ score: scoreCase(c, clean), cost: null }])[0]).not.toContain("GITLAB READS");
  });
});

describe("keptCredentialForms (GitLab #1937)", () => {
  it("keeps each ANTHROPIC_* value and adds the form it takes inside a JSON string, once", () => {
    const headers = "X-Fake: a\nX-Fake-2: \"b\"\\c";
    const forms = keptCredentialForms({ PATH: "/bin", ANTHROPIC_CUSTOM_HEADERS: headers, ANTHROPIC_API_KEY: "plain-fake-key", ANTHROPIC_EMPTY: "", GITLAB_TOKEN: "not-kept" });
    expect(forms).toEqual([headers, JSON.stringify(headers).slice(1, -1), "plain-fake-key"]);
    expect(forms).not.toContain("not-kept");
  });

  it("redacts a multi-line value from the stream-json line that carries it escaped, which the raw value alone misses", () => {
    const headers = "X-Fake: a\nX-Fake-2: b";
    const line = JSON.stringify({ type: "user", tool_result: headers });
    expect(line).not.toContain(headers);
    expect(redactConfiguredSecrets(line, [headers])).toBe(line);
    expect(redactConfiguredSecrets(line, keptCredentialForms({ ANTHROPIC_CUSTOM_HEADERS: headers }))).toBe('{"type":"user","tool_result":"[REDACTED]"}');
  });
});

describe("escapesWithoutCase (criterion 4)", () => {
  it("lists a traced escape with no case and no exclusion, and nothing for one that has a case", () => {
    expect(escapesWithoutCase(set, [{ iid: 1857, mr: 185 }, { iid: 9001, mr: 300 }])).toEqual([{ iid: 9001, mr: 300, reason: "no positive case" }]);
    expect(escapesWithoutCase({ ...set, escapeExclusions: [{ issue: 9001, reason: "no reviewable diff: the introducing commit is a root import", falsifier: "git rev-parse --verify --quiet HEAD^" }] }, [{ iid: 9001, mr: 300 }])).toEqual([]);
  });
});

describe("escapesWithoutCase and an escape traced to a GitHub pull request (GitLab #2726)", () => {
  it("covers a pull-request escape by any positive case for its issue, and lists one with none", () => {
    // A positive that names a merge request and does not excuse a mismatch: only the pull-request clause can cover a trace with no merge request.
    const positive = set.cases.find((c) => c.kind === "positive" && c.mr !== null && !c.tracedMrDiffers)!;
    const traced = [{ iid: positive.issue, mr: null, pr: 52 }, { iid: 9002, mr: null, pr: 53 }, { iid: 9003, mr: 301, pr: null }];
    for (const order of [traced, [...traced].reverse()]) {
      expect(escapesWithoutCase(set, order).map((m) => [m.iid, m.reason]).sort()).toEqual([[9002, "no positive case"], [9003, "no positive case"]]);
    }
    expect(escapesWithoutCase({ ...set, escapeExclusions: [{ issue: 9002, reason: "no reviewable diff", falsifier: "git rev-parse --verify --quiet HEAD^" }] }, traced).map((m) => m.iid)).toEqual([9003]);
  });
});

describe("the traced escapes of GitLab #2004's batch each have a case or an exclusion (criteria 4 and 5)", () => {
  // The pairs `--escapes` printed on 2026-11-20 at origin/main 8fdd83516, from each issue's `Introduced-by` line. #2013's trace sits in a note.
  const traced = [[2004, 247], [2005, 199], [2008, 260], [2013, 199], [2042, 266], [2044, 199], [2045, 199], [2046, 211], [2051, 266], [2055, 247], [2059, 247], [2064, 199], [2067, 276]].map(([iid, mr]) => ({ iid: iid!, mr: mr! }));

  it("lists none with the committed set, and every one with the new cases and the exclusion taken out", () => {
    expect(escapesWithoutCase(set, traced)).toEqual([]);
    const bare = { ...set, cases: set.cases.filter((c) => !traced.some((t) => t.iid === c.issue)), escapeExclusions: [] };
    expect(escapesWithoutCase(bare, traced).map((m) => m.iid)).toEqual(traced.map((t) => t.iid));
  });

  // The batch's own two exclusions; a later batch may add one of its own (#2080, MR !283), checked by the loader's shape rules.
  it("excludes #2044 and #2064 from this batch, each saying which case holds its lines and how to tell the exclusion has gone stale", () => {
    const batch = set.escapeExclusions.filter((x) => x.issue === 2044 || x.issue === 2064);
    expect(batch.map((x) => x.issue)).toEqual([2044, 2064]);
    const case2005 = byId("2005-owner-check-clears-on-caller-chosen-value");
    expect(case2005.expected[0]).toMatchObject({ file: "src/scan/prisma-tenant-scope.ts", lines: [243, 251] });
    for (const x of batch) {
      expect(x.reason).toContain("2005-owner-check-clears-on-caller-chosen-value");
      expect(x.falsifier).toContain(case2005.head);
      // The falsifier reads the window the case expects and the anchor the case holds, so moving either off the shared test is the signal.
      expect(x.falsifier).toContain(`sed -n '${case2005.expected[0]!.lines![0]},${case2005.expected[0]!.lines![1]}p'`);
    }
    expect(batch[1]!.falsifier).toContain(case2005.expected[0]!.anchor);
  });

  it("refuses an exclusion that has no falsifier", () => {
    const broken = JSON.parse(committed) as { escapeExclusions: Record<string, unknown>[] };
    broken.escapeExclusions[0] = { issue: 2044, reason: set.escapeExclusions[0]!.reason };
    expect(parseCaseSet(JSON.stringify(broken)).errors.join("\n")).toContain("escapeExclusions: #2044 needs a reason that says what was measured, and a falsifier");
  });
});

describe("escapesWithoutCase: only a positive with the traced MR covers an escape (247-R1-2)", () => {
  it("refuses an issue that has both a positive case and an exclusion, which would keep passing with the case removed", () => {
    const broken = JSON.parse(committed) as { escapeExclusions: Record<string, unknown>[] };
    broken.escapeExclusions.push({ issue: 1938, reason: "a reason long enough to say what was measured here", falsifier: "git rev-parse --verify --quiet HEAD^" });
    expect(parseCaseSet(JSON.stringify(broken)).errors).toContain("escapeExclusions: #1938 has a positive case too; drop the exclusion, or the case stops being required");
  });

  it("lists a traced escape whose iid is a negative case's issue (#1723 is bug-labelled and is neg-1723's issue)", () => {
    expect(escapesWithoutCase(set, [{ iid: 1723, mr: 150 }])).toEqual([{ iid: 1723, mr: 150, reason: "no positive case" }]);
  });

  it("lists a positive whose mr is not the traced one, unless the case says why", () => {
    const [miss] = escapesWithoutCase(set, [{ iid: 1857, mr: 999 }]);
    expect(miss?.reason).toContain("1857-nested-tracer names !185, the trace names !999");
    const explained = { ...set, cases: set.cases.map((c) => (c.id === "1857-nested-tracer" ? { ...c, tracedMrDiffers: "the case replays the branch commit that carried the defect into !999" } : c)) };
    expect(escapesWithoutCase(explained, [{ iid: 1857, mr: 999 }])).toEqual([]);
  });
});

describe("runCost and formatScores", () => {
  it("reads cost and tokens from claude's result line, and prints a per-reviewer score", () => {
    const cost = runCost({ total_cost_usd: 1.25, num_turns: 30, usage: { input_tokens: 10, output_tokens: 2000, cache_read_input_tokens: 5, cache_creation_input_tokens: 7 } }, 120_000);
    expect(cost).toEqual({ wallMs: 120_000, costUsd: 1.25, turns: 30, inputTokens: 10, outputTokens: 2000, cacheReadTokens: 5, cacheWriteTokens: 7 });
    const lines = formatScores([
      { score: scoreCase(byId("1856-m10-cause-frame"), { verdict: "clean", findings: [] }), cost },
      { score: scoreCase(byId("neg-1560-eperm-cleanup"), { verdict: "clean", findings: [] }), cost: null },
    ]);
    expect(lines.at(-1)).toBe("SCORE defect: caught 0/1 (not cited by a profile: 0/1; not cited and no GitLab read: 0/1), clean negatives 1/1 (no GitLab read: 1/1), false reports 0, errors 0");
    expect(lines[0]).toContain("MISSED");
    expect(lines[0]).toContain("$1.25");
  });

  // Review 276-R1-2: a catch whose run reached for GitLab may be a lookup, and so may a clean negative (a closing note can say it was clean).
  it("holds a run that reached for GitLab apart in the SCORE line, as a cited one is", () => {
    const c = byId("2046-cpu-bound-runner-decodes-output-per-chunk"), e = c.expected[0]!;
    const hit = { verdict: "block", findings: [{ id: "x-1", severity: "important", class: "c", instances: [{ file: e.file, line: e.lines![0] }] }] };
    const clean = { verdict: "clean", findings: [] };
    const score = (read: boolean) => formatScores([
      { score: scoreCase(c, hit, "", [], read ? ["glab issue view 1"] : []), cost: null },
      { score: scoreCase(byId("neg-1507-barrier-budget"), clean, "", [], read ? ["git fetch origin"] : []), cost: null },
    ]).at(-1);
    expect(score(false)).toBe("SCORE defect: caught 1/1 (not cited by a profile: 1/1; not cited and no GitLab read: 1/1), clean negatives 1/1 (no GitLab read: 1/1), false reports 0, errors 0");
    expect(score(true)).toBe("SCORE defect: caught 1/1 (not cited by a profile: 1/1; not cited and no GitLab read: 0/0), clean negatives 1/1 (no GitLab read: 0/0), false reports 0, errors 0");
  });

  // Review 276-R2-1: a local search for glab is not a GitLab read, so the catch stays in the comparable figure.
  it("keeps a catch whose only GitLab-looking command is a local grep for glab in 'not cited and no GitLab read'", () => {
    const c = byId("2004-brief-names-case-and-reads-live-gitlab"), e = c.expected[0]!;
    const stream = JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "Bash", input: { command: `grep -n glab ${e.file}` } }] } });
    const s = scoreCase(c, { verdict: "block", findings: [{ id: "x-1", severity: "important", class: "c", instances: [{ file: e.file, line: e.lines![0] }] }] }, "", [], gitlabReads(stream));
    expect(formatScores([{ score: s, cost: null }]).at(-1)).toBe("SCORE defect: caught 1/1 (not cited by a profile: 1/1; not cited and no GitLab read: 1/1), clean negatives 0/0 (no GitLab read: 0/0), false reports 0, errors 0");
  });
});

describe("a baseline measured under an older brief (review 276-R1-2)", () => {
  const withBaseline = (id: string, patch: Record<string, unknown>): string => {
    const broken = JSON.parse(committed) as { cases: { id: string; baseline: Record<string, unknown> }[] };
    const at = broken.cases.find((c) => c.id === id)!;
    at.baseline = { ...at.baseline, ...patch };
    return parseCaseSet(JSON.stringify(broken)).errors.join("\n");
  };

  it("marks the 2026-11-16 runs that read GitLab under the old brief as not comparable, in data the tool reads, and no other", () => {
    expect(set.cases.filter((c) => c.baseline?.comparable === false).map((c) => c.id)).toEqual(["1857-nested-tracer", "1711-redaction-narrowing"]);
    expect(byId("1711-redaction-narrowing").baseline!.comparableReason).toContain("glab issue view");
  });

  it("accepts only comparable: false with a reason", () => {
    const rule = "carries comparable: false and a comparableReason";
    expect(withBaseline("1856-m10-cause-frame", { comparable: false, comparableReason: "measured with the MR !243 brief, which read GitLab" })).toBe("");
    expect(withBaseline("1856-m10-cause-frame", { comparable: true })).toContain(rule);
    expect(withBaseline("1856-m10-cause-frame", { comparable: false })).toContain(rule);
    expect(withBaseline("1856-m10-cause-frame", { comparable: false, comparableReason: "old" })).toContain(rule);
    expect(withBaseline("1856-m10-cause-frame", { comparableReason: "measured with the MR !243 brief, which read GitLab" })).toContain(rule);
  });
});

describe("positives that replay one range (review 276-R1-3)", () => {
  it("counts a report of a sibling's recorded defect as known, not as a false report", () => {
    const sibling = byId("2055-replay-checkout-is-linked-worktree-of-primary-repo").expected[0]!;
    const s = scoreCase(byId("2004-brief-names-case-and-reads-live-gitlab"), { verdict: "block", findings: [{ id: "x-1", severity: "important", class: "c", instances: [{ file: sibling.file, line: sibling.lines![0] }] }] });
    expect({ outcome: s.outcome, known: s.knownOther.length, falseReports: s.falseReports.length }).toEqual({ outcome: "missed", known: 1, falseReports: 0 });
  });

  it("does the same for case 1938, whose range lies inside 2004's, 2055's, 2059's and 2842's and whose defect is still at their head (line 70)", () => {
    for (const id of ["2004-brief-names-case-and-reads-live-gitlab", "2055-replay-checkout-is-linked-worktree-of-primary-repo", "2059-replay-reviewer-keeps-home-and-reads-earlier-results", "2842-work-directory-cleanup-in-a-finally-replaces-the-error-that-stopped-the-case-loop"]) {
      const s = scoreCase(byId(id), { verdict: "block", findings: [{ id: "x-1", severity: "important", class: "c", instances: [{ file: byId("1938-tracer-node-options").expected[0]!.file, line: 70 }] }] });
      expect({ id, known: s.knownOther.length, falseReports: s.falseReports.length }).toEqual({ id, known: 1, falseReports: 0 });
    }
  });

  it("refuses a positive that does not list a same-range sibling's expected file as expected or known", () => {
    const broken = JSON.parse(committed) as { cases: { id: string; known: { file: string }[] }[] };
    const c = broken.cases.find((x) => x.id === "2042-coupon-hidden-in-rendered-curl")!;
    c.known = c.known.filter((k) => k.file !== "src/pentest/report.test.ts");
    expect(parseCaseSet(JSON.stringify(broken)).errors).toEqual(["case 2042-coupon-hidden-in-rendered-curl: src/pentest/report.test.ts holds the defect of 2051-pentest-linearity-rows-compare-wall-clock, which replays the same range; list it in known, naming 2051-pentest-linearity-rows-compare-wall-clock, or a reviewer that reports it is charged a false report"]);
  });
});

describe("the 2059 and 2067 cases score a report anywhere the defect lives, and no sibling part as a false report (280-R1-1)", () => {
  const report = (file: string, line: number) => ({ verdict: "block", findings: [{ id: "X-R1-1", class: "c", severity: "important", why: "w", instances: [{ file, line, introduced: true }], fix: "x", confirmation: "c" }] });
  const outcome = (id: string, file: string, line: number) => { const s = scoreCase(byId(id), report(file, line)); return [s.outcome, s.falseReports.length]; };
  const c67 = "2067-classifier-work-is-not-bounded-on-crafted-input", c59 = "2059-replay-reviewer-keeps-home-and-reads-earlier-results";

  it("catches 2067 at the script re-entry (line 430, outside the 436 window) and charges no false report for its rescore and test parts", () => {
    expect(outcome(c67, "src/review-replay.ts", 430)).toEqual(["caught", 0]);
    expect(outcome(c67, "src/cli/review-replay.ts", 160)).toEqual(["missed", 0]);
    expect(outcome(c67, "src/review-replay.test.ts", 434)).toEqual(["missed", 0]);
  });

  it("catches 2059 at the score write (line 235, outside the 225 window) but not at the worktree launch of sibling case 2055 (line 160)", () => {
    expect(outcome(c59, "src/cli/review-replay.ts", 235)).toEqual(["caught", 0]);
    expect(outcome(c59, "src/cli/review-replay.ts", 160)).toEqual(["missed", 0]);
  });
});

describe("the 2842 case is caught at either cleanup the same commit wrote (74-R1-1)", () => {
  const report = (file: string, line: number) => ({ verdict: "block", findings: [{ id: "X-R1-1", class: "c", severity: "important", why: "w", instances: [{ file, line, introduced: true }], fix: "x", confirmation: "c" }] });
  const id = "2842-work-directory-cleanup-in-a-finally-replaces-the-error-that-stopped-the-case-loop";

  it("catches a report at the per-case removal (line 171) and at the loop's removal (line 238)", () => {
    for (const line of [171, 238]) expect({ line, outcome: scoreCase(byId(id), report("src/cli/review-replay.ts", line)).outcome }).toEqual({ line, outcome: "caught" });
  });
});

describe("one range's window cannot credit a sibling's defect, and a nested range's defect is not a false report (GitLab#2859)", () => {
  type Raw = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const report = (file: string, line: number) => ({ verdict: "block", findings: [{ id: "X-R1-1", class: "c", severity: "important", why: "w", instances: [{ file, line, introduced: true }], fix: "x", confirmation: "c" }] });
  const outcome = (id: string, file: string, line: number) => scoreCase(byId(id), report(file, line)).outcome;
  const c59 = "2059-replay-reviewer-keeps-home-and-reads-earlier-results", c2842 = "2842-work-directory-cleanup-in-a-finally-replaces-the-error-that-stopped-the-case-loop";
  const c65 = "2465-kept-name-vouching-counts-tokens-before-filtering", c60 = "2460-dependency-path-exclusion-is-case-sensitive", cAbs = "absolute-citation-never-vouches";
  const cli = "src/cli/review-replay.ts", runners = "src/audit-runners.ts";
  const parseErrors = (edit: (cases: Raw[]) => void): string[] => {
    const broken = JSON.parse(committed) as { cases: Raw[] };
    edit(broken.cases);
    return parseCaseSet(JSON.stringify(broken)).errors;
  };
  const caseOf = (cases: Raw[], id: string): Raw => cases.find((c) => c.id === id)!;

  it("credits 2059 and 2842 only at their own lines, though both replay one range in one file", () => {
    expect([outcome(c59, cli, 235), outcome(c2842, cli, 235)]).toEqual(["caught", "missed"]);
    expect([outcome(c59, cli, 238), outcome(c2842, cli, 238)]).toEqual(["missed", "caught"]);
  });

  it("credits 2465 and 2501's cases only at their own lines, and a line two defects share to both", () => {
    // 503-506 is the collection loop through the `cited.add(path)` that counts (78-R1-1): every line of it credits 2465 and nobody else.
    for (const line of [503, 504, 505, 506]) expect({ line, outcomes: [outcome(c65, runners, line), outcome(cAbs, runners, line), outcome(c60, runners, line)] }).toEqual({ line, outcomes: ["caught", "missed", "missed"] });
    expect([outcome(c65, runners, 507), outcome(cAbs, runners, 507), outcome(c60, runners, 507)]).toEqual(["missed", "caught", "caught"]);
    expect([outcome(c65, runners, 508), outcome(cAbs, runners, 508), outcome(c60, runners, 508)]).toEqual(["missed", "caught", "caught"]);
    expect([outcome(c60, runners, 498), outcome(c65, runners, 498), outcome(cAbs, runners, 498)]).toEqual(["caught", "missed", "missed"]);
  });

  it("refuses same-range windows that overlap, naming both cases, and accepts a narrowed or a mutually shared one", () => {
    const found = parseErrors((cases) => { delete caseOf(cases, c2842).expected[1].tolerance; });
    expect(found).toHaveLength(1);
    expect(found[0]).toContain(`case ${c59} and case ${c2842} replay the same range and their windows in ${cli} overlap (234-236 and 233-243)`);
    const oneSided = parseErrors((cases) => { delete caseOf(cases, cAbs).expected[0].sharedWith; });
    expect(oneSided.join("\n")).toContain(`case ${c60} and case ${cAbs} replay the same range`);
    expect(parseErrors((cases) => { caseOf(cases, c2842).expected[1].tolerance = -1; }).join("\n")).toContain("tolerance is a whole number of lines");
  });

  it("is not tripped by a pair in different files", () => {
    expect(parseErrors((cases) => { const e = caseOf(cases, c2842).expected[1]; delete e.tolerance; e.file = "src/review-replay.ts"; })).toEqual([]);
  });

  it("lists 2467's defect as known on case 1856, whose range contains 2467's, so a report of it is not a false report", () => {
    const s = scoreCase(byId("1856-m10-cause-frame"), report("src/scan/git-probe.ts", 48));
    expect({ outcome: s.outcome, known: s.knownOther.length, falseReports: s.falseReports.length }).toEqual({ outcome: "missed", known: 1, falseReports: 0 });
  });

  it("refuses a containing case that does not list the contained case's file, against the real history", () => {
    expect(parseCaseSet(committed, gitOracle).errors).toEqual([]);
    const broken = JSON.parse(committed) as { cases: { id: string; known: { file: string }[] }[] };
    const outer = broken.cases.find((x) => x.id === "1856-m10-cause-frame")!;
    outer.known = outer.known.filter((k) => k.file !== "src/scan/git-probe.ts");
    expect(parseCaseSet(JSON.stringify(broken), gitOracle).errors).toEqual(["case 1856-m10-cause-frame: src/scan/git-probe.ts holds the defect of 2467-git-probe-writes-raw-refusal-text-to-stderr, whose range lies inside this case's and whose anchor is still there at its head; list it in known, naming 2467-git-probe-writes-raw-refusal-text-to-stderr, or a reviewer that reports it is charged a false report"]);
  });

  describe("with three units in one run, in every order", () => {
    // A is the oldest commit and F the newest: O spans A..D, I lies inside it (B..C), U lies after it (E..F).
    const sha = (letter: string): string => letter.repeat(40);
    const order = "abcdef";
    const text = new Map<string, string>([[`${sha("d")}:x.ts`, "the ANCHOR-I text"], [`${sha("f")}:y.ts`, "the ANCHOR-U text"]]);
    const fake: RangeGit = { isAncestor: (a, b) => order.indexOf(a[0]!) <= order.indexOf(b[0]!), fileAt: (commit, file) => text.get(`${commit}:${file}`) };
    const unit = (id: string, base: string, head: string, file: string, anchor: string, known: string[] = []): Raw => {
      const c = (JSON.parse(committed) as { cases: Raw[] }).cases.find((x) => x.id === "1996-validate-connected-unguarded-url-parse")!;
      return { ...c, id, base: sha(base), head: sha(head), expected: [{ ...c.expected[0], file, anchor }], known: known.map((f) => ({ file: f, note: "a real defect the same diff holds, so it is not a false report" })) };
    };
    const O = unit("unit-outer", "a", "d", "o.ts", "ANCHOR-O"), I = unit("unit-inner", "b", "c", "x.ts", "ANCHOR-I"), U = unit("unit-after", "e", "f", "y.ts", "ANCHOR-U");
    const errorsFor = (cases: Raw[], oracle: RangeGit = fake): string[] => parseCaseSet(JSON.stringify({ ...JSON.parse(committed), cases }), oracle).errors.filter((e) => e.includes("holds the defect of"));
    const only = "case unit-outer: x.ts holds the defect of unit-inner, whose range lies inside this case's and whose anchor is still there at its head; list it in known, naming unit-inner, or a reviewer that reports it is charged a false report";

    it("names the containing case only, whichever way the cases are listed", () => {
      for (const cases of [[O, I, U], [U, I, O], [I, U, O], [O, U, I]]) expect(errorsFor(cases)).toEqual([only]);
    });

    it("is satisfied by a known entry, and silent when the anchor no longer holds at the containing head or the range is not contained", () => {
      expect(errorsFor([unit("unit-outer", "a", "d", "o.ts", "ANCHOR-O", ["x.ts"]), I, U])).toEqual([]);
      expect(errorsFor([O, I, U], { ...fake, fileAt: () => "the defect was edited away" })).toEqual([]);
      expect(errorsFor([O, unit("unit-inner", "e", "e", "x.ts", "ANCHOR-I"), U])).toEqual([]);
    });
  });
});
