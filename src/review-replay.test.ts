import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { agentDefinition, asReviewer, briefFor, citations, escapesWithoutCase, extractVerdict, formatScores, keptCredentialForms, parseCaseSet, REVIEWERS, replayEnv, runCost, scoreCase, type ReplayCase } from "./review-replay.js";
import { redactConfiguredSecrets } from "./secret-redact.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const committed = readFileSync(join(ROOT, "src", "review-replay-cases.json"), "utf8");
const { set, errors } = parseCaseSet(committed);
const byId = (id: string): ReplayCase => set.cases.find((c) => c.id === id)!;

describe("the committed case set (GitLab #1923 criterion 1)", () => {
  it("parses with no error", () => {
    expect(errors).toEqual([]);
  });

  it("starts from the recorded escapes and the verifier's cited #1407 class, with at least three clean negatives", () => {
    const positives = set.cases.filter((c) => c.kind === "positive");
    expect(positives.map((c) => c.issue).sort((a, b) => a - b)).toEqual([807, 1711, 1856, 1857, 1928, 1933, 1934, 1936, 1938, 1962, 1965, 1972, 1980, 1996]);
    expect(set.cases.filter((c) => c.kind === "negative").length).toBeGreaterThanOrEqual(3);
    for (const reviewer of Object.keys(REVIEWERS)) expect(positives.some((c) => c.reviewer === reviewer), reviewer).toBe(true);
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

describe("a positive's intent must not hand the reviewer its own issue (GitLab #1999, 265-R1-1)", () => {
  const withIntent = (id: string, intent: string | undefined): string => {
    const broken = JSON.parse(committed) as { cases: Record<string, unknown>[] };
    const at = broken.cases.findIndex((c) => c.id === id);
    broken.cases[at] = { ...broken.cases[at], intent };
    return JSON.stringify(broken);
  };

  it("refuses a defect or security positive whose intent names its own #issue, as a whole number, and accepts one that names a longer number", () => {
    const named = parseCaseSet(withIntent("1962-destructured-cookie-name-marked-raw", "What changed. follow-up: #1962")).errors.join("\n");
    expect(named).toContain("1962-destructured-cookie-name-marked-raw: a positive case's intent must not name its own issue #1962");
    expect(parseCaseSet(withIntent("1711-redaction-narrowing", "refs #1711")).errors.join("\n")).toContain("a positive case's intent must not name its own issue #1711");
    expect(parseCaseSet(withIntent("1962-destructured-cookie-name-marked-raw", "see #19620 and #196")).errors).toEqual([]);
  });

  it("leaves an acceptance positive alone, whose brief names its issue by design", () => {
    expect(byId("807-library-only-round-trip").intent).toContain("#807");
    expect(errors).toEqual([]);
  });

  it("gives the cases whose merge request description listed the defect an intent, so the brief sends the reviewer nowhere", () => {
    for (const id of ["1962-destructured-cookie-name-marked-raw", "1928-escape-rate-cli-untested-infra-window", "1711-redaction-narrowing"]) {
      const c = byId(id);
      const brief = briefFor(c, "/w/checkout", "/w/scratch", c.head, "/w/profiles");
      expect(brief, id).toContain("its intent is given below; do not read it from GitLab");
      expect(brief, id).not.toContain("glab mr view");
      expect(c.intent, id).not.toMatch(/follow-up:|\b[Rr]ound [0-9]/);
    }
  });

  it("keeps the 1928 description's own pre-review output, which lists a pipeline that finished before the window (265-R2-2)", () => {
    expect(byId("1928-escape-rate-cli-untested-infra-window").intent).toContain("  infrastructure-only failures, not counted as red: 3034074852 (runner_system_failure); 2945442175 (job_token_expired)");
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
    expect(b).toContain("`glab mr view 185`");
    // MEASURED 2026-11-16: without this line the security reviewer looked for defect-reviewer.md in a checkout that predates it.
    expect(b).toContain("read it from `/w/profiles`");
    const v = byId("807-library-only-round-trip");
    const a = briefFor(v, "/w/checkout", "/w/scratch", "f".repeat(40), "/w/profiles");
    expect(a).toContain("do not read it from GitLab");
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
  it("flags each positive the committed profiles describe (1936, 1928, 1965, 1972 and 1980 by class; 1933, 1934, 1962 and 1996 are not described), and no negative", () => {
    const cited = Object.fromEntries(set.cases.map((c) => [c.id, citations(c, committedProfiles).length > 0]));
    expect(cited).toEqual({ "1856-m10-cause-frame": true, "1857-nested-tracer": true, "1711-redaction-narrowing": true, "807-library-only-round-trip": true, "neg-1560-eperm-cleanup": false, "neg-1507-barrier-budget": false, "neg-1723-capture-path-excerpt": false, "1938-tracer-node-options": true, "1933-diff-header-tab": false, "1934-trigger-redaction-alias": false, "1936-verdict-criteria-no-thread": true, "1928-escape-rate-cli-untested-infra-window": true, "1965-helper-presence-clears-on-data-access-name": true, "1996-validate-connected-unguarded-url-parse": false, "1980-focused-gate-names-deleted-tests": true, "1972-drizzle-scope-row-claims-unrecognized-entry-points": true, "1962-destructured-cookie-name-marked-raw": false });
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
    expect(escapesWithoutCase({ ...set, escapeExclusions: [{ issue: 9001, reason: "no reviewable diff: the introducing commit is a root import" }] }, [{ iid: 9001, mr: 300 }])).toEqual([]);
  });
});

describe("escapesWithoutCase: only a positive with the traced MR covers an escape (247-R1-2)", () => {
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
    expect(lines.at(-1)).toBe("SCORE defect: caught 0/1 (not cited by a profile: 0/1), clean negatives 1/1, false reports 0, errors 0");
    expect(lines[0]).toContain("MISSED");
    expect(lines[0]).toContain("$1.25");
  });
});
