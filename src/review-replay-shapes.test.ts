import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { agentDefinition, escapesWithoutCase, extractVerdict, formatScores, gitlabReads, parseCaseSet, runCost, scoreCase, type ReplayCase } from "./review-replay.js";

// GitLab#2882, GitLab#2875: the rows of src/review-replay.test.ts hold the committed case set and the main shapes of a transcript. These rows
// reach what it left alone, through the same exported entry points: the checks parseCaseSet makes of a case file, the shapes a verdict may be
// off-schema in, the shell forms gitlabReads reads a GitLab call out of, and the lines formatScores prints. Each row asserts the exact message
// or answer, so changing the branch it reaches changes the row.
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const committed = JSON.parse(readFileSync(join(ROOT, "src", "review-replay-cases.json"), "utf8")) as { cases: Record<string, unknown>[] };
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const DEFECT = committed.cases.find((c) => c.id === "1938-tracer-node-options")!;
const ACCEPTANCE = committed.cases.find((c) => c.id === "807-library-only-round-trip")!;

/** A case as a row edits it: any field may be replaced with a wrong shape. */
interface Loose { [field: string]: unknown; expected: Record<string, unknown>[]; known: Record<string, unknown>[] }
/** A case file of the given cases, the way the CLI reads one. */
const fileOf = (cases: unknown, extra: Record<string, unknown> = {}): string => JSON.stringify({ schemaVersion: 1, escapesSince: "2026-01-01T00:00:00Z", cases, ...extra });
/** The errors parseCaseSet reports for one case after `patch` edited a copy of `base`. */
const errorsOf = (base: Record<string, unknown>, patch: (c: Loose) => void): string[] => {
  const c = clone(base) as Loose;
  patch(c);
  return parseCaseSet(fileOf([c])).errors;
};

describe("parseCaseSet refuses a malformed case file (GitLab#2882)", () => {
  it("accepts the two committed cases the rows below start from, so every error below comes from its own edit", () => {
    expect(parseCaseSet(fileOf([DEFECT])).errors).toEqual([]);
    expect(parseCaseSet(fileOf([ACCEPTANCE])).errors).toEqual([]);
  });

  it("names a wrong schema version, a bad escapesSince date and a missing or non-array case list", () => {
    expect(parseCaseSet(JSON.stringify({ schemaVersion: 2, escapesSince: "someday", cases: "none" })).errors).toEqual([
      "schemaVersion: expected 1", "escapesSince: expected an ISO date", "cases: expected a non-empty array",
    ]);
    expect(parseCaseSet(JSON.stringify({ schemaVersion: 1, cases: [] })).errors).toEqual(["escapesSince: expected an ISO date", "cases: expected a non-empty array"]);
  });

  const rows: [string, Record<string, unknown>, (c: Loose) => void, string][] = [
    ["an id that is not lowercase words", DEFECT, (c) => { c.id = "Bad Id"; }, "case Bad Id: id must be lowercase words joined by '-'"],
    ["a case with no id", DEFECT, (c) => { delete c.id; }, "case ?: id must be lowercase words joined by '-'"],
    ["a kind that is neither positive nor negative", DEFECT, (c) => { c.kind = "maybe"; }, "kind must be positive or negative"],
    ["a reviewer that does not exist", DEFECT, (c) => { c.reviewer = "nobody"; }, "reviewer must be one of defect, security, acceptance"],
    ["an issue that is not a whole number", DEFECT, (c) => { c.issue = "1938"; }, "issue must be the GitLab iid that recorded it"],
    ["an mr that is neither a number nor null", DEFECT, (c) => { c.mr = "!83"; }, "mr must be a merge request iid or null"],
    ["expected, known and citedAs that are not arrays", DEFECT, (c) => { Object.assign(c, { expected: "src/x.ts", known: 3 }); }, "expected, known and citedAs must be arrays"],
    ["an expected defect with too short a class", DEFECT, (c) => { c.expected[0]!.class = "short"; }, "each expected defect names a file and its class"],
    ["an expected defect with no file", DEFECT, (c) => { delete c.expected[0]!.file; }, "each expected defect names a file and its class"],
    ["lines that run backwards", DEFECT, (c) => { c.expected[0]!.lines = [9, 1]; }, "expected lines [first, last]"],
    ["a tolerance that is negative", DEFECT, (c) => { c.expected[0]!.tolerance = -1; }, "tolerance is a whole number of lines, 0 or more"],
    ["a tolerance that is fractional", DEFECT, (c) => { c.expected[0]!.tolerance = 1.5; }, "tolerance is a whole number of lines, 0 or more"],
    ["a sharedWith that is empty", DEFECT, (c) => { c.expected[0]!.sharedWith = []; }, "sharedWith lists case ids"],
    ["a sharedWith naming a number", DEFECT, (c) => { c.expected[0]!.sharedWith = [7]; }, "sharedWith lists case ids"],
    ["an anchor too short to hold", DEFECT, (c) => { c.expected[0]!.anchor = "abc"; }, "each expected location carries an anchor"],
    ["a known defect with a short note", DEFECT, (c) => { c.known = [{ file: "src/a.ts", note: "short" }]; }, "each known defect names a file and says why it is real"],
    ["a known addedAfterRun with no date", DEFECT, (c) => { c.known = [{ file: "src/a.ts", note: "A note long enough to say why this defect is real, here.", addedAfterRun: "last week" }]; }, "addedAfterRun starts with the run's date and names the run"],
    ["a known criterion pin on a defect case", DEFECT, (c) => { c.known = [{ file: "src/a.ts", note: "A note long enough to say why this defect is real, here.", criterion: 2 }]; }, "a known entry pins a criterion only on an acceptance case"],
    ["a known criterion pin that is not a number, on an acceptance case", ACCEPTANCE, (c) => { c.known[0]!.criterion = "three"; }, "a known entry pins a criterion only on an acceptance case"],
    ["an acceptance expectation with no issue", ACCEPTANCE, (c) => { delete c.expected[0]!.issue; }, "expected issue and criterion"],
    ["a provenance too short to explain the case", DEFECT, (c) => { c.provenance = "short"; }, "provenance must say why the case is what it claims"],
    ["a baseline with an outcome that does not exist", DEFECT, (c) => { c.baseline = { outcome: "great", evidence: "e" }; }, "baseline needs an outcome and its evidence"],
    ["a baseline with no evidence", DEFECT, (c) => { c.baseline = { outcome: "caught" }; }, "baseline needs an outcome and its evidence"],
    ["a baseline marked comparable without a reason", DEFECT, (c) => { c.baseline = { date: "2026-01-01", outcome: "caught", finding: null, harness: "h", evidence: "e", wallMinutes: 1, comparable: true }; }, "a baseline a current run may not be compared with carries comparable: false and a comparableReason"],
  ];
  it.each(rows)("names %s", (_label, base, patch, message) => {
    const errors = errorsOf(base, patch);
    expect(errors.filter((e) => e.includes(message))).toHaveLength(1);
  });

  it("names a duplicate id, once, on the second case", () => {
    const errors = parseCaseSet(fileOf([DEFECT, DEFECT])).errors;
    expect(errors.filter((e) => e.endsWith(": duplicate id"))).toEqual(["case 1938-tracer-node-options: duplicate id"]);
  });
});

describe("a verdict off its schema is scored as an error with the reason (GitLab#2882)", () => {
  const defect = clone(DEFECT) as unknown as ReplayCase;
  const acceptance = clone(ACCEPTANCE) as unknown as ReplayCase;
  const noteOf = (c: ReplayCase, verdict: Record<string, unknown>): string | undefined => {
    const score = scoreCase(c, verdict);
    expect(score.outcome).toBe("error");
    return score.note;
  };

  it("reads blocking_concerns that is not an array, and a defect verdict with no findings array", () => {
    expect(noteOf(defect, { verdict: "clean", findings: [], blocking_concerns: "none" })).toBe("blocking_concerns is not an array");
    expect(noteOf(defect, { verdict: "clean" })).toBe("no findings array");
  });

  it("reads a finding with no instances, and an instance that is not an object", () => {
    expect(noteOf(defect, { verdict: "block", findings: [{ id: "F1" }] })).toBe("a finding has no instances array");
    expect(noteOf(defect, { verdict: "block", findings: [{ id: "F1", instances: [7] }] })).toBe("finding F1 has an instance without a string file and an integer line (7)");
  });

  it("reads each way an acceptance verdict is off schema", () => {
    expect(noteOf(acceptance, { issues: [] })).toBe("no issues array");
    expect(noteOf(acceptance, { issues: [{ number: "807", criteria: [] }] })).toBe("an issue lacks an integer number or a criteria array");
    expect(noteOf(acceptance, { issues: [{ number: 807, criteria: [{ verdict: "met" }] }] })).toBe("a criterion of #807 lacks an integer index");
    expect(noteOf(acceptance, { issues: [{ number: 807, criteria: [{ index: 1, verdict: "Unmet" }] }] })).toContain('criterion #807.1 has verdict "Unmet", not one of met|partial|relayed|unmet');
  });

  it("says what an unparsed reply named, and that a reply holding a good verdict was not handed in as one", () => {
    const file = defect.expected[0]!.file;
    expect(scoreCase(defect, undefined, `the defect is in ${file}`).note).toBe(`no parseable JSON verdict; the unparsed text names ${file}`);
    expect(scoreCase(defect, undefined, JSON.stringify({ verdict: "clean", findings: [] })).note).toBe("no parseable JSON verdict");
  });

  it("scores a partial criterion with no evidence, a blocking concern that is an object, and a finding with no severity or class", () => {
    const score = scoreCase(acceptance, { issues: [{ number: 5, criteria: [{ index: 1, verdict: "partial" }] }], blocking_concerns: [{ why: "x" }] });
    expect(score.outcome).toBe("missed");
    expect(score.falseReports).toEqual(["#5.1 partial: ", 'blocking concern: {"why":"x"}']);
    const found = scoreCase(defect, { verdict: "block", findings: [{ id: "F9", instances: [{ file: "src/unrelated.ts", line: 1 }] }] });
    expect(found.falseReports).toEqual(["F9 (no severity given): "]);
  });

  it("tells a block with nothing blocking from a clean reply", () => {
    expect(noteOf(defect, { verdict: "block", findings: [] })).toContain("inconsistent verdict");
  });
});

describe("extractVerdict skips what is not a verdict (GitLab#2882)", () => {
  it("skips a fenced block that is not JSON and one that is not an object, and reports that none parsed", () => {
    expect(extractVerdict("```json\n{broken\n```", "defect")).toEqual({ error: "no parseable JSON verdict" });
    expect(extractVerdict("```json\n[1, 2]\n```\n```json\nnull\n```", "defect")).toEqual({ error: "no parseable JSON verdict" });
  });

  it("takes the later fenced block that is a verdict over an earlier one that is not", () => {
    const text = "```json\n{\"verdict\": \"nope\"}\n```\n```json\n{\"verdict\": \"clean\", \"findings\": []}\n```";
    expect(extractVerdict(text, "defect").verdict).toEqual({ verdict: "clean", findings: [] });
    expect(extractVerdict("```json\n{\"verdict\": \"nope\"}\n```", "defect").error).toContain("off-schema verdict: top-level verdict \"nope\"");
  });
});

describe("agentDefinition refuses a profile it cannot read (GitLab#2882)", () => {
  it("refuses a profile with no frontmatter, and one missing a field", () => {
    expect(() => agentDefinition("just text")).toThrow("profile has no frontmatter");
    expect(() => agentDefinition("---\ndescription: d\ntools: Read\n---\nbody")).toThrow("profile frontmatter has no model");
    expect(agentDefinition("---\ndescription: d\ntools: Read, Grep\nmodel: opus\n---\nbody\n")).toEqual({ description: "d", prompt: "body", tools: ["Read", "Grep"], model: "opus" });
  });
});

describe("escapesWithoutCase names a case with no merge request (GitLab#2882)", () => {
  it("words a positive whose mr is null as naming !none", () => {
    const set = { escapesSince: "2026-01-01", escapeExclusions: [], cases: [{ ...clone(DEFECT), mr: null, issue: 4242, tracedMrDiffers: undefined }] } as unknown as Parameters<typeof escapesWithoutCase>[0];
    expect(escapesWithoutCase(set, [{ iid: 4242, mr: 5 }])).toEqual([{ iid: 4242, mr: 5, reason: "positive case 1938-tracer-node-options names !none, the trace names !5, and no tracedMrDiffers says why" }]);
  });
});

describe("runCost and formatScores print what a run did not report (GitLab#2882)", () => {
  const score = (extra: Partial<Parameters<typeof formatScores>[0][0]["score"]> = {}) => ({ id: "c1", reviewer: "defect" as const, kind: "positive" as const, outcome: "caught" as const, matched: [], knownOther: [], falseReports: [], cited: [], gitlabReads: [], ...extra });

  it("reads a run with no result as nothing reported, and a usage block as its numbers", () => {
    expect(runCost(undefined, 60_000)).toEqual({ wallMs: 60_000, costUsd: null, turns: null, inputTokens: null, outputTokens: null, cacheReadTokens: null, cacheWriteTokens: null });
    expect(runCost({ total_cost_usd: 1.5, num_turns: 3, usage: { input_tokens: 10, output_tokens: 20, cache_read_input_tokens: 30, cache_creation_input_tokens: 40 } }, 1)).toEqual({ wallMs: 1, costUsd: 1.5, turns: 3, inputTokens: 10, outputTokens: 20, cacheReadTokens: 30, cacheWriteTokens: 40 });
  });

  it("prints no cost for a row with none, says so when the cost is not reported, and counts every detail a score carries", () => {
    const bare = formatScores([{ score: score(), cost: null }]);
    expect(bare[0]).toBe("c1 defect positive: CAUGHT");
    const unreported = formatScores([{ score: score(), cost: runCost(undefined, 120_000) }]);
    expect(unreported[0]).toBe("c1 defect positive: CAUGHT [2.0 min, cost not reported, ? turns, ? output tokens]");
    const detailed = formatScores([{ score: score({ outcome: "false-report", matched: ["m1"], knownOther: ["k1"], falseReports: ["f1", "f2"], cited: ["head sha"], gitlabReads: ["glab mr view 1"], note: "a note" }), cost: runCost({ total_cost_usd: 0.5, num_turns: 2, usage: { output_tokens: 9 } }, 60_000) }]);
    expect(detailed[0]).toBe("c1 defect positive: FALSE-REPORT (matched m1; known 1; false reports 2: f1 | f2; CITED BY PROFILE: head sha; GITLAB READS 1: glab mr view 1; a note) [1.0 min, $0.50, 2 turns, 9 output tokens]");
    expect(detailed[1]).toBe("SCORE defect: caught 0/1 (not cited by a profile: 0/0; not cited and no GitLab read: 0/0), clean negatives 0/0 (no GitLab read: 0/0), false reports 2, errors 0");
  });
});

describe("gitlabReads follows a GitLab call through the shell forms an agent writes it in (GitLab#2882)", () => {
  /** One Bash call, after the Write calls that put each of `written` in the run; the stream is read as the CLI reads a transcript. */
  const reads = (command: string, written: Record<string, string> = {}): boolean => {
    const event = (input: unknown, name: string): string => JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name, input }] } });
    const stream = [...Object.entries(written).map(([file_path, content]) => event({ file_path, content }, "Write")), event({ command }, "Bash")].join("\n");
    return gitlabReads(stream).length === 1;
  };

  it("sees GitLab behind a quote, a backslash, a backtick, a $'…' string or an unclosed quote", () => {
    expect(reads('echo "a \\"quoted\\" word $(glab mr list)"')).toBe(true);
    expect(reads('echo "a \\"quoted\\" word"')).toBe(false);
    expect(reads('echo "`glab mr list`"')).toBe(true);
    expect(reads("bash -c $'glab mr list'")).toBe(true);
    expect(reads("\\glab mr list")).toBe(true);
    expect(reads("echo 'glab mr list")).toBe(true);
    expect(reads("echo 'a b")).toBe(false);
    expect(reads("git fetch 'origin")).toBe(true);
    expect(reads('echo "trailing glab \\')).toBe(true);
    expect(reads("echo glab\\")).toBe(false);
  });

  it("sees GitLab inside a substitution outside quotes and a process substitution, and not one that only echoes", () => {
    expect(reads("echo $(glab mr list)")).toBe(true);
    expect(reads("echo $(echo hi)")).toBe(false);
    expect(reads("diff <(glab mr list) x.txt")).toBe(true);
    expect(reads("tee >(glab mr list)")).toBe(true);
    expect(reads("diff <(echo a) <(echo b)")).toBe(false);
  });

  it("sees GitLab in a heredoc or a here-string a shell is fed, with the tabs a `<<-` strips", () => {
    expect(reads("bash <<EOF\nglab mr list\nEOF")).toBe(true);
    expect(reads("bash <<-EOF\n\tglab mr list\n\tEOF")).toBe(true);
    expect(reads("bash <<EOF\necho hi\nEOF")).toBe(false);
    expect(reads('bash <<< "glab mr list"')).toBe(true);
    expect(reads('node - <<< "glab mr list"')).toBe(true);
    expect(reads('node - <<< "echo hi"')).toBe(false);
  });

  it("sees a redirect to /dev/tcp, a stray closing parenthesis, and a redirect that appends", () => {
    expect(reads("cat < /dev/tcp/gitlab.com/443")).toBe(true);
    expect(reads("cat > /dev/tcp/gitlab.com/443")).toBe(true);
    expect(reads("echo hi ) glab mr list")).toBe(true);
    expect(reads("echo hi >> out.txt")).toBe(false);
  });

  it("sees GitLab through the programs that run another command", () => {
    expect(reads("env -- glab mr list")).toBe(true);
    expect(reads("pnpm dlx gh pr list")).toBe(true);
    expect(reads("command -v glab")).toBe(false);
    expect(reads("command glab mr list")).toBe(true);
    expect(reads("env -S 'glab mr list'")).toBe(true);
    expect(reads("env '--split-string=glab mr list'")).toBe(true);
    expect(reads("env -S")).toBe(false);
    expect(reads("watch -n 5 glab mr list")).toBe(true);
    expect(reads("eval eval eval eval eval eval glab mr list")).toBe(true);
    expect(reads("eval eval eval eval eval eval echo hi")).toBe(false);
    expect(reads("git -c alias.lab='!glab mr list' lab")).toBe(true);
    expect(reads("find . -name x")).toBe(false);
    expect(reads("find . -exec glab api x")).toBe(true);
  });

  it("follows a script this run wrote, and a shell or interpreter that reads its program from a file or a pipe", () => {
    expect(reads("bash -c")).toBe(false);
    expect(reads("bash ./never-written.sh")).toBe(false);
    expect(reads("bash run.sh", { "/w/run.sh": "glab mr list" })).toBe(true);
    expect(reads("bash < run.sh", { "/w/run.sh": "glab mr list" })).toBe(true);
    expect(reads("bash < other.sh", { "/w/run.sh": "glab mr list" })).toBe(false);
    expect(reads("node x.js", { "/w/x.js": "console.log('glab mr list')" })).toBe(true);
    expect(reads("node x.js", { "/w/x.js": "console.log('hi')" })).toBe(false);
    expect(reads("node x.js")).toBe(false);
    expect(reads("node -e")).toBe(false);
    expect(reads("node -r ./pre.js x.js", { "/w/x.js": "gh pr list" })).toBe(true);
    expect(reads("deno run x.ts", { "/w/x.ts": "gh pr list" })).toBe(true);
    expect(reads("bun run x.ts", { "/w/x.ts": "gh pr list" })).toBe(true);
    expect(reads("node < prog.js", { "/w/prog.js": "gh pr list" })).toBe(true);
    expect(reads("node < other.js", { "/w/prog.js": "gh pr list" })).toBe(false);
    expect(reads("node", { "/w/prog.js": "gh pr list" })).toBe(false);
  });

  it("follows a file a command wrote with tee, before a later command runs it", () => {
    const writer = 'tee run.sh -a <<< "glab mr list"';
    const stream = [{ command: writer }, { command: "bash run.sh" }].map((input) => JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "Bash", input }] } })).join("\n");
    expect(gitlabReads(stream)).toEqual(["bash run.sh"]);
  });

  it("skips a transcript line that opens like JSON and is not, and a tool call with no input", () => {
    const noInput = JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "Bash" }] } });
    expect(gitlabReads(`{not json\n${noInput}`)).toEqual([]);
  });
});
