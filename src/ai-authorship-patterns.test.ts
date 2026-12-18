import { describe, expect, it } from "vitest";
import { FOOTER_PATTERNS, IDENTITY_PATTERNS, MARKER_PATTERNS, attributeCommit, type CommitIdentity } from "./ai-authorship-patterns.js";

// GitLab#3094: one test per pattern row, each with a commit the row matches and a near miss it refuses. The near misses are the
// precision cases: a human whose name holds a tool's name, a tool's name on another address, a quotation, a generic bot.

const human: CommitIdentity = { name: "Sam Example", email: "sam@example.test" };
const commit = (over: { author?: CommitIdentity; committer?: CommitIdentity; message?: string }) => ({ author: human, committer: human, message: "Change a thing\n", ...over });
const patternsOf = (over: Parameters<typeof commit>[0]) => attributeCommit(commit(over)).matches.map((match) => match.pattern).sort();
const coAuthor = (value: string) => `Change a thing\n\nCo-Authored-By: ${value}\n`;

describe("identity rows", () => {
  const MATCH: Record<string, { name: string; email: string }> = {
    "claude-identity": { name: "Claude Opus 5.5 (1M context)", email: "noreply@anthropic.com" },
    "cursor-agent-identity": { name: "Cursor Agent", email: "cursoragent@cursor.com" },
    "cursor-bot-identity": { name: "cursor[bot]", email: "206951365+cursor[bot]@users.noreply.github.com" },
    "copilot-agent-identity": { name: "copilot-swe-agent[bot]", email: "198982749+Copilot@users.noreply.github.com" },
    "copilot-coauthor-identity": { name: "Copilot", email: "175728472+Copilot@users.noreply.github.com" },
    "copilot-autofix-identity": { name: "Copilot Autofix powered by AI", email: "62310815+github-advanced-security[bot]@users.noreply.github.com" },
    "copilot-address-identity": { name: "GitHub Copilot", email: "copilot@github.com" },
    "jules-identity": { name: "google-labs-jules[bot]", email: "161369871+google-labs-jules[bot]@users.noreply.github.com" },
    "coderabbit-identity": { name: "coderabbitai[bot]", email: "136622811+coderabbitai[bot]@users.noreply.github.com" },
    "cubic-identity": { name: "cubic-dev-ai[bot]", email: "191113872+cubic-dev-ai[bot]@users.noreply.github.com" },
    "sentry-seer-identity": { name: "seer-by-sentry[bot]", email: "157164994+seer-by-sentry[bot]@users.noreply.github.com" },
  };
  // Each near miss keeps the tool's name and changes one thing: the local part at the vendor's own domain, or the domain.
  const REFUSE: Record<string, Array<{ name: string; email: string }>> = {
    "claude-identity": [{ name: "Claude Martin", email: "claude.martin@example.test" }, { name: "Claude Martin", email: "claude.martin@anthropic.com" }, { name: "Claude", email: "noreply@example.test" }],
    "cursor-agent-identity": [{ name: "Cursor Agent", email: "agent@example.test" }, { name: "Cursor Agent", email: "jo@cursor.com" }],
    "cursor-bot-identity": [{ name: "cursor[bot]", email: "someone@example.test" }, { name: "cursor[bot]", email: "someone@users.noreply.github.com" }],
    "copilot-agent-identity": [{ name: "copilot-swe-agent[bot]", email: "bot@example.test" }, { name: "copilot-swe-agent[bot]", email: "1+Other@users.noreply.github.com" }],
    "copilot-coauthor-identity": [{ name: "Copilot", email: "176@users.noreply.github.com" }, { name: "Copilot", email: "1+Copilot@example.test" }],
    "copilot-autofix-identity": [{ name: "Copilot Autofix powered by AI", email: "someone@example.test" }, { name: "Copilot Autofix powered by AI", email: "1+someone@users.noreply.github.com" }],
    "copilot-address-identity": [{ name: "Copilot", email: "copilot@example.test" }, { name: "Copilot", email: "jo@github.com" }],
    "jules-identity": [{ name: "google-labs-jules[bot]", email: "jules@example.test" }, { name: "google-labs-jules[bot]", email: "1+jo@users.noreply.github.com" }],
    "coderabbit-identity": [{ name: "coderabbitai[bot]", email: "x@example.test" }, { name: "coderabbitai[bot]", email: "1+jo@users.noreply.github.com" }],
    "cubic-identity": [{ name: "cubic-dev-ai[bot]", email: "x@example.test" }, { name: "cubic-dev-ai[bot]", email: "1+jo@users.noreply.github.com" }],
    "sentry-seer-identity": [{ name: "seer-by-sentry[bot]", email: "x@example.test" }, { name: "seer-by-sentry[bot]", email: "1+jo@users.noreply.github.com" }],
  };

  it("has a matching and a refused row for every pattern, and every pattern names where it was observed", () => {
    expect(Object.keys(MATCH).sort()).toEqual(IDENTITY_PATTERNS.map((row) => row.id).sort());
    expect(Object.keys(REFUSE).sort()).toEqual(IDENTITY_PATTERNS.map((row) => row.id).sort());
    for (const row of [...IDENTITY_PATTERNS, ...MARKER_PATTERNS, ...FOOTER_PATTERNS]) expect(row.observed.length, row.id).toBeGreaterThan(0);
  });

  it.each(IDENTITY_PATTERNS.map((row) => row.id))("%s: matches as author, committer and co-author, and refuses its near miss", (id) => {
    const who = MATCH[id]!;
    expect(patternsOf({ author: who })).toContain(id);
    expect(patternsOf({ committer: who })).toContain(id);
    expect(patternsOf({ message: coAuthor(`${who.name} <${who.email}>`) })).toContain(id);
    for (const near of REFUSE[id]!) expect(patternsOf({ author: near, committer: near, message: coAuthor(`${near.name} <${near.email}>`) }), `${near.name} <${near.email}>`).not.toContain(id);
  });

  it("names the source of each match", () => {
    const claude = MATCH["claude-identity"]!;
    const sources = attributeCommit(commit({ author: claude, message: coAuthor(`${claude.name} <${claude.email}>`) })).matches.map((match) => match.source);
    expect(sources.sort()).toEqual(["author", "co-author trailer"]);
  });

  it("does not count a person named Claude at the vendor's own domain, nor a team account named Codex anywhere", () => {
    for (const email of ["claude@anthropic.com", "claude.martin@anthropic.com", "cm@anthropic.com"]) {
      expect(patternsOf({ author: { name: "Claude Martin", email }, committer: { name: "Claude", email }, message: coAuthor(`Claude Martin <${email}>`) }), email).toEqual([]);
    }
    expect(patternsOf({ author: { name: "Codex", email: "codex@example.invalid" } })).toEqual([]);
  });

  it("does not count a human whose name holds a tool's name", () => {
    for (const name of ["Devin A. Conley", "Claude Dupont", "Cursor Hill", "Jules Verne", "Codex Nilsson", "Copilot Jones"]) {
      expect(patternsOf({ author: { name, email: "p@example.test" }, message: coAuthor(`${name} <p@example.test>`) }), name).toEqual([]);
    }
  });
});

describe("marker trailers and footers", () => {
  it("claude-session-trailer: a Claude session link counts; the same key with another value does not", () => {
    expect(patternsOf({ message: "Fix\n\nClaude-Session: https://claude.ai/code/session_ABC123\n" })).toEqual(["claude-session-trailer"]);
    expect(patternsOf({ message: "Fix\n\nClaude-Session: not a link\n" })).toEqual([]);
    expect(patternsOf({ message: "Fix\n\nClaude-Session: https://example.test/session\n" })).toEqual([]);
  });

  it("cursor-made-with-trailer: `Made-with: Cursor` counts; another tool or an editor does not", () => {
    expect(patternsOf({ message: "Fix\n\nMade-with: Cursor\n" })).toEqual(["cursor-made-with-trailer"]);
    expect(patternsOf({ message: "Fix\n\nMade-with: Vim\n" })).toEqual([]);
  });

  it("claude-code-footer: the generated-with line counts; prose about the tool does not", () => {
    expect(patternsOf({ message: "Fix\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)\n" })).toEqual(["claude-code-footer"]);
    expect(patternsOf({ message: "Document how Claude Code writes commits\n" })).toEqual([]);
    expect(patternsOf({ message: "Fix\n\n🤖 Generated with [Some Linter](https://example.test)\n" })).toEqual([]);
  });

  it("cursor-assistance-footer: the one-line statement counts; a different sentence does not", () => {
    expect(patternsOf({ message: "Fix\n\nAI assistance: Cursor Agent assisted with this change.\n" })).toEqual(["cursor-assistance-footer"]);
    expect(patternsOf({ message: "Fix\n\nAI assistance: none\n" })).toEqual([]);
  });

  it("reads a trailer in any paragraph (a squash merge carries those of each squashed commit) but never an indented quotation", () => {
    const squashed = "Add the page (#12)\n\n* Add the page\n\nClaude-Session: https://claude.ai/code/session_X\n\n* Tweak the title\n";
    expect(patternsOf({ message: squashed })).toEqual(["claude-session-trailer"]);
    expect(patternsOf({ message: "Revert\n\n    Co-authored-by: Claude <noreply@anthropic.com>\n    Claude-Session: https://claude.ai/code/session_X\n" })).toEqual([]);
  });

  it("is case-insensitive on a trailer key, as git is", () => {
    expect(patternsOf({ message: "Fix\n\nco-authored-by: Claude <noreply@anthropic.com>\n" })).toEqual(["claude-identity"]);
    expect(patternsOf({ message: "Fix\n\nCO-AUTHORED-BY: Claude <noreply@anthropic.com>\n" })).toEqual(["claude-identity"]);
  });
});

describe("what is not AI attribution", () => {
  it("classes an automation bot apart and counts none of it", () => {
    for (const name of ["dependabot[bot]", "github-actions[bot]", "renovate[bot]", "autofix-ci[bot]", "snyk-bot", "Crowdin Bot"]) {
      const result = attributeCommit(commit({ author: { name, email: "1+bot@users.noreply.github.com" } }));
      expect(result, name).toEqual({ matches: [], automation: true });
    }
    expect(attributeCommit(commit({ message: coAuthor("dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>") }))).toEqual({ matches: [], automation: true });
  });

  it("does not count an AI tool as automation, nor a human as either", () => {
    expect(attributeCommit(commit({ author: { name: "cursor[bot]", email: "1+cursor[bot]@users.noreply.github.com" } }))).toMatchObject({ automation: false });
    expect(attributeCommit(commit({}))).toEqual({ matches: [], automation: false });
  });

  it("does not count a message that only mentions a tool", () => {
    expect(patternsOf({ message: "Ask Claude about this\n\nSee the Cursor rules and the Copilot docs; coderabbit said so.\n" })).toEqual([]);
  });

  it("reads hostile text as data: a very long line, control bytes, and a trailer lookalike never throw or match", () => {
    const long = `Co-Authored-By: Claude <${"a".repeat(100_000)}@anthropic.com>`;
    expect(patternsOf({ message: `x\n\n${long}\n` })).toEqual([]);
    expect(patternsOf({ message: "x\n\n\u0000\u001f\u001e Co-Authored-By: Claude <noreply@anthropic.com>\r\n" })).toEqual([]);
    expect(patternsOf({ message: "x\n\nCo-Authored-By: Claude <noreply@anthropic.com>\r\n" })).toEqual(["claude-identity"]);
    expect(patternsOf({ message: "$(touch pwned)\n\nCo-Authored-By: `id` <x@anthropic.com>\n" })).toEqual([]);
  });
});

// GitLab#3094 round 1 (166-S1-1): a co-author trailer pattern backtracked over a run of whitespace, about 200 steps per byte, so
// a crafted history held the M3 CLI for minutes after git had returned. The work is counted, not timed, as
// src/pentest/report.test.ts does: a stand-in for RegExp.prototype.exec charges each call the characters it scanned and
// records the longest input any call saw. The count does not see the steps inside one expression's own backtracking, so each
// expression is also held to the bound of the input it is given (LINE_LIMIT), and one CPU budget below backstops the constant.
describe("the parser's work is linear in a crafted commit message", () => {
  const scannedBy = (run: () => void): { scanned: number; longest: number } => {
    const exec = RegExp.prototype.exec;
    const state = { scanned: 0, longest: 0 };
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const from = this.global || this.sticky ? this.lastIndex : 0;
      const match = exec.call(this, text);
      state.scanned += 1 + (match ? match.index + match[0].length - from : text.length - from);
      state.longest = Math.max(state.longest, text.length);
      return match;
    };
    try {
      run();
    } finally {
      RegExp.prototype.exec = exec;
    }
    return state;
  };
  const fill = (unit: string, size: number): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const lines = (unit: string) => (size: number): string => fill(`${unit}\n`, size);
  const CRAFTED: Array<[string, (size: number) => string]> = [
    ["a trailer value of one letter, a long run of spaces and one more letter", lines(`Co-Authored-By: a${" ".repeat(1990)}b`)],
    ["the same with tabs", lines(`Co-Authored-By: a${"\t".repeat(1990)}b`)],
    ["a long name of short words and no address", lines(`Co-Authored-By: ${"a ".repeat(900)}`)],
    ["an address opened over and over", lines(`Co-Authored-By: ${"<".repeat(1900)}>`)],
    ["a name with an address of spaces", lines(`Co-Authored-By: Claude <${" ".repeat(1900)}>`)],
    ["a marker trailer value with a long tail", lines(`Claude-Session: https://claude.ai/${"a".repeat(1900)} x`)],
    ["a footer whose link never ends", lines(`🤖 Generated with [Claude Code](https://x${")".repeat(1900)}`)],
    ["a footer opening repeated", lines(`🤖 Generated with [Claude Code](https://x `.repeat(40))],
    ["trailer keys as long as a key may be, with no colon", lines("a".repeat(70))],
    ["a key and a colon, then only whitespace", lines(`Made-with:${" ".repeat(1900)}`)],
    ["one line past the line limit", (size) => `Co-Authored-By: ${"a ".repeat(size / 2)}`],
    ["a message of blank lines", (size) => "\n".repeat(size)],
  ];
  const message = (text: string) => commit({ message: text });
  it.each(CRAFTED)("counts linear work in %s, and gives no call more than one line", (_label, make) => {
    const sizes = [20_000, 80_000, 320_000];
    const runs = sizes.map((size) => scannedBy(() => attributeCommit(message(make(size)))));
    const perCharacter = runs.map((run, index) => run.scanned / sizes[index]!);
    const growth = Math.max(...perCharacter.slice(1).map((value, index) => value / perCharacter[index]!));
    expect(growth, `${perCharacter.map((value) => value.toFixed(2)).join(", ")} characters scanned per input character at ${sizes.join(", ")}`).toBeLessThan(1.5);
    for (const run of runs) expect(run.longest).toBeLessThanOrEqual(4000);
  });
  it("counts a rescan from each start as growing (the instrument's own failing direction)", () => {
    const rescanning = (text: string): void => { for (let at = text.indexOf("a"); at >= 0; at = text.indexOf("a", at + 1)) /z/.test(text.slice(at)); };
    const perCharacter = [2_000, 8_000].map((size) => scannedBy(() => rescanning(fill("a ", size))).scanned / size);
    expect(perCharacter[1]! / perCharacter[0]!).toBeGreaterThan(3);
  });
  it("holds the whitespace-run body to a CPU budget a backtracking name group overran", () => {
    const body = lines(`Co-Authored-By: a${" ".repeat(1990)}b`)(1_000_000);
    const before = process.cpuUsage();
    expect(attributeCommit(message(body)).matches).toEqual([]);
    const used = process.cpuUsage(before);
    expect((used.user + used.system) / 1000, "milliseconds of CPU for 1 MB").toBeLessThan(200);
  });
});
