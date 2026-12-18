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
    "copilot-address-identity": { name: "Copilot", email: "copilot@github.com" },
    "jules-identity": { name: "google-labs-jules[bot]", email: "161369871+google-labs-jules[bot]@users.noreply.github.com" },
    "coderabbit-identity": { name: "coderabbitai[bot]", email: "136622811+coderabbitai[bot]@users.noreply.github.com" },
    "cubic-identity": { name: "cubic-dev-ai[bot]", email: "191113872+cubic-dev-ai[bot]@users.noreply.github.com" },
    "sentry-seer-identity": { name: "seer-by-sentry[bot]", email: "157164994+seer-by-sentry[bot]@users.noreply.github.com" },
    "codex-identity": { name: "Codex", email: "codex@example.invalid" },
  };
  // The same name on the wrong address, or the right address under a human's name: what a name or a domain alone would have counted.
  const REFUSE: Record<string, { name: string; email: string }> = {
    "claude-identity": { name: "Claude Martin", email: "claude.martin@example.test" },
    "cursor-agent-identity": { name: "Cursor Agent", email: "agent@example.test" },
    "cursor-bot-identity": { name: "cursor[bot]", email: "someone@example.test" },
    "copilot-agent-identity": { name: "copilot-swe-agent[bot]", email: "bot@example.test" },
    "copilot-coauthor-identity": { name: "Copilot", email: "176@users.noreply.github.com" },
    "copilot-autofix-identity": { name: "Copilot Autofix powered by AI", email: "someone@example.test" },
    "copilot-address-identity": { name: "Copilot", email: "copilot@example.test" },
    "jules-identity": { name: "google-labs-jules[bot]", email: "jules@example.test" },
    "coderabbit-identity": { name: "coderabbitai[bot]", email: "x@example.test" },
    "cubic-identity": { name: "cubic-dev-ai[bot]", email: "x@example.test" },
    "sentry-seer-identity": { name: "seer-by-sentry[bot]", email: "x@example.test" },
    "codex-identity": { name: "Codex Hartmann", email: "codex@example.test" },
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
    const near = REFUSE[id]!;
    expect(patternsOf({ author: near, committer: near, message: coAuthor(`${near.name} <${near.email}>`) })).not.toContain(id);
  });

  it("names the source of each match", () => {
    const claude = MATCH["claude-identity"]!;
    const sources = attributeCommit(commit({ author: claude, message: coAuthor(`${claude.name} <${claude.email}>`) })).matches.map((match) => match.source);
    expect(sources.sort()).toEqual(["author", "co-author trailer"]);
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
