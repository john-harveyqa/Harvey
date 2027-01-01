import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// AGENTS.md is the Codex-side mirror of CLAUDE.md (#939). The two are deliberately separate files, so
// this does not make them identical: it makes every line that differs an EXPLICIT, named decision.
// A fact edited in only one of them leaves an unlisted line on one side and fails here, which is the
// silent re-drift #939 measured (the GitHub-era AGENTS.md lagged CLAUDE.md by a full rewrite).
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// Each entry is the FULL exact text of a line that is allowed to exist on one side only, with the
// reason. Matching is exact, not by prefix: most of these are whole paragraphs, and a prefix match
// would let any edit inside the paragraph stay green. Changing an allowed line therefore forces a
// deliberate edit to this list.
const CLAUDE_ONLY: ReadonlyArray<readonly [string, string]> = [
  [
    "- Every issue is filed with exactly one priority label (P1, P2 or P3) and one model-tier label, and a one-line harm; the rubric is `.claude/issue-priority-rubric.md` (GitLab #2592).",
    "the rubric lives under .claude/, which Claude agents read; Codex-side wording is a separate decision (GitLab #2592)",
  ],
  [
    "# CLAUDE.md — Harvey",
    "title",
  ],
  [
    "Always-on instructions for Claude Code in this repository. Keep this file lean: it loads into every session. Put task procedure in skills and runbooks, and volatile measurements in status documents. `AGENTS.md` is the Codex-side equivalent; the two files are deliberately separate, so do not merge or cross-edit them. The pre-rewrite 73 KB version of this file is preserved in git history (`git show df39a7b0:CLAUDE.md`; history only, GitHub-era).",
    "self-reference and cross-pointer to the other file",
  ],
  [
    "| Sweep open issues | `.claude/agents/` (`sweep-executor`, `acceptance-verifier`, `defect-reviewer`, `security-reviewer`) and the user-level issue-sweep skill; run its merge-request steps as GitHub PRs (`gh`) and its issue steps on GitLab (`glab`) |",
    "Claude uses .claude/agents; Codex uses .codex/agents",
  ],
  [
    "Model-tier labels `haiku`, `sonnet`, `opus`, and `fable` on issues map natively to the Claude models of those names; no translation is needed. `haiku` = mechanical or small, `sonnet` = standard implementation (the default for unlabeled issues), `opus` = design-heavy or security-sensitive, `fable` = hardest architecture or product-shape reasoning. Claude agent profiles live in `.claude/agents/`; the `.codex/agents/*.toml` files are Codex's.",
    "Claude maps tier labels natively; Codex maps them by responsibility",
  ],
  [
    "- Branches: on the Mac, `feature/sweep-<issue>-<slug>` for issue-sweep executors (the user-level issue-sweep skill names its branches that way; no code in this repository reads a branch name), `feature/<short-name>` or `docs/<short-name>` otherwise. A cloud session works on the `claude/<name>` branch it is assigned. A cloud session that supervises a sweep may also push one `claude/sweep-<issue>-<slug>` branch for each pull request, named in the `CLAIMED` note of its issue, without asking first (operator ruling 2026-12-29, Jenny); it pushes to no other branch. Each PR body carries the issue (`refs GitLab#N`), which is what the acceptance gate reads. Claude work should not use the `codex/` prefix.",
    "Claude work avoids the codex/ prefix; cloud sessions use claude/ branches",
  ],
  [
    "- Pull requests (PRs), Actions runs and review threads use `gh` with `-R john-harveyqa/Harvey`; issues use `glab` with `-R harvieux-enterprises-group/Harvey`. Open no GitLab merge request. A cloud session reaches GitLab only on the `harvey` cloud environment, whose setup installs `glab` and whose network secret carries the token: start `glab` there as `GITLAB_TOKEN=proxy-injected glab \u2026` (the placeholder is replaced on the way out; no session can read the token), and a session on another environment has no GitLab access. Text written before the move says merge request (MR) where it now means a GitHub PR, unless it names GitLab; a bug trace is the exception (`Introduced-by`, under \"Verification\").",
    "cloud sessions are Claude Code's; the GitLab access note is theirs",
  ],
];
const AGENTS_ONLY: ReadonlyArray<readonly [string, string]> = [
  [
    "# AGENTS.md — Harvey",
    "title",
  ],
  [
    "Always-on instructions for Codex in this repository. Keep this file lean: it loads into every session. Put task procedure in skills and runbooks, and volatile measurements in status documents. `CLAUDE.md` is the Claude-side equivalent; the two files are deliberately separate, so do not merge or cross-edit them. The pre-rewrite 73 KB version of this file is preserved in git history (`git show df39a7b0:CLAUDE.md`; history only, GitHub-era). Facts here are mirrored from `CLAUDE.md`, which is the source of truth where the two differ; this file never edits it.",
    "self-reference and cross-pointer to the other file",
  ],
  [
    "Codex loads project instructions once per run and may truncate oversized files.",
    "Codex-runtime fact: instructions load once per run and oversized files may be truncated",
  ],
  [
    "`tools/funes-memory.ts` provides optional local semantic retrieval over the curated",
    "Codex-wired memory tool; Codex-only by design, 17a93ee03",
  ],
  [
    "decision log. Its generated index is disposable and non-authoritative: reopen every",
    "Codex-wired memory tool; Codex-only by design, 17a93ee03",
  ],
  [
    "useful recall hit in the current `MEMORY.md` before relying on it.",
    "Codex-wired memory tool; Codex-only by design, 17a93ee03",
  ],
  [
    "| Sweep open issues | `source-command-issue-sweep` skill and `.codex/agents/`; run their merge-request steps as GitHub PRs (`gh`) and their issue steps on GitLab (`glab`) |",
    "Claude uses .claude/agents; Codex uses .codex/agents",
  ],
  [
    "- **Codex has no defect or security reviewer yet** (`.codex/agents/` holds `acceptance-verifier.toml` and `sweep-executor.toml`; the counterparts are GitLab #1926): a PR from Codex work that `review-scope` sends to those reviews takes the Claude-side reviewers above, under the same tiers and the same `review-scope.ts gate`.",
    "Codex has no reviewer profiles until GitLab #1926; its PRs take the Claude-side reviewers under the same gate",
  ],
  [
    "Codex custom agents live in `.codex/agents/*.toml`; the `.claude/agents/` profiles are Claude's. Issue tier labels (`haiku`, `sonnet`, `opus`, `fable`) map by responsibility, not by brand name:",
    "Codex maps tier labels by responsibility",
  ],
  [
    "- `haiku` (mechanical or small) → a fast, low-cost model with moderate reasoning;",
    "Codex maps tier labels by responsibility",
  ],
  [
    "- `sonnet` (standard implementation, the default for unlabeled issues) → the default coding model with high reasoning;",
    "Codex maps tier labels by responsibility",
  ],
  [
    "- `opus` / `fable` (design-heavy, security-sensitive, or hardest architecture) and independent acceptance verification → a separate context using the strongest available reasoning.",
    "Codex maps tier labels by responsibility",
  ],
  [
    "Never assume a model alias such as Haiku, Sonnet, Opus, or Fable exists in Codex. Configure supported Codex model identifiers in the agent profile when an explicit override is needed; otherwise inherit the session model.",
    "Codex maps tier labels by responsibility",
  ],
  [
    "- Branches: `feature/sweep-<issue>-<slug>` for issue-sweep executors (sweep tooling depends on that shape), `feature/<short-name>` or `docs/<short-name>` otherwise. Primary Codex branches use `codex/<short-name>`.",
    "Codex primary branches use the codex/ prefix",
  ],
  [
    "- Pull requests (PRs), Actions runs and review threads use `gh` with `-R john-harveyqa/Harvey`; issues use `glab` with `-R harvieux-enterprises-group/Harvey`. Open no GitLab merge request. Text written before the move says merge request (MR) where it now means a GitHub PR, unless it names GitLab; a bug trace is the exception (`Introduced-by`, under \"Verification\").",
    "the Codex side carries no cloud-session GitLab note",
  ],
];

function lines(text: string): string[] {
  return text.split("\n").map((l) => l.trimEnd()).filter((l) => l.length > 0);
}

function unexplained(own: string, other: string, allowed: ReadonlyArray<readonly [string, string]>): string[] {
  const present = new Set(lines(other));
  return lines(own).filter((l) => !present.has(l) && !allowed.some(([exact]) => l === exact));
}

function read(rel: string): string {
  return readFileSync(join(REPO_ROOT, rel), "utf8");
}

describe("Codex instruction mirror stays in step with its Claude source (#939)", () => {
  it("every AGENTS.md / CLAUDE.md difference is an allow-listed naming or runtime decision", () => {
    expect({
      claudeOnlyUnexplained: unexplained(read("CLAUDE.md"), read("AGENTS.md"), CLAUDE_ONLY),
      agentsOnlyUnexplained: unexplained(read("AGENTS.md"), read("CLAUDE.md"), AGENTS_ONLY),
    }).toEqual({ claudeOnlyUnexplained: [], agentsOnlyUnexplained: [] });
  });

  it("keeps every allow-list entry live: present on its own side, absent from the other", () => {
    const claude = new Set(lines(read("CLAUDE.md")));
    const agents = new Set(lines(read("AGENTS.md")));
    expect({
      claudeOnlyStale: CLAUDE_ONLY.map(([l]) => l).filter((l) => !claude.has(l) || agents.has(l)),
      agentsOnlyStale: AGENTS_ONLY.map(([l]) => l).filter((l) => !agents.has(l) || claude.has(l)),
    }).toEqual({ claudeOnlyStale: [], agentsOnlyStale: [] });
  });

  it("flags an edit INSIDE an allow-listed line, on either side", () => {
    const claude = read("CLAUDE.md");
    const agents = read("AGENTS.md");
    const claudeSentence = "so do not merge or cross-edit them";
    const agentsSentence = "may truncate oversized files";
    expect(claude).toContain(claudeSentence);
    expect(agents).toContain(agentsSentence);
    expect(unexplained(claude.replace(claudeSentence, "so feel free to merge them"), agents, CLAUDE_ONLY)).toHaveLength(1);
    expect(unexplained(agents.replace(agentsSentence, "may read oversized files in full"), claude, AGENTS_ONLY)).toHaveLength(1);
  });

  it("flags a fact changed on one side only, in both directions", () => {
    const claude = read("CLAUDE.md");
    const agents = read("AGENTS.md");
    const sentence = "Do not quote required-check names or counts from memory.";
    expect(claude).toContain(sentence);
    const claudeEdited = claude.replace(sentence, "Quote required-check names from memory.");
    const agentsEdited = agents.replace(sentence, "Quote required-check names from memory.");
    expect(unexplained(claudeEdited, agents, CLAUDE_ONLY)).toHaveLength(1);
    expect(unexplained(agents, claudeEdited, AGENTS_ONLY)).toHaveLength(1);
    expect(unexplained(claude, agentsEdited, CLAUDE_ONLY)).toHaveLength(1);
    expect(unexplained(agentsEdited, claude, AGENTS_ONLY)).toHaveLength(1);
  });

  it("keeps ONE run-audit skill: the .claude path is a symlink to the .agents copy", () => {
    const claudeCopy = join(REPO_ROOT, ".claude/skills/run-audit/SKILL.md");
    expect(lstatSync(claudeCopy).isSymbolicLink()).toBe(true);
    expect(realpathSync(claudeCopy)).toBe(realpathSync(join(REPO_ROOT, ".agents/skills/run-audit/SKILL.md")));
  });
});
