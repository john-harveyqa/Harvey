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
    "# CLAUDE.md — Harvey",
    "title",
  ],
  [
    "Always-on instructions for Claude Code in this repository. Keep this file lean: it loads into every session. Put task procedure in skills and runbooks, and volatile measurements in status documents. `AGENTS.md` is the Codex-side equivalent; the two files are deliberately separate, so do not merge or cross-edit them. The pre-rewrite 73 KB version of this file is preserved in git history (`git show df39a7b0:CLAUDE.md`; history only, GitHub-era).",
    "self-reference and cross-pointer to the other file",
  ],
  [
    "| Sweep open issues | `.claude/agents/` (`sweep-executor`, `acceptance-verifier`, `defect-reviewer`, `security-reviewer`) and the user-level issue-sweep skill; its GitHub commands need a GitLab adapter |",
    "Claude uses .claude/agents; Codex uses .codex/agents",
  ],
  [
    "| Score a reviewer profile, tool or model change | `tools/harvey-tsx src/cli/review-replay.ts` (`--dry-run`, `--execute --case <id>`, `--reviewer <name>` for a negative recorded as clean for another reviewer, `--profiles-ref origin/main` for the before score, `--rescore <dir>`); cases in `src/review-replay-cases.json` |",
    "review-replay is a Claude-side reviewer tool for now; the AGENTS.md mirror is GitLab #1926's (approved for CLAUDE.md 2026-11-16)",
  ],
  [
    "- Review threads (GitLab #1924): the supervisor posts each blocking finding from a reviewer or the acceptance verifier as a thread on the MR: `tools/harvey-tsx src/cli/review-threads.ts plan --mr <iid> --verdict <file>` to preview, then `post`. Every thread is answered by a fix or a reason, then closed with `resolve --mr <iid> --id <finding id> --reason fixed|wrong|intentional|not-material --text \"<commit sha or why>\"`. A thread resolved without that reply counts as `resolved-without-reason`. `count --days 30` reports how findings were answered. The project setting `only_allow_merge_if_all_discussions_are_resolved` is on, so GitLab refuses a merge while any thread is open.",
    "operator-approved for CLAUDE.md 2026-11-16 (GitLab #1924); its AGENTS.md mirror is GitLab #1926's",
  ],
  [
    "- **Defect and security reviewers** (`.claude/agents/defect-reviewer.md`, `security-reviewer.md`): read-only, each in a context separate from the executor and the acceptance verifier. The acceptance verifier runs on every MR that closes an issue, whatever its tier; an MR's risk tier decides only the extra reviewers and the operator's sign-off (operator rulings on GitLab #1921 and #1929, 2026-11-16). `tools/harvey-tsx src/cli/review-scope.ts`, run from the MR's head checkout on `git diff --text --no-ext-diff --no-textconv --unified=0 <base>...<head>`, computes the tier from the changed paths. Low (Markdown on the focused prose path outside the Sensitive paths, or a generated baseline that only loses rows) adds no reviewer. Medium (any path no other rule names, a docs-only edit to a Sensitive path, a spawn-policy re-stamp that changes only fingerprints when no file the policy names changed, a test's spawn line that neither passes nor strips an environment, the doctrine approval baseline) takes the acceptance verifier. High (credential, spawn and redaction changes as the security trigger reads them, any use of a launch or redaction guard's export, any change to a non-test file the spawn policy names as a call site or input, a change the diff shows as binary, `.gitlab-ci.yml` and `ci/gitlab/`, the other Sensitive paths below, and the `src/` code the report renderer's bindings reach, the finding schema among it) takes the defect and security reviews side by side, then the acceptance verifier. The operator's plain-language sign-off is separate from the tier. It is required only when the change touches the CI pipeline, a database migration, the client report or finding schema, or the launch and redaction guard files themselves, and the command prints `operatorSignoff` with the paths that require it. Before merge, `review-scope.ts gate --head <sha> --closes <iid>[,<iid>]|none` must exit 0. Run from the head checkout, it computes the MR's full diff itself and adds the acceptance verifier when the MR closes an issue. Every required verdict, the operator's sign-off included, must name the MR's head sha or a rebase of it that `git range-diff` pairs as identical, so a new commit voids it. The gate checks that each verdict is present and bound, not what it says: a bound `block` verdict still blocks the merge. Record the gate's JSON in the sweep ledger. At most three rounds per MR; rounds after the first read only the new diff. A finding blocks the merge only after a separate confirm pass agrees. A reviewer that runs a test file uses about as much memory as one light test-running agent (peak 1.25 GB, MEASURED 2026-11-16), so it counts against the two-agent cap.",
    "the reviewer profiles exist only in .claude/agents so far; their Codex counterparts are GitLab #1926",
  ],
  [
    "Defect escapes (GitLab #1922): `tools/harvey-tsx src/cli/escape-rate.ts --days 7` reports the hours `main` spent red on push pipelines, infrastructure-only failures separately, the merges in the window, and the bug issues traced to a merged change. A bug issue traces through two lines on the issue: `Introduced-by: !N` and `Should-have-caught: pipeline|acceptance-verifier|defect-review|none`. File them with every bug that a merged change introduced. The sweep reads this figure at start and in its summary. Every traced escape also becomes a review-replay case (GitLab #1923): at sweep start, beside escape-rate, run `tools/harvey-tsx src/cli/review-replay.ts --escapes`; it exits 1 naming each traced escape with no case in `src/review-replay-cases.json` (or no recorded exclusion), and that case is added before the sweep ends.",
    "operator-approved for CLAUDE.md 2026-11-16; its AGENTS.md mirror needs its own approved wording and is tracked by GitLab #1926",
  ],
  [
    "Model-tier labels `haiku`, `sonnet`, `opus`, and `fable` on issues map natively to the Claude models of those names; no translation is needed. `haiku` = mechanical or small, `sonnet` = standard implementation (the default for unlabeled issues), `opus` = design-heavy or security-sensitive, `fable` = hardest architecture or product-shape reasoning. Claude agent profiles live in `.claude/agents/`; the `.codex/agents/*.toml` files are Codex's.",
    "Claude maps tier labels natively; Codex maps them by responsibility",
  ],
  [
    "- Branches: `feature/sweep-<issue>-<slug>` for issue-sweep executors (sweep tooling depends on that shape), `feature/<short-name>` or `docs/<short-name>` otherwise. Claude work should not use the `codex/` prefix.",
    "Claude work avoids the codex/ prefix",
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
    "| Sweep open issues | `source-command-issue-sweep` skill and `.codex/agents/`; treat any `gh` command in them as its `glab` equivalent |",
    "Claude uses .claude/agents; Codex uses .codex/agents",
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
