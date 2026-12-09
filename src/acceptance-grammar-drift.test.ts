// GitLab #1730. The ACCEPTANCE disposition grammar is hand-kept in four places: the MR template, the
// GitHub pull-request template (GitLab #2724) and the Claude and Codex sweep-executor profiles. The
// previous GitHub template drifted from the profiles for weeks (it still said `Closes #N`) because
// nothing compared them. This test reads all four and fails when the verb set or a rule sentence
// differs. On GitHub a GitLab issue is written `GitLab#N` (a bare #N links GitHub's own N), so the
// GitHub template and the two executor profiles, which write GitHub PR bodies since GitLab #2721, are
// compared with `GitLab#` read as `#`; the GitHub template carries the host rule besides. It only READS
// the profiles; they are instruction files and are edited by the supervisor alone.
//
// Because this test reads the template, the template has a measured light-suite dependency: an edit
// to it selects THIS test, which is the point. It is therefore deliberately NOT on the
// AFFECTS_NOTHING list in src/test-selection-policy.ts, where it would skip the one test that reads it.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const COPIES = {
  template: ".gitlab/merge_request_templates/Default.md",
  github: ".github/pull_request_template.md",
  claude: ".claude/agents/sweep-executor.md",
  codex: ".codex/agents/sweep-executor.toml",
} as const;

type Copy = keyof typeof COPIES;

const read = (path: string): string => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

/** Markdown emphasis and backticks removed, whitespace collapsed, lowercased: wording, not layout. */
function plain(text: string): string {
  return text.replace(/[*`]/g, "").replace(/\s+/g, " ").toLowerCase();
}

/** The text a rule is read from: in a copy written for a GitHub PR `GitLab#N` reads as the `#N` the MR template writes. */
function ruleText(copy: Copy, text: string): string {
  return copy === "template" ? plain(text) : plain(text).replace(/gitlab#/g, "#");
}

/** Verbs after `ACCEPTANCE [GitLab]#<issue>[.<n>]`, expanded over `<a|b|c>` alternations, deduplicated. */
function verbsOf(text: string): string[] {
  const verbs = new Set<string>();
  for (const m of text.matchAll(/ACCEPTANCE (?:GitLab)?#<issue>(?:\.<n>)? (?:<([a-z|-]+)>|([a-z-]+))/g)) {
    for (const v of (m[1] ?? m[2] ?? "").split("|")) verbs.add(v);
  }
  return [...verbs].sort();
}

/** The "Acceptance dispositions" section of a profile, up to the next heading (the MR-body mechanics below it differ per runtime). */
function dispositionSection(text: string): string {
  const start = text.indexOf("## Acceptance dispositions");
  if (start < 0) return "";
  const rest = text.slice(start + 3);
  const next = rest.search(/\n#{2,3} /);
  return next < 0 ? rest : rest.slice(0, next);
}

const ALL_COPIES = Object.keys(COPIES) as Copy[];

// One entry per rule sentence the copies must carry. Wording differs between the template
// (a comment block) and the profiles (bullets); each pattern names the rule, not the sentence.
// `copies` limits a rule to the copies that carry it. The MR template keeps the GitLab `--mr` form; the GitHub
// template and the executor profiles carry the GitHub PR forms (GitLab #2721).
const RULES: ReadonlyArray<{ rule: string; pattern: RegExp; copies?: ReadonlyArray<Copy> }> = [
  { rule: "criteria are numbered positionally by the Acceptance bullets", pattern: /positionally.*## acceptance/ },
  { rule: "one line per disposition", pattern: /disposition on one line|one line each/ },
  { rule: "a colon, not an em-dash, after the verdict", pattern: /colon \(not an em-dash\)/ },
  { rule: "no parenthetical before the colon", pattern: /nothing in parentheses before it|no parenthetical before it/ },
  { rule: "evidence needs a backticked command, path, identifier or test name", pattern: /backticked command, path, identifier,? or test name/ },
  { rule: "do not name a criterion the issue does not state", pattern: /(?:do not name|naming) a criterion the issue does not state/ },
  { rule: "do not skip a criterion", pattern: /skip(?:ping)? one/ },
  { rule: "one disposition per criterion across the MR or PR body and every comment", pattern: /exactly one disposition across (?:the (?:mr|pr) body|this description) and every (?:issue )?comment/ },
  { rule: "refs #N, never a closing keyword", pattern: /refs #n/ },
  { rule: "follow-up lines are written as `follow-up: #N`", pattern: /follow-up: #<issue/ },
  { rule: "Gate 2 lives in src/acceptance-conservation.ts", pattern: /src\/acceptance-conservation\.ts/ },
  { rule: "a split names its remainder as `to #N` or `remainder #N`", pattern: /to #n or remainder #n \(gitlab #1772\)/ },
  { rule: "pnpm validate-acceptance is not run", pattern: /do not run (?:it|pnpm validate-acceptance)/ },
  { rule: "GitLab pre-flight after the MR exists (--mr form, GitLab #2693)", pattern: /validate-acceptance\.ts --forge gitlab --mr/, copies: ["template"] },
  { rule: "pre-flight before the pull request exists (--github-body form, GitLab #2724)", pattern: /validate-acceptance\.ts --forge gitlab --repo \S+ --body-file <path> --github-body --github-repo \S+/, copies: ["github", "claude", "codex"] },
  { rule: "close check reading the merged pull requests too (522-R1-2)", pattern: /validate-acceptance\.ts --forge gitlab --repo \S+ --closed-issue <issue> --github-repo \S+/, copies: ["github"] },
  { rule: "pre-flight after the pull request exists (--github-pr form, GitLab #2724)", pattern: /validate-acceptance\.ts --forge gitlab --repo \S+ --github-repo \S+ --github-pr/, copies: ["github", "claude", "codex"] },
];

// GitLab #2724: the rule only the GitHub copy states, read without the `GitLab#` rewrite above.
const HOST_RULES: ReadonlyArray<{ rule: string; pattern: RegExp }> = [
  { rule: "a GitLab issue is written GitLab#N, with no space", pattern: /write a gitlab issue as gitlab#n, with no space/ },
  { rule: "a bare #N, or GitLab #N with a space, links GitHub's own issue or pull request", pattern: /a bare #n links to github's own issue or pull request n, and so does gitlab #n with a space/ },
  { rule: "the check refuses a grammar line with a bare #N", pattern: /refuses a disposition, remainder: or follow-up: line that carries a bare #n/ },
];

const EXPECTED_VERBS = ["met", "no-stated-criteria", "relayed", "split"];

describe("ACCEPTANCE grammar copies (GitLab #1730)", () => {
  const texts = Object.fromEntries(Object.entries(COPIES).map(([k, p]) => [k, read(p)])) as Record<Copy, string>;

  it.each(ALL_COPIES)("%s carries the full disposition verb set", (copy) => {
    expect(verbsOf(texts[copy])).toEqual(EXPECTED_VERBS);
  });

  it.each(ALL_COPIES)("%s carries every rule sentence", (copy) => {
    const flat = ruleText(copy, texts[copy]);
    const missing = RULES.filter((r) => (r.copies ?? ALL_COPIES).includes(copy) && !r.pattern.test(flat)).map((r) => r.rule);
    expect(missing).toEqual([]);
  });

  it("the GitHub copy states the host rule and writes no grammar example with a bare #", () => {
    const flat = plain(texts.github);
    expect(HOST_RULES.filter((r) => !r.pattern.test(flat)).map((r) => r.rule)).toEqual([]);
    expect(texts.github.match(/(?:ACCEPTANCE |follow-up: |remainder |to )#/g)).toBeNull();
  });

  it.each(ALL_COPIES)("%s forbids closing keywords", (copy) => {
    expect(plain(texts[copy])).toMatch(/never write (?:a closing keyword|closes #n)/);
  });

  it("the two executor profiles carry the same grammar section, line for line", () => {
    const lines = (t: string) => dispositionSection(t).split("\n").map((l) => l.trim()).filter(Boolean);
    const claude = lines(texts.claude);
    expect(claude.length).toBeGreaterThan(5);
    expect(lines(texts.codex)).toEqual(claude);
  });
});
