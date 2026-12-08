// GitLab #1730. The ACCEPTANCE disposition grammar is hand-kept in three places: the MR template
// and the Claude and Codex sweep-executor profiles. The previous GitHub template drifted from the
// profiles for weeks (it still said `Closes #N`) because nothing compared them. This test reads all
// three and fails when the verb set or a rule sentence differs. It only READS the profiles; they
// are instruction files and are edited by the supervisor alone.
//
// Because this test reads the template, the template has a measured light-suite dependency: an edit
// to it selects THIS test, which is the point. It is therefore deliberately NOT on the
// AFFECTS_NOTHING list in src/test-selection-policy.ts, where it would skip the one test that reads it.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const COPIES = {
  template: ".gitlab/merge_request_templates/Default.md",
  claude: ".claude/agents/sweep-executor.md",
  codex: ".codex/agents/sweep-executor.toml",
} as const;

type Copy = keyof typeof COPIES;

const read = (path: string): string => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

/** Markdown emphasis and backticks removed, whitespace collapsed, lowercased: wording, not layout. */
function plain(text: string): string {
  return text.replace(/[*`]/g, "").replace(/\s+/g, " ").toLowerCase();
}

/** Verbs after `ACCEPTANCE #<issue>[.<n>]`, expanded over `<a|b|c>` alternations, deduplicated. */
function verbsOf(text: string): string[] {
  const verbs = new Set<string>();
  for (const m of text.matchAll(/ACCEPTANCE #<issue>(?:\.<n>)? (?:<([a-z|-]+)>|([a-z-]+))/g)) {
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
// `copies` limits a rule to the copies that carry it; the template has no pre-MR form, since the MR exists when it is read.
const RULES: ReadonlyArray<{ rule: string; pattern: RegExp; copies?: ReadonlyArray<Copy> }> = [
  { rule: "criteria are numbered positionally by the Acceptance bullets", pattern: /positionally.*## acceptance/ },
  { rule: "one line per disposition", pattern: /disposition on one line|one line each/ },
  { rule: "a colon, not an em-dash, after the verdict", pattern: /colon \(not an em-dash\)/ },
  { rule: "no parenthetical before the colon", pattern: /nothing in parentheses before it|no parenthetical before it/ },
  { rule: "evidence needs a backticked command, path, identifier or test name", pattern: /backticked command, path, identifier,? or test name/ },
  { rule: "do not name a criterion the issue does not state", pattern: /(?:do not name|naming) a criterion the issue does not state/ },
  { rule: "do not skip a criterion", pattern: /skip(?:ping)? one/ },
  { rule: "one disposition per criterion across the MR body and every comment", pattern: /exactly one disposition across (?:the mr body|this description) and every (?:issue )?comment/ },
  { rule: "refs #N, never a closing keyword", pattern: /refs #n/ },
  { rule: "follow-up lines are written as `follow-up: #N`", pattern: /follow-up: #<issue/ },
  { rule: "Gate 2 lives in src/acceptance-conservation.ts", pattern: /src\/acceptance-conservation\.ts/ },
  { rule: "a split names its remainder as `to #N` or `remainder #N`", pattern: /to #n or remainder #n \(gitlab #1772\)/ },
  { rule: "pnpm validate-acceptance is not run", pattern: /do not run (?:it|pnpm validate-acceptance)/ },
  { rule: "GitLab pre-flight before the MR exists (--body-file form, GitLab #2693)", pattern: /validate-acceptance\.ts --forge gitlab --body-file/, copies: ["claude", "codex"] },
  { rule: "GitLab pre-flight after the MR exists (--mr form, GitLab #2693)", pattern: /validate-acceptance\.ts --forge gitlab --mr/ },
];

const EXPECTED_VERBS = ["met", "no-stated-criteria", "relayed", "split"];

describe("ACCEPTANCE grammar copies (GitLab #1730)", () => {
  const texts = Object.fromEntries(Object.entries(COPIES).map(([k, p]) => [k, read(p)])) as Record<Copy, string>;

  it.each(ALL_COPIES)("%s carries the full disposition verb set", (copy) => {
    expect(verbsOf(texts[copy])).toEqual(EXPECTED_VERBS);
  });

  it.each(ALL_COPIES)("%s carries every rule sentence", (copy) => {
    const flat = plain(texts[copy]);
    const missing = RULES.filter((r) => (r.copies ?? ALL_COPIES).includes(copy) && !r.pattern.test(flat)).map((r) => r.rule);
    expect(missing).toEqual([]);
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
