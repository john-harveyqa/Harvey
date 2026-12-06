import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { readNamesSafe, readRegularFileText } from "./fs-walk.js";

// Agent profiles load into every agent run, so a rule that only some carry is a rule an unattended
// agent breaks. GitLab #2541: reviewers hung 65 minutes on `rm -rf $VAR/...` because only the
// executor profile carried the removal rule. GitLab #2592: no profile asked for a priority label.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const AGENTS = join(ROOT, ".claude", "agents");

interface Profile { file: string; text: string; tools: string[] }

function readProfiles(dir: string): Profile[] {
  return readNamesSafe(dir).filter((n) => n.endsWith(".md")).sort().map((file) => {
    const text = readRegularFileText(join(dir, file));
    // A profile with no `tools:` line inherits every tool, Bash included.
    const tools = /^tools:\s*(.*)$/m.exec(text)?.[1]?.split(",").map((t) => t.trim()) ?? ["Bash"];
    return { file, text, tools };
  });
}

const RM_RULE = 'In any `rm`, name the target as a literal absolute path or `"${VAR:?}"`';
const RUBRIC = ".claude/issue-priority-rubric.md";

const missingRmRule = (profiles: Profile[]): string[] => profiles.filter((p) => p.tools.includes("Bash") && !p.text.includes(RM_RULE)).map((p) => p.file);
const missingRubric = (profiles: Profile[]): string[] => profiles.filter((p) => !p.text.includes(RUBRIC)).map((p) => p.file);

const profile = (file: string, tools: string | undefined, body: string): Profile => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-profile-"));
  try {
    writeFileSync(join(dir, file), tools === undefined ? `---\nname: x\n---\n${body}` : `---\ntools: ${tools}\n---\n${body}`);
    return readProfiles(dir)[0]!;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

describe("agent profiles", () => {
  const profiles = readProfiles(AGENTS);

  it("reads the four profiles this repository ships", () => {
    expect(profiles.map((p) => p.file)).toEqual(expect.arrayContaining(["acceptance-verifier.md", "defect-reviewer.md", "security-reviewer.md", "sweep-executor.md"]));
  });

  it("every profile with Bash access carries the removal rule (GitLab #2541)", () => {
    expect(missingRmRule(profiles)).toEqual([]);
  });

  it("every profile points at the priority rubric, and the rubric exists (GitLab #2592)", () => {
    expect(missingRubric(profiles)).toEqual([]);
    expect(readRegularFileText(join(ROOT, RUBRIC))).toContain("## P1");
  });

  it("FAILING DIRECTION: a profile without the rule or the rubric is named", () => {
    const planted = [profile("ok.md", "Bash, Read", `${RM_RULE} ${RUBRIC}`), profile("bare.md", "Bash, Read", "nothing"), profile("readonly.md", "Read", RUBRIC), profile("notools.md", undefined, "nothing")];
    expect(missingRmRule(planted)).toEqual(["bare.md", "notools.md"]);
    expect(missingRubric(planted)).toEqual(["bare.md", "notools.md"]);
  });
});
