import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// GitLab #1644: the shared parser refuses a repeated value flag, but this CLI documents `--ref` as
// repeatable (one per proposed ref). A multi-ref inspection must get past the argument check.
const CLI = join(dirname(fileURLToPath(import.meta.url)), "inspect-history-publication.ts");

const run = (args: string[]): { status: number | null; stderr: string } => {
  const r = spawnSync(process.execPath, ["--import", "tsx", CLI, ...args], { encoding: "utf8", timeout: 45_000 });
  return { status: r.status, stderr: r.stderr };
};

describe("inspect-history-publication arguments (#1644)", () => {
  it("accepts --ref more than once instead of refusing it as a repeated value flag", () => {
    const { stderr } = run(["--ref", "refs/heads/main=aaaa", "--ref", "refs/tags/v1=bbbb"]);
    expect(stderr).not.toContain("Repeated value flag");
    expect(stderr).toContain("--repo, at least one --ref name=oid, --gitleaks and --gitleaks-version are required");
  });

  it("still refuses any other value flag given twice", () => {
    const { status, stderr } = run(["--repo", "a", "--repo", "b"]);
    expect({ status, named: stderr.includes("Repeated value flag: --repo") }).toEqual({ status: 2, named: true });
  });
});
