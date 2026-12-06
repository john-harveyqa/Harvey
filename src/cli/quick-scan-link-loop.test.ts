// GitLab #2617: on a tree whose directory links form a loop (`.gitignore` listing `ignored/`, `ignored/self -> .`,
// `ignored/loop -> ../linked`, `linked/back -> ../ignored`) quick-scan exited 1 in about a second with the scope copy's
// cyclic-alias refusal for ignored/loop and wrote no file. It now finishes, records the mechanical scan as not run with the
// looping links named in M1-LOOP-00, and still runs the passes that read the target in place. Failing direction: on main
// the CLI exits 1 here, so `run` throws. The mechanical scan stops before any external tool, so no binary gate applies and
// each run takes seconds; the row then goes through run-audit's real M1 probe to the rendered engagement report.
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { runAudit } from "../audit-runner.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import { assembleEngagementDocument } from "../audit-report.js";
import type { Finding, ReportMeta } from "../findings.js";
import { CLI, createQuickScanTestHarness } from "./quick-scan-test-support.js";

const { run, cleanup } = createQuickScanTestHarness();
const dirs: string[] = [];
afterEach(async () => {
  await cleanup();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const distinct = (name: string, factor: number) => `export function ${name}(a: number): number {\n  let total = ${factor};\n  for (let i = 0; i < a; i++) {\n    total += i * ${factor};\n  }\n  return total;\n}\n`;

type Tree = { files: Record<string, string>; folders: string[]; links: Record<string, string>; git: "none" | "all" | "force-ignored" };

// The issue's tree, in a plain folder and in a Git checkout that tracks its ignored links.
const issueTree = (git: Tree["git"]): Tree => ({
  files: { ".gitignore": "ignored/\n", "linked/also.ts": distinct("also", 9) },
  folders: ["ignored"],
  links: { "ignored/self": ".", "ignored/loop": "../linked", "linked/back": "../ignored" },
  git,
});
// GitLab #2632: the shape the earlier attempt (!477) still refused, a product folder's link into __mocks__ with a link back.
const mocksTree: Tree = {
  files: { "Lib/real.ts": distinct("real", 7), "__mocks__/api/mock.ts": distinct("mock", 11) },
  folders: [],
  links: { "Lib/api": "../__mocks__/api", "__mocks__/api/back": "../../Lib" },
  git: "all",
};

function build(tree: Tree): string {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-link-loop-")));
  dirs.push(repo);
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
    "src/main.ts": distinct("main", 3),
    "src/other.ts": distinct("other", 5),
    ...tree.files,
  };
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  for (const folder of tree.folders) mkdirSync(join(repo, folder), { recursive: true });
  for (const [path, linkTarget] of Object.entries(tree.links)) symlinkSync(linkTarget, join(repo, path));
  if (tree.git !== "none") {
    execFileSync("git", ["init", "-q", repo]);
    execFileSync("git", ["-C", repo, "add", "-A"]);
    if (tree.git === "force-ignored") execFileSync("git", ["-C", repo, "add", "-f", "ignored"]);
  }
  return repo;
}

type Row = { module: string; status: string; reason?: string; scope: string; needs?: string };
const meta: ReportMeta = {
  client: "Link loop fixture", subtitle: "quick-scan", date: "2026-12-06", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Loop disclosure", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};

describe("quick-scan CLI over a directory-link loop (#2617)", () => {
  it.each([
    ["the issue's tree in a plain folder", issueTree("none"), "ignored/loop, linked/back"],
    ["the issue's tree in a Git checkout that tracks the ignored links", issueTree("force-ignored"), "ignored/loop, linked/back"],
    ["the GitLab #2632 tree, a product link into __mocks__ with a link back", mocksTree, "Lib/api, __mocks__/api/back"],
  ])("finishes on %s and names the looping links as not assessed", async (_kind, tree, links) => {
    const repo = build(tree);
    const outputs = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-link-loop-out-")));
    dirs.push(outputs);
    const out = join(outputs, "quick.json");
    const findingsOut = join(outputs, "raw.json");
    await run([CLI, "--dir", repo, "--json", "--out", out, "--findings-out", findingsOut]);

    const raw = JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[];
    const loop = raw.find((finding) => finding.id === "M1-LOOP-00");
    expect(loop?.title).toBe("Mechanical (M1) scan not run: 2 directory links in the target form a loop");
    expect(loop?.evidence).toContain(`${links}.`);
    // What the product-only detectors read (GitLab #2632 criterion 2): none of the mechanical scan's, the in-place rows below.
    expect(loop?.evidence).toContain("the mechanical scan did not run and none of its passes read any file of this target");
    const rows = (JSON.parse(readFileSync(out, "utf8")) as { scorecard: { dimensions: Row[] } }).scorecard.dimensions;
    const row = (module: string) => rows.find((candidate) => candidate.module === module)!;
    expect(row("M1")).toMatchObject({ status: "not-assessed" });
    expect(row("M1").reason).toContain(`The mechanical (M1) scan did not run: 2 directory links in the target form a loop (${links})`);
    expect(row("M1").needs).toContain("remove the directory-link loop");
    expect(row("M6")).toMatchObject({ status: "not-assessed" });
    expect(row("M6").reason).toContain(links);
    // The passes that read the target in place still produce their results.
    for (const module of ["M4", "M5", "M7", "M9"]) expect(row(module).status, module).toBe("graded");
    expect(row("M5").scope).toContain("only the density rules read these files, in place");
    for (const text of [readFileSync(out, "utf8"), readFileSync(findingsOut, "utf8")]) {
      expect(text).not.toContain(repo);
      expect(text).not.toContain(tmpdir());
    }

    // run-audit's M1 probe reads the same two files: M1 is recorded not assessed with that reason, and the row is delivered.
    const result = await runAudit(AUDIT_RUNNERS, {
      targetDir: repo,
      env: { connected: false, dynamic: false, llm: false },
      captureDir: outputs,
      exists: existsSync,
      exec: async (_command, argv) => {
        if (!argv.includes("quick-scan")) return { ok: false, output: "not run by this test", stderr: "" };
        copyFileSync(out, argv[argv.indexOf("--out") + 1]!);
        copyFileSync(findingsOut, argv[argv.indexOf("--findings-out") + 1]!);
        return { ok: true, output: "", stderr: "" };
      },
      readFindings: (path) => JSON.parse(readFileSync(path, "utf8")) as Finding[],
      readArtifact: (path) => JSON.parse(readFileSync(path, "utf8")) as unknown,
    });
    const m1 = result.recorded.find((recorded) => recorded.module === "M1");
    expect(m1?.status).not.toBe("ran");
    expect(m1?.reason).toContain(links);
    const html = buildHtml(assembleEngagementDocument(result.recorded, { connected: false, dynamic: false, llm: false }, result.findings, meta));
    expect(html).toContain("M1-LOOP-00");
    expect(html).toContain("Mechanical (M1) scan not run");
  });
});
