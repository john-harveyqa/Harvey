import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { pipelineWorkflowPopulation } from "../pipeline-security.js";
import { checkWorkflowPermissions } from "./gha-permissions.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { CI_PIPELINE_CATEGORY } from "./semgrep.js";

describe("checkWorkflowPermissions (#1212)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeWorkflows(files: Record<string, string>): string {
    root = mkdtempSync(join(tmpdir(), "harvey-gha-"));
    const dir = join(root, ".github", "workflows");
    mkdirSync(dir, { recursive: true });
    for (const [name, yaml] of Object.entries(files)) writeFileSync(join(dir, name), yaml);
    return root;
  }

  const JOB = "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm test\n";

  it("flags a workflow-level write-all at high tier — an exact fact in the file", () => {
    const dir = writeWorkflows({ "ci.yml": `on: [push]\npermissions: write-all\n${JOB}` });
    const f = checkWorkflowPermissions(dir);
    expect(f).toHaveLength(1);
    expect(f[0]!.precisionTier).toBe("high");
    expect(f[0]!.evidence).toContain("the whole workflow");
  });

  it("flags a JOB that re-widens a narrow workflow-level block", () => {
    // The shape a reviewer skims past: the top of the file is correct.
    const dir = writeWorkflows({
      "release.yml": "on: [push]\npermissions:\n  contents: read\njobs:\n  release:\n    permissions: write-all\n    steps:\n      - run: npm publish\n",
    });
    const f = checkWorkflowPermissions(dir);
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence).toContain("a job");
  });

  it("flags a workflow with NO permissions block at review tier — the default is a repo setting we cannot read", () => {
    const dir = writeWorkflows({ "ci.yml": `on: [push]\n${JOB}` });
    const f = checkWorkflowPermissions(dir);
    expect(f).toHaveLength(1);
    expect(f[0]!.id).toBe("CI-GHA-NO-PERMISSIONS-ci.yml");
    expect(f[0]!.precisionTier).toBe("review");
  });

  it("clears a workflow with an explicit narrow block, widened only on the job that writes", () => {
    const dir = writeWorkflows({
      "ci.yml": "on: [pull_request]\npermissions:\n  contents: read\njobs:\n  comment:\n    permissions:\n      pull-requests: write\n    steps:\n      - run: gh pr comment\n",
    });
    expect(checkWorkflowPermissions(dir)).toHaveLength(0);
  });

  it("clears a workflow whose ONLY permissions block is per-job — the token is scoped either way", () => {
    const dir = writeWorkflows({
      "ci.yml": "on: [push]\njobs:\n  build:\n    permissions:\n      contents: read\n    steps:\n      - run: npm test\n",
    });
    expect(checkWorkflowPermissions(dir)).toHaveLength(0);
  });

  it("ignores a reusable fragment with no jobs — there is no token to scope", () => {
    const dir = writeWorkflows({ "fragment.yml": "name: shared inputs\non:\n  workflow_call:\n" });
    expect(checkWorkflowPermissions(dir)).toHaveLength(0);
  });

  it("routes to the non-grading CI/CD category, like the other GitHub Actions classes (#996)", () => {
    const dir = writeWorkflows({ "ci.yml": `on: [push]\npermissions: write-all\n${JOB}` });
    expect(checkWorkflowPermissions(dir)[0]!.category).toBe(CI_PIPELINE_CATEGORY);
  });

  it("reports nothing when the target has no .github/workflows at all", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-gha-"));
    expect(checkWorkflowPermissions(root)).toHaveLength(0);
  });
});

// GitLab #3520: the number of workflow files a client is told were read is the number the check opened, for every
// name shape, and a workflow file found and not opened is named. Driven through the real scan context and registered
// producer, because the count and the reading are chosen there.
describe("the workflow-permissions receipt counts the files the check opens (GitLab #3520)", () => {
  const roots: string[] = [];
  afterEach(() => roots.splice(0).forEach((path) => rmSync(path, { recursive: true, force: true })));
  const temp = (): string => {
    const path = mkdtempSync(join(tmpdir(), "harvey-gha-count-"));
    roots.push(path);
    return path;
  };

  const WORKFLOW = "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n";
  const DIR = ".github/workflows/";

  function scan(files: Record<string, string>, options: ConstructorParameters<typeof MechanicalScanContext>[1] = {}, links: readonly string[] = []) {
    const root = temp();
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    if (links.length > 0) {
      const outside = join(temp(), "outside.yml");
      writeFileSync(outside, WORKFLOW);
      for (const path of links) {
        mkdirSync(dirname(join(root, path)), { recursive: true });
        symlinkSync(outside, join(root, path));
      }
    }
    const context = new MechanicalScanContext(root, options);
    const read = vi.spyOn(context, "readAdmittedText");
    checkWorkflowPermissions(context);
    const opened = [...new Set(read.mock.calls.map(([path]) => path))].sort();
    read.mockRestore();
    const { findings, records } = runRegisteredConfigurationDetectors({ context });
    const record = records.find((entry) => entry.detector === "workflow-permissions")!;
    return {
      opened,
      receipt: record.examinedUnitIdentities.map((unit) => unit.identity).sort(),
      count: pipelineWorkflowPopulation({ phases: [{ producers: records }], findings, semgrepDiagnostics: { errors: [], skipped: [] } })?.workflowFiles.files,
      status: record.status,
      rows: findings.filter((finding) => finding.id.startsWith("M11-WORKFLOW-")),
      ids: findings.filter((finding) => finding.id.startsWith("CI-GHA-")).map((finding) => finding.id).sort(),
    };
  }

  it.each([
    ["a .yaml name", { [`${DIR}a.yaml`]: WORKFLOW }, [`${DIR}a.yaml`]],
    ["a .YML name", { [`${DIR}a.YML`]: WORKFLOW }, [`${DIR}a.YML`]],
    ["a file with no jobs: key", { [`${DIR}fragment.yml`]: "name: shared inputs\non:\n  workflow_call:\n" }, [`${DIR}fragment.yml`]],
    ["a nested directory", { [`${DIR}sub/c.yml`]: WORKFLOW }, []],
    ["a directory with a workflow's name", { [`${DIR}d.yml/readme`]: "x" }, []],
    ["a name the path identity contract refuses", { [`${DIR}e\nf.yml`]: WORKFLOW }, []],
  ] as const)("%s: the count is the files opened", (_shape, files, expected) => {
    const result = scan(files);
    expect(result.opened).toEqual(expected);
    expect(result.receipt).toEqual(expected);
    expect(result.count).toBe(expected.length);
    expect(result.status).toBe(expected.length === 0 ? "not-applicable" : "ran");
  });

  // All the shapes in one tree: a count that is right file by file can still be wrong when they are scanned together.
  it("counts the same when every shape is in one repository, and names each one it did not open", () => {
    const result = scan({
      [`${DIR}a.yaml`]: WORKFLOW,
      [`${DIR}b.YML`]: WORKFLOW,
      [`${DIR}fragment.yml`]: "name: shared inputs\n",
      [`${DIR}sub/c.yml`]: WORKFLOW,
      [`${DIR}sub/deeper/d.YAML`]: WORKFLOW,
      [`${DIR}e\nf.yml`]: WORKFLOW,
      [`${DIR}g.yml/readme`]: "x",
      // Outside .github/workflows (a local action included), and not YAML inside it: none is a workflow, read or unread.
      ".github/actions/setup/action.yml": "runs:\n  using: composite\n  steps: []\n",
      ".github/dependabot.yml": "version: 2\n",
      [`${DIR}README.md`]: "notes\n",
    }, {}, [`${DIR}linked.yml`]);
    const expected = [`${DIR}a.yaml`, `${DIR}b.YML`, `${DIR}fragment.yml`];
    expect(result.opened).toEqual(expected);
    expect(result.receipt).toEqual(expected);
    expect(result.count).toBe(3);
    expect(result.ids).toEqual(["CI-GHA-WRITE-ALL-a.yaml", "CI-GHA-WRITE-ALL-b.YML"]);

    expect(result.rows.map((row) => [row.id, row.coverageClass, row.confidence, row.category])).toEqual([
      ["M11-WORKFLOW-UNREAD-00", "core-not-run", "N/A", CI_PIPELINE_CATEGORY],
      ["M11-WORKFLOW-NESTED-00", "method-limit", "N/A", CI_PIPELINE_CATEGORY],
    ]);
    const [unread, nested] = result.rows;
    expect(unread!.title).toBe("2 workflow paths under .github/workflows found and NOT read");
    expect(unread!.evidence).toContain(".github/workflows/e%0Af.yml (its name is outside the path identity contract)");
    expect(unread!.evidence).toContain(".github/workflows/linked.yml (a link or special file the scan does not follow or open)");
    expect(nested!.title).toBe("2 YAML files in a subfolder of .github/workflows left out of the workflow files read");
    expect(nested!.evidence).toContain(".github/workflows/sub/c.yml; .github/workflows/sub/deeper/d.YAML.");
  });

  // What the scan scope leaves out of its copy reaches the context as options, with no file on disk to find.
  it("names a workflow, or the workflow folder, that the scan scope could not copy", () => {
    const result = scan({ "package.json": "{}\n" }, {
      unreadablePaths: [`${DIR}locked.yml`, "src/locked.ts", ".github/CODEOWNERS"],
      wideDirectories: [{ path: ".github/workflows/", reason: "too many entries" }, { path: "public/", reason: "too many entries" }],
    });
    expect(result.count).toBe(0);
    expect(result.rows).toHaveLength(1);
    expect(result.rows[0]!.title).toBe("2 workflow paths under .github/workflows found and NOT read");
    expect(result.rows[0]!.evidence).toContain("locked.yml (the audit was not permitted to read it)");
    expect(result.rows[0]!.evidence).not.toMatch(/CODEOWNERS|src\/|public/);
  });

  it("masks a credential-shaped name in the path it prints", () => {
    const secret = `ghp_${"a1B2".repeat(9)}`;
    const result = scan({ [`${DIR}sub/${secret}.yml`]: WORKFLOW });
    expect(result.rows[0]!.evidence).not.toContain(secret);
    expect(result.rows[0]!.evidence).toContain(".github/workflows/sub/");
  });

  it.each(["password=", "token: ", "api_key="])("masks a value a file name assigns with %j, in each row", (assign) => {
    const value = "hunter2Zq9Xw7Lm4Tr6";
    const nested = scan({ [`${DIR}sub/${assign}${value}.yml`]: WORKFLOW });
    expect(nested.rows[0]!.id).toBe("M11-WORKFLOW-NESTED-00");
    expect(nested.rows[0]!.evidence).not.toContain(value);
    const unread = scan({ "package.json": "{}\n" }, { unreadablePaths: [`${DIR}${assign}${value}.yml`] });
    expect(unread.rows[0]!.id).toBe("M11-WORKFLOW-UNREAD-00");
    expect(unread.rows[0]!.evidence).not.toContain(value);
  });

  it("adds no row when every workflow file was read", () => {
    expect(scan({ [`${DIR}a.yml`]: WORKFLOW }).rows).toEqual([]);
  });
});
