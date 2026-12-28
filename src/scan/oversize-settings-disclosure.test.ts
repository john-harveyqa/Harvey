// GitLab #3428: a package-manager settings file Harvey splits or parses whole is refused above a byte bound, so a very
// large one is named in M1-UNREAD-SIZE-00 instead of aborting the process. Network, secrets and Semgrep are stubbed the
// way wide-directory-disclosure.test.ts stubs them.
import { chmodSync, existsSync, mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { AUDIT_MODULES, type EngagementEnv } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { runAudit, type ModuleRunner, type ProbeResult, type RunContext } from "../audit-runner.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import type { ReportMeta } from "../findings.js";
import { discoverJourneyInventory } from "../journey-discovery.js";
import { gradeJourneys } from "../journey-grade.js";
import { executeJourneyRun } from "../journey-run.js";
import { serializeJourneyInventoryV2 } from "../journey-schema.js";
import { findEntriesNamed, readFileInside, readRegularFileText, RefusedTargetFileError, SETTINGS_FILE_BYTE_LIMIT } from "../fs-walk.js";
import { discoverTargets } from "../pentest/targets.js";
import { licenseScope } from "../sbom.js";
import { collectWorkspaceManifests } from "../workspaces.js";
import { mechanicalFinding } from "./common.js";
import { inventoryOsvInputs, lockfileSyncUnits } from "./dependencies.js";
import type * as Secrets from "./secrets.js";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin === "osv-scanner") throw Object.assign(new Error("offline fixture"), { code: "ENOENT" });
    return actual.execFileSync(bin as never, args as never, opts as never);
  }) };
});
vi.mock("./supply-chain.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./supply-chain.js")>();
  return { ...actual, checkSlopsquat: vi.fn(async () => []), checkLicenseCompliance: vi.fn(async () => []) };
});
vi.mock("./secrets.js", () => ({ scanSecrets: vi.fn(() => []), resolveBundleScan: vi.fn(() => ({})) }));
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { runMechanicalScan } = await import("./mechanical.js");
const { supplyChainScopeFinding } = await vi.importActual<typeof import("./supply-chain.js")>("./supply-chain.js");

const meta: ReportMeta = {
  client: "Oversize settings fixture", subtitle: "Scope", date: "2026-12-24", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Oversize settings disclosure", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};

const containers: string[] = [];
afterEach(() => { for (const dir of containers.splice(0)) rmSync(dir, { recursive: true, force: true }); });

/** A setting on the first line, then newlines up to `size` bytes. */
const padded = (first: string, size: number): string => first + "\n".repeat(size - first.length);

function target(settings: Record<string, string>): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-oversize-"));
  containers.push(repo);
  const files = {
    "package.json": JSON.stringify({ name: "x", version: "1.0.0", peerDependencies: { react: "18.0.0" } }),
    "package-lock.json": JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/lodash": { version: "4.17.21" } } }),
    "src/ok.ts": "export const ok = 1;\n",
    ...settings,
  };
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  return repo;
}

const peerUnits = (dir: string) => lockfileSyncUnits(dir, inventoryOsvInputs(dir)).filter((unit) => unit.section === "peerDependencies");

describe("an oversized settings file is not read and is disclosed (GitLab #3428)", () => {
  it.each([".npmrc", "pnpm-workspace.yaml"])("every shared reader refuses %s over the bound and reads it at the bound", (name) => {
    const over = target({ [name]: padded("a=1", SETTINGS_FILE_BYTE_LIMIT + 1) });
    expect(() => readFileInside(over, join(over, name))).toThrow(RefusedTargetFileError);
    expect(() => readRegularFileText(join(over, name))).toThrow(RefusedTargetFileError);
    const at = target({ [name]: padded("a=1", SETTINGS_FILE_BYTE_LIMIT) });
    expect(readFileInside(at, join(at, name))).toHaveLength(SETTINGS_FILE_BYTE_LIMIT);
    expect(readRegularFileText(join(at, name))).toHaveLength(SETTINGS_FILE_BYTE_LIMIT);
  });

  it("the lockfile sync check does not read a setting from an oversized .npmrc", () => {
    expect(peerUnits(target({ ".npmrc": padded("legacy-peer-deps=true", SETTINGS_FILE_BYTE_LIMIT) }))).toEqual([]);
    expect(peerUnits(target({ ".npmrc": padded("legacy-peer-deps=true", SETTINGS_FILE_BYTE_LIMIT + 1) }))).toHaveLength(1);
  });

  it("a secret hit in an oversized settings file is reported without reading the file into lines", async () => {
    const { parseGitleaksFindings } = await vi.importActual<typeof Secrets>("./secrets.js");
    const severity = (size: number): string => {
      const repo = target({ ".npmrc": padded("token=fixture-value # changeme", size) });
      return parseGitleaksFindings([{ RuleID: "generic-api-key", File: join(repo, ".npmrc"), StartLine: 1, Secret: "fixture-value" }], "source", repo)[0]!.severity;
    };
    expect(severity(SETTINGS_FILE_BYTE_LIMIT)).toBe("Low");
    expect(severity(SETTINGS_FILE_BYTE_LIMIT + 1)).toBe("High");
  });

  it("the scan completes and M1-UNREAD-SIZE-00 names each file through to the rendered report", async () => {
    const findings = await runMechanicalScan({
      dir: target({ ".npmrc": padded("a=1", SETTINGS_FILE_BYTE_LIMIT + 1), "apps/web/pnpm-workspace.yaml": padded("packages: []", SETTINGS_FILE_BYTE_LIMIT + 1) }),
      skipNetworkChecks: true,
    });
    const rows = findings.filter((finding) => finding.id === "M1-UNREAD-SIZE-00");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.title).toBe("2 files the audit could not read not assessed");
    expect(rows[0]!.evidence).toContain("stop at 1 MiB a file.");
    expect(rows[0]!.evidence).toContain("did not read them: .npmrc (");
    expect(rows[0]!.evidence).toContain("; apps/web/pnpm-workspace.yaml (");
    expect(rows[0]!.fix).toContain("Reduce each file");
    // Its own row only: nothing calls the files unreadable by permission, or changed after admission.
    expect(findings.filter((finding) => ["M1-UNREAD-00", "M1-ALIAS-00"].includes(finding.id))).toEqual([]);
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(document.findings.map((finding) => finding.id)).toContain("M1-UNREAD-SIZE-00");
    expect(buildHtml(document)).toContain("apps/web/pnpm-workspace.yaml");
  });

  it("settings files at the bound draw no row", async () => {
    const findings = await runMechanicalScan({ dir: target({ ".npmrc": padded("a=1", SETTINGS_FILE_BYTE_LIMIT) }), skipNetworkChecks: true });
    expect(findings.some((finding) => finding.id === "M1-UNREAD-SIZE-00")).toBe(false);
  });
});

const NOT_USED = "the workspace declaration at the audited root was not used, so the packages enumerated may differ from the ones the declaration names";
const SEARCHED = " (packages were taken from the audited root and the repository's folders instead)";
const NOT_ENTERED = "That search did not enter `node_modules` or `.git` folders.";
const NOT_READ = "Folders that search could not read in full, so a package inside them may not be a target:";
// GitLab#3554 (M4), GitLab#3678 (M5): the operator-approved wording, byte for byte.
const REPEATS = [
  { module: "M4", id: "M4-01", title: "Duplicate block", category: "Duplication", says: "The `root` pass also reads the other targets' folders, so a duplicate inside one of them can be listed twice: under an id ending `@root` and under one ending `@` and that folder's name." },
  { module: "M5", id: "M5-01", title: "Unused file", category: "Dead code", says: "The `root` pass also reads the other targets' folders, so a finding inside one of them can be listed more than once: under an id ending `@root` and under one ending `@` and that folder's name." },
  { module: "M5", id: "M5TYPE-01", title: "Unjustified `as any`", category: "Type safety", says: "The `root` pass also reads the other targets' folders, so a finding inside one of them can be listed more than once: under an id ending `@root` and under one ending `@` and that folder's name." },
] as const;

// A valid pnpm monorepo whose declaration is over the bound, with members under folders other searches skip by name.
const monorepo = (workspace: string): Record<string, string> => ({
  "pnpm-workspace.yaml": workspace,
  "apps/web/package.json": JSON.stringify({ name: "web" }),
  "apps/web/prisma/schema.prisma": "model Person { id Int @id\n ssn String }\n",
  "tests/e2e/package.json": JSON.stringify({ name: "e2e" }),
  "vendor/lib/package.json": JSON.stringify({ name: "lib" }),
  ".tooling/package.json": JSON.stringify({ name: "tooling" }),
});
const oversizeWorkspace = padded("packages:\n  - apps/*", SETTINGS_FILE_BYTE_LIMIT + 1);

const ENV: EngagementEnv = { connected: false, dynamic: false, llm: false };

// The real engine over the real enumeration; a module given no runner here answers with a stand-in pass.
async function run(dir: string, given: ModuleRunner[] = []) {
  const runners = AUDIT_MODULES.map((module) => given.find((runner) => runner.module === module) ?? ({
    module, producers: [], typed: true,
    run: (): ProbeResult => ({ kind: "examined", unitsExamined: 1, scope: "files", detail: `probe ${module}`, findings: [] }),
  } satisfies ModuleRunner));
  const apps = discoverTargets(dir).apps.map((app) => ({ name: app.name, path: app.path }));
  return runAudit(runners, { targetDir: dir, env: ENV, apps, exec: async () => ({ ok: true, output: "Scanned 2 columns" }), exists: existsSync });
}

const moduleRows = async (dir: string, given: ModuleRunner[] = []) => (await run(dir, given)).recorded;

describe("a refused workspace declaration is unknown, not empty (GitLab #3428)", () => {
  it("keeps the members of an oversized pnpm-workspace.yaml as targets", () => {
    const repo = target(monorepo(oversizeWorkspace));
    expect(discoverTargets(repo).apps.map((app) => app.name)).toEqual([".tooling", "apps/web", "root", "tests/e2e", "vendor/lib"]);
    const scope = collectWorkspaceManifests(repo);
    expect(scope).toMatchObject({ unresolvedGlobs: [], declarationUnread: true, treeSearch: true });
    expect(scope.manifests).toHaveLength(5);
  });

  it("keeps a root with no route folder a target beside its nested packages, and its schema is classified", async () => {
    const repo = target({
      "pnpm-workspace.yaml": padded("onlyBuiltDependencies:\n  - esbuild", SETTINGS_FILE_BYTE_LIMIT + 1),
      "src/server.js": "require('express')();\n",
      "prisma/schema.prisma": "model Person { id Int @id\n ssn String }\n",
      "tools/a/package.json": "{}",
      "tools/b/package.json": "{}",
    });
    expect(discoverTargets(repo).apps.map((app) => app.name)).toEqual(["root", "tools/a", "tools/b"]);
    const recorded = await moduleRows(repo, AUDIT_RUNNERS.filter((runner) => runner.module === "M10"));
    const root = recorded.find((row) => row.module === "M10" && row.instance === "root")!;
    expect(JSON.stringify(root)).toContain("--schema <target>/prisma/schema.prisma");
  });

  it("keeps the declared members under folders other searches skip by name, and a repository of one package", () => {
    const declared = ["examples/shop", "test/app", ".int/app", "build/tool", "packages/coverage"];
    const repo = target({ "pnpm-workspace.yaml": padded(`packages:\n${declared.map((dir) => `  - ${dir}`).join("\n")}`, SETTINGS_FILE_BYTE_LIMIT + 1), ...Object.fromEntries(declared.map((dir) => [`${dir}/package.json`, "{}"])) });
    expect(discoverTargets(repo).apps.map((app) => app.name).sort()).toEqual([...declared, "root"].sort());
    expect(discoverTargets(target({ "pnpm-workspace.yaml": oversizeWorkspace })).apps.map((app) => app.name)).toEqual(["root"]);
  });

  describe.each(REPEATS)("the $module sentence on the root row ($id)", ({ module, id, title, category, says }) => {
    const finding = (location: string) => mechanicalFinding({ id, title, severity: "Low", category, taxonomy: category, location, evidence: "e", impact: "i", fix: "f", precisionTier: "review" });
    const passes = (answer: (instance: string) => ProbeResult): ModuleRunner => ({ module, producers: [], typed: true, run: async (ctx: RunContext) => (ctx.apps ?? []).map((app) => answer(app.name)) });
    const examined = (instance: string, findings: ReturnType<typeof finding>[]): ProbeResult => ({ kind: "examined", unitsExamined: 1, scope: "files", detail: "probe", instance, findings });
    const saying = (rows: readonly unknown[]) => (rows as { module: string; instance?: string }[]).filter((row) => JSON.stringify(row).includes(says)).map((row) => [row.module, row.instance]);

    it("delivers a finding the root pass and a member pass both report twice, and says why, with the ledger balanced", async () => {
      const { recorded, findings, findingsByModule } = await run(target(monorepo(oversizeWorkspace)), [passes((instance) => examined(instance, [finding("a.ts:1")]))]);
      const document = assembleEngagementDocument(recorded, ENV, findings, meta);
      expect(document.findings.map((row) => row.id)).toEqual(expect.arrayContaining([`${id}@root`, `${id}@apps/web`]));
      const ledger = conservationLedger(findings, document.findings, findingsByModule);
      expect(ledger).toMatchObject({ produced: 5, deliveredFromProduced: 5, deduped: 0, unaccounted: 0 });
      // The report says why, on the root pass's row only.
      expect(saying(document.coverage!)).toEqual([[module, "root"]]);
      expect(buildHtml(document)).toContain(esc(says));
    });

    it("says why when the root row delivers a finding without being assessed", async () => {
      const { recorded, findings } = await run(target(monorepo(oversizeWorkspace)), [passes((instance) => ({ kind: "not-assessed", reason: "no programming-language file", provenance: "MEASURED", falsifier: "rerun", instance, findings: [finding("a.css:1")] }))]);
      const document = assembleEngagementDocument(recorded, ENV, findings, meta);
      expect(saying(document.coverage!)).toEqual([[module, "root"]]);
      expect(buildHtml(document)).toContain(esc(says));
    });

    it("says nothing when no pass runs over the audited root beside others", async () => {
      const declared: Record<string, string> = { "pnpm-workspace.yaml": "packages:\n  - apps/*", "apps/web/package.json": "{}", "apps/api/package.json": "{}" };
      for (const files of [declared, { "pnpm-workspace.yaml": oversizeWorkspace }]) {
        expect(saying((await run(target(files), [passes((instance) => examined(instance, []))])).recorded)).toEqual([]);
      }
    });
  });

  it("does not tell the client to correct a workspace pattern in a file it did not read", async () => {
    const repo = target(monorepo(oversizeWorkspace));
    const inventory = discoverJourneyInventory(repo);
    const inventoryText = serializeJourneyInventoryV2(inventory);
    const outDir = mkdtempSync(join(tmpdir(), "harvey-oversize-run-"));
    containers.push(outDir);
    const { artifact } = await executeJourneyRun({ inventory, inventoryText, root: repo, outDir, authorization: { status: "absent" }, environment: {}, repeatEach: 1, timeoutMs: 5_000 });
    const graded = gradeJourneys({ inventoryText, runText: `${JSON.stringify(artifact, null, 2)}\n`, readSource: () => undefined });
    const gap = graded.blockers.find((row) => row.reasonCode === "workspace-inventory-incomplete")!;
    expect(gap.reason).toBe(`T${NOT_USED.slice(1)}.`);
    expect(gap.falsifier).toBe("Correct the workspace declaration file so that Harvey can read its list of patterns, then rerun discovery.");
  });

  it("marks the per-package module rows down and says the declaration was not used", async () => {
    const recorded = await moduleRows(target(monorepo(oversizeWorkspace)));
    for (const module of ["M2", "M4", "M5", "M8", "M9", "M10"]) {
      const row = recorded.find((entry) => entry.module === module)!;
      expect(row.status, module).toBe("partial");
      expect(JSON.stringify(row), module).toContain(`T${NOT_USED.slice(1)}${SEARCHED}.`);
    }
    expect(JSON.stringify(recorded)).not.toContain("does not include it");
  });

  it("does not say a declaration that did not parse leaves a package out", async () => {
    const recorded = await moduleRows(target({ "pnpm-workspace.yaml": "packages: [", "server/package.json": "{}", "server/package-lock.json": "{}" }));
    const text = JSON.stringify(recorded);
    expect(text).toContain(`T${NOT_USED.slice(1)}.`);
    expect(text).toContain("Not enumerated as a target of its own, although it has its own package.json and lockfile: `server/`");
    expect(text).not.toContain("does not include it");
  });

  it("says the declaration was not used in SUP-SCOPE-00, and states no consequence a small .npmrc would contradict", async () => {
    const findings = await runMechanicalScan({ dir: target({ ...monorepo(oversizeWorkspace), ".npmrc": "legacy-peer-deps=true\n" }), skipNetworkChecks: true });
    const scope = findings.find((finding) => finding.id === "SUP-SCOPE-00")!;
    expect(scope.evidence).toContain(`5 manifests; ${NOT_USED}${SEARCHED}.`);
    expect(scope.evidence).not.toContain("matched no package.json");
    const row = findings.find((finding) => finding.id === "M1-UNREAD-SIZE-00")!;
    expect(row.impact).toBe("What these files set was not assessed, so an absence of findings that depend on those settings is not a clean result.");
  });

  it("does not lower a credential in a patch when the file that may declare it was not read or does not parse", async () => {
    const { parseGitleaksFindings } = await vi.importActual<typeof Secrets>("./secrets.js");
    const severity = (workspace: string | undefined): string => {
      const repo = target({ "patches/lodash.patch": "+const key = 1;\n", ...(workspace === undefined ? {} : { "pnpm-workspace.yaml": workspace }) });
      return parseGitleaksFindings([{ RuleID: "supabase-service-role-jwt", File: join(repo, "patches/lodash.patch"), StartLine: 1, Secret: "fixture-value" }], "source", repo)[0]!.severity;
    };
    const declaring = "patchedDependencies:\n  lodash@4.17.21: patches/lodash.patch";
    expect(severity(undefined)).toBe("Low");
    expect(severity("packages: []\n")).toBe("Low");
    expect(severity(padded(declaring, SETTINGS_FILE_BYTE_LIMIT))).toBe("Critical");
    expect(severity(padded(declaring, SETTINGS_FILE_BYTE_LIMIT + 1))).toBe("Critical");
    expect(severity("patchedDependencies: [")).toBe("Critical");
  });
});

describe("the tree search names what it could not read and keeps reading (GitLab #3554)", () => {
  const members = { "pnpm-workspace.yaml": oversizeWorkspace, "apps/a/package.json": "{}", "apps/b/package.json": "{}" };

  it.skipIf(process.getuid?.() === 0)("keeps the members beside an unlistable folder, and names it on the module rows and supply-chain rows", async () => {
    // The walk takes the last folder listed first, so this one is met before the members.
    const repo = target({ ...members, "zz-locked/package.json": "{}" });
    const locked = join(repo, "zz-locked");
    chmodSync(locked, 0);
    try {
      expect(discoverTargets(repo).apps.map((app) => app.name)).toEqual(["apps/a", "apps/b", "root"]);
      const { recorded, findings } = await run(repo);
      const named = `${NOT_READ} \`zz-locked\` (EACCES).`;
      for (const module of ["M2", "M4", "M5", "M8", "M9", "M10"]) {
        const row = recorded.find((entry) => entry.module === module)!;
        expect(row.status, module).toBe("partial");
        expect(JSON.stringify(row), module).toContain(named);
        expect(JSON.stringify(row), module).toContain(NOT_ENTERED);
      }
      const scanned = await runMechanicalScan({ dir: repo, skipNetworkChecks: true });
      expect(scanned.find((finding) => finding.id === "SUP-SCOPE-00")!.evidence).toContain(named.slice(0, -1));
      const document = assembleEngagementDocument(recorded, ENV, [...findings, ...scanned], meta);
      expect(buildHtml(document)).toContain("`zz-locked` (EACCES)");
      const license = licenseScope(repo);
      expect(license.declaredFrom.searchGaps).toEqual({ skipped: ["zz-locked: EACCES"], stopped: undefined });
    } finally {
      chmodSync(locked, 0o755);
    }
  });

  it.skipIf(process.getuid?.() === 0)("names a folder that lists but is not entered, whose package.json is therefore not opened", async () => {
    const repo = target({ ...members, "zz444/package.json": "{}" });
    const locked = join(repo, "zz444");
    chmodSync(locked, 0o444);
    try {
      expect(discoverTargets(repo).apps.map((app) => app.name)).toEqual(["apps/a", "apps/b", "root"]);
      const named = `${NOT_READ} \`zz444\` (EACCES).`;
      const recorded = await moduleRows(repo);
      for (const module of ["M2", "M4", "M5", "M8", "M9", "M10"]) {
        expect(JSON.stringify(recorded.find((entry) => entry.module === module)), module).toContain(named);
      }
      const scanned = await runMechanicalScan({ dir: repo, skipNetworkChecks: true });
      expect(scanned.find((finding) => finding.id === "SUP-SCOPE-00")!.evidence).toContain(named.slice(0, -1));
    } finally {
      chmodSync(locked, 0o755);
    }
  });

  it("passes over a folder wider than the bound, keeping its own package and the folders beside it", () => {
    const repo = target({ "wide/package.json": "{}", "wide/1": "", "wide/2": "", "wide/3": "", "wide/4": "", "wide/5": "", "wide/deep/package.json": "{}", "zz/package.json": "{}" });
    const walk = findEntriesNamed(repo, ["package.json"], { width: 6, keepGoing: true });
    expect(walk.found.sort()).toEqual(["package.json", "wide/package.json", "zz/package.json"]);
    expect(walk).toMatchObject({ complete: false, skipped: ["wide: wider than 6 entries"], stopped: undefined });
    expect(findEntriesNamed(repo, ["package.json"], { width: 6 })).toMatchObject({ complete: false, stopped: "wide: wider than 6 entries" });
  });

  it("states a search that ended early on the supply-chain rows", () => {
    const license = licenseScope(target(members));
    license.declaredFrom.searchGaps = { skipped: [], stopped: "apps: more than 500000 entries" };
    const row = supplyChainScopeFinding({ license, treeNames: 1, declaredNames: 1, workspaceInternalNames: [] });
    expect(row.evidence).toContain("The search for undeclared nested packages did not finish (it stopped at `apps`: more than 500000 entries), so there may be more that were not enumerated.");
  });

  it("takes a member that is a link into node_modules as a target, and says dependency folders were not entered", async () => {
    const repo = target({ ...members, "node_modules/linked/package.json": "{}", "node_modules/unlinked/package.json": "{}" });
    symlinkSync("../node_modules/linked", join(repo, "apps/linked"));
    const outside = target({});
    symlinkSync(outside, join(repo, "apps/outside"));
    expect(discoverTargets(repo).apps.map((app) => app.name)).toEqual(["apps/a", "apps/b", "node_modules/linked", "root"]);
    const { recorded, findings } = await run(repo);
    expect(buildHtml(assembleEngagementDocument(recorded, ENV, findings, meta))).toContain("That search did not enter `node_modules` or `.git` folders.");
  });
});
