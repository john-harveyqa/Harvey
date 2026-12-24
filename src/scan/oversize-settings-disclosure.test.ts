// GitLab #3428: a package-manager settings file Harvey splits or parses whole is refused above a byte bound, so a very
// large one is named in M1-UNREAD-SIZE-00 instead of aborting the process. Network, secrets and Semgrep are stubbed the
// way wide-directory-disclosure.test.ts stubs them.
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";
import { readFileInside, readRegularFileText, RefusedTargetFileError, SETTINGS_FILE_BYTE_LIMIT } from "../fs-walk.js";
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
