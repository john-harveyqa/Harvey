// Exercise the owning generator with only the external mechanical engine replaced. Target
// snapshotting, migration classification, report/scorecard derivation, validation and publication
// are the production path; the separate live regeneration exercises the real scanner binaries.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { generateDryRun } from "./dry-run.js";
import { validateDryRunFamily } from "../dry-run-artifacts.js";
import { runMechanicalScan } from "../scan/mechanical.js";
import { loadValidatedSemgrepRegistryReceipt, loadValidatedSemgrepRegistryInput, type ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";
import { REGISTRY_PACKS, registryPackIdentity } from "../scan/semgrep.js";
import type { Finding } from "../findings.js";

vi.mock("../scan/mechanical.js", () => ({ runMechanicalScan: vi.fn() }));
vi.mock("../semgrep-registry-input.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../semgrep-registry-input.js")>(),
  loadValidatedSemgrepRegistryInput: vi.fn(),
  loadValidatedSemgrepRegistryReceipt: vi.fn(),
}));

const registryBody = "rules:\n  - id: fixture-rule\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n";
const registryReceipt = {
  schema: 1 as const,
  aggregateSha256: registryPackIdentity(REGISTRY_PACKS.map((pack) => ({ pack, body: registryBody }))),
  files: REGISTRY_PACKS.map((pack, ordinal) => ({
    ordinal,
    name: `${ordinal}-${pack.replaceAll("/", "-")}.yml`,
    bytes: Buffer.byteLength(registryBody),
    sha256: createHash("sha256").update(registryBody).digest("hex"),
    bodyBase64: Buffer.from(registryBody).toString("base64"),
  })),
};
const registryInput: ValidatedSemgrepRegistryInput = { source: { kind: "receipt-carrier", path: "/unused-mocked-input/receipt.json", sha256: "a".repeat(64) }, directory: "/unused-mocked-input", identity: registryReceipt.aggregateSha256, files: [], receipt: registryReceipt };

const finding: Finding = {
  id: "THIS-RUN", title: "Retained finding", evidence: "the scanned source", severity: "High", confidence: "Confirmed", category: "Security",
  taxonomy: "M1-TEST", location: "file.ts:1", status: "Open", impact: "tenant data", fix: "check the tenant", value: 3, ease: 3, safety: 3,
};
let root: string;
let target: string;
let out: string;
let migration: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-dry-run-producer-"));
  target = join(root, "target");
  out = join(root, "out");
  migration = join(target, "supabase/migrations/schema.sql");
  mkdirSync(join(target, "supabase/migrations"), { recursive: true });
  writeFileSync(migration, "CREATE TABLE public.profiles (\n  id uuid PRIMARY KEY,\n  email text\n);\n");
  vi.mocked(runMechanicalScan).mockReset().mockResolvedValue([structuredClone(finding)]);
  vi.mocked(loadValidatedSemgrepRegistryInput).mockReset().mockReturnValue(registryInput);
  vi.mocked(loadValidatedSemgrepRegistryReceipt).mockReset().mockReturnValue(registryInput);
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

describe("owning dry-run generator (#1957)", () => {
  it("keeps an explicit directory strict instead of falling back to the committed carrier", async () => {
    vi.mocked(loadValidatedSemgrepRegistryInput).mockImplementationOnce(() => { throw new Error("explicit directory is incomplete"); });
    await expect(generateDryRun(target, out, undefined, "/explicit-incomplete")).rejects.toThrow("explicit directory is incomplete");
    expect(loadValidatedSemgrepRegistryReceipt).not.toHaveBeenCalled();
    expect(runMechanicalScan).not.toHaveBeenCalled();
  });
  it("derives the report from this invocation and uses the same retained SQL despite a changed original target", async () => {
    mkdirSync(out);
    writeFileSync(join(out, "findings.json"), "[]");
    writeFileSync(join(out, "findings-report.json"), JSON.stringify({ findings: [{ id: "STALE-REPORT" }] }));
    let retained = "";
    vi.mocked(runMechanicalScan).mockImplementation(async ({ dir }) => {
      retained = dir;
      expect(readFileSync(join(dir, "supabase/migrations/schema.sql"), "utf8")).toContain("email");
      writeFileSync(migration, "CREATE TABLE public.other (\n  id uuid PRIMARY KEY,\n  unrelated integer\n);\n");
      return [structuredClone(finding)];
    });
    await generateDryRun(target, out);
    const raw = JSON.parse(readFileSync(join(out, "findings.json"), "utf8")) as Finding[];
    const report = JSON.parse(readFileSync(join(out, "findings-report.json"), "utf8")) as { findings: Finding[] };
    expect(raw.map((f) => f.id)).toContain("THIS-RUN");
    expect(report.findings).toEqual(raw);
    expect(JSON.parse(readFileSync(join(out, "pii-data-map.json"), "utf8"))).toHaveProperty("profiles");
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
    expect(vi.mocked(runMechanicalScan)).toHaveBeenCalledWith(expect.objectContaining({ semgrepRegistry: registryInput }));
    expect((JSON.parse(readFileSync(join(out, "artifact-family.json"), "utf8")) as { source: { semgrepRegistry: { identity: string } } }).source.semgrepRegistry.identity).toBe(registryInput.identity);
    expect(existsSync(retained)).toBe(false);
  });

  // GitLab #2348 (398-S1-5): a --target that is a client checkout brings its .git, whose configuration names commands;
  // the scratch copy takes no .git entry, so the git commands the generator runs there read only Harvey's repository.
  it("copies no .git of the target into the scratch repository its git commands run in", async () => {
    const marker = join(root, "ran");
    const mark = join(root, "mark");
    writeFileSync(mark, `#!/bin/sh\necho "$1" >> '${marker}'\nexit 1\n`, { mode: 0o755 });
    const env = { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" };
    execFileSync("git", ["init", "-q", target], { env });
    execFileSync("git", ["-C", target, "config", "core.fsmonitor", `${mark} fsmonitor`], { env });
    let scanned = "";
    vi.mocked(runMechanicalScan).mockImplementation(async ({ dir }) => {
      scanned = dir;
      expect(existsSync(join(dir, ".git"))).toBe(false);
      return [structuredClone(finding)];
    });
    await generateDryRun(target, out);
    expect(scanned).not.toBe("");
    expect(existsSync(marker) ? readFileSync(marker, "utf8") : "").toBe("");
  });

  // 398-S1-5: on a case-insensitive filesystem (macOS) git takes a `.GIT` directory for the repository.
  it("copies no `.GIT` of the target either, whatever the case of the name", async () => {
    const marker = join(root, "ran");
    const mark = join(root, "mark");
    writeFileSync(mark, `#!/bin/sh\necho "$1" >> '${marker}'\nexit 1\n`, { mode: 0o755 });
    const env = { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" };
    const made = join(root, "made");
    execFileSync("git", ["init", "-q", made], { env });
    renameSync(join(made, ".git"), join(target, ".GIT"));
    execFileSync("git", ["--git-dir", join(target, ".GIT"), "config", "core.fsmonitor", `${mark} fsmonitor`], { env });
    let scanned = "";
    vi.mocked(runMechanicalScan).mockImplementation(async ({ dir }) => {
      scanned = dir;
      expect(existsSync(join(dir, ".GIT"))).toBe(false);
      return [structuredClone(finding)];
    });
    await generateDryRun(target, out);
    expect(scanned).not.toBe("");
    expect(existsSync(marker) ? readFileSync(marker, "utf8") : "").toBe("");
  });

  it("leaves all previous outputs intact when the scanner throws or returns an incomplete run", async () => {
    await generateDryRun(target, out);
    const before = readFileSync(join(out, "artifact-family.json"), "utf8");
    vi.mocked(runMechanicalScan).mockRejectedValueOnce(new Error("scanner failed"));
    await expect(generateDryRun(target, out)).rejects.toThrow("scanner failed");
    vi.mocked(runMechanicalScan).mockResolvedValueOnce([{ ...finding, id: "SEM-00" }]);
    await expect(generateDryRun(target, out)).rejects.toThrow("incomplete mechanical run");
    expect(readFileSync(join(out, "artifact-family.json"), "utf8")).toBe(before);
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
  });

  it("refuses a missing deterministic registry before the producer and retains the prior family", async () => {
    await generateDryRun(target, out);
    const before = readFileSync(join(out, "artifact-family.json"), "utf8");
    vi.mocked(runMechanicalScan).mockClear();
    vi.mocked(loadValidatedSemgrepRegistryReceipt).mockImplementationOnce(() => {
      throw new Error("restored Semgrep artifact is not canonical: receipt.json is missing");
    });
    await expect(generateDryRun(target, out)).rejects.toThrow("receipt.json is missing");
    expect(runMechanicalScan).not.toHaveBeenCalled();
    expect(readFileSync(join(out, "artifact-family.json"), "utf8")).toBe(before);
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
  });

  it("reproduces every committed artifact from identical inputs without timing/date churn", async () => {
    await generateDryRun(target, out);
    const before = readFileSync(join(out, "artifact-family.json"), "utf8");
    await generateDryRun(target, out);
    expect(readFileSync(join(out, "artifact-family.json"), "utf8")).toBe(before);
    expect(validateDryRunFamily(out)).toEqual({ ok: true, errors: [] });
  });
});
