import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { refreshCorpusRegistryIntegrity } from "./corpus-registry-integrity-refresh.js";
import { loadCorpusRegistryIntegrity, type CorpusRegistryIntegrityManifest } from "./corpus-registry-integrity.js";

// GitLab #1742: the mixed-reachability branch. The pins are real upstream SHAs, so the CLI offers no way
// to drive a forged reachable target; the capture callback stands in for clone + capture.
describe("refreshCorpusRegistryIntegrity with one reachable and one unreachable target", () => {
  let outDir: string;
  beforeEach(() => {
    outDir = mkdtempSync(join(tmpdir(), "harvey-registry-integrity-refresh-"));
    vi.spyOn(console, "error").mockImplementation(() => undefined);
  });
  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(outDir, { recursive: true, force: true });
  });

  const reachable = { slug: "alpha", commit: "a".repeat(40) };
  const unreachable = { slug: "bravo", commit: "b".repeat(40) };
  const snapshot = { schema: 1 as const, capturedAt: "2026-11-09T00:00:00.000Z", registry: "https://registry.npmjs.org", integrity: { "left-pad@1.3.0": "sha512-abc", "ghost@9.9.9": null } };
  const capture = async (target: { slug: string }) => {
    if (target.slug === unreachable.slug) throw new Error("fatal: pin does not clone");
    return { snapshot, selectedLockfiles: 1 };
  };

  function seedPrior(): CorpusRegistryIntegrityManifest {
    const prior: CorpusRegistryIntegrityManifest = { schema: 1, targets: {
      bravo: { file: `bravo.${"c".repeat(64)}.registry-integrity.json.gz`, sha256: "c".repeat(64), targetCommit: "b".repeat(40), capturedAt: "2026-10-01T00:00:00.000Z" },
    } };
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, "manifest.json"), `${JSON.stringify(prior, null, 2)}\n`);
    return prior;
  }

  it("writes the manifest for the reachable target, keeps the unreachable target's committed entry, and exits 1", async () => {
    const prior = seedPrior();
    const { exitCode } = await refreshCorpusRegistryIntegrity({ targets: [unreachable, reachable], outDir, capture });
    expect(exitCode).toBe(1);

    const manifest = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8")) as CorpusRegistryIntegrityManifest;
    expect(Object.keys(manifest.targets)).toEqual(["alpha", "bravo"]);
    expect(manifest.targets.bravo).toEqual(prior.targets.bravo);
    const entry = manifest.targets.alpha!;
    expect(entry.targetCommit).toBe(reachable.commit);
    const bytes = readFileSync(join(outDir, entry.file));
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(entry.sha256);
    expect(JSON.parse(gunzipSync(bytes).toString("utf8"))).toEqual(snapshot);
    expect(loadCorpusRegistryIntegrity("alpha", reachable.commit, { dir: outDir }).answers).toBe(2);
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).toMatch(/bravo: NOT CAPTURED, fatal: pin does not clone[\s\S]*wrote 1 target\(s\).*1 not captured \(bravo\)/);
  });

  it("writes only the reachable target when no manifest existed before, and exits 0 when every target captured", async () => {
    const first = await refreshCorpusRegistryIntegrity({ targets: [unreachable, reachable], outDir, capture });
    expect(first.exitCode).toBe(1);
    const manifest = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8")) as CorpusRegistryIntegrityManifest;
    expect(Object.keys(manifest.targets)).toEqual(["alpha"]);

    const all = await refreshCorpusRegistryIntegrity({ targets: [reachable], outDir, capture });
    expect(all.exitCode).toBe(0);
  });

  it("records a capture's derivedFrom in its manifest entry, and a clone-built capture carries none", async () => {
    const derivedFrom = { source: "advisory-payload" as const, advisorySha256: "d".repeat(64), note: "built from the payload" };
    const { exitCode } = await refreshCorpusRegistryIntegrity({
      targets: [reachable, { slug: "charlie", commit: "c".repeat(40) }],
      outDir,
      capture: async (target) => ({ snapshot, selectedLockfiles: 1, ...(target.slug === "charlie" ? { derivedFrom } : {}) }),
    });
    expect(exitCode).toBe(0);
    const manifest = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8")) as CorpusRegistryIntegrityManifest;
    expect(manifest.targets.charlie!.derivedFrom).toEqual(derivedFrom);
    expect(manifest.targets.alpha!.derivedFrom).toBeUndefined();
    expect(loadCorpusRegistryIntegrity("charlie", "c".repeat(40), { dir: outDir }).source.provenance).toContain("not read from the pinned lockfile");
  });

  it("writes no manifest and exits 1 when no target captured", async () => {
    const { exitCode } = await refreshCorpusRegistryIntegrity({ targets: [unreachable], outDir, capture });
    expect(exitCode).toBe(1);
    expect(() => readFileSync(join(outDir, "manifest.json"))).toThrow(/ENOENT/);
  });
});
