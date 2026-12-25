import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runOsvScanner } from "./dependencies.js";
import { egressFinding, egressSentences, egressSnapshot, recordEgress, resetEgress } from "./egress.js";
import { liveManifestAdvisorySource } from "./manifest-osv.js";
import { liveRegistryIntegritySource } from "./registry-integrity.js";
import { checkSlopsquat } from "./supply-chain.js";

// GitLab #2898: the report's account of what left the machine is derived from the requests the run made.
describe("the account of what a scan sent out", () => {
  beforeEach(resetEgress);
  const sentences = (agreed: boolean): string => egressSentences(egressSnapshot(), agreed).join("\n");

  it("says nothing was sent when the run made no request and testing was off", () => {
    expect(sentences(false)).toBe([
      "Credential testing was off: no password, API key or token found in your code was sent anywhere to be tested.",
      "No dependency names were sent to the OSV vulnerability database (osv.dev).",
      "No dependency names were sent to the public npm registry.",
    ].join("\n"));
  });

  it("records each dependency lookup where it is made, a failed one included", async () => {
    const offline = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
    await checkSlopsquat(["alpha", "@acme/private"], offline);
    await expect(liveRegistryIntegritySource(offline).publishedIntegrity("beta", "1.0.0")).rejects.toThrow("offline");
    const source = liveManifestAdvisorySource(offline);
    await expect(source.advisories("gamma")).rejects.toThrow("offline");
    await expect(source.dependencySpecs("delta", "2.0.0")).rejects.toThrow("offline");
    recordEgress("osv-lockfile", "npm:alpha@1.0.0", "npm:alpha@1.0.0");
    expect(egressSnapshot()).toMatchObject({ "credential-test": [], "osv-lockfile": ["npm:alpha@1.0.0"], "osv-query": ["gamma"], "npm-registry": ["alpha", "@acme/private", "beta@1.0.0", "delta@2.0.0"] });
    expect(sentences(false)).toContain("(osv.dev): 1 package version from your lockfiles and 1 package name from your manifests, including any workspace or private packages of yours among them.");
    expect(sentences(false)).toContain("(registry.npmjs.org): 4 lookups, including any private package names among them.");
  });

  it.each([
    ["free", "was sent to the company that issued it", "Logins that point at a server named in your code were not tested."],
    ["paid", "was sent to the service it belongs to", "including a server named in your code"],
  ])("states what an agreed %s run sent", (tier, sent, scope) => {
    recordEgress("credential-test", tier);
    expect(sentences(true)).toContain(sent);
    expect(sentences(true)).toContain(scope);
  });

  it("does not claim credentials were sent when testing was agreed and never started", () => {
    expect(sentences(true)).toContain("the testing tool was not started, so nothing found in your code was sent to be tested.");
  });

  it("carries the same sentences in the report row", () => {
    const row = egressFinding(egressSentences(egressSnapshot(), false));
    expect(row.evidence).toBe(egressSentences(egressSnapshot(), false).join(" "));
    expect(row.coverageClass).toBe("method-limit");
    expect(row.precisionTier).toBeUndefined();
  });
});

// GitLab #2898, review 286-S1-1: the lockfiles below are as `npm install --package-lock-only --offline` writes them (npm
// names no member whose name equals its folder's) and as Yarn Berry records workspaces. What osv-scanner 2.3.8 asks
// osv.dev about from each was MEASURED 2026-12-24 against a loopback listener; a stand-in binary replaces it here.
describe("what the account counts for a lockfile with workspace members", () => {
  let root: string | undefined;
  beforeEach(resetEgress);
  afterEach(() => {
    vi.unstubAllEnvs();
    if (root) rmSync(root, { recursive: true, force: true });
  });

  const members = {
    "": { name: "probe-root", version: "9.9.9", workspaces: ["packages/*"] },
    "node_modules/@probe-private/alpha": { resolved: "packages/a", link: true },
    "node_modules/beta": { resolved: "packages/beta", link: true },
    "node_modules/my-beta": { resolved: "packages/beta", link: true },
    "packages/a": { name: "@probe-private/alpha", version: "1.2.3" },
    "packages/beta": { version: "2.5.3" },
  };
  const npmLock = (packages: object): string => JSON.stringify({ name: "probe-root", version: "9.9.9", lockfileVersion: 3, requires: true, packages });

  /** Runs runOsvScanner over one lockfile with `script` standing in for osv-scanner; undefined leaves no binary at all. */
  const scan = (file: string, text: string, script: string | undefined): string => {
    root = mkdtempSync(join(tmpdir(), "harvey-osv-egress-"));
    const bin = join(root, "bin");
    const target = join(root, "target");
    mkdirSync(bin);
    mkdirSync(target);
    writeFileSync(join(target, file), text);
    if (script !== undefined) {
      writeFileSync(join(bin, "osv-scanner"), `#!/bin/sh\n${script}\n`);
      chmodSync(join(bin, "osv-scanner"), 0o755);
    }
    vi.stubEnv("PATH", script === undefined ? bin : `${bin}${delimiter}${process.env.PATH ?? ""}`);
    runOsvScanner(target);
    return egressSentences(egressSnapshot(), false)[1]!;
  };

  it("counts every member osv-scanner sends, the unnamed one included, when the run fails", () => {
    const sentence = scan("package-lock.json", npmLock({ ...members, "node_modules/left-pad": { version: "1.3.0" } }), "exit 2");
    expect([...egressSnapshot()["osv-lockfile"]].sort()).toEqual(["npm:@probe-private/alpha@1.2.3", "npm:beta@2.5.3", "npm:left-pad@1.3.0"]);
    expect(sentence).toContain("3 package versions from your lockfiles, including any workspace or private packages of yours among them.");
  });

  it("does not say nothing was sent for a lockfile of workspace members alone", () => {
    const sentence = scan("package-lock.json", npmLock(members), "exit 2");
    expect(sentence).not.toContain("No dependency names were sent");
    expect(sentence).toContain("osv.dev");
  });

  it("counts a Yarn Berry workspace and not the root one", () => {
    const entry = (name: string, resolution: string, version: string): string => `"${name}@${resolution}":\n  version: ${version}\n  resolution: "${name}@${resolution}"\n`;
    scan("yarn.lock", ["__metadata:\n  version: 8\n", entry("@probe-private/alpha", "workspace:packages/a", "0.0.0-use.local"), entry("probe-root", "workspace:.", "0.0.0-use.local"), entry("left-pad", "npm:1.3.0", "1.3.0")].join("\n"), "exit 2");
    expect([...egressSnapshot()["osv-lockfile"]].sort()).toEqual(["npm:@probe-private/alpha@0.0.0-use.local", "npm:left-pad@1.3.0"]);
  });

  it("says nothing was sent when osv-scanner is not there to start", () => {
    expect(scan("package-lock.json", npmLock({ ...members, "node_modules/left-pad": { version: "1.3.0" } }), undefined)).toBe("No dependency names were sent to the OSV vulnerability database (osv.dev).");
  });
});
