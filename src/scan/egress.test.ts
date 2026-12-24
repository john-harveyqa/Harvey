import { beforeEach, describe, expect, it } from "vitest";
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
    expect(egressSnapshot()).toEqual({ "credential-test": [], "osv-lockfile": ["npm:alpha@1.0.0"], "osv-query": ["gamma"], "npm-registry": ["alpha", "@acme/private", "beta@1.0.0", "delta@2.0.0"] });
    expect(sentences(false)).toContain("(osv.dev): 1 package version from your lockfiles and 1 package name from your manifests, including any private package names among them.");
    expect(sentences(false)).toContain("(registry.npmjs.org): 4 lookups, including any private package names among them.");
  });

  it.each([
    ["free", "were sent to the companies that issued them", "Logins that point at a server named in your code were not tested."],
    ["paid", "were sent to the services they belong to", "including servers named in your code"],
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
