import { describe, expect, it } from "vitest";
import type { OsvScanResult } from "./dependencies.js";
import { RegistryIntegrityAbort, type RegistryIntegritySource } from "./registry-integrity.js";
import { captureRegistryIntegrityFromAdvisoryPayload } from "./registry-integrity-capture.js";

// GitLab #1399/#1556: a capture for a pin whose tree cannot be fetched is built from the advisory
// payload's package list. No test here touches the network: the registry is a parameter.
function registry(answers: Record<string, string | null | Error>): RegistryIntegritySource & { asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    provenance: "a test registry",
    async publishedIntegrity(name, version) {
      const key = `${name}@${version}`;
      asked.push(key);
      const answer = answers[key];
      if (answer instanceof Error) throw answer;
      if (answer === undefined) throw new Error(`unexpected lookup ${key}`);
      return answer;
    },
  };
}

const pkg = (name: string | undefined, version: string | undefined, ecosystem = "npm") => ({ package: { name, version, ecosystem } });

describe("captureRegistryIntegrityFromAdvisoryPayload", () => {
  const payload: OsvScanResult = {
    results: [
      { source: { path: "pnpm-lock.yaml" }, packages: [pkg("left-pad", "1.3.0"), pkg("@scope/ghost", "9.9.9"), pkg("left-pad", "1.3.0"), pkg("requests", "2.0.0", "PyPI"), pkg("noversion", undefined)] },
      { source: { path: "package-lock.json" }, packages: [pkg("left-pad", "1.3.1")] },
      { source: { path: "empty.lock" }, packages: [] },
    ],
  };

  it("asks the registry once for each distinct npm name@version and keeps null answers", async () => {
    const live = registry({ "left-pad@1.3.0": "sha512-a", "left-pad@1.3.1": "sha512-b", "@scope/ghost@9.9.9": null });
    const { snapshot, selectedLockfiles } = await captureRegistryIntegrityFromAdvisoryPayload(payload, "2026-11-10T00:00:00.000Z", live);
    expect(snapshot.integrity).toEqual({ "@scope/ghost@9.9.9": null, "left-pad@1.3.0": "sha512-a", "left-pad@1.3.1": "sha512-b" });
    expect([...live.asked].sort()).toEqual(["@scope/ghost@9.9.9", "left-pad@1.3.0", "left-pad@1.3.1"]);
    expect(snapshot.capturedAt).toBe("2026-11-10T00:00:00.000Z");
    expect(selectedLockfiles).toBe(2);
  });

  it("aborts on a failed lookup rather than writing a snapshot with a hole", async () => {
    const live = registry({ "left-pad@1.3.0": "sha512-a", "left-pad@1.3.1": new Error("HTTP 503"), "@scope/ghost@9.9.9": null });
    await expect(captureRegistryIntegrityFromAdvisoryPayload(payload, "2026-11-10T00:00:00.000Z", live)).rejects.toBeInstanceOf(RegistryIntegrityAbort);
  });

  it("refuses a payload that lists no npm package", async () => {
    await expect(captureRegistryIntegrityFromAdvisoryPayload({ results: [{ packages: [pkg("requests", "2.0.0", "PyPI")] }] }, "2026-11-10T00:00:00.000Z", registry({}))).rejects.toThrow(/lists no npm name@version/);
    await expect(captureRegistryIntegrityFromAdvisoryPayload({}, "2026-11-10T00:00:00.000Z", registry({}))).rejects.toThrow(/lists no npm name@version/);
  });
});
