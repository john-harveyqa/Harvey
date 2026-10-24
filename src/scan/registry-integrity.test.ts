import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { inventoryOsvInputs } from "./dependencies.js";
import { lockfileArtifactSources } from "./lockfile-artifact-source.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import {
  CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT,
  committedRegistryIntegritySource,
  liveRegistryIntegritySource,
  RegistryIntegrityAbort,
  recordingRegistryIntegritySource,
} from "./registry-integrity.js";

// GitLab #1544: what the npm registry published, read live in an engagement and replayed from a
// committed snapshot in the calibration dry-run. No test here touches the network: the live source
// takes its fetch as a parameter.
type Reply = { status: number; body?: unknown };
function fakeFetch(replies: Record<string, Reply | Error>) {
  const urls: string[] = [];
  let inFlight = 0;
  let peak = 0;
  const impl = (async (input: string | URL | Request) => {
    const url = String(input);
    urls.push(url);
    inFlight++;
    peak = Math.max(peak, inFlight);
    await new Promise((resolve) => setTimeout(resolve, 1));
    inFlight--;
    const reply = replies[url];
    if (!reply) throw new TypeError(`fetch failed: ${url}`);
    if (reply instanceof Error) throw reply;
    return new Response(JSON.stringify(reply.body ?? {}), { status: reply.status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { impl, urls, peak: () => peak };
}

const published = (name: string, version: string, integrity: string): Reply => ({ status: 200, body: { name, version, dist: { integrity, shasum: "ff" } } });

describe("liveRegistryIntegritySource", () => {
  it("returns the published dist.integrity, encoding a scoped name, and asks once per name@version", async () => {
    const fetch = fakeFetch({
      "https://registry.npmjs.org/lodash/4.17.11": published("lodash", "4.17.11", "sha512-lodash"),
      "https://registry.npmjs.org/@vitest%2Fmocker/3.2.7": published("@vitest/mocker", "3.2.7", "sha512-mocker"),
    });
    const source = liveRegistryIntegritySource(fetch.impl);
    expect(await source.publishedIntegrity("lodash", "4.17.11")).toBe("sha512-lodash");
    expect(await source.publishedIntegrity("@vitest/mocker", "3.2.7")).toBe("sha512-mocker");
    expect(await source.publishedIntegrity("lodash", "4.17.11")).toBe("sha512-lodash");
    expect(fetch.urls).toEqual(["https://registry.npmjs.org/lodash/4.17.11", "https://registry.npmjs.org/@vitest%2Fmocker/3.2.7"]);
    expect(source.provenance).toBe("read live from https://registry.npmjs.org at engagement time");
  });

  it("answers null for a version the registry does not publish (HTTP 404)", async () => {
    const source = liveRegistryIntegritySource(fakeFetch({ "https://registry.npmjs.org/lodash/4.17.11-internal.1": { status: 404, body: "version not found: 4.17.11-internal.1" } }).impl);
    expect(await source.publishedIntegrity("lodash", "4.17.11-internal.1")).toBeNull();
  });

  it.each([
    ["an unreachable registry", new TypeError("fetch failed"), "fetch failed"],
    ["a server error", { status: 503 }, "https://registry.npmjs.org returned HTTP 503 for acme@1.0.0"],
    ["a body with no dist.integrity", { status: 200, body: { name: "acme", version: "1.0.0", dist: { shasum: "ff" } } }, "https://registry.npmjs.org returned no dist.integrity for acme@1.0.0"],
    ["a body for another version (a dist-tag answer)", published("acme", "2.0.0", "sha512-other"), "https://registry.npmjs.org returned no dist.integrity for acme@1.0.0"],
  ] as const)("rejects on %s, so the caller keeps the row at review", async (_case, reply, message) => {
    const source = liveRegistryIntegritySource(fakeFetch({ "https://registry.npmjs.org/acme/1.0.0": reply }).impl);
    await expect(source.publishedIntegrity("acme", "1.0.0")).rejects.toThrow(message);
  });

  it("keeps at most eight lookups in flight", async () => {
    const replies = Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`https://registry.npmjs.org/p${i}/1.0.0`, published(`p${i}`, "1.0.0", `sha512-${i}`)]));
    const fetch = fakeFetch(replies);
    const source = liveRegistryIntegritySource(fetch.impl);
    const answers = await Promise.all(Array.from({ length: 30 }, (_, i) => source.publishedIntegrity(`p${i}`, "1.0.0")));
    expect(answers).toEqual(Array.from({ length: 30 }, (_, i) => `sha512-${i}`));
    expect(fetch.peak()).toBe(8);
  });
});

describe("registry integrity snapshots", () => {
  it("records every answer, null included, and aborts the capture on a failed lookup", async () => {
    const fetch = fakeFetch({
      "https://registry.npmjs.org/lodash/4.17.11": published("lodash", "4.17.11", "sha512-lodash"),
      "https://registry.npmjs.org/lodash/9.9.9": { status: 404 },
    });
    const recorder = recordingRegistryIntegritySource(liveRegistryIntegritySource(fetch.impl), "2026-10-24T00:00:00.000Z");
    await recorder.source.publishedIntegrity("lodash", "9.9.9");
    await recorder.source.publishedIntegrity("lodash", "4.17.11");
    expect(recorder.snapshot()).toEqual({ schema: 1, capturedAt: "2026-10-24T00:00:00.000Z", registry: "https://registry.npmjs.org", integrity: { "lodash@4.17.11": "sha512-lodash", "lodash@9.9.9": null } });
    await expect(recorder.source.publishedIntegrity("acme", "1.0.0")).rejects.toBeInstanceOf(RegistryIntegrityAbort);
  });

  it("replays the committed calibration snapshot and aborts on a key it lacks", async () => {
    const source = committedRegistryIntegritySource(CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT);
    expect(source.provenance).toMatch(/^replayed from the committed registry snapshot src\/scan\/__fixtures__\/registry-integrity\/calibration-snapshot\.json \(captured .+ from https:\/\/registry\.npmjs\.org\); no live request was made$/);
    expect(await source.publishedIntegrity("lodash", "4.17.11")).toBe("sha512-cQKh8igo5QUhZ7lg38DYWAxMvjSAKG0A8wGSVimP07SIUEK2UO+arSRKbRZWtelMtN5V0Hkwh5ryOto/SshYIg==");
    expect(await source.publishedIntegrity("lodash", "4.17.11-internal.1")).toBeNull();
    await expect(source.publishedIntegrity("lodash", "0.0.0-not-captured")).rejects.toBeInstanceOf(RegistryIntegrityAbort);
  });

  // A calibration lockfile entry the snapshot lacks would abort the dry-run the first time OSV
  // publishes an advisory for it. The capture covers every integrity-bearing entry, so this fails
  // as soon as a fixture lockfile gains one without a recapture.
  it("holds an answer for every integrity-bearing entry of every lockfile the calibration OSV inventory selects", async () => {
    const target = join(import.meta.dirname, "../../targets/calibration");
    const snapshot = JSON.parse(readFileSync(join(import.meta.dirname, "../..", CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT), "utf8")) as { integrity: Record<string, string | null> };
    const context = new MechanicalScanContext(target);
    try {
      const selected = inventoryOsvInputs(target, context.paths).inputs.filter((input) => input.kind === "lockfile" && input.disposition === "selected");
      expect(selected.length).toBeGreaterThan(0);
      const missing = selected.flatMap((input) => [...lockfileArtifactSources(input.path, readFileSync(join(target, input.path), "utf8"))!]
        .filter(([identity, evidence]) => evidence.some((entry) => entry.kind === "integrity") && !Object.hasOwn(snapshot.integrity, identity))
        .map(([identity]) => `${input.path}#${identity}`));
      expect(missing).toEqual([]);
    } finally {
      context.dispose();
    }
  });

  it("refuses a file that is not a schema-1 snapshot", () => {
    expect(() => committedRegistryIntegritySource("package.json")).toThrow("package.json is not a schema-1 registry integrity snapshot");
  });
});
