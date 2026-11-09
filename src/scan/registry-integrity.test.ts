import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { inventoryOsvInputs } from "./dependencies.js";
import { lockfileArtifactSources, registryArtifactProvenance } from "./lockfile-artifact-source.js";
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

  // A registry that accepts the connection and never answers. Settles only when the request's own
  // signal aborts, which is the one thing that can end it: a request sent with no signal hangs.
  const hangingFetch = () => {
    const urls: string[] = [];
    const impl = ((input: string | URL | Request, init?: RequestInit) => {
      urls.push(String(input));
      return new Promise<Response>((_resolve, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
    }) as typeof fetch;
    return { impl, urls };
  };
  // A guard that rejects with a distinguishable message, so a source that never gives up fails here
  // in a second rather than at the test runner's own timeout.
  const withinOneSecond = <T>(work: Promise<T>): Promise<T> =>
    Promise.race([work, new Promise<never>((_resolve, reject) => setTimeout(() => reject(new Error("the lookup was still waiting after 1s")), 1000))]);

  it("sends every request with a timeout signal, so a registry that never answers cannot hold a lookup forever", async () => {
    const signals: (AbortSignal | undefined)[] = [];
    const impl = (async (_input: string | URL | Request, init?: RequestInit) => {
      signals.push(init?.signal ?? undefined);
      return new Response(JSON.stringify({ name: "acme", version: "1.0.0", dist: { integrity: "sha512-x" } }), { status: 200 });
    }) as typeof fetch;
    await liveRegistryIntegritySource(impl).publishedIntegrity("acme", "1.0.0");
    expect(signals).toHaveLength(1);
    expect(signals[0]).toBeInstanceOf(AbortSignal);
    expect(signals[0]!.aborted).toBe(false);

    const hanging = hangingFetch();
    await expect(withinOneSecond(liveRegistryIntegritySource(hanging.impl, { requestTimeoutMs: 20 }).publishedIntegrity("acme", "1.0.0"))).rejects.toMatchObject({ name: "TimeoutError" });
  });

  // The deadline is driven by an injected clock and a fetch that rejects the way an expired timer
  // does, so no wall-clock race decides the outcome.
  const timeoutError = () => new DOMException("The operation was aborted due to timeout", "TimeoutError");
  const expiringFetch = (clock: { t: number }, expiresAt: number) => {
    const urls: string[] = [];
    const impl = (async (input: string | URL | Request) => {
      urls.push(String(input));
      clock.t = expiresAt;
      throw timeoutError();
    }) as typeof fetch;
    return { impl, urls };
  };

  it.each([
    ["the clock reads past the deadline", 31],
    ["the clock reads a hair before the deadline the timer already fired for", 29],
  ])("stops asking once the overall deadline has passed (%s), refusing later lookups with a failure and no request", async (_case, readsAt) => {
    const clock = { t: 0 };
    const fetch = expiringFetch(clock, readsAt);
    const source = liveRegistryIntegritySource(fetch.impl, { requestTimeoutMs: 5_000, deadlineMs: 30, now: () => clock.t });
    await expect(source.publishedIntegrity("acme", "1.0.0")).rejects.toMatchObject({ name: "TimeoutError" });
    await expect(source.publishedIntegrity("other", "2.0.0")).rejects.toThrow("registry lookup deadline had passed before other@2.0.0 was asked for");
    expect(fetch.urls).toEqual(["https://registry.npmjs.org/acme/1.0.0"]);
  });

  it("refuses a lookup the clock says is past the deadline even when the earlier request succeeded", async () => {
    const clock = { t: 0 };
    const urls: string[] = [];
    const impl = (async (input: string | URL | Request) => {
      urls.push(String(input));
      clock.t = 31;
      return new Response(JSON.stringify({ name: "acme", version: "1.0.0", dist: { integrity: "sha512-x" } }), { status: 200 });
    }) as typeof fetch;
    const source = liveRegistryIntegritySource(impl, { requestTimeoutMs: 5_000, deadlineMs: 30, now: () => clock.t });
    await expect(source.publishedIntegrity("acme", "1.0.0")).resolves.toBe("sha512-x");
    await expect(source.publishedIntegrity("other", "2.0.0")).rejects.toThrow("registry lookup deadline had passed before other@2.0.0 was asked for");
    expect(urls).toHaveLength(1);
  });

  it("a body read cut off by the deadline timer also closes the deadline for later lookups", async () => {
    const clock = { t: 0 };
    const urls: string[] = [];
    const impl = (async (input: string | URL | Request) => {
      urls.push(String(input));
      clock.t = 29;
      return { status: 200, ok: true, json: async () => { throw timeoutError(); } } as unknown as Response;
    }) as typeof fetch;
    const source = liveRegistryIntegritySource(impl, { requestTimeoutMs: 5_000, deadlineMs: 30, now: () => clock.t });
    await expect(source.publishedIntegrity("acme", "1.0.0")).rejects.toMatchObject({ name: "TimeoutError" });
    await expect(source.publishedIntegrity("other", "2.0.0")).rejects.toThrow("registry lookup deadline had passed before other@2.0.0 was asked for");
    expect(urls).toHaveLength(1);
  });

  it("measures the deadline on performance.now() when no clock is injected", async () => {
    const reads = [0, 0, 31, 31];
    const spy = vi.spyOn(performance, "now").mockImplementation(() => reads.shift() ?? 31);
    try {
      const urls: string[] = [];
      const impl = (async (input: string | URL | Request) => {
        urls.push(String(input));
        return new Response(JSON.stringify({ name: "acme", version: "1.0.0", dist: { integrity: "sha512-x" } }), { status: 200 });
      }) as typeof fetch;
      const source = liveRegistryIntegritySource(impl, { requestTimeoutMs: 5_000, deadlineMs: 30 });
      await expect(source.publishedIntegrity("acme", "1.0.0")).resolves.toBe("sha512-x");
      await expect(source.publishedIntegrity("other", "2.0.0")).rejects.toThrow("registry lookup deadline had passed before other@2.0.0 was asked for");
      expect(urls).toHaveLength(1);
    } finally {
      spy.mockRestore();
    }
  });

  it("does not treat a request's own timeout as the deadline when the deadline is far off", async () => {
    const clock = { t: 0 };
    const fetch = expiringFetch(clock, 10);
    const source = liveRegistryIntegritySource(fetch.impl, { requestTimeoutMs: 20, deadlineMs: 300_000, now: () => clock.t });
    await expect(source.publishedIntegrity("acme", "1.0.0")).rejects.toMatchObject({ name: "TimeoutError" });
    await expect(source.publishedIntegrity("other", "2.0.0")).rejects.toMatchObject({ name: "TimeoutError" });
    expect(fetch.urls).toHaveLength(2);
  });

  it("a lookup that hit the deadline keeps its row at review: the entry's provenance is a gap, never a match", async () => {
    const clock = { t: 0 };
    const source = liveRegistryIntegritySource(expiringFetch(clock, 21).impl, { requestTimeoutMs: 5_000, deadlineMs: 20, now: () => clock.t });
    const first = await registryArtifactProvenance([{ kind: "integrity", integrity: "sha512-x" }], "acme", "1.0.0", source);
    const later = await registryArtifactProvenance([{ kind: "integrity", integrity: "sha512-x" }], "other", "2.0.0", source);
    for (const provenance of [first, later]) {
      expect(provenance).toHaveProperty("gap");
      expect(provenance).not.toHaveProperty("basis");
    }
    expect((later as { gap: string }).gap).toContain("was not compared with the npm registry's published dist.integrity for other@2.0.0 because the lookup failed");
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
