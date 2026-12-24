// GitLab #1544 (operator ruling 2026-10-23): npm registry provenance is decided by CONTENT, not by
// host. A lockfile entry counts as the registry's artifact when the integrity hash the lockfile
// recorded equals the npm registry's published `dist.integrity` for that name@version, whichever
// server delivered it (a private mirror such as Artifactory, Nexus or Verdaccio included). This
// module answers "what did the registry publish?"; src/scan/lockfile-artifact-source.ts compares.
//
// Fail closed: a lookup that fails, or a registry that publishes no such version, never counts as a
// match. Deterministic callers (the calibration dry-run and validate-calibration) replay a committed
// snapshot keyed by name@version, captured by src/cli/registry-integrity-snapshot.ts; a key the
// snapshot lacks aborts the run, because an artifact built from a stale snapshot would be degraded.
// Only real engagements query the registry live.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { recordEgress } from "./egress.js";

export interface RegistryIntegritySource {
  /** Where the published integrity came from, as the row states it. */
  readonly provenance: string;
  /** The npm registry's published `dist.integrity` for name@version, or null when the registry
   *  publishes no such version. Rejects when the lookup fails. */
  publishedIntegrity(name: string, version: string): Promise<string | null>;
}

/** A run with no registry source says why, and every integrity it would have compared stays review. */
export type RegistryIntegrityInput = RegistryIntegritySource | { unavailable: string };

/** A failure that must stop the run rather than become a review reason: a key the committed
 *  snapshot does not hold, or any failed lookup while capturing a snapshot. */
export class RegistryIntegrityAbort extends Error {}

const NPM_REGISTRY = "https://registry.npmjs.org";
const REQUEST_TIMEOUT_MS = 30_000;
// A time budget for the whole run, not a measured capability: one request may take up to
// REQUEST_TIMEOUT_MS, so a registry that answers slowly on every package could otherwise stretch a
// scan by (lookups / MAX_IN_FLIGHT) x 30 s. Past it, every remaining lookup is a failed lookup.
const LOOKUP_DEADLINE_MS = 300_000;
const MAX_IN_FLIGHT = 8;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Query registry.npmjs.org at engagement time: one request per name@version, at most eight in flight.
 *  A request that outlives `requestTimeoutMs`, and every lookup begun or still running once
 *  `deadlineMs` has passed since the first one, rejects: the caller keeps those rows at review. */
export function liveRegistryIntegritySource(fetchImpl: typeof fetch = fetch, limits: { requestTimeoutMs?: number; deadlineMs?: number; now?: () => number } = {}): RegistryIntegritySource {
  const requestTimeoutMs = limits.requestTimeoutMs ?? REQUEST_TIMEOUT_MS;
  const deadlineMs = limits.deadlineMs ?? LOOKUP_DEADLINE_MS;
  // Monotonic: a wall-clock step does not move the window.
  const now = limits.now ?? (() => performance.now());
  // A request cut off by a timer that was set from the deadline proves the deadline has passed, even
  // when this clock reads a hair earlier than the timer did: no request may start after that.
  let deadlineHit = false;
  let firstLookupAt: number | undefined;
  const answers = new Map<string, Promise<string | null>>();
  const waiting: (() => void)[] = [];
  let inFlight = 0;
  const slot = async (): Promise<void> => {
    if (inFlight >= MAX_IN_FLIGHT) await new Promise<void>((resolve) => waiting.push(resolve));
    inFlight++;
  };
  const release = (): void => {
    inFlight--;
    waiting.shift()?.();
  };
  const lookup = async (name: string, version: string): Promise<string | null> => {
    await slot();
    try {
      firstLookupAt ??= now();
      const remaining = firstLookupAt + deadlineMs - now();
      if (deadlineHit || remaining <= 0) throw new Error(`the ${deadlineMs / 1000}s registry lookup deadline had passed before ${name}@${version} was asked for`);
      const url = `${NPM_REGISTRY}/${name.replace("/", "%2F")}/${encodeURIComponent(version)}`;
      const deadlineBound = remaining <= requestTimeoutMs;
      let body: unknown;
      try {
        recordEgress("npm-registry", `${name}@${version}`);
        const res = await fetchImpl(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(Math.min(requestTimeoutMs, remaining)) });
        if (res.status === 404) return null;
        if (!res.ok) throw new Error(`${NPM_REGISTRY} returned HTTP ${res.status} for ${name}@${version}`);
        // The same signal covers reading the body, so its timer can fire here too.
        body = await res.json();
      } catch (err) {
        if (deadlineBound && err instanceof Error && err.name === "TimeoutError") deadlineHit = true;
        throw err;
      }
      // The version endpoint also answers dist-tags, so the body must name the version asked for.
      if (!record(body) || body.version !== version || !record(body.dist) || typeof body.dist.integrity !== "string" || !body.dist.integrity) {
        throw new Error(`${NPM_REGISTRY} returned no dist.integrity for ${name}@${version}`);
      }
      return body.dist.integrity;
    } finally {
      release();
    }
  };
  return {
    provenance: `read live from ${NPM_REGISTRY} at engagement time`,
    publishedIntegrity(name, version) {
      const key = `${name}@${version}`;
      if (!answers.has(key)) answers.set(key, lookup(name, version));
      return answers.get(key)!;
    },
  };
}

export interface RegistryIntegritySnapshot {
  schema: 1;
  capturedAt: string;
  registry: string;
  /** name@version -> published dist.integrity, or null when the registry publishes no such version. */
  integrity: Record<string, string | null>;
}

export function snapshotRegistryIntegritySource(snapshot: RegistryIntegritySnapshot, label: string, recapture = "tools/harvey-tsx src/cli/registry-integrity-snapshot.ts"): RegistryIntegritySource {
  return {
    provenance: `replayed from the committed registry snapshot ${label} (captured ${snapshot.capturedAt} from ${snapshot.registry}); no live request was made`,
    async publishedIntegrity(name, version) {
      const key = `${name}@${version}`;
      if (!Object.hasOwn(snapshot.integrity, key)) throw new RegistryIntegrityAbort(`registry snapshot ${label} has no entry for ${key}; recapture it with ${recapture}`);
      return snapshot.integrity[key]!;
    },
  };
}

/** Wrap a live source so every answer it gives is kept, keyed by name@version. A failed lookup
 *  aborts the capture: a snapshot with a hole would replay as a degraded artifact. */
export function recordingRegistryIntegritySource(inner: RegistryIntegritySource, capturedAt: string): { source: RegistryIntegritySource; snapshot: () => RegistryIntegritySnapshot } {
  const integrity: Record<string, string | null> = {};
  return {
    source: {
      provenance: inner.provenance,
      async publishedIntegrity(name, version) {
        const answer = await inner.publishedIntegrity(name, version).catch((error: unknown) => {
          throw new RegistryIntegrityAbort(`snapshot capture failed: ${error instanceof Error ? error.message : String(error)}`);
        });
        integrity[`${name}@${version}`] = answer;
        return answer;
      },
    },
    snapshot: () => ({
      schema: 1,
      capturedAt,
      registry: NPM_REGISTRY,
      integrity: Object.fromEntries(Object.entries(integrity).sort(([a], [b]) => a.localeCompare(b))),
    }),
  };
}

// The committed snapshot the calibration dry-run and validate-calibration replay (#1141: a live read
// in a committed, contractually deterministic artifact drifts on upstream state, not on code).
export const CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT = "src/scan/__fixtures__/registry-integrity/calibration-snapshot.json";

/** Load, validate and replay a repo-relative committed snapshot. */
export function committedRegistryIntegritySource(repoRelativePath: string): RegistryIntegritySource {
  const absolute = fileURLToPath(new URL(`../../${repoRelativePath}`, import.meta.url));
  const value: unknown = JSON.parse(readFileSync(absolute, "utf8"));
  const snapshot = parseRegistryIntegritySnapshot(value, repoRelativePath);
  return snapshotRegistryIntegritySource(snapshot, repoRelativePath);
}

/** Validate a parsed schema-1 snapshot payload from any store; `label` names it in errors. */
export function parseRegistryIntegritySnapshot(value: unknown, label: string): RegistryIntegritySnapshot {
  if (!record(value) || value.schema !== 1 || typeof value.capturedAt !== "string" || typeof value.registry !== "string" || !record(value.integrity)) {
    throw new Error(`${label} is not a schema-1 registry integrity snapshot`);
  }
  for (const [key, answer] of Object.entries(value.integrity)) {
    if (answer !== null && (typeof answer !== "string" || !answer)) throw new Error(`${label}: integrity["${key}"] is neither an integrity string nor null`);
  }
  return value as unknown as RegistryIntegritySnapshot;
}
