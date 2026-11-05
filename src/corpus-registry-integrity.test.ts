import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { CORPUS_ADVISORY_SNAPSHOT_DIR, loadCorpusAdvisorySnapshot } from "./corpus-advisory-snapshot.js";
import { CORPUS_REGISTRY_INTEGRITY_DIR, loadCorpusRegistryIntegrity, parseCorpusRegistryIntegrityManifest } from "./corpus-registry-integrity.js";
import { parseOsvFindings } from "./scan/dependencies.js";
import { EXTERNAL_CORPUS } from "./scan/external-corpus.js";
import { lockfileArtifactSources } from "./scan/lockfile-artifact-source.js";
import { RegistryIntegrityAbort, snapshotRegistryIntegritySource } from "./scan/registry-integrity.js";

// GitLab #1556: a corpus snapshot-mode run replays a per-target registry integrity capture bound to
// the target's pin. A missing capture, a moved pin, tampered bytes, or a key the capture lacks must
// stop the run: replaying anything else would hand back a degraded or stale tier.

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

const PIN = "a".repeat(40);

// MEASURED 2026-11-05: these two pins live only in private GitHub repositories of the suspended
// jharvieux account (`git fetch` answers "Your account is suspended"), and the GitLab mirror
// (harvieux-enterprises-group/harvey-corpus-mirror) holds 15 branches that omit both, so no capture
// is taken for them and a snapshot-mode run of either stops at its clone before any lockfile row.
// Falsifier: `tools/corpus-pin-fetch-falsifier.sh <owner/repo> <pin>` (a `git fetch --depth 1` into
// an empty repository). Exit 0 once it succeeds (take the capture), 1 while GitHub refuses it, 127
// when the answer is neither. Exercised 2026-11-05: 1 for both repositories below, 0 for a
// reachable pin (JakeLeoDev/proposit), 127 with git off the PATH.
const UNCAPTURED = new Map([["flori-web", "jharvieux/harvey-corpus-flori-web"], ["effective", "jharvieux/harvey-corpus-effective"]]);

function store(overrides: { payload?: unknown; manifestEntry?: Record<string, unknown>; tamper?: boolean } = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-corpus-integrity-"));
  directories.push(dir);
  const payload = overrides.payload ?? { schema: 1, capturedAt: "2026-11-05T00:00:00.000Z", registry: "https://registry.npmjs.org", integrity: { "left-pad@1.3.0": "sha512-published", "ghost@9.9.9": null } };
  const bytes = gzipSync(`${JSON.stringify(payload)}\n`);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const file = `demo.${sha256}.registry-integrity.json.gz`;
  writeFileSync(join(dir, file), overrides.tamper ? Buffer.concat([bytes, Buffer.from("x")]) : bytes);
  writeFileSync(join(dir, "manifest.json"), JSON.stringify({ schema: 1, targets: { demo: { file, sha256, targetCommit: PIN, capturedAt: "2026-11-05T00:00:00.000Z", ...overrides.manifestEntry } } }));
  return dir;
}

describe("loadCorpusRegistryIntegrity", () => {
  it("replays the captured answers, null included, and states where they came from", async () => {
    const loaded = loadCorpusRegistryIntegrity("demo", PIN, { dir: store() });
    expect(loaded.answers).toBe(2);
    expect(await loaded.source.publishedIntegrity("left-pad", "1.3.0")).toBe("sha512-published");
    expect(await loaded.source.publishedIntegrity("ghost", "9.9.9")).toBeNull();
    expect(loaded.source.provenance).toContain("no live request was made");
  });

  it("aborts the run on a name@version the capture lacks, naming the corpus recapture command", async () => {
    const { source } = loadCorpusRegistryIntegrity("demo", PIN, { dir: store() });
    await expect(source.publishedIntegrity("left-pad", "1.3.1")).rejects.toBeInstanceOf(RegistryIntegrityAbort);
    await expect(source.publishedIntegrity("left-pad", "1.3.1")).rejects.toThrow(/left-pad@1\.3\.1.*corpus-registry-integrity-snapshot\.ts/);
  });

  it("refuses a target the manifest does not hold, a moved pin, tampered bytes and a corrupt payload", () => {
    expect(() => loadCorpusRegistryIntegrity("other", PIN, { dir: store() })).toThrow("has no entry for other");
    expect(() => loadCorpusRegistryIntegrity("demo", "b".repeat(40), { dir: store() })).toThrow(`covers ${PIN}, not pinned target ${"b".repeat(40)}`);
    expect(() => loadCorpusRegistryIntegrity("demo", PIN, { dir: store({ tamper: true }) })).toThrow(/hashes to/);
    expect(() => loadCorpusRegistryIntegrity("demo", PIN, { dir: store({ payload: { schema: 2 } }) })).toThrow(/payload for demo is corrupt: .*not a schema-1 registry integrity snapshot/);
  });

  it("refuses a missing manifest", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-corpus-integrity-"));
    directories.push(dir);
    expect(() => loadCorpusRegistryIntegrity("demo", PIN, { dir })).toThrow("manifest is missing");
  });
});

describe("the committed corpus registry integrity captures", () => {
  // The pin is the capture's identity. Bumping a pin in external-corpus.ts without recapturing would
  // make every snapshot-mode run abort at its first lookup, so it fails here instead.
  it("covers every pinned corpus target at its current pin, with an intact payload, bar the two whose source is gone", () => {
    const manifest = parseCorpusRegistryIntegrityManifest(JSON.parse(readFileSync(join(CORPUS_REGISTRY_INTEGRITY_DIR, "manifest.json"), "utf8")));
    const capturable = EXTERNAL_CORPUS.filter((target) => !UNCAPTURED.has(target.slug));
    expect(Object.keys(manifest.targets).sort()).toEqual(capturable.map((target) => target.slug).sort());
    for (const target of capturable) expect(() => loadCorpusRegistryIntegrity(target.slug, target.commit), target.slug).not.toThrow();
    // A recorded gap names its own end: once the pin is reachable again this fails, and the capture is taken.
    for (const slug of UNCAPTURED.keys()) expect(() => loadCorpusRegistryIntegrity(slug, EXTERNAL_CORPUS.find((target) => target.slug === slug)!.commit)).toThrow(/has no entry for/);
  });
});

// The replay is what lifts a lockfile OSV row to high on a real corpus target. subscription-payments
// is the smallest target whose pinned lockfile carries registry integrity hashes; its pnpm-lock.yaml
// is vendored here (gzipped, digest-checked) because rebuilding it would need a network clone of the
// pin. The advisory payload is the committed corpus snapshot, read at its own capture time, since the
// snapshot has since passed its expiry (a refresh is operator-authorised, docs/runbooks/corpus-advisory-refresh.md).
describe("corpus lockfile OSV rows under registry integrity replay (GitLab #1556)", () => {
  const slug = "subscription-payments";
  const target = EXTERNAL_CORPUS.find((candidate) => candidate.slug === slug)!;
  const lockfile = gunzipSync(readFileSync(join(CORPUS_REGISTRY_INTEGRITY_DIR, "lockfiles", `${slug}.pnpm-lock.yaml.gz`))).toString("utf8");
  const capturedAt = new Date(JSON.parse(readFileSync(join(CORPUS_ADVISORY_SNAPSHOT_DIR, "manifest.json"), "utf8")).targets[slug].capturedAt as string);
  const advisory = loadCorpusAdvisorySnapshot(slug, target.commit, { now: capturedAt });
  const rows = async (registry: Parameters<typeof parseOsvFindings>[2]) => (await parseOsvFindings(advisory.result, (source) => (source === "pnpm-lock.yaml" ? lockfile : undefined), registry))
    .filter((finding) => finding.id.startsWith("DEP-OSV"));
  const tiers = (found: { precisionTier?: string }[]) => found.reduce<Record<string, number>>((count, finding) => ({ ...count, [finding.precisionTier ?? "none"]: (count[finding.precisionTier ?? "none"] ?? 0) + 1 }), {});

  it("vendors the pinned lockfile unchanged", () => {
    expect(createHash("sha256").update(lockfile).digest("hex")).toBe("881be6d038ed8a5fd993b276d94fd1fd58591ed4a3c296160ffe18b546866a2c");
  });

  it("holds an answer for every integrity-bearing entry of that lockfile", () => {
    const captured = loadCorpusRegistryIntegrity(slug, target.commit);
    const identities = [...lockfileArtifactSources("pnpm-lock.yaml", lockfile)!].filter(([, evidence]) => evidence.some((entry) => entry.kind === "integrity")).map(([identity]) => identity);
    expect(identities.length).toBeGreaterThan(0);
    expect(captured.answers).toBe(identities.length);
  });

  it("reports lockfile DEP-OSV rows at high tier with the capture replayed, and every one at review without it", async () => {
    const replayed = tiers(await rows(loadCorpusRegistryIntegrity(slug, target.commit).source));
    const unreplayed = tiers(await rows({ unavailable: "a corpus snapshot-mode run with no registry source" }));
    expect(replayed.high ?? 0).toBeGreaterThan(0);
    expect(unreplayed).toEqual({ review: (replayed.high ?? 0) + (replayed.review ?? 0) });
  });

  it("aborts rather than degrading when the capture lacks an answer the rows need", async () => {
    const empty = snapshotRegistryIntegritySource({ schema: 1, capturedAt: "2026-11-05T00:00:00.000Z", registry: "https://registry.npmjs.org", integrity: {} }, "an empty capture");
    await expect(rows(empty)).rejects.toBeInstanceOf(RegistryIntegrityAbort);
  });
});

// Neither corpus snapshot-mode entry point can be driven here (each clones a pinned target), so this
// pins that both hand the replay to the mechanical scan, and bind it into the producer's cache
// identity and both receipts. Dropping any of them is the silent return to review-only rows.
describe("corpus snapshot-mode entry points use the capture (GitLab #1556)", () => {
  const read = (path: string) => readFileSync(join(import.meta.dirname, path), "utf8");

  it("corpus-drift replays it into the scan, the phase cache identity and the receipt", () => {
    const source = read("cli/corpus-drift.ts");
    expect(source).toContain("registryIntegrity: registryIntegrity?.source,");
    expect(source.match(/registryIntegrityDigest: registryIntegrity!\.digest/g)).toHaveLength(2);
    expect(source).toContain("registryIntegritySha256: registryIntegrity!.digest");
  });

  it("the independent replay loads the same capture, and the producer/replay receipts must agree on it", () => {
    const source = read("cli/replay-current-mechanical.ts");
    expect(source).toContain("registryIntegrity: registryIntegrity.source,");
    expect(source).toContain("registryIntegritySha256: registryIntegrity.digest");
    expect(read("corpus-mechanical-readiness.ts")).toContain("registryIntegritySha256: target.registryIntegritySha256,");
  });
});
