import "./sync-stdio.js";
// GitLab #3262: record the published releases of every package that has a curated advisory range with
// a vendor `lastAffected`, so src/scan/curated-range-gaps.test.ts can judge each release between that
// bound and the fix without reading the network. Refresh with:
//
//   pnpm capture-curated-releases
//
// Run it when a curated range gains a `lastAffected` or a `fixed` release the capture does not list.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { assertKnownFlags } from "./args.js";
import { boundedFetch } from "../scan/bounded-fetch.js";
import { CURATED_CLAIMS } from "../scan/dependencies.js";

const REGISTRY = "https://registry.npmjs.org";
const OUT = resolve(import.meta.dirname, "../scan/__fixtures__/curated-releases/published-versions.json");

async function publishedVersions(name: string): Promise<string[]> {
  // The abbreviated document: every published version, without the readmes. next's is several megabytes.
  const res = await boundedFetch(fetch, `${REGISTRY}/${encodeURIComponent(name)}`, { headers: { accept: "application/vnd.npm.install-v1+json" } }, { timeoutMs: 60_000, maxBytes: 64 * 1024 * 1024 });
  if (!res.ok) throw new Error(`the npm registry returned HTTP ${res.status} for ${name}`);
  const body = JSON.parse(res.text) as { versions?: Record<string, unknown> };
  const versions = Object.keys(body.versions ?? {});
  if (versions.length === 0) throw new Error(`the npm registry lists no versions for ${name}`);
  return versions;
}

async function main(): Promise<void> {
  assertKnownFlags([]);
  const names = [...new Set(CURATED_CLAIMS.filter((claim) => claim.lastAffected !== undefined).map((claim) => claim.pkg))].sort();
  const packages: Record<string, string[]> = {};
  for (const name of names) packages[name] = await publishedVersions(name);
  const capture = { measuredOn: new Date().toISOString().slice(0, 10), command: "pnpm capture-curated-releases", registry: REGISTRY, packages };
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, `${JSON.stringify(capture, null, 2)}\n`);
  for (const name of names) console.log(`${name}: ${packages[name]?.length} published versions`);
  console.log(`-> ${OUT}`);
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
