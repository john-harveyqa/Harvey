// Authoritative per-module detector census. "Measure, don't recall": the count of distinct
// detectors each module ships is DERIVED from source here, never quoted from memory or a doc.
//
// Registry-owned mechanical producers carry their own module/taxonomy metadata. Non-mechanical
// engines are attributed by OWNING FILE (the map below), with a taxonomy "Mx —" prefix
// overriding the file-owner for files that emit more than one module's findings:
//   - Semgrep taint/pattern rules — src/scan/rules/semgrep/*.yml (`id: harvey-*`). All M1.
//   - TS/AST detectors — distinct `taxonomy:` strings in the owned files.
//   - M10 classification rows — the [regex, "LABEL", "CATEGORY", …] table in pii-classify.mjs.
//
// A new mechanical scan producer must join the registry; its discovery gate fails otherwise. A
// detector in another engine still joins OWNERS. M2 is dynamic/generative (a probe matrix of every
// table × persona × verb) — its taxonomy count is the static finding classes only; M3 wraps the
// external vitals plugin. Both caveats are printed so the integer is never over-read as recall.
//
// Run: pnpm detector-census
import "./sync-stdio.js";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CALIBRATION_PLANTS } from "../audit-conservation.js";
import { AUDIT_MODULES } from "../audit-coverage.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import {
  buildEffectivenessInventory,
  effectivenessRegistryProjection,
  effectivenessPinSeal,
  effectivenessRegistryProjectionSha256,
  getEffectivenessInventory,
  getEffectivenessInventoryJson,
  projectEffectivenessInventory,
  serializeEffectivenessInventory,
  validateEffectivenessInventory,
} from "../effectiveness-registry.js";
import { discoverEffectivenessRouteGraph } from "../effectiveness-route-graph.js";
import type { EffectivenessInventory } from "../effectiveness-schema.js";
import { assertUniqueProducerExecutionReceipts, semgrepProducerAssessmentReceipts, semgrepProducerExecutionReceipts, type ProducerAssessmentReceipt, type ProducerExecutionReceipt } from "../producer-execution-receipt.js";
import { isDirectorySafe, readEntriesSafe } from "../fs-walk.js";
import { SCORED_GATES } from "../scored-gates.js";
import { MECHANICAL_DETECTORS } from "../scan/mechanical-detector-registry.js";
import {
  MECHANICAL_REGISTRY,
  operatorMechanicalScopeRows,
  validateMechanicalEngineRegistry,
} from "../scan/mechanical-engine-registry.js";
import { REGISTRY_PACKS } from "../scan/semgrep.js";

const ROOT = new URL("../..", import.meta.url).pathname;

function effectivenessJson(): string {
  const receiptFlag = process.argv.indexOf("--execution-receipts");
  let producerExecutionReceipts: ProducerExecutionReceipt[] = [];
  let producerAssessmentReceipts: ProducerAssessmentReceipt[] = [];
  if (receiptFlag >= 0) {
    const path = process.argv[receiptFlag + 1];
    if (!path) throw new Error("--execution-receipts needs a JSON file");
    const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
    if (Array.isArray(parsed)) {
      assertUniqueProducerExecutionReceipts(parsed);
      producerExecutionReceipts = parsed;
    } else {
      producerExecutionReceipts = semgrepProducerExecutionReceipts(parsed);
      producerAssessmentReceipts = semgrepProducerAssessmentReceipts(parsed);
      assertUniqueProducerExecutionReceipts(producerExecutionReceipts);
    }
  }
  const reverseInputs = process.argv.includes("--reverse-effectiveness-inputs");
  const inventory: EffectivenessInventory = reverseInputs
    ? buildEffectivenessInventory({
        root: ROOT,
        auditRunners: [...AUDIT_RUNNERS].reverse(),
        mechanicalRegistry: [...MECHANICAL_REGISTRY].reverse(),
        mechanicalDetectors: [...MECHANICAL_DETECTORS].reverse(),
        scoredGates: [...SCORED_GATES].reverse(),
        plants: [...CALIBRATION_PLANTS].reverse(),
        registryPacks: [...REGISTRY_PACKS].reverse(),
        producerExecutionReceipts,
        producerAssessmentReceipts,
      })
    : producerExecutionReceipts.length === 0 && producerAssessmentReceipts.length === 0
      ? getEffectivenessInventory()
      : buildEffectivenessInventory({ root: ROOT, producerExecutionReceipts, producerAssessmentReceipts });
  const problems = validateEffectivenessInventory(inventory, { root: ROOT });
  if (problems.length > 0) throw new Error(`effectiveness inventory invalid:\n${problems.join("\n")}`);
  if (!Object.isFrozen(inventory)) throw new Error("effectiveness inventory must be deeply frozen at the production boundary");

  const implementations = inventory.producers.flatMap((producer) =>
    producer.implementations.map((item) => ({
      ...item,
      producerId: producer.id,
      deliveryKind: producer.deliveryKind,
      endpoint: producer.deliveryKind === "conservation" ? "conservation" as const : producer.populationClass === "true-finding-producer" ? "client-finding-delivery" as const : "coverage-disclosure" as const,
    })));
  const discovered = discoverEffectivenessRouteGraph(ROOT, implementations);
  if (JSON.stringify(discovered.routes) !== JSON.stringify(inventory.receipt.routes)) {
    throw new Error("effectiveness discovery receipt drifted from the live production call graph");
  }

  const serialized = serializeEffectivenessInventory(inventory);
  if (!reverseInputs && producerExecutionReceipts.length === 0 && producerAssessmentReceipts.length === 0
    && (serialized !== getEffectivenessInventoryJson()
      || JSON.stringify(inventory) !== JSON.stringify(getEffectivenessInventory()))) {
    throw new Error("effectiveness inventory drifted from its deterministic module export");
  }
  // The light pin check (src/effectiveness-pin.test.ts) trusts the cheap projection to cover the
  // route-free part of this inventory; every full build re-proves that the two agree. Both sides
  // copy fields through one shared picker, so this does NOT find a route-free field the picker
  // omits (it vanishes from both); the Record<keyof ...> tables in effectiveness-registry.ts do
  // that at typecheck time. Receipt-bearing builds carry runtime pack rules the cheap side omits.
  if (producerExecutionReceipts.length === 0 && producerAssessmentReceipts.length === 0) assertRegistryProjectionCoversInventory(inventory);
  return serialized;
}

function assertRegistryProjectionCoversInventory(inventory: EffectivenessInventory): void {
  const cheap = effectivenessRegistryProjection();
  if (JSON.stringify(projectEffectivenessInventory(inventory)) !== JSON.stringify(cheap.projection)) {
    throw new Error("effectiveness registry projection (the light pin check's input) differs from the full inventory's route-free slice");
  }
  for (const row of inventory.receipt.familyCoverage) {
    for (const binding of row.scoredBindings) {
      const key = `${row.familyId}=>${binding.venueId}`;
      if (JSON.stringify(cheap.familyCorpusBindings[key]) !== JSON.stringify(binding.corpusIds)) {
        throw new Error(`effectiveness registry projection disagrees with the full inventory's corpus binding ${key}`);
      }
    }
  }
}

/**
 * The ONE way to re-pin src/__fixtures__/effectiveness-delivery/inventory-digest.json. It runs the
 * full build and its projection-equivalence assertion, and only if both succeed writes the full
 * digest, the cheap digest and the seal that ties them, so neither can be re-pinned alone.
 */
function writeEffectivenessPin(): void {
  for (const flag of ["--execution-receipts", "--reverse-effectiveness-inputs"]) {
    if (process.argv.includes(flag)) throw new Error(`--write-effectiveness-pin pins the default build; ${flag} builds a different inventory`);
  }
  // Same bytes `--effectiveness-json` prints: the serialization plus console.log's newline.
  const sha256 = createHash("sha256").update(`${effectivenessJson()}\n`).digest("hex");
  const registryProjectionSha256 = effectivenessRegistryProjectionSha256();
  const pinPath = join(ROOT, "src/__fixtures__/effectiveness-delivery/inventory-digest.json");
  const previous = JSON.parse(readFileSync(pinPath, "utf8")) as { sha256?: string; registryProjectionSha256?: string; movedBy?: string };
  const next = { sha256, registryProjectionSha256, seal: effectivenessPinSeal(sha256, registryProjectionSha256), movedBy: previous.movedBy };
  writeFileSync(pinPath, `${JSON.stringify(next, null, 1)}\n`);
  console.log(`wrote ${pinPath}\n  sha256 ${previous.sha256} -> ${sha256}\n  registryProjectionSha256 ${previous.registryProjectionSha256} -> ${registryProjectionSha256}`);
  console.log("Record the row-level diff behind any change in movedBy.");
}

if (process.argv.includes("--write-effectiveness-pin")) {
  writeEffectivenessPin();
} else if (process.argv.includes("--effectiveness-json")) {
  console.log(effectivenessJson());
} else {
const registryProblems = validateMechanicalEngineRegistry(ROOT);
if (registryProblems.length > 0) throw new Error(`mechanical engine registry invalid:\n${registryProblems.join("\n")}`);

// file (repo-relative) or directory → the module that owns the detectors it defines.
const OWNERS: Record<string, string> = {
  "src/scan/supabase-config.ts": "M1",
  "src/scan/supabase-advisors.ts": "M1",
  "src/scan/supabase-splinter.ts": "M1",
  "src/scan/supabase.ts": "M1",
  "src/scan/ext-coverage.ts": "M1", // #1065 — the extension half of the same disclosure family, filed under M1 with its siblings
  "src/scan/git-history-secret-gate.ts": "M1",
  "src/pentest": "M2",
  "src/hotspot-scan.ts": "M3",
  "src/quality-scan.ts": "M4", // jscpd duplication + #360 diverged-clone near-miss
  "src/detectors/slop.ts": "M5",
  "src/detectors/perf-code.ts": "M7",
  "src/detectors/bundle-stats.ts": "M7",
  "src/detectors/asset-weight.ts": "M7",
  "src/detectors/hook-deps.ts": "M7",
  "src/scan/prisma-schema-perf.ts": "M7",
  "src/scan/prisma-app-perf.ts": "M7",
  "src/detectors/test-intent.ts": "M8",
  "src/detectors/vitest-intent.ts": "M8",
  "src/detectors/app-router.ts": "M9",
  "src/detectors/boundary-model.ts": "M9", // #916 — framework-agnostic boundary model + not-assessed rows
  "src/detectors/remix-adapter.ts": "M9", // #917 — Remix / React Router 7 adapter
  "src/detectors/tanstack-adapter.ts": "M9", // #918 — TanStack Start adapter
  "src/pii-protection-review.ts": "M10", // #1043 — per-column protection verdict on the connected tier, plus its not-assessed row
};

function walk(dir: string, out: string[] = []): string[] {
  for (const { path: p, isDirectory } of readEntriesSafe(dir).entries) {
    if (isDirectory) walk(p, out);
    else out.push(p);
  }
  return out;
}

// GitLab #3499: the audit's own module list, so a module added there gets a row here (a zero row included).
const MODULES: readonly string[] = AUDIT_MODULES;
const detectors = new Map<string, Set<string>>(MODULES.map((m) => [m, new Set<string>()]));
const registryOwnedFiles = new Set(MECHANICAL_REGISTRY.flatMap((definition) => definition.implementations.map((implementation) => implementation.file)));
for (const row of operatorMechanicalScopeRows()) {
  for (const taxonomy of row.taxonomies) detectors.get(row.module)!.add(`tax:${taxonomy}`);
}

// 1. Semgrep rules — the security dir is the M1 rule set.
for (const f of walk(join(ROOT, "src/scan/rules/semgrep")).filter((p) => p.endsWith(".yml"))) {
  for (const m of readFileSync(f, "utf8").matchAll(/^\s*-?\s*id:\s*(harvey-[a-z0-9-]+)/gm)) {
    if (m[1]) detectors.get("M1")!.add(`semgrep:${m[1]}`);
  }
}

// 2. TS/AST detectors — distinct taxonomy per owned file; "Mx —" prefix overrides the file-owner.
for (const [rel, owner] of Object.entries(OWNERS)) {
  if (registryOwnedFiles.has(rel)) throw new Error(`${rel} is registry-owned and must not be copied into detector-census OWNERS`);
  const abs = join(ROOT, rel);
  const files = isDirectorySafe(abs)
    ? walk(abs).filter((p) => p.endsWith(".ts") && !p.endsWith(".test.ts"))
    : [abs];
  for (const f of files) {
    for (const m of readFileSync(f, "utf8").matchAll(/taxonomy:\s*[`"']([^`"']+)/g)) {
      if (!m[1]) continue;
      const tax = m[1].trim();
      const prefixed = /^(M\d+)\b/.exec(tax)?.[1];
      const mod = prefixed && detectors.has(prefixed) ? prefixed : owner;
      detectors.get(mod)!.add(`tax:${tax}`);
    }
  }
}

// 3. M10 classification rows — [/regex/, "LABEL", "CATEGORY", …].
const pii = readFileSync(join(ROOT, "tools/pii-classify.mjs"), "utf8");
for (const m of pii.matchAll(/^\s*\[\/.*\/[a-z]*,\s*"([A-Z_]+)",\s*"[A-Z_]+"/gm)) {
  if (m[1]) detectors.get("M10")!.add(`pii:${m[1]}`);
}

const NOTE: Record<string, string> = {
  M2: "dynamic — generative probe matrix (table×persona×verb); count = static finding classes",
  M3: "wraps external vitals plugin; count = hotspot signal classes",
  M4: "jscpd + diverged-clone; duplication engine is largely the external jscpd tool",
  M6: "non-grading indicators — 5 of these are shipped in the free report today",
  M8: "static test-intent detectors; full mutation (Stryker) is external, not counted here",
  M10: "PII/PHI/PCI classifier pattern rows",
  M11: "workflow token-permission classes; the Semgrep registry rules that match in workflow files are third-party and not counted here",
};

console.log("Per-module detector census (measured from source):\n");
console.log("  module   detectors   note");
let total = 0;
for (const m of MODULES) {
  const n = detectors.get(m)!.size;
  total += n;
  console.log(`  ${m.padEnd(7)}  ${String(n).padStart(8)}   ${NOTE[m] ?? ""}`);
}
console.log(`\n  TOTAL distinct detectors across all modules: ${total}`);
console.log(
  "\nThis counts DETECTORS (capable of firing), NOT recall or precision. Per-module, per-tier\n" +
    "effectiveness — scored venues with their denominators, and the not-assessed reasons where no\n" +
    "paired population exists — is `tools/harvey-tsx src/cli/effectiveness-result.ts` (#1167). Re-run this tool after any\n" +
    "detector change — never quote a stored number.",
);
}
