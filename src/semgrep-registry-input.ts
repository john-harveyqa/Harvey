import { createHash } from "node:crypto";
import { chmodSync, closeSync, constants, fstatSync, mkdtempSync, openSync, readSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { REGISTRY_PACKS, REGISTRY_PACK_FETCH_POLICY, registryPackIdentity } from "./scan/semgrep.js";
import { digestParts, type MechanicalPhaseCacheOptions } from "./scan/mechanical-phase-cache.js";
import type { SemgrepExecutionOutcomeReceipt } from "./scan/semgrep-family-cache.js";
import {
  assertSemgrepPackReceipt,
  validateRestoredSemgrepPackArtifact,
  validateSemgrepPackReceipt,
  type SemgrepPackReceipt,
} from "./corpus-mechanical-readiness.js";

export interface ValidatedSemgrepRegistryInput {
  source: { kind: "restored-directory"; path: string } | { kind: "receipt-carrier"; path: string; sha256: string };
  directory: string;
  identity: string;
  files: readonly string[];
  receipt: SemgrepPackReceipt;
}

export interface SemgrepRegistryProvenance {
  schema: 1;
  identity: string;
  receipt: SemgrepPackReceipt;
}

const SHA256 = /^[a-f0-9]{64}$/;

/** Resolve the exact complete snapshot that current-corpus replay accepts. */
export function loadValidatedSemgrepRegistryInput(dir: string): ValidatedSemgrepRegistryInput {
  const restored = validateRestoredSemgrepPackArtifact(dir);
  const receipt = structuredClone(restored.receipt);
  receipt.files.forEach((file) => Object.freeze(file));
  Object.freeze(receipt.files);
  Object.freeze(receipt);
  return Object.freeze({
    source: Object.freeze({ kind: "restored-directory" as const, path: resolve(dir) }),
    directory: resolve(dir),
    identity: restored.identity,
    files: Object.freeze([...restored.files]),
    receipt,
  });
}

/** The committed carrier keeps public rule examples in their existing exact-byte receipt. */
export function loadValidatedSemgrepRegistryReceipt(path: string): ValidatedSemgrepRegistryInput {
  const maximumBytes = REGISTRY_PACKS.length * Math.ceil(REGISTRY_PACK_FETCH_POLICY.maxResponseBytes / 3) * 4 + 64 * 1024;
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let bytes: Buffer;
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size <= 0 || stat.size > maximumBytes) throw new Error("Semgrep receipt carrier is not a bounded regular file");
    const buffer = Buffer.alloc(stat.size + 1);
    let count = 0;
    while (count < buffer.length) {
      const read = readSync(fd, buffer, count, buffer.length - count, count);
      if (read === 0) break;
      count += read;
    }
    if (count !== stat.size) throw new Error("Semgrep receipt carrier changed during admission");
    bytes = buffer.subarray(0, count);
  } finally {
    closeSync(fd);
  }
  let receipt: unknown;
  try { receipt = JSON.parse(bytes.toString("utf8")); }
  catch { throw new Error("Semgrep receipt carrier is not valid JSON"); }
  // Hashes alone do not prove that the retained bytes are valid Semgrep rules.
  validateSemgrepPackReceipt(receipt, "Semgrep receipt carrier");
  receipt.files.forEach((file) => Object.freeze(file));
  Object.freeze(receipt.files);
  Object.freeze(receipt);
  return Object.freeze({
    source: Object.freeze({ kind: "receipt-carrier" as const, path: resolve(path), sha256: createHash("sha256").update(bytes).digest("hex") }),
    directory: dirname(resolve(path)),
    identity: receipt.aggregateSha256,
    files: Object.freeze([] as string[]),
    receipt,
  });
}

export function semgrepRegistryProvenance(input: ValidatedSemgrepRegistryInput): SemgrepRegistryProvenance {
  const provenance = { schema: 1 as const, identity: input.identity, receipt: structuredClone(input.receipt) };
  assertSemgrepRegistryProvenance(provenance);
  return provenance;
}

/** Verify retained evidence only; filesystem inputs use the complete snapshot loader. */
export function assertSemgrepRegistryProvenance(value: unknown): asserts value is SemgrepRegistryProvenance {
  if (!value || typeof value !== "object") throw new Error("Semgrep registry provenance is missing");
  const provenance = value as Partial<SemgrepRegistryProvenance>;
  if (provenance.schema !== 1 || typeof provenance.identity !== "string" || !SHA256.test(provenance.identity)) {
    throw new Error("Semgrep registry provenance has an invalid schema or identity");
  }
  assertSemgrepPackReceipt(provenance.receipt, "Semgrep registry provenance");
  if (provenance.identity !== provenance.receipt.aggregateSha256) {
    throw new Error("Semgrep registry provenance identity disagrees with its exact ordered receipt");
  }
}

/** Admission precedes cache lookup, since a hit never calls the producer. */
export function bindSemgrepRegistryInput(
  input: ValidatedSemgrepRegistryInput,
  cache: MechanicalPhaseCacheOptions | undefined,
): MechanicalPhaseCacheOptions | undefined {
  semgrepRegistryProvenance(input);
  const restored = input.source.kind === "receipt-carrier"
    ? loadValidatedSemgrepRegistryReceipt(input.source.path)
    : loadValidatedSemgrepRegistryInput(input.source.path);
  if (JSON.stringify(restored.source) !== JSON.stringify(input.source) || restored.directory !== input.directory
    || restored.identity !== input.identity || JSON.stringify(restored.receipt) !== JSON.stringify(input.receipt)
    || JSON.stringify(restored.files.map((path) => resolve(path))) !== JSON.stringify(input.files.map((path) => resolve(path)))) {
    throw new Error("explicit Semgrep registry input changed after validation");
  }
  if (!cache) return cache;
  const materialized = cache.materializedInputs?.semgrep;
  const declared = cache.externalInputs?.semgrep?.registryPacks;
  const expected = digestParts([input.identity]);
  if ((declared !== undefined && declared !== expected) || (materialized && (
    materialized.length !== REGISTRY_PACKS.length || registryPackIdentity(materialized.map((file, ordinal) => ({
      pack: REGISTRY_PACKS[ordinal]!, body: readFileSync(file, "utf8"),
    }))) !== input.identity))) {
    throw new Error("explicit Semgrep registry input conflicts with the phase-cache registry identity");
  }
  return {
    ...cache,
    externalInputs: { ...cache.externalInputs, semgrep: { ...cache.externalInputs?.semgrep, registryPacks: expected } },
  };
}

/** Keep the bytes executed across asynchronous family work owned by this invocation. */
export function materializeSemgrepRegistryExecution(input: ValidatedSemgrepRegistryInput): { files: readonly string[]; cleanup: () => void } {
  semgrepRegistryProvenance(input);
  const directory = mkdtempSync(join(tmpdir(), "harvey-owned-semgrep-registry-"));
  try {
    const files = input.receipt.files.map((file) => {
      const path = join(directory, file.name);
      writeFileSync(path, Buffer.from(file.bodyBase64, "base64"), { mode: 0o400, flag: "wx" });
      return path;
    });
    chmodSync(directory, 0o500);
    return { files, cleanup: () => { chmodSync(directory, 0o700); rmSync(directory, { recursive: true, force: true }); } };
  } catch (error) {
    chmodSync(directory, 0o700);
    rmSync(directory, { recursive: true, force: true });
    throw error;
  }
}

/** Check runtime and cached family ownership against the retained original pack bytes. */
export function assertSemgrepRegistryExecution(input: ValidatedSemgrepRegistryInput, execution: SemgrepExecutionOutcomeReceipt): void {
  const registry = execution.families.filter((family) => family.sourceKind === "registry-pack");
  for (const [ordinal, pack] of REGISTRY_PACKS.entries()) {
    const family = registry.find((row) => row.sourceId === pack);
    if (!family || family.sourceConfigSha256 !== input.receipt.files[ordinal]!.sha256) {
      throw new Error(`Semgrep executed registry ${pack} disagrees with retained source provenance`);
    }
  }
  const hashes = new Set(input.receipt.files.map((file) => file.sha256));
  if (registry.some((family) => !hashes.has(family.sourceConfigSha256))) {
    throw new Error("Semgrep executed registry family has unbound source provenance");
  }
}
