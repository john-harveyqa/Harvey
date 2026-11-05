// The capture is local, while the shipping loader still checks the pin, the bytes and the schema.
import { loadCorpusRegistryIntegrity as load } from "../../corpus-registry-integrity.ts";
export * from "../../corpus-registry-integrity.ts";
export function loadCorpusRegistryIntegrity(slug, pin) {
  return load(slug, pin, { dir: process.env.HARVEY_PREFLIGHT_REGISTRY_INTEGRITY });
}
