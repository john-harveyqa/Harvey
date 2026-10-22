import { join } from "node:path";
import { MechanicalScanContext } from "../mechanical-context.js";
import { runRegisteredConfigurationDetectors } from "../mechanical-configuration-registry.js";
import type { ExecutedCorpusPair } from "../rule-corpus-pairing.js";

// GitLab #1498 — the runtime-interpreter producer's benign twins. Its fixtures are dotfiles in
// separate roots (.php-version, .nvmrc), which the filename-stem twin derivation did not pair
// (MEASURED 2026-10-22: all three units came back twinless from pairUnits over
// dry-run/findings.json). So each root is executed ALONE through the real configuration registry
// and its producer receipt is kept: the negative's silence is observed, with a nonzero examination,
// not inferred from the whole-root artifact. Positive entries carry file-name locations so they
// score both runs.
const DETECTOR = "runtime-interpreter-version";
const TAXONOMIES = new Set(["Known-vulnerable runtime interpreter", "EOL runtime interpreter", "Coverage — runtime interpreter version not assessed"]);

const CASES = [
  { unit: "Known-vulnerable runtime interpreter", positive: "P-RUNTIME-PHP-VULN-PIN", positiveRoot: "fixtures/b28-php-vulnerable-pin", negative: "N-RUNTIME-PHP-PATCHED-ROOT", negativeRoot: "fixtures/b28-php-patched-pin", location: ".php-version" },
  { unit: "EOL runtime interpreter", positive: "P-RUNTIME-NODE-EOL-PIN", positiveRoot: "fixtures/b28-node-eol-pin", negative: "N-RUNTIME-NODE-SUPPORTED-ROOT", negativeRoot: "fixtures/b28-node-supported-pin", location: ".nvmrc" },
  { unit: "Coverage — runtime interpreter version not assessed", positive: "P-RUNTIME-UNRESOLVED-PIN", positiveRoot: "fixtures/b28-runtime-unresolved-pin", negative: "N-RUNTIME-PIN-RESOLVED-ROOT", negativeRoot: "fixtures/b28-node-supported-pin", location: "(repo-wide)" },
] as const;

export function observeRuntimeCorpusPairs(targetDir: string): ExecutedCorpusPair[] {
  const scanRoot = (fixture: string): { findings: ExecutedCorpusPair["positive"]["findings"]; receipt: ExecutedCorpusPair["positive"]["receipt"] } => {
    const scanDir = join(targetDir, fixture);
    const context = new MechanicalScanContext(scanDir);
    try {
      const { findings, records } = runRegisteredConfigurationDetectors({ context, scanDir });
      const receipt = records.find((record) => record.detector === DETECTOR);
      if (!receipt) throw new Error(`Missing runtime pairing producer receipt for ${fixture}`);
      return { findings: findings.filter((finding) => TAXONOMIES.has(finding.taxonomy)), receipt };
    } finally {
      context.dispose();
    }
  };
  return CASES.map((testCase) => {
    const positive = scanRoot(testCase.positiveRoot);
    const negative = scanRoot(testCase.negativeRoot);
    return {
      unit: testCase.unit,
      detector: DETECTOR,
      positive: { entry: testCase.positive, fixture: testCase.positiveRoot, ...positive },
      negative: {
        entry: { id: testCase.negative, kind: "negative", cls: `Resolvable supported runtime pin: ${testCase.unit}`, location: testCase.location, match: [testCase.unit], note: `Scored only against the independently executed ${testCase.negativeRoot} root, whose single pin is exact and on a patched, supported line. Absence of this taxonomy requires a completed producer receipt with a nonzero examination.` },
        fixture: testCase.negativeRoot,
        ...negative,
      },
    };
  });
}
