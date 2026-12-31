import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, relative } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { CACHEABLE_MECHANICAL_PHASES } from "./mechanical-phase-cache.js";
import { buildMechanicalPhaseCache, discoverMechanicalPhaseImplementationFiles } from "./mechanical-phase-identity.js";

const yieldToVitestRpc = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));
const IDENTITY_FIXTURE_PHASES = ["secrets-history", "dependency-advisory", ...CACHEABLE_MECHANICAL_PHASES] as const;
const IDENTITY_FIXTURE_FILES = [
  join(process.cwd(), "src", "scan", "mechanical.ts"),
  ...IDENTITY_FIXTURE_PHASES.flatMap((phase) => discoverMechanicalPhaseImplementationFiles(process.cwd(), [phase])[phase] ?? []),
];

describe("mechanical phase implementation identities (#1864)", () => {
  const dirs: string[] = [];
  afterEach(async () => {
    dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true }));
    await yieldToVitestRpc();
  });

  const writeFixtureSemgrepVersion = (root: string, version: string): void => {
    const binary = join(root, "bin", "semgrep");
    mkdirSync(dirname(binary), { recursive: true });
    writeFileSync(binary, `#!/bin/sh
if [ "$1" = "--version" ]; then
  printf '%s\\n' '${version}'
  exit 0
fi
exit 64
`);
    chmodSync(binary, 0o755);
  };

  const withFixtureSemgrep = <T>(root: string, action: () => T): T => {
    const previousPath = process.env.PATH;
    process.env.PATH = `${join(root, "bin")}${delimiter}${previousPath ?? ""}`;
    try {
      return action();
    } finally {
      if (previousPath === undefined) delete process.env.PATH;
      else process.env.PATH = previousPath;
    }
  };

  const fixture = (): string => {
    const root = mkdtempSync(join(tmpdir(), "harvey-phase-identity-"));
    dirs.push(root);
    // The cache identity only reads these source closures. Copying the whole repository source tree
    // made each assertion pay for thousands of unrelated files and could exhaust the 30 s Vitest
    // budget under shared I/O pressure. Discovering the closures from production source keeps this
    // fixture aligned with the real cache inputs; every copied source remains independently
    // re-walked and digested after an edit in the temporary checkout.
    for (const source of new Set(IDENTITY_FIXTURE_FILES)) {
      const destination = join(root, relative(process.cwd(), source));
      mkdirSync(dirname(destination), { recursive: true });
      cpSync(source, destination);
    }
    cpSync(join(process.cwd(), "src", "scan", "rules", "semgrep"), join(root, "src", "scan", "rules", "semgrep"), { recursive: true });
    cpSync(join(process.cwd(), "src", "scan", "rules", "gitleaks-supabase.toml"), join(root, "src", "scan", "rules", "gitleaks-supabase.toml"));
    cpSync(join(process.cwd(), "package.json"), join(root, "package.json"));
    cpSync(join(process.cwd(), "pnpm-lock.yaml"), join(root, "pnpm-lock.yaml"));
    writeFileSync(join(root, "registry.yml"), "rules: []\n");
    writeFixtureSemgrepVersion(root, "fixture-semgrep-1");
    return root;
  };
  const buildCache = (root: string, overrides: Partial<Parameters<typeof buildMechanicalPhaseCache>[0]> = {}) => withFixtureSemgrep(root, () => buildMechanicalPhaseCache({
    repoRoot: root,
    cacheDir: join(root, "cache"),
    mode: "read-write",
    targetRevision: "commit",
    targetTree: "tree",
    optionIdentity: "options",
    registryPackIdentity: { identity: "resolved-registry-packs-v1", files: [join(root, "registry.yml")] },
    ...overrides,
  }));
  const build = (root: string) => buildCache(root).implementation;

  it("a Semgrep rule edit invalidates Semgrep without falsely invalidating unrelated phases", () => {
    const root = fixture();
    const before = build(root);
    writeFileSync(join(root, "src", "scan", "rules", "semgrep", "phase-cache-control.yml"), "rules: []\n");
    const after = build(root);
    expect(after.semgrep).not.toBe(before.semgrep);
    expect(after.configuration).toBe(before.configuration);
    expect(after["structural-ast"]).toBe(before["structural-ast"]);
  });

  it("a pinned Semgrep worker-topology or paired-family policy edit invalidates phase and family caches", async () => {
    const root = fixture();
    const before = buildCache(root);
    await yieldToVitestRpc();
    const semgrep = join(root, "src", "scan", "semgrep.ts");
    const original = readFileSync(semgrep, "utf8");
    for (const [needle, replacement] of [
      ['["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "9"]', '["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "8"]'],
      ['["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "9"]', '["--x-ignore-semgrepignore-files", "--x-parmap"]'],
      ['["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "1"]', '["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "2"]'],
      ['const SEMGREP_PAIRED_FAMILIES = new Set([LOCAL_XSS_FAMILY, "registry-singleton-direct-response-write"]);', 'const SEMGREP_PAIRED_FAMILIES = new Set(["local-auth", "registry-singleton-direct-response-write"]);'],
      ['lowerExclusiveBytes: 81_920,', 'lowerExclusiveBytes: 81_921,'],
    ] as const) {
      const source = original.replace(needle, replacement);
      expect(source).toContain(replacement);
      writeFileSync(semgrep, source);
      const after = buildCache(root);
      await yieldToVitestRpc();
      expect(after.implementation.semgrep).not.toBe(before.implementation.semgrep);
      expect(after.semgrepFamilies?.implementation).not.toBe(before.semgrepFamilies?.implementation);
    }
  });

  it("a successful Semgrep version change invalidates external phase and family identities", () => {
    const root = fixture();
    const before = buildCache(root);
    expect(before.externalInputs.semgrep?.semgrep).toBe("fixture-semgrep-1");
    expect(before.semgrepFamilies?.externalInputs.semgrep).toBe("fixture-semgrep-1");
    writeFixtureSemgrepVersion(root, "fixture-semgrep-2");
    const after = buildCache(root);
    expect(after.externalInputs.semgrep?.semgrep).toBe("fixture-semgrep-2");
    expect(after.semgrepFamilies?.externalInputs.semgrep).toBe("fixture-semgrep-2");
    expect(after.externalInputs.semgrep).not.toEqual(before.externalInputs.semgrep);
    expect(after.semgrepFamilies?.externalInputs).not.toEqual(before.semgrepFamilies?.externalInputs);
  });

  it("a shared Semgrep semantic-time policy edit invalidates phase and family caches", () => {
    const root = fixture();
    const before = buildCache(root);
    const policy = join(root, "src", "scan", "semgrep-time.ts");
    writeFileSync(policy, `${readFileSync(policy, "utf8")}\n// semantic-time identity control\n`);
    const after = buildCache(root);
    expect(after.implementation.semgrep).not.toBe(before.implementation.semgrep);
    expect(after.semgrepFamilies?.implementation).not.toBe(before.semgrepFamilies?.implementation);
  });

  it("an auth-guard helper edit invalidates every consuming phase but not configuration", () => {
    const root = fixture();
    const before = build(root);
    writeFileSync(join(root, "src", "scan", "auth-guard-discovery.ts"), "\n// phase cache direct dependency control\n", { flag: "a" });
    const after = build(root);
    expect(after.semgrep).not.toBe(before.semgrep);
    expect(after.configuration).toBe(before.configuration);
    expect(after["structural-ast"]).not.toBe(before["structural-ast"]);
  });

  it("a structural detector edit invalidates only structural/AST", () => {
    const root = fixture();
    const before = build(root);
    writeFileSync(join(root, "src", "scan", "counter-race.ts"), `${Date.now()}\n`, { flag: "a" });
    const after = build(root);
    expect(after["structural-ast"]).not.toBe(before["structural-ast"]);
    expect(after.configuration).toBe(before.configuration);
    expect(after.semgrep).toBe(before.semgrep);
  });

  it("follows shared-context ownership into deterministic dependency advisory identity", () => {
    const root = fixture();
    const files = discoverMechanicalPhaseImplementationFiles(root, ["dependency-advisory"])["dependency-advisory"]!;
    expect(files).toContain(join(root, "src", "scan", "mechanical-context.ts"));
    expect(files).toContain(join(root, "src", "workspaces.ts"));
    expect(buildCache(root, {
      registryPackIdentity: { identity: "resolved-registry-packs-v1" },
      deterministicExternalState: {
        advisoryDigest: "advisory-snapshot",
        advisoryVersion: "osv-scanner-test",
        registryIntegrityDigest: "registry-integrity-capture",
        secretCandidateIdentity: "secret-candidates",
      },
    }).implementation["dependency-advisory"]).toBeTruthy();
  });

  // GitLab #1556: the registry-integrity capture decides each lockfile OSV row's tier, so a cached
  // dependency phase computed against one capture must not be served for another. Only that phase's
  // external identity moves: the secrets phase reads the same candidate input either way.
  it("binds the dependency-advisory identity to the registry-integrity capture and nothing else", () => {
    const root = fixture();
    const withCapture = (registryIntegrityDigest: string) => buildCache(root, {
      registryPackIdentity: { identity: "resolved-registry-packs-v1" },
      deterministicExternalState: { advisoryDigest: "advisory-snapshot", advisoryVersion: "osv-scanner-test", registryIntegrityDigest, secretCandidateIdentity: "secret-candidates" },
    }).externalInputs;
    const first = withCapture("capture-a");
    const second = withCapture("capture-b");
    expect(first["dependency-advisory"]).toMatchObject({ registryIntegritySnapshot: "capture-a" });
    expect(second["dependency-advisory"]).not.toEqual(first["dependency-advisory"]);
    expect(second["secrets-history"]).toEqual(first["secrets-history"]);
    expect(withCapture("capture-a")["dependency-advisory"]).toEqual(first["dependency-advisory"]);
  });

  it("keeps empty implementation ownership a loud failure", () => {
    const root = fixture();
    const mechanical = join(root, "src", "scan", "mechanical.ts");
    writeFileSync(mechanical, `async function scan(): Promise<void> {
  const runPhase = async (_phase: string, _inputUnits: number, execute: () => unknown): Promise<unknown> => execute();
  await runPhase("dependency-advisory", 1, () => ({
    findings: [],
    scope: { unitsExamined: 1, description: "no implementation ownership" },
  }));
}
void scan;
`);
    expect(() => discoverMechanicalPhaseImplementationFiles(root, ["dependency-advisory"]))
      .toThrow("dependency-advisory: no implementation helpers discovered from its runPhase callback");
  });

  it.each([
    ['missing callback', 'runPhase("semgrep", 1)'],
    ['numeric callback', 'runPhase("semgrep", 1, 42)'],
    ['old callback position', 'runPhase("semgrep", () => 42, 1)'],
  ])("rejects %s rather than collecting a counter's dependencies", (_name, invocation) => {
    const root = fixture();
    writeFileSync(join(root, "src", "scan", "mechanical.ts"), `async function scan(): Promise<void> {
  const runPhase = async (_phase: string, _inputUnits: number, execute: () => unknown): Promise<unknown> => execute();
  await ${invocation};
}
void scan;
`);
    expect(() => discoverMechanicalPhaseImplementationFiles(root, ["semgrep"]))
      .toThrow("semgrep: runPhase requires phase, inputUnits, and an execution callback");
  });

  it("a configuration helper edit invalidates only configuration", () => {
    const root = fixture();
    const before = build(root);
    writeFileSync(join(root, "src", "scan", "supabase-static.ts"), "\n// phase cache configuration dependency control\n", { flag: "a" });
    const after = build(root);
    expect(after.configuration).not.toBe(before.configuration);
    expect(after.semgrep).toBe(before.semgrep);
    expect(after["structural-ast"]).toBe(before["structural-ast"]);
  });

  it("discovers a newly imported phase helper instead of leaving it outside the identity closure", () => {
    const root = fixture();
    const helper = join(root, "src", "scan", "phase-cache-added-helper.ts");
    const mechanical = join(root, "src", "scan", "mechanical.ts");
    writeFileSync(helper, "export function phaseCacheAddedHelper(): void {}\n");
    const source = readFileSync(mechanical, "utf8")
      .replace('import type { Finding } from "../findings.js";', 'import type { Finding } from "../findings.js";\nimport { phaseCacheAddedHelper } from "./phase-cache-added-helper.js";')
      .replace(
        'const result = await runRegisteredSemgrepEngines({ context, phaseCache: opts.phaseCache, authGuards: opts.authGuards, semgrepRegistry, listedCredentials, countedCredentials, unitsExamined: allUnits });',
        'const result = (phaseCacheAddedHelper(), await runRegisteredSemgrepEngines({ context, phaseCache: opts.phaseCache, authGuards: opts.authGuards, semgrepRegistry, listedCredentials, countedCredentials, unitsExamined: allUnits }));',
      );
    expect(source).toContain('import { phaseCacheAddedHelper } from "./phase-cache-added-helper.js";');
    expect(source).toContain("phaseCacheAddedHelper(),");
    writeFileSync(mechanical, source);
    expect(discoverMechanicalPhaseImplementationFiles(root).semgrep).toContain(helper);
  });

  it("follows an import added to an already-walked helper on the next build of the same tree (#1391)", () => {
    const root = fixture();
    const semgrep = join(root, "src", "scan", "semgrep.ts");
    const helper = join(root, "src", "scan", "phase-cache-transitive-helper.ts");
    expect(discoverMechanicalPhaseImplementationFiles(root).semgrep).toContain(semgrep);
    writeFileSync(helper, "export {};\n");
    writeFileSync(semgrep, `import "./phase-cache-transitive-helper.js";\n${readFileSync(semgrep, "utf8")}`);
    expect(discoverMechanicalPhaseImplementationFiles(root).semgrep).toContain(helper);
  });

  it("a pinned dependency-toolchain change invalidates every cacheable phase input identity", () => {
    const root = fixture();
    const before = buildCache(root).externalInputs;
    writeFileSync(join(root, "pnpm-lock.yaml"), "\n# phase cache toolchain control\n", { flag: "a" });
    const after = buildCache(root).externalInputs;
    for (const phase of ["semgrep", "configuration", "structural-ast"] as const) {
      expect(after[phase]?.toolchain).not.toBe(before[phase]?.toolchain);
    }
  });

  it("a Node runtime change invalidates exactly every phase that executes Node-driven logic", () => {
    const root = fixture();
    const before = buildCache(root).externalInputs;
    const nodeDependent = (["semgrep", "configuration", "structural-ast"] as const).filter((phase) => before[phase]?.node === process.version);
    expect(nodeDependent).toEqual(["semgrep", "configuration", "structural-ast"]);
    const after = Object.fromEntries(Object.entries(before).map(([phase, inputs]) => [phase, inputs?.node
      ? { ...inputs, node: "v-next-runtime" }
      : inputs])) as typeof before;
    const movedPhases = (["semgrep", "configuration", "structural-ast"] as const).filter((phase) =>
      JSON.stringify(before[phase]) !== JSON.stringify(after[phase]));
    expect(movedPhases).toEqual(["semgrep", "configuration", "structural-ast"]);
    for (const phase of movedPhases) {
      const movedInputs = Object.keys(after[phase]!).filter((name) => before[phase]?.[name] !== after[phase]?.[name]);
      expect(movedInputs).toEqual(["node"]);
    }
  });

  it("makes Semgrep explicitly non-cacheable when a retry restored no exact attempt-1 snapshot", () => {
    const root = fixture();
    const events: string[] = [];
    const cache = buildCache(root, {
      registryPackIdentity: undefined,
      registrySnapshotMode: "unavailable",
      onEvent: (message) => events.push(message),
    });
    expect(cache.disabled?.semgrep).toContain("did not restore the exact attempt-1 phase cache");
    expect(events).toContainEqual(expect.stringContaining("SEMGREP REGISTRY SNAPSHOT UNAVAILABLE"));
  });
});
