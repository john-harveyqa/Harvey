import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it, vi } from "vitest";

// Every content read the scanner makes while `recording.on` is set, as the path it was asked for.
const recording = vi.hoisted(() => ({ on: false, opened: [] as string[] }));
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const recorded = <Args extends unknown[], Result>(open: (...args: Args) => Result) => (...args: Args): Result => {
    if (recording.on && typeof args[0] === "string") recording.opened.push(args[0]);
    return open(...args);
  };
  const wrapped = { ...actual, readFileSync: recorded(actual.readFileSync), openSync: recorded(actual.openSync), createReadStream: recorded(actual.createReadStream) };
  return { ...wrapped, default: wrapped };
});

import { MechanicalScanContext } from "./mechanical-context.js";
import { implementationRootProblems, PHASE_REGISTRY_FILES, validateContextMembrane } from "./mechanical-context-membrane.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { MECHANICAL_DETECTORS, runRegisteredMechanicalDetectors } from "./mechanical-detector-registry.js";
import { MECHANICAL_REGISTRY, validateMechanicalEngineRegistry } from "./mechanical-engine-registry.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";
import { LEGACY_ROOT_GRANTS, LEGACY_ROOT_PREPARATIONS, LEGACY_ROOT_PRODUCERS } from "./mechanical-root-grants.js";
import { encodedTargetPath } from "./target-path-identity.js";
import type { Finding } from "../findings.js";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const MECHANICAL_ORCHESTRATOR_FILE = "src/scan/mechanical.ts";
const STRUCTURAL_REGISTRY_FILE = "src/scan/mechanical-detector-registry.ts";
const CONFIGURATION_REGISTRY_FILE = "src/scan/mechanical-configuration-registry.ts";
const DEPENDENCY_REGISTRY_FILE = "src/scan/mechanical-dependency-registry.ts";
const source = (file: string): string => readFileSync(join(repoRoot, file), "utf8");
const withSource = (file: string, edit: (text: string) => string) => (candidate: string): string => {
  if (candidate !== file) return source(candidate);
  const edited = edit(source(candidate));
  if (edited === source(candidate)) throw new Error(`the control did not change ${file}`);
  return edited;
};

// A name carrying a control character is one the target-path identity contract refuses (GitLab #1373),
// so the context declines the file.
const DECLINED = "\t";

describe("GitLab #1143: every registered producer is invoked on the shared scan context", () => {
  it("holds on the live registries: no second root, every root grant declared, none stale", () => {
    expect(validateContextMembrane(repoRoot)).toEqual([]);
  });

  it("covers every phase registry the engine registry assembles", () => {
    expect([...PHASE_REGISTRY_FILES].sort()).toEqual([...new Set(MECHANICAL_REGISTRY.map((entry) => entry.registryFile))].sort());
  });

  it("is part of the registry validation the mechanical-scope CLI and the wiring tests run", () => {
    expect(validateMechanicalEngineRegistry(repoRoot).filter((problem) => problem.includes("membrane"))).toEqual([]);
    const engine = readFileSync(join(repoRoot, "src/scan/mechanical-engine-registry.ts"), "utf8");
    expect(engine).toContain("problems.push(...validateContextMembrane(repoRoot)");
  });

  it("fails when a producer is handed the root without being declared", () => {
    const read = withSource(DEPENDENCY_REGISTRY_FILE, (text) => text.replace("invoke: ({ lockfileSync }) => checkLockfileSync(lockfileSync)", "invoke: ({ lockfileSync, context }) => checkLockfileSync(lockfileSync, context.legacyAdapterRoot())"));
    expect(validateContextMembrane(repoRoot, read)).toEqual([
      `${DEPENDENCY_REGISTRY_FILE}#lockfile-sync->checkLockfileSync: producer is handed the target root but is not a declared legacy adapter; consume a context-owned selection, or declare the grant in LEGACY_ROOT_GRANTS`,
    ]);
  });

  it("fails when a declared grant has gone, so the list only shrinks with the code", () => {
    const read = withSource(DEPENDENCY_REGISTRY_FILE, (text) => text.replace("checkLockfilePresence(context.legacyAdapterRoot(), context.legacyAdapterRoot(), ", "checkLockfilePresence(String(context.paths.length), String(context.paths.length), "));
    expect(validateContextMembrane(repoRoot, read)).toEqual([
      `${DEPENDENCY_REGISTRY_FILE}#lockfile-presence->checkLockfilePresence: declared legacy root grant no longer exists; remove its row`,
    ]);
  });

  // GitLab #2117: four configuration grants are gone. A producer that moved is held like any other: handing it the
  // root again is an undeclared grant.
  it("fails when a configuration producer that moved to admitted files is handed the root again", () => {
    const read = withSource(CONFIGURATION_REGISTRY_FILE, (text) => text.replace("checkUnanalysedLanguages(context)", "checkUnanalysedLanguages(context.legacyAdapterRoot())"));
    expect(validateContextMembrane(repoRoot, read)).toEqual([
      `${CONFIGURATION_REGISTRY_FILE}#language-coverage->checkUnanalysedLanguages: producer is handed the target root but is not a declared legacy adapter; consume a context-owned selection, or declare the grant in LEGACY_ROOT_GRANTS`,
    ]);
  });

  // The three that stay on the directory form put text they read into their findings, and the reviewed list of such
  // reads (the one src/evidence-source-text.test.ts holds) names each read by the function that makes it (GitLab #3578).
  it("declares exactly three configuration grants, one per producer still on the directory form, and none for a structural detector", () => {
    const grants = (registryFile: string): string[] => LEGACY_ROOT_GRANTS.filter((grant) => grant.registryFile === registryFile).map((grant) => `${grant.owner}->${grant.consumer}`).sort();
    expect(grants(CONFIGURATION_REGISTRY_FILE)).toEqual(["edge-function-jwt->checkEdgeFunctionVerifyJwt", "runtime-interpreter-version->checkRuntimeVersions", "web-extension-manifest->checkWebExtensionManifest"]);
    expect(grants(STRUCTURAL_REGISTRY_FILE)).toEqual([]);
    const configuration = new Set(MECHANICAL_REGISTRY.filter((entry) => entry.phase === "configuration").map((entry) => entry.id));
    expect([...LEGACY_ROOT_PRODUCERS].filter((producer) => configuration.has(producer)).sort()).toEqual(["edge-function-jwt", "runtime-interpreter-version", "web-extension-manifest"]);
  });

  it("fails when a phase input carries a root of its own again", () => {
    const read = withSource("src/scan/mechanical-configuration-registry.ts", (text) => text.replace("interface ConfigurationInput {\n", "interface ConfigurationInput {\n  scanDir: string;\n"));
    expect(validateContextMembrane(repoRoot, read)).toEqual([
      "src/scan/mechanical-configuration-registry.ts#ConfigurationInput.scanDir: a phase input carries text that is not declared; a directory travels as text, so list the field in DECLARED_INPUT_STRINGS as a second root or as what it is",
    ]);
  });

  // Review finding 292-R1-1, variant (d): the field is found by its type, whatever it is called,
  // alone, optional, in a union, in an array, or one level down in an inline object type.
  it.each([
    ["target: string;", "ConfigurationInput.target"],
    ["where?: string | undefined;", "ConfigurationInput.where"],
    ["places: readonly string[];", "ConfigurationInput.places"],
    ["nested: { at?: string };", "ConfigurationInput.nested.at"],
  ])("fails when a phase input gains an undeclared text field: %s", (field, key) => {
    const read = withSource("src/scan/mechanical-configuration-registry.ts", (text) => text.replace("interface ConfigurationInput {\n", `interface ConfigurationInput {\n  ${field}\n`));
    expect(validateContextMembrane(repoRoot, read)).toEqual([
      `src/scan/mechanical-configuration-registry.ts#${key}: a phase input carries text that is not declared; a directory travels as text, so list the field in DECLARED_INPUT_STRINGS as a second root or as what it is`,
    ]);
  });

  it("fails when a declared text field is no longer a field of its input", () => {
    const read = withSource("src/scan/mechanical-secrets-registry.ts", (text) => text.replace("  bundleDir?: string;\n", ""));
    expect(validateContextMembrane(repoRoot, read)).toEqual([
      "src/scan/mechanical-secrets-registry.ts#SecretsInput.bundleDir: declared text field is no longer a field of that input; remove its row",
    ]);
  });

  // Review finding 292-R1-1, variants (b) and (c), and their neighbours: in a registry file the root
  // is asked for as `<context>.legacyAdapterRoot()` and by no other spelling.
  const ARCHITECTURE = "invoke: ({ orm, context }) => architectureFindings(orm, context.supabaseSigns)";
  it.each([
    ["the identity's root, destructured (variant b)", "invoke: ({ orm, context: { identity } }) => architectureFindings(detectOrm(identity.root) ?? orm)", /^src\/scan\/mechanical-configuration-registry\.ts:\d+: reads a `root` property/],
    ["the identity's root, read directly", "invoke: ({ orm, context }) => architectureFindings(detectOrm(context.identity.root) ?? orm)", /^src\/scan\/mechanical-configuration-registry\.ts:\d+: reads a `root` property/],
    ["the identity's root, destructured to a binding", "invoke: ({ orm, context: { identity: { root } } }) => architectureFindings(detectOrm(root) ?? orm)", /^src\/scan\/mechanical-configuration-registry\.ts:\d+: reads a `root` property/],
    ["the grant by element access (variant c)", 'invoke: ({ orm, context }) => architectureFindings(detectOrm(context["legacyAdapterRoot"]()) ?? orm)', /^src\/scan\/mechanical-configuration-registry\.ts:\d+: reaches legacyAdapterRoot by element access/],
    ["the identity by element access", 'invoke: ({ orm, context }) => architectureFindings(detectOrm(context["identity"].contentDigest) ?? orm)', /^src\/scan\/mechanical-configuration-registry\.ts:\d+: reaches identity by element access/],
    ["the grant method aliased", "invoke: ({ orm, context }) => { const grant = context.legacyAdapterRoot; return architectureFindings(detectOrm(grant.call(context)) ?? orm); }", /^src\/scan\/mechanical-configuration-registry\.ts:\d+: takes legacyAdapterRoot without calling it on the context/],
    ["the grant method destructured", "invoke: ({ orm, context: { legacyAdapterRoot } }) => architectureFindings(detectOrm(legacyAdapterRoot()) ?? orm)", /^src\/scan\/mechanical-configuration-registry\.ts:\d+: takes legacyAdapterRoot without calling it on the context/],
  ])("fails when a registry reaches the root by another spelling: %s", (_name, replacement, problem) => {
    const read = withSource("src/scan/mechanical-configuration-registry.ts", (text) => text.replace(ARCHITECTURE, replacement));
    const problems = validateContextMembrane(repoRoot, read);
    expect(problems.length).toBeGreaterThan(0);
    expect(problems[0]).toMatch(problem);
  });

  it.each([
    ["src/scan/mechanical-detector-registry.ts", "context.asProducer(definition.id, false, run)", "context.asProducer(definition.id, true, run)", "a structural detector is always refused (`false`)"],
    ["src/scan/mechanical-detector-registry.ts", "context.asProducer(definition.id, false, run)", "context.asProducer(definition.id, LEGACY_ROOT_PRODUCERS.has(definition.id), run)", "a structural detector is always refused (`false`)"],
    ["src/scan/mechanical-configuration-registry.ts", "LEGACY_ROOT_PRODUCERS.has(detector.id), run)", "true, run)", "it is LEGACY_ROOT_PRODUCERS.has(<producer>.id)"],
    ["src/scan/mechanical-configuration-registry.ts", "LEGACY_ROOT_PRODUCERS.has(detector.id), run)", "false, run)", "it is LEGACY_ROOT_PRODUCERS.has(<producer>.id)"],
    ["src/scan/mechanical-dependency-registry.ts", "LEGACY_ROOT_PRODUCERS.has(detector.id), run)", "detector.id.length > 0, run)", "it is LEGACY_ROOT_PRODUCERS.has(<producer>.id)"],
    ["src/scan/mechanical-semgrep-registry.ts", "LEGACY_ROOT_PRODUCERS.has(engine.id), () =>", "true, () =>", "it is LEGACY_ROOT_PRODUCERS.has(<producer>.id)"],
    ["src/scan/mechanical-secrets-registry.ts", "LEGACY_ROOT_PRODUCERS.has(engine.id), () =>", "true, () =>", "it is LEGACY_ROOT_PRODUCERS.has(<producer>.id)"],
  ])("fails when %s decides the root grant by anything but the declared list", (file, from, to, rule) => {
    const problems = validateContextMembrane(repoRoot, withSource(file, (text) => text.replace(from, to)));
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain(rule);
  });

  it("fails when a registry invokes a producer outside context.asProducer", () => {
    const read = withSource("src/scan/mechanical-configuration-registry.ts", (text) => text.replace("const emitted = scoped(() => detector.invoke(full));", "const emitted = detector.invoke(full);"));
    const problems = validateContextMembrane(repoRoot, read);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/^src\/scan\/mechanical-configuration-registry\.ts:\d+: a producer is invoked outside context\.asProducer/);
  });

  // GitLab #2117: phase preparation asks for the root inside a scope named after its function.
  const STATE_SCOPE = 'input.context.asPreparation("fn:dependencyState", LEGACY_ROOT_PREPARATIONS.has("fn:dependencyState"), () => dependencyState(input, stage))';
  it.each([
    ["the call of a preparation function is not wrapped", STATE_SCOPE, "dependencyState(input, stage)", `${DEPENDENCY_REGISTRY_FILE}#fn:dependencyState: phase preparation asks for the target root outside context.asPreparation("fn:dependencyState", ...)`],
    ["a preparation's scope around its own grant is removed", 'return context.asPreparation("fn:observeOsvInputs", LEGACY_ROOT_PREPARATIONS.has("fn:observeOsvInputs"), () => {', "return [undefined].map(() => {", `${DEPENDENCY_REGISTRY_FILE}#fn:observeOsvInputs: phase preparation asks for the target root outside context.asPreparation("fn:observeOsvInputs", ...)`],
    ["the scope is named after another function", STATE_SCOPE, STATE_SCOPE.replaceAll("fn:dependencyState", "fn:buildNestedSupply"), "asPreparation is not named `fn:<function>` after the function it sits in or the one call it wraps"],
    ["the scope wraps more than the one call", STATE_SCOPE, STATE_SCOPE.replace("() => dependencyState(input, stage)", "() => { return dependencyState(input, stage); }"), "asPreparation is not named `fn:<function>` after the function it sits in or the one call it wraps"],
    ["the grant is decided by anything but the declared list", STATE_SCOPE, STATE_SCOPE.replace('LEGACY_ROOT_PREPARATIONS.has("fn:dependencyState")', "true"), 'asPreparation decides the root grant with `true`; it is LEGACY_ROOT_PREPARATIONS.has("fn:dependencyState")'],
  ])("fails when %s", (_name, from, to, problem) => {
    const problems = validateContextMembrane(repoRoot, withSource(DEPENDENCY_REGISTRY_FILE, (text) => text.replace(from, to)));
    expect(problems.length).toBeGreaterThan(0);
    expect(problems.join("\n")).toContain(problem);
  });

  it("fails when the orchestrator passes a phase the scan directory beside the context", () => {
    const read = withSource(MECHANICAL_ORCHESTRATOR_FILE, (text) => text.replace("runRegisteredConfigurationDetectors({ context, tenancyOverride })", "runRegisteredConfigurationDetectors({ context, scanDir, tenancyOverride } as never)"));
    const problems = validateContextMembrane(repoRoot, read);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/^src\/scan\/mechanical\.ts:\d+: runRegisteredConfigurationDetectors is passed the target root `scanDir` beside the shared context$/);
  });

  it("fails when the orchestrator passes the audited directory anywhere but the declared history root", () => {
    const read = withSource(MECHANICAL_ORCHESTRATOR_FILE, (text) => text.replace("runRegisteredConfigurationDetectors({ context, tenancyOverride })", "runRegisteredConfigurationDetectors({ context, tenancyOverride, target: dir } as never)"));
    expect(validateContextMembrane(repoRoot, read).join("\n")).toMatch(/runRegisteredConfigurationDetectors is passed the target root `dir` beside the shared context/);
  });

  it("fails when a structural detector is handed the root", () => {
    const read = withSource(STRUCTURAL_REGISTRY_FILE, (text) => text.replace("invoke: (_context, selected) => detectCounterRaceFindings([...selected])", "invoke: (context, selected) => detectCounterRaceFindings(selected.filter(() => context.legacyAdapterRoot().length > 0))"));
    expect(validateContextMembrane(repoRoot, read)).toEqual([
      `${STRUCTURAL_REGISTRY_FILE}#counter-race->(expression): a structural detector consumes the context's selections and is never handed the target root`,
    ]);
  });

  it("fails when a structural detector's implementation imports a filesystem or process module", () => {
    const file = "src/scan/counter-race.ts";
    for (const module of ["node:fs", "fs", "node:child_process", "../fs-walk.js"]) {
      const read = withSource(file, (text) => `import { anything } from "${module}";\n${text}`);
      expect(validateContextMembrane(repoRoot, read)).toEqual([`${file}: structural detector implementation imports ${module}; it reads the target only through the context's selections`]);
    }
    const typeOnly = withSource(file, (text) => `import type { Stats } from "node:fs";\n${text}`);
    expect(validateContextMembrane(repoRoot, typeOnly)).toEqual([]);
  });

  // Review finding 292-R1-1, variant (a), statically (GitLab #2117): the registry files were the only ones read, so an
  // implementation file that asked the context for the root itself was seen only when a scan ran its producer.
  const implementationFiles = MECHANICAL_REGISTRY.flatMap((entry) => entry.implementations.map((implementation) => implementation.file));
  it("finds no implementation file of a registered producer asking the context for the root", () => {
    expect(new Set(implementationFiles).size).toBeGreaterThan(40);
    expect(implementationRootProblems(implementationFiles, source)).toEqual([]);
  });

  it.each([
    ["the grant method", "export const probe = (context: MechanicalScanContext) => context.legacyAdapterRoot();", "legacyAdapterRoot"],
    ["the grant by element access", 'export const probe = (context: MechanicalScanContext) => context["legacyAdapterRoot"]();', "legacyAdapterRoot"],
    ["the identity's root", "export const probe = (context: MechanicalScanContext) => context.identity.root;", "identity.root"],
    ["the identity's root, destructured first", "export const probe = ({ identity }: MechanicalScanContext) => identity.root;", "identity.root"],
  ])("fails when an implementation file asks the context for the root by %s", (_name, snippet, access) => {
    const file = "src/scan/language-coverage.ts";
    const problems = implementationRootProblems(implementationFiles, withSource(file, (text) => `${text}\n${snippet}\n`));
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(new RegExp(`^${file.replaceAll(".", "\\.")}:\\d+: a producer's implementation asks the scan context for the target root \\(${access.replace(".", "\\.")}\\)`));
  });

  it("runs the implementation-file rule in the registry validation, on every registered implementation", () => {
    const engine = source("src/scan/mechanical-engine-registry.ts");
    expect(engine).toContain("problems.push(...implementationRootProblems(registry.flatMap((entry) => entry.implementations.map((implementation) => implementation.file))");
  });

  it("refuses a root grant and an admitted-file read after the scan lifetime has ended", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-membrane-lifetime-"));
    try {
      writeFileSync(join(root, "package-lock.json"), "{}\n");
      writeFileSync(join(root, `declined${DECLINED}.json`), "{}\n");
      const context = new MechanicalScanContext(root);
      expect(context.legacyAdapterRoot()).toBe(root);
      expect(context.readAdmittedText("package-lock.json")).toBe("{}\n");
      expect(context.readAdmittedText("absent.json")).toBeUndefined();
      expect(context.unadmittedPaths).toEqual([`declined${DECLINED}.json`]);
      expect(context.readAdmittedText(`declined${DECLINED}.json`)).toBeUndefined();
      context.dispose();
      expect(() => context.legacyAdapterRoot()).toThrow("used after its scan lifetime ended");
      expect(() => context.readAdmittedText("package-lock.json")).toThrow("used after its scan lifetime ended");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

// GitLab #2872: the live registries once held a method-call consumer and other shapes that these rules
// have a branch for; after the registry edits of GitLab #2115 and #2116 they held none, and the coverage
// ratchet saw the branches unreached. The rows add the shapes to a live registry's text, so the rules are
// held to what they say about them and not to what the registries happen to contain.
describe("GitLab #2872: the membrane rules on grant and input shapes the live registries no longer hold", () => {
  const REGISTRY = "src/scan/mechanical-configuration-registry.ts";
  const appended = (snippet: string) => withSource(REGISTRY, (text) => `${text}\n${snippet}\n`);
  const keysOf = (problems: readonly string[]): string[] => problems.map((problem) => problem.slice(0, problem.indexOf(": "))).sort();

  it("names the consumer of a root grant by its method, as computed, or as its own property when a producer object has no string id", () => {
    const read = appended([
      "declare const context: any;",
      "declare const helpers: Record<string, (root: string) => void>;",
      "helpers.check(context.legacyAdapterRoot());",
      "helpers[\"check\"](context.legacyAdapterRoot());",
      "const holder = { id: 7, invoke: () => helpers.other(context.legacyAdapterRoot()) };",
    ].join("\n"));
    expect(keysOf(validateContextMembrane(repoRoot, read))).toEqual([
      `${REGISTRY}#(module)->(computed)`,
      `${REGISTRY}#(module)->check`,
      `${REGISTRY}#(module)->other`,
    ].sort());
  });

  it("reads a phase input's text fields through a parenthesised type and skips members it cannot name", () => {
    const read = appended("interface ProbeInput { untyped; [computedKey]: string; method(): void; wrapped: (string); }");
    expect(keysOf(validateContextMembrane(repoRoot, read))).toEqual([`${REGISTRY}#ProbeInput.wrapped`]);
  });
});

// Review finding 292-R1-1, variant (a) and every spelling the static rules do not see: what a
// producer does in its own implementation file is decided when it runs. The registries run each
// producer inside context.asProducer, and the context refuses the root to one that is not declared.
describe("GitLab #1143: the context refuses the target root to a producer that is not a declared adapter", () => {
  const withContext = <T>(run: (context: MechanicalScanContext, root: string) => T): T => {
    const root = mkdtempSync(join(tmpdir(), "harvey-membrane-refusal-"));
    const context = new MechanicalScanContext(root);
    try {
      return run(context, root);
    } finally {
      context.dispose();
      rmSync(root, { recursive: true, force: true });
    }
  };
  // Stands for an implementation file that is handed the whole context (variant a).
  const implementationThatAsks = (context: MechanicalScanContext): string => context.legacyAdapterRoot();
  const asks: [string, (context: MechanicalScanContext) => unknown, string][] = [
    ["its implementation asks the context itself (variant a)", (context) => implementationThatAsks(context), "legacyAdapterRoot"],
    ["the identity's root, destructured (variant b)", ({ identity }) => identity.root, "identity.root"],
    ["the grant by element access (variant c)", (context) => context["legacyAdapterRoot"](), "legacyAdapterRoot"],
    ["the grant method aliased", (context) => { const grant = context.legacyAdapterRoot; return grant.call(context); }, "legacyAdapterRoot"],
    ["the grant through Reflect", (context) => (Reflect.get(context, "legacyAdapterRoot") as () => string).call(context), "legacyAdapterRoot"],
    ["the identity spread into a copy", (context) => ({ ...context.identity }), "identity.root"],
    ["the identity serialised", (context) => JSON.stringify(context.identity), "identity.root"],
  ];

  it.each(asks)("refuses an undeclared producer: %s", (_name, ask, access) => {
    withContext((context) => {
      expect(() => context.asProducer("architecture-router", false, () => ask(context)))
        .toThrow(`architecture-router: producer asked for the target root (${access}) but is not a declared legacy root adapter`);
      expect(context.rootAccesses()).toEqual([]);
    });
  });

  it.each(asks)("hands a declared adapter the root and records who asked: %s", (_name, ask, access) => {
    withContext((context, root) => {
      expect(JSON.stringify(context.asProducer("lockfile-presence", true, () => ask(context)))).toContain(root);
      expect(context.rootAccesses()).toEqual([`lockfile-presence|${access}`]);
      expect(context.producerScopes()).toEqual(["lockfile-presence"]);
    });
  });

  it("records an access made outside any producer as such, and ends the refusal with the producer", () => {
    withContext((context, root) => {
      expect(() => context.asProducer("counter-race", false, () => { throw new Error("detector failed"); })).toThrow("detector failed");
      expect(context.legacyAdapterRoot()).toBe(root);
      expect(context.identity.root).toBe(root);
      expect(context.rootAccesses()).toEqual(["(outside a producer)|identity.root", "(outside a producer)|legacyAdapterRoot"]);
    });
  });

  // GitLab #2117: the scope is kept per asynchronous call chain. As one field of the context it made a
  // read outside any producer, and a second producer, fail while an asynchronous producer was pending.
  it("keeps an asynchronous producer's refusal to its own work: a read outside it and a second producer are answered for themselves meanwhile", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-membrane-async-"));
    const context = new MechanicalScanContext(root);
    try {
      let release = (): void => undefined;
      const running = context.asProducer("dependency-typosquat", false, async () => {
        await new Promise<void>((resolve) => { release = resolve; });
        return context.legacyAdapterRoot();
      });
      expect(context.legacyAdapterRoot()).toBe(root);
      expect(context.asProducer("lockfile-presence", true, () => context.legacyAdapterRoot())).toBe(root);
      expect(() => context.asProducer("counter-race", false, () => context.identity.root)).toThrow("counter-race: producer asked for the target root (identity.root)");
      const declared = context.asProducer("lockfile-presence", true, async () => {
        await Promise.resolve();
        return context.legacyAdapterRoot();
      });
      release();
      await expect(running).rejects.toThrow("dependency-typosquat: producer asked for the target root (legacyAdapterRoot)");
      await expect(declared).resolves.toBe(root);
      expect(context.rootAccesses()).toEqual(["(outside a producer)|legacyAdapterRoot", "lockfile-presence|legacyAdapterRoot"]);
    } finally {
      context.dispose();
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("refuses a scope entered from inside a producer, so no producer borrows a declared adapter's grant", () => {
    withContext((context) => {
      expect(() => context.asProducer("counter-race", false, () => context.asProducer("lockfile-presence", true, () => context.legacyAdapterRoot())))
        .toThrow("lockfile-presence: producer started inside counter-race on this scan context");
      expect(() => context.asProducer("counter-race", false, () => context.asPreparation("fn:dependencyState", true, () => context.legacyAdapterRoot())))
        .toThrow("fn:dependencyState: preparation started inside counter-race on this scan context");
      expect(() => context.asPreparation("fn:dependencyState", true, () => context.asProducer("counter-race", false, () => undefined)))
        .toThrow("counter-race: producer started inside fn:dependencyState on this scan context");
      expect(context.rootAccesses()).toEqual([]);
    });
  });

  it("holds phase preparation to its name: an undeclared one is refused, a declared one is recorded, and the inner name answers", () => {
    withContext((context, root) => {
      expect(() => context.asPreparation("fn:supplyPopulation", false, () => context.legacyAdapterRoot()))
        .toThrow("fn:supplyPopulation: preparation asked for the target root (legacyAdapterRoot) but is not a declared legacy root adapter");
      expect(context.asPreparation("fn:dependencyState", true, () => context.legacyAdapterRoot())).toBe(root);
      expect(context.asPreparation("fn:dependencyState", true, () => context.asPreparation("fn:buildNestedSupply", true, () => context.legacyAdapterRoot()))).toBe(root);
      expect(() => context.asPreparation("fn:dependencyState", true, () => context.asPreparation("fn:supplyPopulation", false, () => context.identity.root)))
        .toThrow("fn:supplyPopulation: preparation asked for the target root (identity.root)");
      expect(context.rootAccesses()).toEqual(["fn:buildNestedSupply|legacyAdapterRoot", "fn:dependencyState|legacyAdapterRoot"]);
      expect(context.producerScopes()).toEqual([]);
    });
  });
});

// A target with a surface for every in-process legacy adapter, plus files the context declines.
function plantTarget(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-membrane-target-")));
  const write = (path: string, text: string): void => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  };
  const migration = "create table public.notes (id uuid primary key, tenant_id uuid not null, body text);\n";
  write("package.json", JSON.stringify({ name: "membrane-target", version: "1.0.0", dependencies: { lodash: "4.17.20" }, engines: { node: "18" } }));
  write("package-lock.json", JSON.stringify({ name: "membrane-target", lockfileVersion: 3, packages: { "": { name: "membrane-target", dependencies: { lodash: "4.17.20" } }, "node_modules/lodash": { version: "4.17.20", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz", integrity: "sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5hagpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA==" } } }));
  write(".nvmrc", "18\n");
  write("src/app.ts", 'import _ from "lodash";\nexport const chunked = _.chunk([1, 2], 1);\nexport const signIn = (client: { auth: { signInWithPassword(input: unknown): unknown } }) => client.auth.signInWithPassword({});\n');
  write("supabase/migrations/0001_notes.sql", migration);
  write(`supabase/migrations/0002_declined${DECLINED}.sql`, migration.replace("notes", "declined_notes"));
  write("supabase/config.toml", "[auth]\nenable_signup = true\n\n[functions.hook]\nverify_jwt = false\n");
  write("supabase/functions/hook/index.ts", "export default () => new Response('ok');\n");
  write("db/seed.sql", "insert into public.notes (id) values (gen_random_uuid());\n");
  write(`db/declined${DECLINED}.sql`, "create table public.other (id uuid);\n");
  write("extension/manifest.json", JSON.stringify({ manifest_version: 3, name: "x", version: "1", permissions: ["<all_urls>", "tabs"] }));
  write("Dockerfile", "FROM node:18\n");
  write(`infra/declined${DECLINED}.tf`, 'resource "x" "y" {}\n');
  write("infra/main.tf", 'resource "x" "y" {}\n');
  write(".github/workflows/ci.yml", "name: ci\non: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n");
  // GitLab #3500: the outsider-chain check also reads the composite action a job names.
  write(".github/workflows/preview.yml", "name: preview\non: issue_comment\npermissions: { contents: write }\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/get\n      - run: make\n");
  write(".github/actions/get/action.yml", "runs:\n  using: composite\n  steps:\n    - run: gh pr checkout ${{ github.event.issue.number }}\n");
  write(`.github/workflows/declined${DECLINED}.yml`, "name: declined\non: push\njobs: {}\n");
  write("worker/app.py", "print('x')\n");
  write(`worker/declined${DECLINED}.py`, "print('x')\n");
  write("web/Card.vue", "<template><div class=\"card\"/></template>\n");
  write(`web/declined${DECLINED}.vue`, "<template><div/></template>\n");
  write("composer.json", JSON.stringify({ require: { php: "^7.4" } }));
  // GitLab #2117: a declined file on the surface of each producer that used to open what it listed itself.
  write(`src/declined${DECLINED}.ts`, "export const reset = (client: { auth: { resetPasswordForEmail(email: string): unknown } }) => client.auth.resetPasswordForEmail('a@b.c');\n");
  write(`extension/declined${DECLINED}/manifest.json`, JSON.stringify({ manifest_version: 3, name: "declined", version: "1", permissions: ["<all_urls>", "cookies"] }));
  write(`ops/declined${DECLINED}/Dockerfile`, "FROM node:14\n");
  return root;
}

interface MembraneRun {
  context: MechanicalScanContext;
  root: string;
  /** Target-relative paths of the existing files whose content each phase opened, in first-open order. */
  opened: Record<string, string[]>;
  /** Paths each phase tried to open outside the target and outside this repository, present or not. */
  foreign: Record<string, string[]>;
  producers: Record<string, { status: string; findings: number }>;
  /** What the configuration phase delivered. */
  configurationFindings: readonly Finding[];
  /** context.rootAccesses() after the configuration, dependency and structural phases. */
  rootAccesses: readonly string[];
  /** The distinct producers those phases ran through context.asProducer. */
  producerScopes: readonly string[];
}

// The calibration target as a scan sees it: a copy outside this repository, so a read that climbs
// out of the target is not hidden among the repository's own files.
function copyCalibrationTarget(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-membrane-calibration-")));
  cpSync(join(repoRoot, "targets", "calibration"), root, { recursive: true, verbatimSymlinks: true });
  return root;
}

async function runInProcessPhases(root: string): Promise<MembraneRun> {
  const opened: Record<string, string[]> = {};
  const foreign: Record<string, string[]> = {};
  const producers: MembraneRun["producers"] = {};
  const record = (records: readonly { detector: string; status: string; findings: number }[]): void => {
    for (const entry of records) producers[entry.detector] = { status: entry.status, findings: entry.findings };
  };
  const phase = async <T>(name: string, run: () => T | Promise<T>): Promise<T> => {
    recording.opened = [];
    recording.on = true;
    try {
      return await run();
    } finally {
      recording.on = false;
      const inside: string[] = [];
      const outside: string[] = [];
      for (const path of recording.opened) {
        if (path.startsWith(root + sep)) {
          if (existsSync(path)) inside.push(relative(root, path).split(sep).join("/"));
        } else if (!path.startsWith(repoRoot)) outside.push(path);
      }
      opened[name] = [...new Set(inside)];
      if (outside.length > 0) foreign[name] = [...new Set(outside)];
    }
  };
  // Building the context is part of the scan: it reads the inventory and detects the framework.
  const context = await phase("context", () => new MechanicalScanContext(root));
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { dependencies?: Record<string, string> };
  const configuration = await phase("configuration", () => runRegisteredConfigurationDetectors({ context }));
  record(configuration.records);
  const dependencyInput = { context, pkg, osv: { failure: "offline membrane fixture" }, skipNetworkChecks: true };
  const early = await phase("dependency-advisory", () => runRegisteredDependencyDetectors(dependencyInput, "early"));
  const supply = await phase("dependency-advisory:supply", () => runRegisteredDependencyDetectors({ ...dependencyInput, priorFindings: early.findingsByDetector }, "supply"));
  record([...early.records, ...supply.records]);
  const structural = await phase("structural-ast", () => runRegisteredMechanicalDetectors(context, { handrolledIndicators: true }));
  record(structural.records);
  const cve = { ...configuration.findings[0]!, id: "DEP-MEMBRANE-1", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", location: "package-lock.json", evidence: "GHSA-aaaa-bbbb-cccc in lodash", precisionTier: "review" as const, dependency: "lodash" };
  const normalization = await phase("normalization", () => runRegisteredNormalizationEngines({ findings: [cve], readLockfile: (path) => context.readAdmittedText(path), sources: context.sourceFiles, directDeps: new Set(["lodash"]) }));
  record(normalization.records);
  return { context, root, opened, foreign, producers, configurationFindings: configuration.findings, rootAccesses: context.rootAccesses(), producerScopes: [...new Set(context.producerScopes())].sort() };
}

// Each target is measured once for the file.
const measuredRuns = new Map<string, Promise<MembraneRun>>();
const measuredOn = (name: "planted" | "calibration"): Promise<MembraneRun> => {
  let run = measuredRuns.get(name);
  if (!run) measuredRuns.set(name, run = runInProcessPhases(name === "planted" ? plantTarget() : copyCalibrationTarget()));
  return run;
};
afterAll(async () => {
  for (const run of await Promise.allSettled(measuredRuns.values())) {
    if (run.status !== "fulfilled") continue;
    run.value.context.dispose();
    rmSync(run.value.root, { recursive: true, force: true });
  }
});

describe("GitLab #1143: what the in-process producers open, measured on a planted target", () => {
  const measured = (): Promise<MembraneRun> => measuredOn("planted");

  it("plants files the context declines, and surfaces the producers do run on", async () => {
    const { context, producers } = await measured();
    expect(context.unadmittedPaths).toHaveLength(9);
    for (const id of ["migration-rls-static", "unread-sql-surfaces", "edge-function-jwt", "open-signup-config", "web-extension-manifest", "language-coverage", "sfc-coverage", "infrastructure-scope", "workflow-permissions", "outsider-chain", "runtime-interpreter-version", "lockfile-presence", "dependency-pinning", "dependency-reachability-and-cwe"]) {
      expect(producers[id], id).toMatchObject({ status: "ran" });
    }
  });

  // The declared list, held by what ran. Some declared producers and preparations are not exercised by
  // this run, each for the reason given; if one of them is seen after all, the allowance is stale and this fails too.
  const NOT_EXERCISED_HERE: Readonly<Record<string, string>> = {
    "fn:observeOsvInputs": "the OSV observation spawns the osv-scanner binary and is not run in this file",
    "fn:runRegisteredDependencyDetectors": "asks for the root only to validate a completed OSV assessment, which needs the osv-scanner binary",
    "fn:runRegisteredSemgrepEngines": "the Semgrep phase spawns the semgrep binary and is not run in this file",
    "fn:nestedCuratedRoots": "asks for the root only for a lockfile or manifest below the scanned root; the calibration run below has both and requires the access",
    "osv-advisories": "asks for the root only with a completed OSV assessment, which needs the osv-scanner binary",
    "semgrep-and-companion-config": "the Semgrep phase spawns the semgrep binary and is not run in this file",
    "secrets-history-bundle": "the secrets phase spawns gitleaks and TruffleHog and is not run in this file",
  };

  it("every producer that took the root at run time is a declared adapter, and every declared adapter this run exercises took it", async () => {
    const { rootAccesses } = await measured();
    const declared = [...LEGACY_ROOT_PREPARATIONS, ...LEGACY_ROOT_PRODUCERS];
    for (const owner of Object.keys(NOT_EXERCISED_HERE)) expect(declared, owner).toContain(owner);
    // GitLab #2117: phase preparation is recorded under its declared name, so nothing here is "(outside a producer)".
    expect(rootAccesses).toEqual(declared.filter((owner) => !(owner in NOT_EXERCISED_HERE)).map((owner) => `${owner}|legacyAdapterRoot`).sort());
  });

  it("every configuration, dependency and structural producer ran inside context.asProducer", async () => {
    const { producerScopes } = await measured();
    expect(producerScopes).toEqual(MECHANICAL_REGISTRY
      .filter((entry) => ["configuration", "dependency-advisory", "structural-ast"].includes(entry.phase))
      .map((entry) => entry.id).sort());
  });

  it("the structural detectors open no file: they are handed text the context already read", async () => {
    const { opened, producers } = await measured();
    expect(opened["structural-ast"]).toEqual([]);
    expect(Object.keys(producers).filter((id) => MECHANICAL_DETECTORS.some((definition) => definition.id === id))).toHaveLength(MECHANICAL_DETECTORS.length);
  });

  // GitLab #2870: the review queue also reads the manifest beside the lockfile, to tell a declared dependency from a transitive one.
  it("normalization opens only the admitted lockfile and the manifest beside it, through the context", async () => {
    expect((await measured()).opened.normalization).toEqual(["package-lock.json", "package.json"]);
  });

  // GitLab #2115: the planted target has no .git, like a scan copy. productSourceInventoryForTarget
  // climbs from such a directory to the filesystem root looking for a workspace declaration and reads
  // each ancestor's package.json; the context's framework and ORM detection used to go through it.
  // Building the context and running the phases now opens nothing outside the target and this repository.
  it("opens no file outside the target while the context is built or any in-process phase runs", async () => {
    const { foreign, opened } = await measured();
    expect(Object.keys(opened)).toContain("context");
    expect(foreign).toEqual({});
  });

  // GitLab #2116: the migration, workflow and infrastructure producers used to list their directories
  // themselves and opened the declined migration and workflow while M1-PATH-00 told the client those
  // files were not assessed. They now select from the context's admitted files, and so do the auth-method
  // reader and the language and component counts (GitLab #2117). One escape is left and pinned exactly:
  // the extension check still lists the tree itself (GitLab #3578).
  it("every file a producer opens inside the target is one the context admitted, but for the declined extension manifest", async () => {
    const { context, opened } = await measured();
    const admitted = new Set(context.paths);
    const escapes = Object.fromEntries(Object.entries(opened)
      .map(([phase, paths]) => [phase, paths.filter((path) => !admitted.has(path)).sort()] as const)
      .filter(([, paths]) => paths.length > 0));
    expect(escapes).toEqual({ configuration: [`extension/declined${DECLINED}/manifest.json`] });
  });

  // GitLab #2117: the language and single-file-component counts used to list the tree themselves and
  // counted the declined worker and component, and the auth-method reader opened what it listed.
  // Each now counts and reads the context's admitted files, so a declined file is in M1-PATH-00 and
  // in no other row's count.
  it("counts only admitted files in the language and single-file-component disclosures", async () => {
    const { configurationFindings, context } = await measured();
    expect(context.unadmittedPaths).toEqual(expect.arrayContaining([`worker/declined${DECLINED}.py`, `web/declined${DECLINED}.vue`]));
    expect(configurationFindings.find((finding) => finding.id === "M1-LANG-00")?.evidence).toContain("Python (1 file, e.g. worker/app.py)");
    expect(configurationFindings.find((finding) => finding.id === "M1-SFC-00")?.evidence).toContain("Vue (1 file, e.g. web/Card.vue)");
  });

  it("delivers the rows of the producers that moved off the root, and of the three that did not, on the planted target", async () => {
    const { configurationFindings } = await measured();
    expect(configurationFindings.map((finding) => finding.id)).toEqual(expect.arrayContaining([
      "SB-EDGEFN-VERIFYJWT-hook", "SB-OPEN-SIGNUP", "WEBEXT-OVERBROAD-extension/manifest.json", "M1-LANG-00", "M1-SFC-00",
    ]));
    expect(configurationFindings.some((finding) => finding.taxonomy === "EOL runtime interpreter")).toBe(true);
  });

  // The client-visible half of GitLab #2116: one report, one answer. Before the fix the declined
  // migration drew SB-RLS-STATIC-declined_notes and the declined workflow CI-GHA-NO-PERMISSIONS,
  // each located in a file M1-PATH-00 named as not assessed.
  it("names the declined migration and workflow in M1-PATH-00 and locates no finding in either", async () => {
    const { configurationFindings, context } = await measured();
    const pathRow = configurationFindings.find((finding) => finding.id === "M1-PATH-00");
    for (const path of [`supabase/migrations/0002_declined${DECLINED}.sql`, `.github/workflows/declined${DECLINED}.yml`]) {
      expect(context.unadmittedPaths).toContain(path);
      expect(pathRow?.evidence).toContain(encodedTargetPath(path));
    }
    // M11 names the declined workflow too, on its own not-read row (GitLab #3520).
    const unreadRow = configurationFindings.find((finding) => finding.id === "M11-WORKFLOW-UNREAD-00");
    expect(unreadRow?.evidence).toContain(encodedTargetPath(`.github/workflows/declined${DECLINED}.yml`));
    // Every declined file, not only those two: the infrastructure disclosure names an example path.
    const citing = configurationFindings.filter((finding) => finding.id !== "M1-PATH-00" && finding !== unreadRow
      && context.unadmittedPaths.some((path) => [path, encodedTargetPath(path), "declined_notes"].some((spelling) => `${finding.id} ${finding.location} ${finding.evidence}`.includes(spelling))));
    // GitLab #3578: the extension check is the one producer left that lists the tree itself, so it still locates a
    // finding in the declined manifest.
    expect(citing.map((finding) => `${finding.id} @ ${finding.location}`)).toEqual([`WEBEXT-OVERBROAD-extension/declined${DECLINED}/manifest.json @ extension/declined${DECLINED}/manifest.json`]);
    expect(configurationFindings.map((finding) => finding.id)).toEqual(expect.arrayContaining(["SB-RLS-STATIC-notes", "CI-GHA-WRITE-ALL-ci.yml", "CI-GHA-OUTSIDER-CHAIN-preview.yml-a"]));
  });
});

// GitLab #2117: the same measurement on the calibration target, which holds the shapes the planted
// target does not (workspaces, nested lockfiles, prebuilt bundles, vendored trees).
describe("GitLab #2117: what the in-process producers open, measured on the calibration target", () => {
  const measured = (): Promise<MembraneRun> => measuredOn("calibration");

  it("runs the producers on real surfaces: every phase but the structural one opens target files", async () => {
    const { opened, producers } = await measured();
    for (const phase of ["context", "configuration", "dependency-advisory", "dependency-advisory:supply"]) expect(opened[phase]?.length, phase).toBeGreaterThan(0);
    for (const id of ["migration-rls-static", "edge-function-jwt", "open-signup-config", "language-coverage", "sfc-coverage", "workflow-permissions", "runtime-interpreter-version", "lockfile-presence"]) {
      expect(producers[id], id).toMatchObject({ status: "ran" });
    }
  });

  it("opens no file outside the target", async () => {
    expect((await measured()).foreign).toEqual({});
  });

  it("opens no file the context did not admit", async () => {
    const { context, opened } = await measured();
    const admitted = new Set(context.paths);
    const escapes = Object.fromEntries(Object.entries(opened)
      .map(([phase, paths]) => [phase, paths.filter((path) => !admitted.has(path)).sort()] as const)
      .filter(([, paths]) => paths.length > 0));
    expect(escapes).toEqual({});
  });

  it("the structural detectors open no file", async () => {
    expect((await measured()).opened["structural-ast"]).toEqual([]);
  });

  it("hands the root to the declared adapters and to no other producer", async () => {
    const { rootAccesses } = await measured();
    const declared = new Set([...LEGACY_ROOT_PREPARATIONS, ...LEGACY_ROOT_PRODUCERS]);
    expect(rootAccesses.map((access) => access.split("|")[0]).filter((who) => !declared.has(who!))).toEqual([]);
    expect(rootAccesses).toEqual(expect.arrayContaining(["lockfile-presence|legacyAdapterRoot", "fn:dependencyState|legacyAdapterRoot", "fn:nestedCuratedRoots|legacyAdapterRoot", "fn:buildNestedSupply|legacyAdapterRoot"]));
  });
});

// GitLab #2117: the refusal is decided when a producer runs, so a producer no run examines anything with
// could ask for the root from its implementation file unseen until a scan gives it something to examine.
// Every producer the registries may not hand the root to examines units on one of the two targets, or is named here.
describe("GitLab #2117: every producer that is refused the root is exercised by a measured run", () => {
  const EXAMINES_NOTHING_HERE: Readonly<Record<string, string>> = {
    "unwalkable-source-disclosure": "neither target holds a source file past the nesting limit; src/scan/walk-depth.test.ts runs it over one through the registry",
  };

  it("names exactly the refused producers that examine nothing on the planted and the calibration target", async () => {
    const runs = [await measuredOn("planted"), await measuredOn("calibration")];
    const refused = MECHANICAL_REGISTRY
      .filter((entry) => ["configuration", "dependency-advisory", "structural-ast"].includes(entry.phase) && !LEGACY_ROOT_PRODUCERS.has(entry.id))
      .map((entry) => entry.id);
    expect(refused.length).toBeGreaterThan(70);
    expect(refused.filter((id) => !runs.some((run) => run.producers[id]?.status === "ran")).sort()).toEqual(Object.keys(EXAMINES_NOTHING_HERE).sort());
  });
});
