import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import type { SourceInput } from "../detectors/common.js";
import { checkPlanRails, type EngagementManifest } from "./pipeline.js";
import { screenFinding, type ScreenOptions } from "./plan.js";
import { deriveCallers, fileOfLocation, producePlan } from "./produce-plan.js";

function makeFinding(o: Partial<Finding> = {}): Finding {
  return {
    id: "F-1",
    title: "Unchecked mutation",
    severity: "Medium",
    confidence: "Confirmed",
    category: "Data integrity",
    taxonomy: "harvey-unchecked-mutation",
    location: "apps/main/src/actions/save.ts:42",
    status: "Open",
    evidence: "await supabase.from('x').update(...) with the { error } ignored",
    impact: "Silent write failures",
    fix: "Handle the returned { error } and surface it to the caller.",
    value: 4,
    ease: 5,
    safety: 5,
    ...o,
  };
}

const opts: ScreenOptions = { enabledCategories: ["Data integrity"] };

describe("fileOfLocation", () => {
  it("strips a line (or line-range) suffix and passes through a bare path", () => {
    expect(fileOfLocation("apps/main/src/x.ts:42")).toBe("apps/main/src/x.ts");
    expect(fileOfLocation("apps/main/src/x.ts:42-58")).toBe("apps/main/src/x.ts");
    expect(fileOfLocation("apps/main/src/x.ts")).toBe("apps/main/src/x.ts");
  });
});

describe("deriveCallers", () => {
  const sources: SourceInput[] = [
    { path: "apps/main/src/actions/save.ts", text: "export function save() {}" },
    { path: "apps/main/src/page.tsx", text: "import { save } from '../actions/save';" },
    { path: "apps/main/src/other.ts", text: "import { load } from './load';" },
    { path: "apps/main/src/cjs.ts", text: "const { save } = require('./actions/save');" },
  ];

  it("finds importers of the changed module and never lists the changed file itself", () => {
    // page.tsx's `../actions/save` resolves to apps/main/actions/save, absent from the set, so it is
    // kept only as an unresolved candidate; cjs.ts's require resolves to the changed file exactly.
    expect(deriveCallers("apps/main/src/actions/save.ts", sources)).toEqual({
      callers: ["apps/main/src/cjs.ts", "apps/main/src/page.tsx"],
      unresolved: ["apps/main/src/page.tsx"],
    });
  });

  it("does not match an unrelated module that merely shares a directory", () => {
    expect(deriveCallers("apps/main/src/load.ts", sources).callers).toEqual(["apps/main/src/other.ts"]);
  });
});

// #1286: two unrelated modules share the basename `save.ts`. Identity comes from module resolution,
// so each twin's caller set holds only its own importer — never the other twin's.
describe("deriveCallers — same-basename twins", () => {
  const twins = (callerImport: string): SourceInput[] => [
    { path: "src/actions/save.ts", text: "export function save() {}" },
    { path: "src/other/save.ts", text: "export function save() {}" },
    { path: "src/caller.ts", text: `import { save } from '${callerImport}';` },
    { path: "src/typed.ts", text: "import type { Save } from '@/actions/save';" },
    { path: "src/lazy.ts", text: "const m = await import('./actions/save.js');" },
    { path: "tsconfig.json", text: JSON.stringify({ compilerOptions: { baseUrl: ".", paths: { "@/*": ["src/*"] } } }) },
  ];

  it("excludes an importer of the twin and includes the true callers (relative, alias, type-only, dynamic .js)", () => {
    const sources = twins("./other/save");
    expect(deriveCallers("src/actions/save.ts", sources)).toEqual({ callers: ["src/lazy.ts", "src/typed.ts"], unresolved: [] });
    expect(deriveCallers("src/other/save.ts", sources)).toEqual({ callers: ["src/caller.ts"], unresolved: [] });
  });

  it("moves the caller to the twin it actually imports when the import changes", () => {
    const sources = twins("./actions/save");
    expect(deriveCallers("src/actions/save.ts", sources).callers).toEqual(["src/caller.ts", "src/lazy.ts", "src/typed.ts"]);
    expect(deriveCallers("src/other/save.ts", sources).callers).toEqual([]);
  });

  it("keeps an unresolvable same-name specifier as a disclosed candidate on the plan", () => {
    const sources = [...twins("./other/save"), { path: "src/virtual.ts", text: "import save from 'virtual:generated/save';" }];
    const finding = makeFinding({ location: "src/actions/save.ts:1" });
    const plan = producePlan(finding, { screen: screenFinding(finding, opts), sources });
    expect(plan.blastRadius.callers).toEqual(["src/lazy.ts", "src/typed.ts", "src/virtual.ts"]);
    expect(plan.risks).toEqual([expect.stringContaining("Caller set is conservative: src/virtual.ts")]);
    expect(producePlan(makeFinding({ location: "src/other/save.ts:1" }), { screen: screenFinding(finding, opts), sources: twins("./other/save") }).risks).toEqual([]);
  });
});

describe("producePlan", () => {
  const sources: SourceInput[] = [
    { path: "apps/main/src/actions/save.ts", text: "export function save() {}" },
    { path: "apps/main/src/page.tsx", text: "import { save } from '../actions/save';" },
  ];

  it("produces a plan that round-trips through checkPlanRails without hand-editing", () => {
    const finding = makeFinding();
    const screen = screenFinding(finding, opts);
    const plan = producePlan(finding, { screen, sources });

    const manifest = { allowlist: ["apps/main/src/**"] } as EngagementManifest;
    expect(checkPlanRails(plan, manifest).ok).toBe(true);

    expect(plan.findingId).toBe("F-1");
    expect(plan.mode).toBe("auto");
    expect(plan.detectorId).toBe("harvey-unchecked-mutation"); // taxonomy → the verify §2.3 detector
    expect(plan.blastRadius.files).toEqual(["apps/main/src/actions/save.ts"]);
    expect(plan.blastRadius.callers).toEqual(["apps/main/src/page.tsx"]); // real grep, not a guess
    expect(plan.approach).toBe("Handle the returned { error } and surface it to the caller.");
  });

  it("carries the screen's downgrade reason onto a non-auto plan and omits it on an auto plan", () => {
    const manual = producePlan(makeFinding({ ease: 2 }), { screen: screenFinding(makeFinding({ ease: 2 }), opts), sources });
    expect(manual.mode).toBe("manual");
    expect(manual.downgradeReason).toContain("ease/safety");

    const auto = producePlan(makeFinding(), { screen: screenFinding(makeFinding(), opts), sources });
    expect(auto.downgradeReason).toBeUndefined();
  });

  it("blocks a plan whose file escapes the allowlist at plan time, before any worktree", () => {
    const finding = makeFinding({ location: "infra/deploy.ts:3" });
    const plan = producePlan(finding, { screen: screenFinding(finding, opts), sources });
    const manifest = { allowlist: ["apps/main/src/**"] } as EngagementManifest;
    expect(checkPlanRails(plan, manifest).ok).toBe(false);
  });
});
