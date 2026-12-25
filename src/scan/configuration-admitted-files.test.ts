import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { checkUnanalysedLanguages } from "./language-coverage.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { countLeftOut } from "./path-identity-coverage.js";
import { resolveScanScope } from "./scan-scope.js";
import { checkUnassessedSfcFiles } from "./sfc-coverage.js";
import { checkOpenSignupConfig, inferAuthMethodsFromSource } from "./supabase-static.js";

// GitLab #2117: these configuration producers used to be handed the target root and list the tree
// themselves. In a scan they now read the context's admitted files. The edge-function, extension and
// runtime-version checks still take a directory (GitLab #3578). The directory form remains for
// callers that hold no context, so the two forms must answer alike on a tree the context admits
// whole, and differ only by a file the context declined.

// A name carrying a control character is one the target-path identity contract refuses (GitLab #1373).
const DECLINED = "\t";
const BROAD_MANIFEST = JSON.stringify({ manifest_version: 3, name: "fixture", permissions: ["cookies"], host_permissions: ["<all_urls>"] });

function plant(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-admitted-files-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

// Every skip rule of the walks has a file on each side of it, and one language has more files
// than a method note names, so the order the paths are met in shows in the row.
const ADMITTED_TREE: Record<string, string> = {
  "package.json": JSON.stringify({ name: "fixture", engines: { node: "14" } }),
  ".nvmrc": "14\n",
  "Dockerfile": "FROM node:14\n",
  "vendor/Dockerfile": "FROM node:12\n",
  "supabase/config.toml": "[auth]\nenable_signup = true\n\n[auth.email]\nenable_confirmations = false\n\n[functions.hook]\nverify_jwt = false\n",
  "src/login.ts": "export const signIn = (c: { auth: { signInWithOAuth(i: unknown): unknown } }) => c.auth.signInWithOAuth({});\n",
  "build/login.ts": "export const s = (c: any) => c.auth.signInWithPassword({});\n",
  "src/coverage/otp.ts": "export const s = (c: any) => c.auth.signInWithOtp({ phone: '1' });\n",
  "extension/manifest.json": BROAD_MANIFEST,
  "apps/second/manifest.json": BROAD_MANIFEST,
  "dist/manifest.json": BROAD_MANIFEST,
  "node_modules/dep/manifest.json": BROAD_MANIFEST,
  "public/manifest.json": JSON.stringify({ name: "a web app manifest, not an extension" }),
  "broken/manifest.json": "{ not json",
  "web/Card.vue": "<template><div/></template>\n",
  "web/Page.svelte": "<div/>\n",
  "out/Built.vue": "<template><div/></template>\n",
  "vendor/lib.py": "print('vendored')\n",
  "venv/site.py": "print('environment')\n",
  "service/main.go": "package main\n",
  ...Object.fromEntries(Array.from({ length: 12 }, (_, index) => [`worker/job_${String(index).padStart(2, "0")}.py`, "print('x')\n"])),
};

const PRODUCERS: readonly [string, (target: string | MechanicalScanContext) => Finding[] | ReturnType<typeof inferAuthMethodsFromSource>][] = [
  ["inferAuthMethodsFromSource", (target) => inferAuthMethodsFromSource(target)],
  ["checkOpenSignupConfig", (target) => checkOpenSignupConfig(target, inferAuthMethodsFromSource(target))],
  ["checkUnanalysedLanguages", (target) => checkUnanalysedLanguages(target)],
  ["checkUnassessedSfcFiles", (target) => checkUnassessedSfcFiles(target)],
];

describe("GitLab #2117: a configuration producer answers alike from a directory and from the context's admitted files", () => {
  const roots: string[] = [];
  const contexts: MechanicalScanContext[] = [];
  const contextOf = (root: string): MechanicalScanContext => {
    const context = new MechanicalScanContext(root);
    contexts.push(context);
    return context;
  };
  const planted = (files: Record<string, string>): string => {
    const root = plant(files);
    roots.push(root);
    return root;
  };
  afterAll(() => {
    for (const context of contexts) context.dispose();
    for (const root of roots) rmSync(root, { recursive: true, force: true });
  });

  it.each(PRODUCERS)("%s: on a tree with a file on each side of every skip rule", (_name, run) => {
    const root = planted(ADMITTED_TREE);
    const context = contextOf(root);
    expect(context.unadmittedPaths).toEqual([]);
    const fromContext = run(context);
    expect(fromContext).toEqual(run(root));
    expect(Array.isArray(fromContext) ? fromContext.length : Object.values(fromContext).filter((value) => value !== undefined).length).toBeGreaterThan(0);
  });

  it("the tree's rows are the ones the skip rules leave: twelve Python files and one Go file, two components", () => {
    const context = contextOf(planted(ADMITTED_TREE));
    const languages = checkUnanalysedLanguages(context)[0]!.evidence;
    expect(languages).toContain("Python (12 files, e.g. worker/job_");
    expect(languages).toContain("Go (1 file, e.g. service/main.go)");
    const components = checkUnassessedSfcFiles(context)[0]!.evidence;
    expect(components).toMatch(/Vue \(1 file, e\.g\. web\/Card\.vue\)/);
    expect(components).toMatch(/Svelte \(1 file, e\.g\. web\/Page\.svelte\)/);
    // build/ and a coverage/ folder are skipped, so the password call and the phone call are not evidence.
    expect(inferAuthMethodsFromSource(context)).toEqual({ email: false, phone: false });
    expect(checkOpenSignupConfig(context, inferAuthMethodsFromSource(context)).map((finding) => finding.id).sort()).toEqual(["SB-EMAIL-CONFIRM-OFF", "SB-OPEN-SIGNUP"]);
  });

  const calibrationRoot = fileURLToPath(new URL("../../targets/calibration", import.meta.url));
  let calibration: MechanicalScanContext | undefined;
  it.each(PRODUCERS)("%s: on the calibration target", (_name, run) => {
    const root = calibrationRoot;
    const context = calibration ??= contextOf(root);
    expect(context.unadmittedPaths).toEqual([]);
    expect(run(context)).toEqual(run(root));
  });

  // The difference the move makes: a file the context declined is named in M1-PATH-00 as not assessed,
  // and is no longer opened or counted by a producer that lists the tree itself.
  it("reads and counts no file the context declined, where the directory form does", () => {
    const root = planted({
      "package.json": JSON.stringify({ name: "fixture" }),
      "src/app.ts": "export const x = 1;\n",
      [`src/declined${DECLINED}.ts`]: "export const s = (c: any) => c.auth.signInWithPassword({});\n",
      [`extension${DECLINED}/manifest.json`]: BROAD_MANIFEST,
      "worker/app.py": "print('x')\n",
      [`worker/declined${DECLINED}.py`]: "print('x')\n",
      "web/Card.vue": "<template><div/></template>\n",
      [`web/declined${DECLINED}.vue`]: "<template><div/></template>\n",
      [`ops${DECLINED}/Dockerfile`]: "FROM node:14\n",
    });
    const context = contextOf(root);
    expect(context.unadmittedPaths).toHaveLength(5);

    expect(inferAuthMethodsFromSource(root)).toEqual({ email: true, phone: false });
    expect(inferAuthMethodsFromSource(context)).toEqual({ email: undefined, phone: undefined });
    expect(checkUnanalysedLanguages(root)[0]!.evidence).toContain("Python (2 files");
    expect(checkUnanalysedLanguages(context)[0]!.evidence).toContain("Python (1 file, e.g. worker/app.py)");
    expect(checkUnassessedSfcFiles(root)[0]!.evidence).toContain("Vue (2 files");
    expect(checkUnassessedSfcFiles(context)[0]!.evidence).toContain("Vue (1 file, e.g. web/Card.vue)");
  });

  // A reader that found no email sign-in may say the project does not use it only when it read every source it selects.
  describe("a sign-in method with no evidence, while a source was not read", () => {
    const oauth = "export const s = (c: any) => c.auth.signInWithOAuth({});\n";
    const email = "export const s = (c: any) => c.auth.signInWithPassword({});\n";
    const project = { "package.json": JSON.stringify({ name: "fixture" }), "supabase/config.toml": "[auth.email]\nenable_confirmations = false\n" };
    const NOT_ENABLED = "is not enabled on this project";
    const NOT_CONFIRMED = "Harvey could not confirm whether email authentication is enabled";

    // The seam a scan uses: the scope's copy, the context over it, and the configuration registry.
    const emailRow = (root: string): Finding => {
      const scope = resolveScanScope(root, { skipUnreadable: true, leaveOutWideDirectories: true });
      const context = new MechanicalScanContext(scope.scanDir, scope);
      try {
        return runRegisteredConfigurationDetectors({ context }).findings.find((finding) => finding.id === "SB-EMAIL-CONFIRM-OFF")!;
      } finally {
        context.dispose();
        scope.cleanup();
      }
    };

    it("is unconfirmed when the only email call is in a declined file beside an admitted OAuth call", () => {
      const root = planted({ ...project, "src/b.ts": oauth, [`src/login${DECLINED}.ts`]: email });
      expect(inferAuthMethodsFromSource(contextOf(root))).toEqual({ email: undefined, phone: undefined });
      const row = emailRow(root);
      expect(row.impact).not.toContain(NOT_ENABLED);
      expect(row.impact).toContain(NOT_CONFIRMED);
      expect(row.evidence).toContain("did not read 1 path that holds or could lead to JavaScript/TypeScript source");
      expect(row.severity).toBe("Info");
    });

    it("is in use when the same call is in a file with an ordinary name", () => {
      const root = planted({ ...project, "src/b.ts": oauth, "src/login.ts": email });
      const row = emailRow(root);
      expect(row.severity).toBe("Medium");
      expect(row.evidence).not.toContain("did not read");
    });

    it("is still not in use when what was declined is no source the reader selects", () => {
      const root = planted({ ...project, "src/b.ts": oauth, [`docs/notes${DECLINED}.md`]: "x\n", [`node_modules/dep/a${DECLINED}.js`]: email });
      const context = contextOf(root);
      expect(context.unadmittedPaths).toHaveLength(2);
      expect(inferAuthMethodsFromSource(context)).toEqual({ email: false, phone: false });
      const row = emailRow(root);
      expect(row.impact).toContain(NOT_ENABLED);
      expect(row.evidence).not.toContain("did not read");
    });

    it("is unconfirmed when a source is reached only by a link out of the target", () => {
      const outside = planted({ "login.ts": email });
      const root = planted({ ...project, "src/b.ts": oauth });
      symlinkSync(join(outside, "login.ts"), join(root, "src/login.ts"));
      const row = emailRow(root);
      expect(row.impact).toContain(NOT_CONFIRMED);
      expect(row.evidence).toContain("did not read 1 path");
    });

    it.each([
      ["an unreadable source", { unreadablePaths: ["src/login.ts"] }, 1],
      ["an unreadable folder", { unreadablePaths: ["src/auth/"] }, 1],
      ["an unreadable file of another kind", { unreadablePaths: ["notes.md"] }, 0],
      ["an unreadable skipped folder", { unreadablePaths: ["node_modules/"] }, 0],
      ["a folder too wide to list", { wideDirectories: [{ path: "src/pages/", reason: "wide" }] }, 1],
      ["the target root too wide to list", { wideDirectories: [{ path: "./", reason: "wide" }] }, 1],
      ["a link that may lead to a folder", { unassessedAliases: [{ path: "shared", reason: "outside" }] }, 1],
      ["a link standing for a skipped folder", { unassessedAliases: [{ path: "node_modules", reason: "outside" }] }, 0],
      ["a FIFO with a source name", { unassessedAliases: [{ path: "src/a.ts", reason: "FIFO", kind: "special-file" as const }] }, 1],
      ["a FIFO with another name", { unassessedAliases: [{ path: "src/pipe", reason: "FIFO", kind: "special-file" as const }] }, 0],
      ["one source listed as unreadable and as declined", { unreadablePaths: ["src/a.ts"], unadmittedPaths: ["src/a.ts"] }, 1],
    ])("counts %s", (_name, left, expected) => {
      const record = { unadmittedPaths: [], unreadablePaths: [], unassessedAliases: [], wideDirectories: [], ...left };
      expect(countLeftOut(record, { selects: (name) => name.endsWith(".ts"), skips: (segment) => segment === "node_modules" })).toBe(expected);
    });
  });

  // The two coverage rows state a share; a declined file is in neither side of it, so the row says so and does not say M1 stays assessed.
  it.each([
    ["checkUnanalysedLanguages", checkUnanalysedLanguages, "py", "print('x')\n"],
    ["checkUnassessedSfcFiles", checkUnassessedSfcFiles, "vue", "<template><div/></template>\n"],
  ] as const)("%s says its share leaves out what was not read", (_name, run, extension, text) => {
    const sources = Object.fromEntries(Array.from({ length: 100 }, (_, index) => [`src/f${index}.ts`, "export const x = 1;\n"]));
    const files = { "package.json": "{}", ...sources, [`worker/a.${extension}`]: text };
    const whole = run(contextOf(planted(files)))[0]!;
    expect(whole.coverageClass).toBe("method-limit");
    expect(whole.impact).toContain("so M1 stays assessed");
    expect(whole.evidence).not.toContain("not read and");
    const declined = Object.fromEntries(Array.from({ length: 2 }, (_, index) => [`worker/b${index}${DECLINED}.${extension}`, text]));
    const partial = run(contextOf(planted({ ...files, ...declined })))[0]!;
    expect(partial.evidence).toContain("2 paths that hold or could lead to such source were not read and are in none of them");
    expect(partial.impact).not.toContain("M1 stays assessed");
  });

  it("answers nothing from a context whose target has no Supabase configuration", () => {
    const context = contextOf(planted({ "package.json": "{}" }));
    expect(checkOpenSignupConfig(context)).toEqual([]);
    expect(checkUnanalysedLanguages(context)).toEqual([]);
    expect(checkUnassessedSfcFiles(context)).toEqual([]);
  });
});
