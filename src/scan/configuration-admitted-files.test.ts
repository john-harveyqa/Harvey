import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { readRecursiveSafe } from "../fs-walk.js";
import { checkUnanalysedLanguages } from "./language-coverage.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { checkRuntimeVersions } from "./runtime-version.js";
import { checkUnassessedSfcFiles } from "./sfc-coverage.js";
import { checkEdgeFunctionVerifyJwt, checkOpenSignupConfig, inferAuthMethodsFromSource } from "./supabase-static.js";
import { checkWebExtensionManifest } from "./webext-manifest.js";

// GitLab #2117: six configuration producers used to be handed the target root and list the tree
// themselves. In a scan they now read the context's admitted files. The directory form remains for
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

// Every skip rule of the six walks has a file on each side of it, and one language has more files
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
  ["checkEdgeFunctionVerifyJwt", (target) => checkEdgeFunctionVerifyJwt(target)],
  ["inferAuthMethodsFromSource", (target) => inferAuthMethodsFromSource(target)],
  ["checkOpenSignupConfig", (target) => checkOpenSignupConfig(target, inferAuthMethodsFromSource(target))],
  ["checkWebExtensionManifest", (target) => checkWebExtensionManifest(target)],
  ["checkUnanalysedLanguages", (target) => checkUnanalysedLanguages(target)],
  ["checkUnassessedSfcFiles", (target) => checkUnassessedSfcFiles(target)],
  ["checkRuntimeVersions", (target) => checkRuntimeVersions(target, typeof target === "string" ? readRecursiveSafe(target) : target.paths)],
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

  it("the tree's rows are the ones the skip rules leave: two extensions, twelve Python files and one Go file, two components", () => {
    const context = contextOf(planted(ADMITTED_TREE));
    expect(checkWebExtensionManifest(context).map((finding) => finding.id).sort()).toEqual(["WEBEXT-OVERBROAD-apps/second/manifest.json", "WEBEXT-OVERBROAD-extension/manifest.json"]);
    const languages = checkUnanalysedLanguages(context)[0]!.evidence;
    expect(languages).toContain("Python (12 files, e.g. worker/job_");
    expect(languages).toContain("Go (1 file, e.g. service/main.go)");
    const components = checkUnassessedSfcFiles(context)[0]!.evidence;
    expect(components).toMatch(/Vue \(1 file, e\.g\. web\/Card\.vue\)/);
    expect(components).toMatch(/Svelte \(1 file, e\.g\. web\/Page\.svelte\)/);
    // build/ and a coverage/ folder are skipped, so the password call and the phone call are not evidence.
    expect(inferAuthMethodsFromSource(context)).toEqual({ email: false, phone: false });
    expect(checkEdgeFunctionVerifyJwt(context).map((finding) => finding.id)).toEqual(["SB-EDGEFN-VERIFYJWT-hook"]);
    expect(checkRuntimeVersions(context, context.paths).map((finding) => finding.location).some((location) => location.startsWith("vendor/"))).toBe(false);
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

    expect(checkWebExtensionManifest(root)).toHaveLength(1);
    expect(checkWebExtensionManifest(context)).toEqual([]);
    expect(inferAuthMethodsFromSource(root)).toEqual({ email: true, phone: false });
    expect(inferAuthMethodsFromSource(context)).toEqual({ email: undefined, phone: undefined });
    expect(checkUnanalysedLanguages(root)[0]!.evidence).toContain("Python (2 files");
    expect(checkUnanalysedLanguages(context)[0]!.evidence).toContain("Python (1 file, e.g. worker/app.py)");
    expect(checkUnassessedSfcFiles(root)[0]!.evidence).toContain("Vue (2 files");
    expect(checkUnassessedSfcFiles(context)[0]!.evidence).toContain("Vue (1 file, e.g. web/Card.vue)");
    const everyPath = [...context.paths, ...context.unadmittedPaths];
    expect(checkRuntimeVersions(root, everyPath).some((finding) => finding.taxonomy === "EOL runtime interpreter")).toBe(true);
    expect(checkRuntimeVersions(context, everyPath).some((finding) => finding.taxonomy === "EOL runtime interpreter")).toBe(false);
  });

  it("answers nothing from a context whose target has no Supabase configuration", () => {
    const context = contextOf(planted({ "package.json": "{}" }));
    expect(checkEdgeFunctionVerifyJwt(context)).toEqual([]);
    expect(checkOpenSignupConfig(context)).toEqual([]);
    expect(checkWebExtensionManifest(context)).toEqual([]);
    expect(checkUnanalysedLanguages(context)).toEqual([]);
    expect(checkUnassessedSfcFiles(context)).toEqual([]);
  });
});
