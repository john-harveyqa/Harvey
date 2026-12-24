// GitLab #3378: each check that asks whether a path the client can name stays inside a folder judges it by its real path.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs, { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path, { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { finishes, plantLinkPair, plantSteppingLink } from "./__tests__/client-links.js";
import { beginFreshAuditContext } from "./audit-context.js";
import { createAuditReplayBinding } from "./audit-replay.js";
import { redactHeldKeepingNames } from "./audit-runners.js";
import { discoverMigrationDirs } from "./dynamic-validate.js";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { resolvesInsideTarget, targetRelativeName } from "./pentest/target-links.js";
import { reviewSourceEncryptionBoundaries } from "./pii-protection-review-catalog.js";
import { buildResidualScopeInventory } from "./residual-scope.js";
import { ignoreFilesAboveTarget } from "./scan/ignore-above-target.js";
import { refuseUnusableKnipSettings } from "./scan/knip-settings.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { annotateSemgrepResults } from "./scan/semgrep-evidence.js";
import { discoverWorkspaceInventory } from "./workspaces.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const made: string[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function write(path: string, text = ""): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

function folders(): { base: string; target: string; outside: string } {
  // The folder's own real path, so a check given this folder unresolved is compared on the link alone.
  const base = fs.realpathSync.native(mkdtempSync(join(tmpdir(), "real-path-")));
  made.push(base);
  const target = join(base, "target");
  const outside = join(base, "outside");
  for (const dir of [target, outside]) mkdirSync(dir);
  return { base, target, outside };
}

/** A target holding `out`, a link to a file outside it. */
function fileOutside(inside = "export const inside = 1;\n", beyond = "export const beyond = 1;\n", link = "out") {
  const layout = folders();
  write(join(layout.target, "real.ts"), inside);
  write(join(layout.outside, "real.ts"), beyond);
  plantSteppingLink(layout.target, layout.outside, "real.ts", link);
  return layout;
}

describe("a containment check judges a path by its real path (GitLab #3378)", () => {
  it("leaves a workspace folder that is outside out of the inventory", () => {
    const { target, outside } = folders();
    write(join(target, "package.json"), JSON.stringify({ workspaces: ["apps/*"] }));
    mkdirSync(join(target, "apps", "pkg"), { recursive: true });
    write(join(outside, "pkg", "package.json"), JSON.stringify({ name: "beyond" }));
    plantSteppingLink(join(target, "apps"), outside, "pkg");
    expect(discoverWorkspaceInventory(target).packages.map((entry) => entry.dir)).toEqual(["."]);
  });

  it("does not bind an input file that leads outside its folder into the audit context", () => {
    const { target } = fileOutside();
    const context = beginFreshAuditContext({ target: folders().target, engineRoot: folders().target, configuration: {}, inputs: [{ role: "meta", path: join(target, "out") }] });
    expect(context.finish([]).limitations).toContain("meta input is historical, unavailable or changed during execution; current-target applicability is unproved.");
  });

  it("refuses a replay snapshot over it", () => {
    const { target } = fileOutside("a", "b", "a-out");
    expect(() => createAuditReplayBinding(target, {})).toThrow("Replay refuses symlink a-out -> hop/../real.ts: it resolves outside the target root");
  });

  it("does not take a name that leads outside for the project's own path", () => {
    vi.stubEnv("SUPABASE_DB_URL", "postgresql://postgres:postgres@127.0.0.1:54322/postgres");
    const { target, outside } = folders();
    for (const root of [target, outside]) write(join(root, "src", "data", "a.ts"));
    mkdirSync(join(target, "src"), { recursive: true });
    plantSteppingLink(join(target, "src"), join(outside, "src"), "data", "postgres-link");
    expect(redactHeldKeepingNames("see src/postgres-link here", target)).not.toContain("postgres-link");
  });

  it("judges a dependency file by its real path", () => {
    vi.stubEnv("SUPABASE_DB_URL", "postgresql://postgres:postgres@127.0.0.1:54322/postgres");
    const { target } = folders();
    const dependency = join(target, "node_modules", "pkg");
    write(join(target, "src", "real.ts"), "export const own = 1;\n");
    write(join(dependency, "real.ts"), "export const postgresClient = 1;\n");
    plantSteppingLink(join(target, "src"), dependency, "real.ts", "cite.ts");
    expect(redactHeldKeepingNames("src/cite.ts:1 postgresClient", target)).not.toContain("postgresClient");
  });

  it("does not apply migrations reached through a folder outside", () => {
    const { target, outside } = folders();
    mkdirSync(join(target, "app"));
    write(join(outside, "app", "supabase", "migrations", "001.sql"), "select 1;\n");
    plantSteppingLink(target, outside, "app", "linked");
    const refused: { text: string; migrations: boolean }[] = [];
    expect(discoverMigrationDirs(target, { refused })).toEqual([]);
    expect(refused.map((row) => row.text).join("\n")).toContain("linked/ (present, a link that leaves the audited tree, not read)");
  });

  it("answers that a penetration-tier read is not inside the tree", () => {
    const { target } = fileOutside();
    expect(resolvesInsideTarget(target, join(target, "out"))).toBe(false);
  });

  it("does not name a path by a folder the system never opens", () => {
    const { base, target, outside } = folders();
    // The tree is given through a link, so the name is taken from the real folder of the path.
    const spelled = join(base, "spelled");
    mkdirSync(join(target, "d"));
    mkdirSync(join(outside, "d"));
    plantSteppingLink(target, outside, "d", "linked");
    mkdirSync(spelled);
    const alias = join(spelled, "tree");
    spawnSync("/bin/ln", ["-s", target, alias]);
    expect(targetRelativeName(alias, join(target, "linked", "f.ts"))).toBe("(a path outside the audited tree, not named)");
  });

  it("lists the project's own journeys beside a link that leads outside", () => {
    const { target, outside } = folders();
    write(join(target, "package.json"), JSON.stringify({ devDependencies: { "@playwright/test": "1.50.0" } }));
    write(join(target, "playwright.config.ts"), `export default { testDir: "./e2e" };\n`);
    write(join(target, "e2e", "real", "own.spec.ts"), `import { test } from "@playwright/test";\ntest("own", async ({ page }) => { await page.goto("/own"); });\n`);
    mkdirSync(join(outside, "real"));
    // `linked` sorts before `real`.
    plantSteppingLink(join(target, "e2e"), outside, "real", "linked");
    expect(JSON.stringify(discoverJourneyInventory(target))).toContain("own.spec.ts");
  });

  it("leaves a .gitignore above a target that is outside the checkout unnamed", () => {
    const { target: checkout, outside } = folders();
    write(join(checkout, ".gitignore"));
    mkdirSync(join(checkout, "app"));
    mkdirSync(join(outside, "app"));
    const app = plantSteppingLink(checkout, outside, "app", "linked");
    expect(ignoreFilesAboveTarget(app, checkout)).toEqual([]);
  });

  it("refuses a knip path that leads outside the project", () => {
    const { target, outside } = folders();
    mkdirSync(join(target, "lib"));
    mkdirSync(join(outside, "lib"));
    plantSteppingLink(target, outside, "lib", "linked");
    expect(() => refuseUnusableKnipSettings({ paths: { "@s/*": ["linked/*"] } }, target)).toThrow("leads outside the project");
  });

  it("names the link as one the mechanical scan does not read", () => {
    const { target } = fileOutside();
    expect(new MechanicalScanContext(target).unassessedAliases).toContainEqual(expect.objectContaining({ path: "out", reason: "symbolic link resolves outside the scanned tree" }));
  });

  it("quotes no source line of a file outside beside a Semgrep result", () => {
    const { target, outside } = folders();
    write(join(target, "d", "f.ts"), "const insidevalue = req.query.q;\n");
    write(join(outside, "d", "f.ts"), "const beyondvalue = req.query.q;\n");
    plantSteppingLink(target, outside, "d", "linked");
    const [result] = annotateSemgrepResults(target, [{ check_id: "r", path: "linked/f.ts", start: { line: 1, col: 1 }, end: { line: 1, col: 2 }, extra: { message: "m", lines: "" } }] as never);
    expect(JSON.stringify(result)).not.toMatch(/insidevalue|beyondvalue/);
  });

  it("refuses an encryption-boundary reference to a file outside", () => {
    const { base, target } = fileOutside();
    const manifest = join(base, "boundaries.json");
    write(manifest, JSON.stringify([{ schema: "public", table: "t", column: "c", path: "out", sha256: createHash("sha256").update("export const inside = 1;\n").digest("hex"), line: 1 }]));
    expect(reviewSourceEncryptionBoundaries({ sourceRoot: target, boundaryManifest: manifest })).toContain("Source encryption boundaries unassessed");
  });

  // The check is part of the script the containment observer runs inside its container, so the line itself is run here.
  it("refuses a command folder that leads into the writable root", () => {
    const { base, target: root } = folders();
    const spelled = join(base, "bin");
    mkdirSync(join(root, "tools"));
    mkdirSync(join(spelled, "tools"), { recursive: true });
    const folder = plantSteppingLink(spelled, root, "tools");
    const line = readFileSync(join(REPO_ROOT, "src", "readiness-process-containment.ts"), "utf8").split("\n").find((text) => text.includes("const imagePath="))!;
    const rootOwned = { ...fs, statSync: (at: string) => Object.assign(fs.lstatSync(at), { uid: 0, mode: 0o40755 }) };
    expect(() => runInNewContext(`${line}\nimagePath(folder,true)`, { fs: rootOwned, path, q: { root: fs.realpathSync.native(root) }, dir: "/.harvey", folder, Error })).toThrow();
  });

});

// Each row is bounded by the engine's script timeout, so a walk that does not finish fails the row and the run goes on.
describe("a walk completes over linked entries (GitLab #3378)", () => {
  const paired = (): string => {
    const { target } = folders();
    write(join(target, "package.json"), JSON.stringify({ workspaces: ["packages/*"] }));
    for (const name of ["one", "two"]) write(join(target, "packages", name, "package.json"), JSON.stringify({ name }));
    plantLinkPair(join(target, "packages"), join(target, "x"));
    return target;
  };

  it("lists the workspaces", () => {
    const target = paired();
    expect(finishes(() => discoverWorkspaceInventory(target)).packages.map((entry) => entry.dir)).toEqual(expect.arrayContaining([".", "packages/one", "packages/two"]));
  });

  it("inventories the residual scope", () => {
    const target = paired();
    expect(finishes(() => buildResidualScopeInventory(target, { revision: "r", generatedAt: "2026-12-23T00:00:00.000Z" }))).toBeDefined();
  });
});
