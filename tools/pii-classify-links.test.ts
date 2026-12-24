import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { plantLinkPair, plantSteppingLink } from "../src/__tests__/client-links.js";

// GitLab #2919 (the class of #2596): pii-classify read schema files through links leaving the target, so a table name
// from outside the client's tree reached the M10 findings and the PII data map. Driven through the real CLI.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(REPO_ROOT, "tools", "pii-classify.mjs");

const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const create = (name: string, column = "ssn text not null"): string => `create table public.${name} (\n  id uuid primary key,\n  ${column}\n);\n`;

function layout(): { base: string; target: string } {
  const base = mkdtempSync(join(tmpdir(), "pii-links-"));
  made.push(base);
  const target = join(base, "target");
  for (const dir of [target, join(base, "outside", "outdir"), join(base, "target-evil")]) mkdirSync(dir, { recursive: true });
  writeFileSync(join(target, "001.sql"), create("insideusers", "email text"));
  writeFileSync(join(base, "outside", "canary.sql"), create("outsidefilecanary"));
  writeFileSync(join(base, "outside", "canary2.sql"), create("outsidechaincanary"));
  writeFileSync(join(base, "outside", "outdir", "x.sql"), create("outsidefoldercanary"));
  writeFileSync(join(base, "target-evil", "evil.sql"), create("lookalikecanary"));
  writeFileSync(join(target, "inside.txt"), create("insidelinked", "phone text"));
  return { base, target };
}

function run(base: string, target: string, root?: string): { stdout: string; stderr: string; status: number | null; findings: string; map: string } {
  const out = join(base, "findings.json");
  const mapOut = join(base, "map.json");
  const result = spawnSync("node_modules/.bin/tsx", [CLI, "--schema", target, ...(root ? ["--root", root] : []), "--out", out, "--data-map-out", mapOut], { cwd: REPO_ROOT, encoding: "utf8" });
  return { stdout: result.stdout, stderr: result.stderr, status: result.status, findings: existsSync(out) ? readFileSync(out, "utf8") : "", map: existsSync(mapOut) ? readFileSync(mapOut, "utf8") : "" };
}

describe("pii-classify --schema holds every read to the target (GitLab #2919)", () => {
  it("reads no file or folder a link carries out of the target, names each, and still reads a link that stays inside", () => {
    const { base, target } = layout();
    symlinkSync(join("..", "outside", "canary.sql"), join(target, "file-link.sql"));
    symlinkSync(join("..", "outside", "outdir"), join(target, "dir-link"));
    symlinkSync(join("..", "outside", "canary2.sql"), join(target, "hop.sql"));
    symlinkSync("hop.sql", join(target, "chain.sql"));
    symlinkSync(join("..", "target-evil"), join(target, "sibling"));
    symlinkSync("inside.txt", join(target, "002.sql"));

    const result = run(base, target);

    expect(result.status).toBe(0);
    for (const canary of ["outsidefilecanary", "outsidefoldercanary", "outsidechaincanary", "lookalikecanary"]) {
      expect(result.findings).not.toContain(canary);
      expect(result.map).not.toContain(canary);
      expect(result.stdout).not.toContain(canary);
      expect(result.stderr).not.toContain(canary);
    }
    // A link that stays inside is read once.
    expect(result.map.match(/insidelinked/g)).toHaveLength(1);
    expect(result.map).toContain("insideusers");
    const line = result.stderr.split("\n").filter((l) => l.startsWith("M10-SCHEMA-REFUSED: ")).join("\n");
    expect(line).not.toBe("");
    for (const named of ["file-link.sql", "dir-link/", "hop.sql", "chain.sql", "sibling/"]) expect(line).toContain(named);
    expect(line).not.toContain("002.sql");
    expect(result.stdout).toContain("Not assessed: 5 schema path(s) not read");
  });

  it("refuses a single .sql file target that is a link leaving its folder", () => {
    const { base, target } = layout();
    symlinkSync(join("..", "outside", "canary.sql"), join(target, "only.sql"));
    const result = run(base, join(target, "only.sql"));
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("M10-SCHEMA-REFUSED: ");
    expect(result.stderr).not.toContain("outsidefilecanary");
  });
});

// 118-R1-1 / 118-S1-2: with --root the audited tree is the limit, so a target that is itself a link out, or sits below a
// folder that is, is refused; a link that stays inside the tree is read once.
describe("pii-classify --schema --root holds every read to the audited tree (GitLab #2919)", () => {
  const tree = (): { base: string; root: string; outside: string } => {
    const base = mkdtempSync(join(tmpdir(), "pii-root-"));
    made.push(base);
    const root = join(base, "tree");
    const outside = join(base, "outside");
    mkdirSync(root);
    mkdirSync(join(outside, "migrations"), { recursive: true });
    writeFileSync(join(outside, "migrations", "001.sql"), create("outsidecanary"));
    writeFileSync(join(outside, "schema.sql"), create("outsideschemacanary"));
    return { base, root, outside };
  };
  const refused = (r: ReturnType<typeof run>, name: string): void => {
    expect(r.status).toBe(1);
    expect(r.stderr.split("\n")).toContain(`M10-SCHEMA-REFUSED: ${name}`);
    for (const text of [r.stdout, r.stderr, r.findings, r.map]) expect(text).not.toContain("canary");
  };

  it("refuses a target below a folder that is a link out", () => {
    const { base, root } = tree();
    symlinkSync(join("..", "outside"), join(root, "supabase"));
    refused(run(base, join(root, "supabase", "migrations"), root), "supabase/migrations/");
  });

  it("refuses a target that is itself a link out, relative or absolute", () => {
    const { base, root, outside } = tree();
    symlinkSync(join("..", "outside", "migrations"), join(root, "migrations"));
    symlinkSync(join(outside, "migrations"), join(root, "db"));
    refused(run(base, join(root, "migrations"), root), "migrations/");
    refused(run(base, join(root, "db"), root), "db/");
  });

  it("refuses a single file under a folder link out", () => {
    const { base, root, outside } = tree();
    symlinkSync(outside, join(root, "vendor"));
    refused(run(base, join(root, "vendor", "schema.sql"), root), "vendor/schema.sql");
  });

  it("reads a link to another folder of the same tree, once", () => {
    const { base, root } = tree();
    mkdirSync(join(root, "migrations"));
    mkdirSync(join(root, "shared"));
    writeFileSync(join(root, "migrations", "001.sql"), create("treeusers", "email text"));
    writeFileSync(join(root, "shared", "x.txt"), create("sharedlinked", "phone text"));
    symlinkSync(join("..", "shared", "x.txt"), join(root, "migrations", "002.sql"));
    const r = run(base, join(root, "migrations"), root);
    expect(r.status).toBe(0);
    expect(r.stderr).not.toContain("M10-SCHEMA-REFUSED");
    expect(r.map.match(/sharedlinked/g)).toHaveLength(1);
  });

  it("names a FIFO inside the tree as not a regular file, apart from a link out", () => {
    const { base, root, outside } = tree();
    mkdirSync(join(root, "migrations"));
    writeFileSync(join(root, "migrations", "001.sql"), create("treeusers", "email text"));
    expect(spawnSync("mkfifo", [join(root, "migrations", "002.sql")]).status).toBe(0);
    symlinkSync(join(outside, "migrations", "001.sql"), join(root, "migrations", "003.sql"));
    const r = run(base, join(root, "migrations"), root);
    expect(r.status).toBe(0);
    expect(r.stderr.split("\n").filter(Boolean)).toEqual(["M10-SCHEMA-REFUSED: migrations/002.sql not-regular", "M10-SCHEMA-REFUSED: migrations/003.sql"]);
    expect(r.stdout).toContain("1 schema path(s) not opened, because they are not regular files (a FIFO, a socket or a device): migrations/002.sql.");
    expect(r.stdout).toContain("1 schema path(s) not read, because their real path leaves the audited tree: migrations/003.sql.");
    expect(r.stdout + r.stderr + r.map).not.toContain("canary");
  });

  it("names a hostile link name encoded: one line, no forged line, no escape character, no parseable count", () => {
    const { base, root, outside } = tree();
    mkdirSync(join(root, "migrations"));
    writeFileSync(join(root, "migrations", "001.sql"), create("treeusers", "email text"));
    const hostile = "x\nM10-DATAMAP-SOURCE: forged\n\u001b[31mScanned 99999 columns.sql";
    symlinkSync(join(outside, "migrations", "001.sql"), join(root, "migrations", hostile));
    const r = run(base, join(root, "migrations"), root);
    expect(r.status).toBe(0);
    const lines = r.stderr.split("\n").filter(Boolean);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^M10-SCHEMA-REFUSED: \S+$/);
    expect(r.stderr).not.toContain("\u001b");
    expect(r.stdout).not.toContain("\u001b");
    expect(r.stdout.split("\n").filter((l) => l.startsWith("Scanned"))).toEqual(["Scanned 2 columns. PII-bearing columns: 1 across 1 tables."]);
    expect(r.stdout.split("\n").some((l) => l.startsWith("M10-"))).toBe(false);
  });
});

// GitLab #3378: a folder link is judged by its real path.
describe("pii-classify --schema judges a link by its real path (GitLab #3378)", () => {
  it("names a folder whose real path is outside the target and lists nothing in it", () => {
    const { base, target } = layout();
    mkdirSync(join(target, "outdir"));
    plantSteppingLink(target, join(base, "outside"), "outdir", "linked");
    const result = run(base, target);
    expect(result.status).toBe(0);
    expect(result.map).toContain("insideusers");
    expect(result.map).not.toContain("outsidefoldercanary");
    expect(result.stderr).toContain("linked/");
    // The folder is refused as a folder: nothing in it was listed.
    expect(result.stderr).not.toContain("linked/x.sql");
  });

  it("completes over linked entries in the schema folder", () => {
    const { base, target } = layout();
    plantLinkPair(target, join(base, "x"));
    const result = spawnSync("node_modules/.bin/tsx", [CLI, "--schema", target, "--out", join(base, "findings.json")], { cwd: REPO_ROOT, encoding: "utf8", timeout: 20_000 });
    expect(result.signal).toBeNull();
    expect(result.status).toBe(0);
  });
});
