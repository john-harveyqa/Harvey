import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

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

function run(base: string, target: string): { stdout: string; stderr: string; status: number | null; findings: string; map: string } {
  const out = join(base, "findings.json");
  const mapOut = join(base, "map.json");
  const result = spawnSync("node_modules/.bin/tsx", [CLI, "--schema", target, "--out", out, "--data-map-out", mapOut], { cwd: REPO_ROOT, encoding: "utf8" });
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
    const line = result.stderr.split("\n").find((l) => l.startsWith("M10-SCHEMA-REFUSED: "));
    expect(line).toBeDefined();
    for (const named of ["file-link.sql", "dir-link/", "hop.sql", "chain.sql", "sibling/"]) expect(line).toContain(named);
    expect(line).not.toContain("002.sql");
    expect(result.stdout).toContain("Not assessed: 5 schema link(s) not read");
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
