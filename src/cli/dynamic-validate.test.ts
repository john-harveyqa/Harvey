// #1446 — real-CLI guards for dynamic-validate's operator seed flags. The CLI is spawned (not
// imported) because the defect lived in its top-level control flow: the Prisma branch exited before
// the flags were read, and a malformed contracts file escaped as an uncaught throw.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildActiveExploitInput } from "../pentest/active-exploit-input.js";

const REPO_ROOT = join(import.meta.dirname, "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "dynamic-validate.ts");

let root: string;
let prismaTarget: string;
let supabaseTarget: string;
let validContracts: string;
let badContracts: string;
let notJson: string;
let upstream: string;
let badUpstream: string;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-dynval-flags-"));
  prismaTarget = join(root, "prisma-app");
  mkdirSync(join(prismaTarget, "prisma"), { recursive: true });
  writeFileSync(join(prismaTarget, "prisma", "schema.prisma"), "datasource db { provider = \"postgresql\" url = env(\"DATABASE_URL\") }\n");
  supabaseTarget = join(root, "supabase-app");
  mkdirSync(join(supabaseTarget, "supabase", "migrations"), { recursive: true });
  validContracts = join(root, "valid.json");
  writeFileSync(validContracts, JSON.stringify({ webhookContracts: [] }));
  badContracts = join(root, "bad.json");
  writeFileSync(badContracts, JSON.stringify({ webhookContracts: [{ version: 1, id: "stripe-invoice" }] }));
  notJson = join(root, "notjson.json");
  writeFileSync(notJson, "{ not json");
  upstream = join(root, "upstream.json");
  writeFileSync(upstream, JSON.stringify(buildActiveExploitInput([], { producer: "test", tool: "test", sourceRevision: "abc123" })));
  badUpstream = join(root, "bad-upstream.json");
  writeFileSync(badUpstream, JSON.stringify({ version: 0 }));
});

afterAll(() => rmSync(root, { recursive: true, force: true }));

function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, ["--import", "tsx", CLI, ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 45_000 });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

describe("dynamic-validate Prisma path refuses flags it cannot honour", () => {
  it("refuses --webhook-contracts naming the flag, exit 2", () => {
    const r = run([prismaTarget, "--webhook-contracts", validContracts]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/refusing --webhook-contracts .*not supported on the Prisma path/);
    expect(r.stdout).not.toMatch(/verdict/);
  });

  it("refuses --upstream-findings naming the flag, exit 2", () => {
    const r = run([prismaTarget, "--upstream-findings", upstream]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/refusing --upstream-findings .*not supported on the Prisma path/);
  });

  it("still assesses a Prisma target when neither flag is given", () => {
    const r = run([prismaTarget]);
    expect(r.stdout).toMatch(/Prisma path/);
    expect(r.stderr).not.toMatch(/refusing/);
  });
});

// GitLab #3014 (165-R3-2): one service-credential contract describes one app, so a target with several Supabase projects refuses the flag
// by name before any stand-up work, and the same target without the flag is assessed as before.
describe("dynamic-validate refuses a service-credential contract on a multi-project target", () => {
  it("refuses the flag naming it, exit 2, and assesses the target without it", () => {
    const mono = join(root, "mono");
    for (const app of ["a", "b"]) {
      mkdirSync(join(mono, "apps", app, "supabase", "migrations"), { recursive: true });
      writeFileSync(join(mono, "apps", app, "supabase", "migrations", "0001_init.sql"), "create table public.items (id uuid primary key, tenant_id uuid not null);\n");
    }
    const contract = join(root, "service-credential.json");
    writeFileSync(contract, JSON.stringify({ version: 1, serviceCredentialContracts: [{ id: "keys", header: "x-api-key", scheme: "plain", store: { table: "items", column: "key", tenantColumn: "tenant_id" }, routes: [{ route: "/api/items", methods: ["GET"] }] }] }));
    const refused = run([mono, "--service-credential-contract", contract]);
    expect(refused.status).toBe(2);
    expect(refused.stderr).toMatch(/refusing --service-credential-contract .*holds 2 Supabase projects/);
    expect(refused.stdout).not.toMatch(/verdict/);
    const plain = run([mono]);
    expect(plain.stderr).not.toMatch(/refusing/);
    expect(plain.stdout).toMatch(/verdict/);
  });
});

describe("dynamic-validate admits seed files before any clone or stand-up", () => {
  it("refuses a malformed contracts file naming file and index/field, exit 2, no stack", () => {
    const r = run([supabaseTarget, "--webhook-contracts", badContracts]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(`refusing --webhook-contracts ${badContracts}`);
    expect(r.stderr).toMatch(/webhookContracts\[0\] \(stripe-invoice\) is missing/);
    expect(r.stderr).not.toMatch(/\n\s+at /);
  });

  it("keeps the upstream-findings admission refusal on the same exit-2 shape", () => {
    const r = run([supabaseTarget, "--upstream-findings", badUpstream]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(`refusing --upstream-findings ${badUpstream}`);
  });

  it("refuses unparseable JSON the same way", () => {
    const r = run([supabaseTarget, "--webhook-contracts", notJson]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(`refusing --webhook-contracts ${notJson}`);
    expect(r.stderr).not.toMatch(/\n\s+at /);
  });

  it("refuses before cloning a URL target (the missing --pin check comes later)", () => {
    const r = run(["https://github.com/example/example", "--webhook-contracts", badContracts]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("refusing --webhook-contracts");
    expect(r.stderr).not.toMatch(/--pin/);
  });

  it("refuses a seed flag given without a value instead of reading it as absent", () => {
    const r = run([supabaseTarget, "--webhook-contracts"]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("given no value: --webhook-contracts");
  });

  // GitLab #1582 — a bare --retain-probe-outputs must not silently drop the retention it asked for.
  it("refuses --retain-probe-outputs given without a directory", () => {
    const r = run([supabaseTarget, "--retain-probe-outputs", "--execute"]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("given no value: --retain-probe-outputs");
  });

  // GitLab #2164 — the request bound reaches every spawned pentest.ts mode, so a value that would make
  // each probe's request wait for nothing, or not at all, is refused before any clone or stand-up.
  it.each(["0", "-5", "1.5", "abc", "30s", "1e3"])("refuses --request-timeout-ms %s", (value) => {
    const r = run([supabaseTarget, "--request-timeout-ms", value]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(`refusing --request-timeout-ms ${value}: expects a positive whole number of milliseconds`);
  });

  it("refuses --request-timeout-ms given without a value, and admits a positive whole number", () => {
    const bare = run([supabaseTarget, "--request-timeout-ms"]);
    expect(bare.status).toBe(2);
    expect(bare.stderr).toContain("given no value: --request-timeout-ms");
    // Assess-only run: the flag parses and nothing is stood up.
    const ok = run([supabaseTarget, "--request-timeout-ms", "45000"]);
    expect(ok.stderr).not.toContain("--request-timeout-ms");
  });

  // GitLab #2449 (438-R5-1): --checkout-root, quality-scan's flag, is the outer limit of the sandboxed install's copy on
  // both stand-up paths. One that does not hold the target is refused before any stand-up, as quality-scan refuses it;
  // so is one beside a URL target, which is cloned on its own. One that holds the target is admitted.
  it.each([["Prisma", () => prismaTarget], ["Supabase", () => supabaseTarget]] as const)("refuses a --checkout-root that does not hold the %s target, and admits one that does", (_path, target) => {
    const elsewhere = run([target(), "--checkout-root", supabaseTarget === target() ? prismaTarget : supabaseTarget]);
    expect(elsewhere.status).toBe(2);
    expect(elsewhere.stderr).toContain("--checkout-root must be a folder that holds the target");
    expect(elsewhere.stdout).not.toMatch(/verdict/);
    const holding = run([target(), "--checkout-root", root]);
    expect(holding.stderr).not.toContain("--checkout-root");
    expect(holding.stdout).toMatch(/verdict/);
  });

  it("refuses --checkout-root beside a URL target, and given without a value", () => {
    const url = run(["https://github.com/example/example", "--checkout-root", root]);
    expect(url.status).toBe(2);
    expect(url.stderr).toContain("refusing --checkout-root: names a local checkout");
    const bare = run([supabaseTarget, "--checkout-root"]);
    expect(bare.status).toBe(2);
    expect(bare.stderr).toContain("given no value: --checkout-root");
  });

  // GitLab #2954: a supabase/migrations that is a link out of the audited tree is a NO-GO naming it as present and not read,
  // and an --execute run writes the not-assessed record the M2 row reads, before any stand-up. With --checkout-root the
  // tree is the checkout: the same link, pointing into the checkout, is read.
  it("refuses a linked-out migrations folder by name, records it for the M2 row, and reads one that stays in the checkout", () => {
    const outside = join(root, "outside-migrations");
    mkdirSync(outside, { recursive: true });
    writeFileSync(join(outside, "0001_outside.sql"), "create table outside_canary_rows (id uuid primary key);\n");
    const linked = join(root, "linked-app");
    mkdirSync(join(linked, "supabase"), { recursive: true });
    symlinkSync(outside, join(linked, "supabase", "migrations"));
    const out = join(root, "linked-out");
    const r = run([linked, "--execute", "--out", out]);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("verdict:  NO-GO (none)");
    expect(r.stdout).toContain("  not read: supabase/migrations/ (present, a link that leaves the audited tree, not read)\n");
    expect(existsSync(join(out, "M2.not-assessed.json"))).toBe(true);
    const record = JSON.parse(readFileSync(join(out, "M2.not-assessed.json"), "utf8")) as { reason: string };
    expect(record.reason).toContain("supabase/migrations/ (present, a link that leaves the audited tree, not read)");
    expect(`${r.stdout}${record.reason}`).not.toContain("outside_canary_rows");
    const held = run([linked, "--checkout-root", root]);
    expect(held.stdout).toContain("verdict:  GO");
    expect(held.stdout).not.toContain("not read:");
  });

  // GitLab #1644 scope addition: the hand-rolled parser ignored all three of these and exited 0.
  it("refuses an `=`-joined flag, a typo'd flag and a repeated value flag", () => {
    const joined = run([prismaTarget, `--webhook-contracts=${validContracts}`]);
    expect({ status: joined.status, named: joined.stderr.includes("--webhook-contracts=") }).toEqual({ status: 2, named: true });
    const typo = run([supabaseTarget, "--webhook-contract", validContracts]);
    expect({ status: typo.status, named: typo.stderr.includes("Unrecognized flag: --webhook-contract\n") }).toEqual({ status: 2, named: true });
    const twice = run([supabaseTarget, "--webhook-contracts", validContracts, "--webhook-contracts", badContracts]);
    expect(twice.status).toBe(2);
    expect(twice.stderr).toContain("Repeated value flag: --webhook-contracts");
  });
});
