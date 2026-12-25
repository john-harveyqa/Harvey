// GitLab #3532: the M1, M4, M8 and M10 client text of one real run over a target whose linked files and folders are named
// like credentials, read from the findings document, the SARIF and the rendered report.
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Finding } from "./findings.js";
import { CREDENTIAL_SHAPED_NAME } from "./withheld-names.js";
import { renderReport } from "../report-template/render.mjs";

const VALUE = "Zq9fakeValue1234";
const SECRET = ["password", VALUE].join("=");
const WITHHELD = CREDENTIAL_SHAPED_NAME.slice(0, -1);

const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-withheld-run-")));
const target = join(base, "target");
const outside = join(base, "outside");
const put = (path: string, text: string): void => { mkdirSync(join(path, ".."), { recursive: true }); writeFileSync(path, text); };

interface Delivered { document: { findings: Finding[]; coverage: { module: string; reason?: string }[] }; raw: string; sarif: string; html: string }
let delivered: Delivered;

beforeAll(async () => {
  put(join(target, "package.json"), JSON.stringify({ name: "t", version: "1.0.0", dependencies: { next: "15.0.0", "@supabase/supabase-js": "2.0.0" } }));
  put(join(target, "src", "a.ts"), "export const a = 1;\n");
  put(join(target, "supabase", "migrations", "0001.sql"), "create table public.users(id int, email text);\n");
  put(join(target, `${SECRET}-dir`, `${SECRET}.sql`), "create table public.z(id int, phone text);\n");
  put(join(outside, "s.sql"), "create table public.t2(id int, ssn text);\n");
  symlinkSync(outside, join(target, SECRET));
  symlinkSync(join(outside, "s.sql"), join(target, "src", `${SECRET}.ts`));
  symlinkSync(join(outside, "s.sql"), join(target, "src", `${SECRET}9.ts`));
  symlinkSync(join(outside, "s.sql"), join(target, "supabase", "migrations", `${SECRET}.sql`));
  const out = join(base, "engagement.json");
  const sarif = join(base, "findings.sarif");
  const root = fileURLToPath(new URL("..", import.meta.url));
  // The run exits non-zero when a module is not assessed; its exports are what is read here.
  await new Promise<void>((done) => {
    execFile(join(root, "tools", "harvey-tsx"), [join(root, "src", "cli", "run-audit.ts"), target, "--findings-out", out, "--sarif-out", sarif], { cwd: root, maxBuffer: 1 << 26 }, () => done());
  });
  const raw = readFileSync(out, "utf8");
  const document = JSON.parse(raw) as Delivered["document"];
  const htmlPath = join(base, "report.html");
  await renderReport(document as never, { htmlPath });
  delivered = { document, raw, sarif: readFileSync(sarif, "utf8"), html: readFileSync(htmlPath, "utf8") };
}, 600_000);
afterAll(() => rmSync(base, { recursive: true, force: true }));

const evidence = (id: string): string => delivered.document.findings.find((f) => f.id === id)?.evidence ?? "";
const reason = (module: string): string => delivered.document.coverage.find((r) => r.module === module)?.reason ?? "";

describe("a linked name that looks like a credential reaches no client document (GitLab #3532)", () => {
  it.each(["M1-ALIAS-00", "M1-SQL-SCOPE-00", "M10-ALIAS-00"])("%s still says there is one, without the name", (id) => {
    expect(evidence(id)).toContain(WITHHELD);
    expect(evidence(id)).not.toContain(VALUE);
  });

  it.each(["M4", "M8", "M10"])("the %s coverage row", (module) => {
    expect(reason(module)).toContain(WITHHELD);
    expect(reason(module)).not.toContain(VALUE);
  });

  it("the findings document, the SARIF and the rendered report hold the value nowhere", () => {
    for (const text of [delivered.raw, delivered.sarif, delivered.html]) expect(text).not.toContain(VALUE);
  });

  it("two such links in one folder stay two entries", () => {
    expect(evidence("M1-ALIAS-00")).toContain(`src/${WITHHELD}, number 1 of 2 such names`);
    expect(evidence("M1-ALIAS-00")).toContain(`src/${WITHHELD}, number 2 of 2 such names`);
  });
});
