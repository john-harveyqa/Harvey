import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { auditContextDigest, beginFreshAuditContext } from "./audit-context.js";
import { diffAgainstBaseline } from "./audit-diff.js";
import { assembleEngagementDocument, scopeFollowingReport } from "./audit-report.js";
import { validateFindings, type AuditContext, type ReportMeta } from "./findings.js";
import { createProducerExecutionReceipt } from "./producer-execution-receipt.js";
import { redactHeldKeepingNames } from "./audit-runners.js";
import { toSarif } from "./sarif.js";
import { relativizeRunPaths } from "./terminal-text.js";

const roots: string[] = [];
afterEach(() => { vi.unstubAllEnvs(); roots.splice(0).forEach((root) => rmSync(root, { recursive: true, force: true })); });
function fixture() {
  const root = mkdtempSync(join(tmpdir(), "harvey-fresh-context-"));
  roots.push(root);
  const target = join(root, "target");
  const engineRoot = join(root, "engine");
  mkdirSync(target); mkdirSync(join(engineRoot, "src"), { recursive: true });
  writeFileSync(join(target, "app.ts"), "export const n = 1;");
  writeFileSync(join(engineRoot, "src", "scanner.ts"), "export const version = 1;");
  return { root, target, engineRoot, configuration: { connected: false } };
}
function complete(capture: ReturnType<typeof beginFreshAuditContext>): AuditContext {
  for (const module of AUDIT_MODULES) capture.observeModule(module, [{ kind: "examined", unitsExamined: 1, scope: "fixture files", detail: "Executed in-process fixture", findings: [] }]);
  return capture.finish([]);
}
const kind = (a: AuditContext, b: AuditContext) => diffAgainstBaseline([], [], { priorContext: a, currentContext: b }).comparison;

describe("fresh audit execution context", () => {
  it("binds non-Git source bytes and distinguishes independent runs from a checkpoint", () => {
    const options = fixture();
    const a = complete(beginFreshAuditContext(options));
    const b = complete(beginFreshAuditContext(options));
    expect(a.engagementId).not.toBe(b.engagementId);
    expect(a.target).toEqual(b.target);
    expect(a.scopeComplete).toBe(true);
    const reference = JSON.parse(readFileSync(new URL("../report-template/findings.atc.json", import.meta.url), "utf8"));
    expect(validateFindings({ ...reference, auditContext: a }).errors).toEqual([]);
    expect(kind(a, b).kind).toBe("same-source");
    expect(kind(a, a).kind).toBe("same-run-checkpoint");
    writeFileSync(join(options.target, "app.ts"), "export const n = 2;");
    const changed = complete(beginFreshAuditContext(options));
    expect(changed.target.revision).not.toBe(a.target.revision);
    expect(kind(a, changed).kind).toBe("source-change");
    writeFileSync(join(options.engineRoot, "src", "scanner.ts"), "export const version = 2;");
    expect(kind(changed, complete(beginFreshAuditContext(options))).kind).toBe("tool-change");
  });

  it("includes dirty and untracked bytes alongside the observed Git revision", () => {
    const options = fixture();
    mkdirSync(join(options.target, ".git"));
    writeFileSync(join(options.target, ".git", "HEAD"), "a".repeat(40));
    const prior = complete(beginFreshAuditContext(options));
    writeFileSync(join(options.target, "untracked.ts"), "export const dirty = true;");
    const current = complete(beginFreshAuditContext(options));
    expect(prior.provenance?.target.gitRevision).toBe("a".repeat(40));
    expect(current.provenance?.target.gitRevision).toBe(prior.provenance?.target.gitRevision);
    expect(current.target.revision).not.toBe(prior.target.revision);
  });

  it("supports internal aliases and explicitly limits dangling, external and cyclic aliases", () => {
    const options = fixture();
    symlinkSync("app.ts", join(options.target, "alias.ts"));
    expect(complete(beginFreshAuditContext(options)).provenance?.target.complete).toBe(true);
    symlinkSync("missing.ts", join(options.target, "dangling.ts"));
    writeFileSync(join(options.root, "outside.ts"), "export const external = 1;");
    symlinkSync("../outside.ts", join(options.target, "external.ts"));
    symlinkSync(".", join(options.target, "cycle"));
    const context = complete(beginFreshAuditContext(options));
    expect(context.provenance?.target.complete).toBe(false);
    expect(context.scopeComplete).toBe(false);
    expect(context.limitations?.join(" ")).toMatch(/alias|could not be read/);
    expect(kind(context, context).kind).toBe("incompatible");
  });

  it("rejects a raced source or engine as a single comparable revision", () => {
    const options = fixture();
    const capture = beginFreshAuditContext(options);
    writeFileSync(join(options.target, "app.ts"), "changed during scan");
    writeFileSync(join(options.engineRoot, "src", "scanner.ts"), "changed during scan");
    const context = complete(capture);
    expect(context.provenance?.target.stable).toBe(false);
    expect(context.provenance?.engine.stable).toBe(false);
    expect(kind(context, context).limitations.join(" ")).toContain("changed during execution");
  });

  it("binds outside schema bytes and keeps historical, missing and changing inputs incomplete", () => {
    const options = fixture();
    const path = join(options.root, "schema.sql");
    writeFileSync(path, "create table a(id int);");
    const prior = complete(beginFreshAuditContext({ ...options, inputs: [{ role: "schema", path }] }));
    writeFileSync(path, "create table a(id text);");
    const current = complete(beginFreshAuditContext({ ...options, inputs: [{ role: "schema", path }] }));
    expect(current.target).toEqual(prior.target);
    expect(kind(prior, current).kind).toBe("scope-change");
    for (const input of [{ role: "historical", path, historical: true }, { role: "missing", path: join(options.root, "missing") }]) {
      const context = complete(beginFreshAuditContext({ ...options, inputs: [input] }));
      expect(context.scopeComplete).toBe(false);
      expect(context.provenance?.inputBindings[0]?.complete).toBe(false);
    }
    const capture = beginFreshAuditContext({ ...options, inputs: [{ role: "schema", path }] });
    writeFileSync(path, "changed during scan");
    expect(complete(capture).scopeComplete).toBe(false);
  });

  it("preserves measured partial populations and avoids accepting launcher versions as scanner identity", () => {
    const options = fixture();
    const capture = beginFreshAuditContext(options);
    capture.observeModule("M7", [{ kind: "examined", unitsExamined: 7, scope: "source files", detail: "static scan", findings: [], reason: "Connected database was not assessed." }]);
    capture.observeCommand("missing-scanner", undefined, { PATH: "" });
    const context = capture.finish([]);
    expect(context.provenance?.moduleObservations[0]).toMatchObject({ module: "M7", unitsExamined: 7 });
    expect(context.provenance?.producerIdentityComplete).toBe(false);
    expect(context.scopeComplete).toBe(false);
    expect(context.limitations?.join(" ")).toContain("nested scanner");
    expect(kind(context, { ...context, engagementId: "later" }).limitations.join(" ")).toContain("Connected database was not assessed");
  });

  it("accepts only the execution owner's context and keeps operator assertions out of assembly", () => {
    const observed = complete(beginFreshAuditContext(fixture()));
    const meta = { auditContext: { ...observed, engagementId: "operator-forgery" } } as ReportMeta;
    const unbound = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [], meta);
    expect(unbound.auditContext).toBeUndefined();
    expect(unbound.meta.auditContext).toBeUndefined();
    const bound = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [], meta, undefined, undefined, undefined, observed);
    // GitLab #3232: the empty recording leaves every module unrun, so the flag follows that ledger and nothing else changes.
    const held = scopeFollowingReport(observed, bound.coverage!);
    expect(held).toEqual({ ...observed, scopeComplete: false, limitations: expect.arrayContaining(observed.limitations ?? []) });
    expect(bound.auditContext).toEqual(held);
    expect(bound.meta.auditContext).toEqual(held);
  });

  // GitLab #2233: an inventory gap reason reaches the client as a Scope limitation row of the rendered report. A file
  // under a TanStack route folder whose path repeats the names of the folders above the target is named there (round
  // 5 withheld it), and a compiler message whose path argument runs on over its own words is withheld whole.
  it("names a client path through the operator's folder names in the rendered report and withholds a run-on argument", () => {
    const { target, engineRoot, configuration } = fixture();
    const real = realpathSync(target);
    const route = join("src", "routes", "{-$locale}", ...real.split("/").filter(Boolean).slice(0, 2));
    const runOn = join(real, "x' is not under 'rootDir' '", ...real.split("/").filter(Boolean));
    mkdirSync(join(real, "web"));
    writeFileSync(join(real, "web", "package.json"), "{\"name\":\"web\"}\n");
    writeFileSync(join(real, "web", "tsconfig.json"), JSON.stringify({ extends: `./${route}/base.json` }));
    mkdirSync(runOn, { recursive: true });
    writeFileSync(join(runOn, "y.ts"), "export const y = 1;\n");
    mkdirSync(join(real, "src"));
    writeFileSync(join(real, "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(real, "tsconfig.json"), JSON.stringify({ compilerOptions: { rootDir: "src", outDir: "dist" }, include: ["**/*.ts"], exclude: ["web"] }));
    writeFileSync(join(real, "package.json"), "{\"name\":\"t\",\"workspaces\":[\"web\"]}\n");
    const context = complete(beginFreshAuditContext({ target, engineRoot, configuration }));
    const meta = { client: "C", subtitle: "s", date: "2026-11-27", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" } as ReportMeta;
    const html = buildHtml(assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [], meta, undefined, undefined, undefined, context));
    expect(html).toContain(`<b>Scope limitation</b> Source configuration web/tsconfig.json is unresolved: TypeScript effective configuration is incomplete: Cannot read file 'web/${route}/base.json'.`);
    expect(html).toMatch(/<b>Scope limitation<\/b> Source configuration tsconfig\.json is unresolved: TypeScript effective configuration is incomplete: [^<]*TS6059: detail withheld, because /);
    const limitations = html.match(/<div class="context-limit">.*?<\/div>/gs) ?? [];
    expect(limitations.length).toBeGreaterThan(2);
    for (const row of limitations) expect(row).not.toContain(real);
  });

  it("binds raw scope identities separately from secret-safe display text", () => {
    vi.stubEnv("PUBLIC_URL", "/");
    vi.stubEnv("API_TOKEN", "owned-secret-fixture");
    const capture = beginFreshAuditContext(fixture());
    capture.observeModule("M7", [{ kind: "examined", unitsExamined: 1, scope: "source files", instance: "apps/owned-secret-fixture", detail: "fixture", findings: [] }]);
    const context = capture.finish([]);
    expect(context.provenance?.moduleObservations[0]?.instance).toBe("apps/%5BREDACTED%5D");
    expect(context.provenance?.observedScopesSha256).toBe(auditContextDigest([["M7", "apps/owned-secret-fixture"]]));
    expect(JSON.stringify(context)).not.toContain("owned-secret-fixture");
  });

  // GitLab #1848: the engagement sessions match none of the words above, nor does a DATABASE_URL. Made-up values.
  it.each([["HARVEY_APP_COOKIE_A", "base64-Zq9plainCookieBodyTenantA"], ["DATABASE_URL", "Zq9databaseUrlValue"]])("keeps the value of %s out of an observation", (name, value) => {
    vi.stubEnv(name, value);
    const capture = beginFreshAuditContext(fixture());
    capture.observeModule("M7", [{ kind: "not-assessed", reason: `child printed ${value} and exited`, provenance: "MEASURED", falsifier: "rerun" }]);
    const context = capture.finish([]);
    expect(context.provenance?.moduleObservations[0]?.reason).toBe("child printed [REDACTED] and exited");
    expect(JSON.stringify(context)).not.toContain(value);
  });

  // GitLab #2411: a held value that is a credential's anchor (DB_PASSWORD=password) no longer takes the anchor away
  // from the pattern rules, so the made-up secret after it stays hidden.
  it("hides the secret after a held anchor word in an observation", () => {
    vi.stubEnv("DB_PASSWORD", "password");
    const capture = beginFreshAuditContext(fixture());
    capture.observeModule("M7", [{ kind: "not-assessed", reason: "child printed password=Pr0dS3cretVal and exited", provenance: "MEASURED", falsifier: "rerun" }]);
    const context = capture.finish([]);
    expect(context.provenance?.moduleObservations[0]?.reason).toBe("child printed [REDACTED]=[REDACTED] and exited");
    expect(JSON.stringify(context)).not.toContain("Pr0dS3cretVal");
  });

  // GitLab #2466: the probe reason already kept a project's own name (#2433) when it reached the context, and the context's
  // plain redactor blanked it again, so one report read the name in the coverage table and `[REDACTED]` in the Scope
  // limitation lines and the Module observations Reason column. Made-up values; the local Supabase URL holds `postgres`.
  describe("a held ordinary word in a probe reason (GitLab #2466)", () => {
    const meta = { client: "C", subtitle: "s", date: "2026-12-02", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" } as ReportMeta;
    // Only the audit-context section: the page around it is not what this asserts, and a failure prints the whole string.
    const render = (context: AuditContext): string => {
      const html = buildHtml(assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [], meta, undefined, undefined, undefined, context));
      return html.match(/<section class="audit-context".*?<\/section>/s)?.[0] ?? "";
    };
    const esc = (text: string): string => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
    const limitationRows = (html: string): string[] => html.match(/<div class="context-limit">.*?<\/div>/gs) ?? [];
    function project(folder = "target") {
      const base = fixture();
      const options = { ...base, target: join(base.root, folder) };
      mkdirSync(join(options.target, "src", "lib"), { recursive: true });
      writeFileSync(join(options.target, "src", "lib", "postgres.ts"), "export const postgresClient = 1;\n");
      writeFileSync(join(options.target, "src", "lib", "other.ts"), "export const unrelated = 1;\n");
      vi.stubEnv("SUPABASE_DB_URL", "postgresql://postgres:postgres@127.0.0.1:54322/postgres");
      return options;
    }
    const notAssessed = (reason: string) => [{ kind: "not-assessed" as const, reason, provenance: "MEASURED" as const, falsifier: "rerun" }];

    it("reads the same in the Scope limitation lines and the Module observations Reason column as the runner kept it", () => {
      const capture = beginFreshAuditContext(project());
      capture.observeModule("M8", notAssessed("Surviving mutant in src/lib/postgres.ts:12 (postgresClient)"));
      const html = render(capture.finish([]));
      expect(html).toContain("<b>Reason:</b> Surviving mutant in src/lib/postgres.ts:12 (postgresClient)");
      expect(html).toContain("<b>Scope limitation</b> M8 (.): Surviving mutant in src/lib/postgres.ts:12 (postgresClient)");
      expect(html).not.toContain("[REDACTED]");
    });

    // GitLab #2495: a reason holding a value only this capture holds (a secret-named variable shorter than a held credential)
    // takes the plain redactor, which hides every held word. The quoted-value pass already hides such a value inside a
    // quoted credential, so asking only the current redaction whether the value shows chose the keep-names rule there, and
    // `postgres` printed in the file name where the plain redactor hid it.
    it("takes the plain redactor for a value only it holds, inside a quoted credential too", () => {
      const options = project();
      vi.stubEnv("SHORT_TOKEN", "Zq9e");
      const capture = beginFreshAuditContext(options);
      capture.observeModule("M8", notAssessed(`password="ab Zq9e cd" in src/lib/postgres.ts:12 (postgresClient)`));
      const reason = capture.finish([]).provenance!.moduleObservations[0]!.reason;
      expect(reason).toBe(`password="[REDACTED]" in src/lib/[REDACTED].ts:12 ([REDACTED]Client)`);
    });

    it.each([false, true])("keeps only the names the cited file vouches for when several reasons share one run (reversed: %s)", (reversed) => {
      const reasons: [string, string][] = [
        ["M3", "Surviving mutant in src/lib/postgres.ts:12 (postgresClient)"],
        ["M5", "Surviving mutant in src/lib/other.ts:3 (postgresClient)"],
        ["M8", "postgres exited and src/lib/postgres.ts:9 (postgresClient) failed"],
      ];
      const capture = beginFreshAuditContext(project());
      for (const [module, reason] of reversed ? [...reasons].reverse() : reasons) capture.observeModule(module as "M3", notAssessed(reason));
      const rows = capture.finish([]).provenance!.moduleObservations;
      const reasonOf = (module: string) => rows.find((row) => row.module === module)?.reason;
      expect(reasonOf("M3")).toBe("Surviving mutant in src/lib/postgres.ts:12 (postgresClient)");
      expect(reasonOf("M5")).toBe("Surviving mutant in src/lib/other.ts:3 ([REDACTED]Client)");
      expect(reasonOf("M8")).toBe("[REDACTED] exited and src/lib/postgres.ts:9 (postgresClient) failed");
    });

    // The runner redacts a reason and then writes the target root as `<target>` (recordedReason, trimOut), so the reason a
    // probe hands the context names the file as `<target>/src/lib/postgres.ts`. The context must give the same text back.
    // GitLab #2501: the file cited by its absolute path vouches for `postgresClient`, as its target-relative form does, so
    // the runner keeps the name (it read `[REDACTED]Client` before) and the context, putting the root back, keeps it too.
    it.each([false, true])("gives back a reason the runner wrote under the `<target>` marker and never prints the root (reversed: %s)", (reversed) => {
      const options = project();
      const root = realpathSync(options.target);
      const asRunnerWrites = (text: string) => relativizeRunPaths(redactHeldKeepingNames(text, root), root);
      const reasons: [string, string][] = [
        ["M3", asRunnerWrites(`Surviving mutant in ${root}/src/lib/postgres.ts:12 (postgresClient)`)],
        ["M5", asRunnerWrites(`Surviving mutant in ${root}/src/lib/postgresql-x.ts:3`)],
        ["M8", asRunnerWrites(`postgres failed in ${root}/src/lib/postgres.ts:9`)],
      ];
      expect(reasons.map(([, reason]) => reason)).toEqual([
        "Surviving mutant in <target>/src/lib/postgres.ts:12 (postgresClient)",
        "Surviving mutant in <target>/src/lib/[REDACTED]ql-x.ts:3",
        "[REDACTED] failed in <target>/src/lib/postgres.ts:9",
      ]);
      const capture = beginFreshAuditContext(options);
      for (const [module, reason] of reversed ? [...reasons].reverse() : reasons) capture.observeModule(module as "M3", notAssessed(reason));
      const context = capture.finish([]);
      for (const [module, reason] of reasons) {
        expect(context.provenance!.moduleObservations.find((row) => row.module === module)?.reason).toBe(reason);
        expect(context.limitations).toContain(`${module} (.): ${reason}`);
      }
      const html = render(context);
      expect(html).toContain("<b>Reason:</b> Surviving mutant in &lt;target&gt;/src/lib/postgres.ts:12 (postgresClient)");
      expect(html).toContain("<b>Scope limitation</b> M3 (.): Surviving mutant in &lt;target&gt;/src/lib/postgres.ts:12 (postgresClient)");
      expect(html).not.toContain(root);
    });

    // A checkout folder named with a replacement pattern (`$$`, `$&`, `` $` ``, `$'`) must be written back as itself when the
    // marker is put back for the rule; read as a pattern it spliced other text in and the root was no longer found. The
    // runner's own text is the reference: a quote or backtick in the root splits the name there, so it hides the file name.
    it.each(["acme$$co", "acme$'co", "acme$&co", "acme$`co"])("keeps `<target>` and never prints the root of a checkout folder named %s", (folder) => {
      const options = project(folder);
      const root = realpathSync(options.target);
      const runner = relativizeRunPaths(redactHeldKeepingNames(`Surviving mutant in ${root}/src/lib/postgres.ts:12 (postgresClient)`, root), root);
      expect(runner).toMatch(/^Surviving mutant in <target>\/src\/lib\/(?:postgres|\[REDACTED\])\.ts:12 \(\[REDACTED\]Client\)$/);
      const capture = beginFreshAuditContext(options);
      capture.observeModule("M8", notAssessed(runner));
      const context = capture.finish([]);
      expect(context.provenance!.moduleObservations[0]!.reason).toBe(runner);
      expect(context.limitations).toContain(`M8 (.): ${runner}`);
      const html = render(context);
      const shown = [...limitationRows(html), ...(html.match(/<b>Reason:<\/b>[^<]*/g) ?? [])];
      const mutant = shown.filter((text) => text.includes("Surviving mutant"));
      expect(mutant.length).toBe(2);
      for (const text of mutant) expect(text).toContain(esc(runner));
      for (const text of shown) {
        expect(text).not.toContain(options.root);
        expect(text).not.toContain(root);
        expect(text).not.toContain("acme");
      }
    });

    it("does not print the target root when a held word is part of it", () => {
      const options = project();
      const root = realpathSync(options.target);
      vi.stubEnv("API_TOKEN", "harvey-fresh-context");
      const capture = beginFreshAuditContext(options);
      capture.observeModule("M8", notAssessed(relativizeRunPaths(`Surviving mutant in ${root}/src/lib/postgres.ts:12 (postgresClient)`, root)));
      const context = capture.finish([]);
      expect(context.provenance!.moduleObservations[0]!.reason).toBe("Surviving mutant in <target>/src/lib/[REDACTED].ts:12 ([REDACTED]Client)");
      expect(JSON.stringify([context.provenance!.moduleObservations, context.limitations])).not.toContain("harvey-fresh-context");
    });

    it("does not print the target root when the marker sits where the rewrite would not write it back", () => {
      const options = project();
      const capture = beginFreshAuditContext(options);
      capture.observeModule("M8", notAssessed("Surviving mutant in x<target>/src/lib/postgres.ts:12 (postgresClient)"));
      const reason = capture.finish([]).provenance!.moduleObservations[0]!.reason!;
      expect(reason).toBe("Surviving mutant in x<target>/src/lib/[REDACTED].ts:12 ([REDACTED]Client)");
      expect(reason).not.toContain(realpathSync(options.target));
    });

    it("still hides every held value the plain redactor hid", () => {
      vi.stubEnv("HARVEY_APP_COOKIE_A", "base64-Zq9plainCookieBodyTenantA");
      const capture = beginFreshAuditContext(project());
      capture.observeModule("M8", notAssessed("src/lib/postgres.ts:12 (postgresClient) printed postgresql://postgres:postgres@127.0.0.1:54322/postgres and base64-Zq9plainCookieBodyTenantA"));
      const html = render(capture.finish([]));
      expect(html).not.toContain("base64-Zq9plainCookieBodyTenantA");
      expect(html).not.toContain("54322");
      expect(html).toContain("src/lib/postgres.ts:12 (postgresClient) printed");
      for (const row of limitationRows(html)) expect(row).not.toContain("54322");
    });

    // GitLab #2465 and #2460: a name kept after a long output (stack frames before the citation) and a name only a link into
    // node_modules holds read the same in the coverage table's reason, the Scope limitation lines and the Module
    // observations Reason column. The runner's text is made the way recordedReason makes it.
    it.each([false, true])("agrees with the runner on a name cited after 20 stack frames and one only a dependency link holds (reversed: %s)", (reversed) => {
      const options = project();
      const root = realpathSync(options.target);
      mkdirSync(join(options.target, "node_modules", "pg"), { recursive: true });
      writeFileSync(join(options.target, "node_modules", "pg", "client.js"), "export const postgresPool = 1;\n");
      symlinkSync(join(options.target, "node_modules", "pg", "client.js"), join(options.target, "deplink.js"));
      const asRunnerWrites = (text: string) => relativizeRunPaths(redactHeldKeepingNames(text, root), root);
      const frames = Array.from({ length: 20 }, (_, i) => `at step${i} (node_modules/vitest/dist/chunk-${i}.js:${i + 1}:5)`).join(" ");
      const reasons: [string, string][] = [
        ["M3", asRunnerWrites(`${frames} Error in src/lib/postgres.ts:12 (postgresClient)`)],
        ["M8", asRunnerWrites("at Client (deplink.js:12) postgresPool")],
      ];
      expect(reasons[0]![1]).toContain("src/lib/postgres.ts:12 (postgresClient)");
      expect(reasons[1]![1]).toBe("at Client (deplink.js:12) [REDACTED]Pool");
      const capture = beginFreshAuditContext(options);
      for (const [module, reason] of reversed ? [...reasons].reverse() : reasons) capture.observeModule(module as "M3", notAssessed(reason));
      const context = capture.finish([]);
      const html = render(context);
      for (const [module, reason] of reasons) {
        expect(context.provenance!.moduleObservations.find((row) => row.module === module)?.reason).toBe(reason);
        expect(context.limitations).toContain(`${module} (.): ${reason}`);
        expect(html).toContain(`<b>Reason:</b> ${esc(reason)}`);
        expect(html).toContain(`<b>Scope limitation</b> ${module} (.): ${esc(reason)}`);
      }
    });

    // 432-R1-1: a checkout under a folder named like a dependency folder is still the project; the context puts the root
    // back before it redacts, so the folders above the root must not be judged there either.
    it.each(["Vendor/app", "Pods/app", "vendor/app"])("keeps the project's path in the capture and the report for a checkout under %s", (folder) => {
      const options = project(folder);
      const root = realpathSync(options.target);
      const runner = relativizeRunPaths(redactHeldKeepingNames(`Surviving mutant in ${root}/src/lib/postgres.ts:12`, root), root);
      expect(runner).toBe("Surviving mutant in <target>/src/lib/postgres.ts:12");
      const capture = beginFreshAuditContext(options);
      capture.observeModule("M8", notAssessed(runner));
      const context = capture.finish([]);
      expect(context.provenance!.moduleObservations[0]!.reason).toBe(runner);
      expect(context.limitations).toContain(`M8 (.): ${runner}`);
      const html = render(context);
      expect(html).toContain(`<b>Reason:</b> ${esc(runner)}`);
      expect(html).toContain(`<b>Scope limitation</b> M8 (.): ${esc(runner)}`);
    });

    it("falls back to the plain redactor when a short secret the held list lacks occurs in the text", () => {
      vi.stubEnv("API_TOKEN", "dev");
      const options = project();
      writeFileSync(join(options.target, "src", "lib", "dev.ts"), "export const dev = 1;\n");
      const capture = beginFreshAuditContext(options);
      capture.observeModule("M8", notAssessed("Surviving mutant in src/lib/dev.ts:1 and src/lib/postgres.ts:12 (postgresClient)"));
      const reason = capture.finish([]).provenance!.moduleObservations[0]!.reason!;
      expect(reason).not.toContain("dev");
      expect(reason).toContain("[REDACTED]");
    });
  });

  it("assigns observed implementations without guessing which sibling workspace ran a producer", () => {
    const options = fixture();
    const producer = createProducerExecutionReceipt({ executionId: "observed", producerId: "static:M7", implementationId: "src/static.ts#scan", module: "M7", tier: "free", findingFamilyIds: [], findingIds: [], edges: [{ kind: "semantic-call", from: "scan", to: "M7" }] });
    const single = beginFreshAuditContext(options);
    single.observeModule("M7", [{ kind: "examined", unitsExamined: 1, scope: "source files", findings: [], detail: "fixture" }]);
    const bound = single.finish([producer]);
    const token = JSON.stringify([producer.producerId, producer.implementationId]);
    expect(Object.keys(bound.producerAssignments!)).toEqual(bound.assessedScope);
    expect(bound.producerAssignments![bound.assessedScope[0]!]!).toContain(token);
    const siblings = beginFreshAuditContext(options);
    for (const instance of ["apps/a", "apps/b"]) siblings.observeModule("M7", [{ kind: "examined", unitsExamined: 1, instance, scope: "source files", findings: [], detail: "fixture" }]);
    const uncertain = siblings.finish([producer]);
    expect(Object.keys(uncertain.producerAssignments!).sort()).toEqual(uncertain.assessedScope);
    expect(Object.values(uncertain.producerAssignments!).flat()).not.toContain(token);
    expect(uncertain.provenance?.producerIdentityComplete).toBe(false);
    expect(uncertain.limitations?.join(" ")).toContain("not each workspace");
  });

  // GitLab #2303, #2538: the folders above the audited folder are the operator's layout (an engagement or a client name).
  // A target under a folder with a distinctive name: no deliverable that carries the context may print it.
  describe("folders above the target (GitLab #2303, #2538)", () => {
    const CANARY = "opco-private-ZQCANARY";
    const meta = { client: "C", subtitle: "s", date: "2026-12-10", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" } as ReportMeta;
    function nested() {
      const base = fixture();
      const checkout = join(base.root, CANARY);
      const target = join(checkout, "acme");
      mkdirSync(target, { recursive: true });
      writeFileSync(join(target, "app.ts"), "export const n = 1;");
      return { ...base, target, checkout: realpathSync(checkout), root: base.root };
    }
    // The checkout is quoted only when the run was told it: a run that names no checkout never quotes one.
    const quoting = (target: string, checkout: string, named: boolean) => [{ kind: "not-assessed" as const, reason: `live Vitals capture ranked 0 files under ${target}; ${named ? `the checkout ${checkout} holds no lockfile; ` : ""}re-run: pnpm quality-scan ${target}${named ? ` --checkout-root ${checkout}` : ""}`, provenance: "MEASURED" as const, falsifier: "rerun" }];

    it.each([false, true])("writes neither the target's path nor a folder above it in the context, the report or the SARIF (checkout named: %s)", (named) => {
      const options = nested();
      const real = realpathSync(options.target);
      const capture = beginFreshAuditContext({ ...options, ...(named ? { checkoutRoot: options.checkout } : {}) });
      for (const module of AUDIT_MODULES) capture.observeModule(module, module === "M8" ? quoting(real, options.checkout, named) : [{ kind: "examined", unitsExamined: 1, scope: `fixture files under ${real}`, detail: "Executed in-process fixture", findings: [] }]);
      const context = capture.finish([]);
      const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [], meta, undefined, undefined, undefined, context);
      const deliverables = { context: JSON.stringify(context), document: JSON.stringify(document), html: buildHtml(document), sarif: JSON.stringify(toSarif([], { coverage: [] }, { auditContext: context })) };
      for (const [name, text] of Object.entries(deliverables)) {
        expect(text, name).not.toContain(CANARY);
        expect(text, name).not.toContain(real);
      }
      // The quoted rows are rewritten, not dropped: they still say what was examined and where, relative to the target.
      expect(deliverables.html).toContain("live Vitals capture ranked 0 files under &lt;target&gt;");
      expect(context.target.id).toMatch(/^target:[0-9a-f]{16}$/);
    });

    // Review 20-R1-1: run-audit hands a probe the path as typed, and the context was rewritten against the real path only.
    it.each(["a symlinked parent", "a symlink that is the target", "a trailing slash"])("writes the path as typed, not only the real path, when the target is reached through %s", (how) => {
      const base = fixture();
      const checkout = join(base.root, `${CANARY} Client Work, Inc`);
      const real = join(checkout, "acme");
      mkdirSync(real, { recursive: true });
      writeFileSync(join(real, "app.ts"), "export const n = 1;");
      const typed = how === "a symlinked parent" ? join(base.root, "link-to-client", "acme") : how === "a symlink that is the target" ? join(base.root, "link-to-acme") : `${real}/`;
      if (how === "a symlinked parent") symlinkSync(checkout, join(base.root, "link-to-client"));
      if (how === "a symlink that is the target") symlinkSync(real, join(base.root, "link-to-acme"));
      const capture = beginFreshAuditContext({ ...base, target: typed, checkoutRoot: how === "a symlinked parent" ? join(base.root, "link-to-client") : checkout });
      const quoted = how === "a trailing slash" ? typed.replace(/\/$/, "") : typed;
      for (const module of AUDIT_MODULES) {
        capture.observeModule(module, module === "M8"
          ? quoting(quoted, checkout, true)
          : [{ kind: "not-assessed", reason: `scanned 0 product source files under ${module === "M7" ? realpathSync(real) : quoted}`, provenance: "MEASURED", falsifier: "rerun" }]);
      }
      const context = capture.finish([]);
      const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [], meta, undefined, undefined, undefined, context);
      for (const [name, text] of Object.entries({ context: JSON.stringify(context), html: buildHtml(document), sarif: JSON.stringify(toSarif([], { coverage: [] }, { auditContext: context })) })) {
        expect(text, name).not.toContain(CANARY);
      }
    });

    it("still tells the same target from another and the same run from a source change", () => {
      const options = nested();
      const first = complete(beginFreshAuditContext(options));
      const second = complete(beginFreshAuditContext(options));
      expect(first.target.id).toBe(second.target.id);
      expect(kind(first, second).kind).toBe("same-source");
      expect(kind(first, first).kind).toBe("same-run-checkpoint");
      const other = nested();
      expect(complete(beginFreshAuditContext(other)).target.id).not.toBe(first.target.id);
      expect(kind(first, complete(beginFreshAuditContext(other))).kind).toBe("incompatible");
      writeFileSync(join(options.target, "app.ts"), "export const n = 2;");
      expect(kind(first, complete(beginFreshAuditContext(options))).kind).toBe("source-change");
    });

    it("reads a baseline written before the identity was a digest, which holds the target's path, as the same target", () => {
      const options = nested();
      const prior = complete(beginFreshAuditContext(options));
      const legacy: AuditContext = { ...prior, engagementId: "fresh:legacy", target: { ...prior.target, id: realpathSync(options.target) } };
      writeFileSync(join(options.target, "app.ts"), "export const n = 3;");
      const current = complete(beginFreshAuditContext(options));
      expect(kind(legacy, current).kind).toBe("source-change");
      const stranger = nested();
      expect(kind({ ...legacy, target: { ...legacy.target, id: realpathSync(stranger.target) } }, current).kind).toBe("incompatible");
    });
  });
});
