// GitLab #3661: a multi-project run labels each project by its folder, so a folder named after a value a stand-up holds was
// printed in the coverage text, finding locations and every "Project apps/<folder>" line. These run the orchestrator the CLI
// calls with stand-ins for the live stand-up, then read what a client gets: run-audit's M2 row, the findings, SARIF and HTML.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { readRepoLayout, redactChildOutput, runMultiProjectDynamicValidation, type StandUpRunner } from "./dynamic-validate.js";
import type { Finding, ReportMeta } from "./findings.js";
import { installRoot } from "./client-install.js";
import { toSarif } from "./sarif.js";
import { relativizeChildOutput } from "./terminal-text.js";
import { renderReport } from "../report-template/render.mjs";

const NOW = Date.parse("2026-12-25T12:00:00.000Z");
const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-25", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};

const dirs: string[] = [];
const scratch = (): string => { const d = mkdtempSync(join(tmpdir(), "harvey-3661-")); dirs.push(d); return d; };
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

function monorepo(projects: readonly string[]): string {
  const target = scratch();
  for (const project of projects) {
    mkdirSync(join(target, project, "supabase", "migrations"), { recursive: true });
    writeFileSync(join(target, project, "supabase", "migrations", "0001.sql"), "create table tenants(id uuid primary key);\ncreate table docs(id uuid primary key, tenant_id uuid not null);\n");
  }
  writeFileSync(join(target, "package.json"), JSON.stringify({ scripts: { build: "next build", start: "next start" } }));
  return target;
}

const finding = (project: string): Finding => ({
  id: "M2-STUB", title: `a probe of ${project}`, module: "M2", severity: "High", confidence: "Confirmed", category: "access-control",
  location: `${project}/app/api/docs/route.ts`, status: "Verified",
  taxonomy: "ASVS V4.2", value: 3, ease: 3, safety: 3, evidence: `read ${project}/app/api/docs/route.ts`, impact: "i", fix: "f",
});

interface Delivered { documents: Record<string, string>; findings: Finding[]; record: string }

// `holds` names, per project, the values that project's stand-up holds; `fails` are projects whose migrations do not apply.
async function deliver(projects: readonly string[], holds: Readonly<Record<string, readonly string[]>>, options: { reversed?: boolean; fails?: readonly string[]; down?: boolean; says?: Readonly<Record<string, string>>; at?: Readonly<Record<string, string>>; appSays?: Readonly<Record<string, string>>; notRead?: Readonly<Record<string, string>>; lockedIn?: string; linkOut?: string } = {}): Promise<Delivered> {
  const target = monorepo(projects);
  if (options.lockedIn !== undefined) writeFileSync(join(target, options.lockedIn, "package-lock.json"), "{}");
  if (options.linkOut !== undefined) {
    mkdirSync(join(target, options.linkOut), { recursive: true });
    symlinkSync(scratch(), join(target, options.linkOut, "supabase"));
  }
  const artifacts = scratch();
  const read = readRepoLayout(target);
  const layout = options.reversed ? { ...read, migrationDirs: [...read.migrationDirs].reverse() } : read;
  const result = runMultiProjectDynamicValidation({
    targetDir: target,
    layout,
    artifactsDir: artifacts,
    now: () => new Date(NOW).toISOString(),
    makeProject: (project) => {
      const name = projects.find((p) => project.appDir === join(target, p))!;
      const runner: StandUpRunner = {
        credentialEnvironment: () => Object.fromEntries((holds[name] ?? []).map((value, i) => [`HARVEY_SERVICE_CREDENTIAL_HELD_${i + 1}`, value])),
        standUpDb: () => options.down ? { ok: false, output: `no stack for ${join(project.appDir, "supabase")}` } : options.fails?.includes(name) ? { ok: false, migrationApplyFailed: true, output: `error in ${name}/supabase/migrations/0001.sql` } : { ok: true, output: "" },
        // The real install rule's refusal, which names the app's folder in Harvey's own words.
        runApp: () => {
          if (options.appSays?.[name]) return { ok: false, output: options.appSays[name] };
          try {
            if (options.lockedIn !== undefined) installRoot(project.appDir, { target, checkoutRoot: undefined });
          } catch (error) {
            return { ok: false, output: (error as Error).message };
          }
          return { ok: true, output: "" };
        },
        pentest: () => ({ ok: true, findings: [{ ...finding(name), ...(options.says?.[name] ? { evidence: options.says[name] } : {}), ...(options.at?.[name] ? { location: options.at[name] } : {}) }], output: "", ...(options.notRead?.[name] ? { sourcesNotRead: options.notRead[name] } : {}) }),
      };
      return { runner, stop: () => {} };
    },
  });
  if (options.down) {
    const record = readFileSync(result.notAssessedPath!, "utf8");
    return { documents: { record, reason: result.reason, limitations: JSON.stringify(result.limitations) }, findings: result.findings, record };
  }
  const ctx: RunContext = {
    targetDir: target,
    env: { connected: false, dynamic: true, llm: false },
    exec: async () => ({ ok: true, output: "" }),
    exists: (path) => { try { readFileSync(path); return true; } catch { return false; } },
    now: NOW,
    artifactsDir: artifacts,
    readArtifact: (path) => JSON.parse(readFileSync(path, "utf8")),
  };
  const others = AUDIT_MODULES.filter((m) => m !== "M2").map((module): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran" as const, detail: `ran ${module}` }) }));
  const audit = await runAudit([...others, AUDIT_RUNNERS.find((r) => r.module === "M2")!], ctx);
  const document = assembleEngagementDocument(audit.recorded, ctx.env, audit.findings, meta);
  const htmlPath = join(scratch(), "report.html");
  await renderReport(document, { htmlPath });
  return {
    documents: {
      coverage: JSON.stringify(document.coverage),
      findings: JSON.stringify(document.findings),
      sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
      html: readFileSync(htmlPath, "utf8"),
      limitations: JSON.stringify(result.limitations),
    },
    findings: document.findings,
    record: "",
  };
}

function expectAbsent(delivered: Delivered, names: readonly string[]): void {
  for (const [where, text] of Object.entries(delivered.documents)) {
    for (const name of names) {
      const at = text.indexOf(name);
      expect(at < 0 ? undefined : `${where}: …${text.slice(Math.max(0, at - 120), at + 80)}…`).toBeUndefined();
    }
  }
}

const ids = (delivered: Delivered): string[] => delivered.findings.filter((f) => f.id.startsWith("M2-STUB")).map((f) => f.id).sort();

// Made-up values: a long one, and a short one that the by-value pass over findings (16 characters or more) does not reach.
const LONG = "made-up-held-folder-name";
const SHORT = "Held-3661x";

describe("a project folder named after a value a stand-up holds is withheld (GitLab #3661)", () => {
  it.each([["long", LONG], ["short", SHORT]])("a %s value: coverage, findings, SARIF and HTML print no folder name", async (_size, value) => {
    const held = `apps/${value}`;
    const delivered = await deliver([held, "apps/web"], { [held]: [value] });
    expectAbsent(delivered, [value]);
    expect(delivered.documents.coverage).toContain("Project apps/(name-withheld):");
    expect(delivered.documents.coverage).toContain("Project apps/web:");
    expect(delivered.documents.html).toContain("Project apps/(name-withheld):");
    expect(ids(delivered)).toEqual(["M2-STUB-apps-[REDACTED]", "M2-STUB-apps-web"]);
    expect(delivered.findings.find((f) => f.id === "M2-STUB-apps-[REDACTED]")!.location).toBe("apps/(name-withheld): apps/(name-withheld)/app/api/docs/route.ts");
  });

  it("a folder name that holds the value with a terminal control inside it is withheld", async () => {
    const held = "apps/Held-\u00073661x";
    const delivered = await deliver([held, "apps/web"], { "apps/web": [SHORT] });
    expectAbsent(delivered, [SHORT]);
    expect(delivered.documents.coverage).toContain("Project apps/(name-withheld):");
  });

  // GitLab #2946's sentence goes into the pass summary under the project's label, and names a file under its folder.
  it("the sentence about example environment files a stand-up did not read prints no folder name", async () => {
    const held = `apps/${SHORT}`;
    const delivered = await deliver([held, "apps/web"], { "apps/web": [SHORT] }, { notRead: { [held]: `found and not read: ${held}/.env.example` } });
    expectAbsent(delivered, [SHORT]);
    expect(delivered.documents.coverage).toContain('DB \\"apps/(name-withheld)\\": found and not read: apps/(name-withheld)/.env.example');
  });

  // The value is held by the second project's stand-up and names the first project's folder.
  it.each([["forward", false], ["reversed", true]])("two held names, %s: numbered in name order, whichever stand-up holds them", async (_order, reversed) => {
    const [first, second] = [`apps/a-${LONG}`, `apps/b-${LONG}`];
    const delivered = await deliver([first, second], { [second]: [`a-${LONG}`, `b-${LONG}`] }, { reversed, fails: [first] });
    expectAbsent(delivered, [LONG]);
    expect(delivered.documents.coverage).toContain("Project apps/(name-withheld-1):");
    expect(delivered.documents.coverage).toContain("Project apps/(name-withheld-2):");
    expect(ids(delivered)).toEqual(["M2-STUB-apps-[REDACTED]-2"]);
    expect(delivered.findings.some((f) => f.id.endsWith("-apps-[REDACTED]-1") && f.location.startsWith("apps/(name-withheld-1): "))).toBe(true);
  });

  it("a run that stands nothing up writes no folder name into its not-assessed record", async () => {
    const held = `apps/${SHORT}`;
    const delivered = await deliver([held, "apps/web"], { [held]: [SHORT] }, { down: true });
    expectAbsent(delivered, [SHORT]);
    expect(delivered.record).toContain("apps/(name-withheld): stand-up failed for <target>/apps/(name-withheld)");
  });

  // A folder directly under the target is one word of the path, and Harvey's prose and the client's say that word too.
  it.each([["forward", false], ["reversed", true]])("a top-level folder, %s: its path and label are withheld, and the word stays in prose", async (_order, reversed) => {
    const role = "the table is owned by role postgres, which bypasses RLS";
    const delivered = await deliver(["postgres", "web"], { web: ["postgres"] }, { reversed, fails: ["postgres"], says: { web: role } });
    expect(delivered.findings.find((f) => f.id === "M2-STUB-web")!.evidence).toBe(role);
    expect(delivered.documents.html).toContain(role);
    expect(delivered.documents.coverage).toContain("Project (name-withheld):");
    expectAbsent(delivered, ["postgres/", "Project postgres", 'DB \\"postgres']);
    expect(delivered.findings.find((f) => f.id === "M2-PROVISION-MIGRATE-[REDACTED]")!.location).toBe("(name-withheld): (name-withheld)");
  });

  // The stand-up of the folder succeeds, so Harvey's own lines name it with no `/` beside it: the scope statement's
  // `target:` line, and the install rule's "the target's folder <name>".
  it.each([["its stand-up succeeds", false], ["its install is refused", true]])("a plain-word top-level folder another project holds, when %s", async (_case, refusedInstall) => {
    const delivered = await deliver(["zebraword", "web"], { web: ["zebraword"] }, refusedInstall ? { lockedIn: "" } : {});
    const scope = delivered.findings.find((f) => f.id === "M2-SCOPE-RECONSTRUCTION-[REDACTED]")!;
    expect(scope.evidence).toContain("  target:     (name-withheld)\n");
    expect(scope.location).toBe("(name-withheld): (name-withheld)");
    const stripped = Object.fromEntries(Object.entries(delivered.documents).map(([where, text]) => [where, text.replaceAll("a probe of zebraword", "")]));
    expectAbsent({ ...delivered, documents: stripped }, ["zebraword"]);
    if (refusedInstall) expect(JSON.stringify(delivered.findings)).toContain("do not list the target's folder (name-withheld)");
  });

  // The held folder is above a project, and Harvey names it, or something else under it, on its own.
  const parents = ["zebraword", "Held-3661x"].flatMap((value) => [[value, "forward", false], [value, "reversed", true]] as const);

  it.each(parents)("a parent folder %s holding a lockfile, %s: the install rule's words withhold it", async (value, _order, reversed) => {
    const delivered = await deliver([`${value}/web`, "other"], { other: [value] }, { reversed, lockedIn: value });
    expectAbsent(delivered, [value]);
    expect(JSON.stringify(delivered.findings)).toContain("the target's folder (name-withheld) holds package-lock.json, but its workspaces do not list the target's folder (name-withheld)/web");
  });

  it.each(parents)("a link out of the tree under a parent folder %s, %s: the unread source is named without it", async (value, _order, reversed) => {
    const delivered = await deliver([`${value}/web`, "other"], { other: [value] }, { reversed, linkOut: `${value}/shared` });
    expectAbsent(delivered, [value]);
    for (const where of ["coverage", "findings", "sarif", "html", "limitations"]) expect(delivered.documents[where], where).toContain("(name-withheld)/shared/supabase/ (present, a link");
  });

  it("a plain-word parent folder is withheld in paths, and the word stays in prose", async () => {
    const role = "the table is owned by role postgres, which bypasses RLS";
    const delivered = await deliver(["postgres/web", "other"], { other: ["postgres"] }, { says: { other: role }, linkOut: "postgres/shared" });
    expect(delivered.findings.find((f) => f.id === "M2-STUB-other")!.evidence).toBe(role);
    expectAbsent(delivered, ["postgres/"]);
  });

  // The word also names a table, a library file, a package and a database: none of these is the folder at the top of the
  // tree, so another project's finding keeps them.
  it.each([["top-level", "customers"], ["parent", "customers/api"]])("a plain-word %s folder is left where the same word sits inside another path", async (_kind, held) => {
    const location = "PostgREST /rest/v1/customers";
    const evidence = "GET http://127.0.0.1:54321/rest/v1/customers returned rows read by web/src/lib/customers.ts and node_modules/customers/index.js from postgresql://127.0.0.1:54322/customers through /api/customers/health";
    const delivered = await deliver([held, "web"], { web: ["customers"] }, { at: { web: location }, says: { web: evidence } });
    const other = delivered.findings.find((f) => f.id === "M2-STUB-web")!;
    expect({ location: other.location, evidence: other.evidence }).toEqual({ location: `web: ${location}`, evidence });
    expect(delivered.documents.html).toContain(evidence);
    expect(delivered.documents.coverage).toContain("Project (name-withheld)");
    expect(delivered.findings.find((f) => f.id.startsWith("M2-STUB-[REDACTED]"))!.location).toMatch(/^\(name-withheld\)/);
  });

  // A sandboxed install and build run in a copy under the temp folder, which keeps the project's folder name.
  it("a plain-word folder another project holds is withheld where a child names it inside Harvey's copy", async () => {
    const copied = join(tmpdir(), "harvey-standup-app-abc123-Zz9yX1", "zebraword", "app", "page.tsx");
    const delivered = await deliver(["zebraword", "web"], { web: ["zebraword"] }, { appSays: { zebraword: `build failed in ${copied}` } });
    expect(delivered.documents.findings).toContain("/(name-withheld)/app/page.tsx");
    expectAbsent(delivered, ["zebraword/"]);
  });

  // The real output of Next.js 16.1.0 for a missing import in one package of an npm workspace, the folder it ran in replaced
  // by a scratch copy's. It is quoted the way the stand-up quotes a failed build.
  const COPY = join(tmpdir(), "harvey-standup-app-abc123-Zz9yX1");
  const nextFailure = (folder: string): string => [
    "> Build error occurred", "Error: Turbopack build failed with 1 errors:", `./${folder}/app/page.jsx:1:1`, "Module not found: Can't resolve './missing-thing'", "",
    "https://nextjs.org/docs/messages/module-not-found", "", "", `    at <unknown> (./${folder}/app/page.jsx:1:1)`, "    at <unknown> (https://nextjs.org/docs/messages/module-not-found)",
    "npm error Lifecycle script `build` failed with error:", "npm error code 1", `npm error path ${COPY}/${folder}`, "npm error workspace z@1.0.0", `npm error location ${COPY}/${folder}`,
    "npm error command failed", "npm error command sh -c next build", "",
  ].join("\n");
  const quoted = (output: string, tail = 400): string => `npm run build failed: ${redactChildOutput(output, [], (text) => relativizeChildOutput(text, "/nowhere/target")).slice(-tail)}`;
  // The stand-in probe's own title says the word outside a path; only the other places are read.
  const outsideTitle = (delivered: Delivered): Delivered => ({ ...delivered, documents: Object.fromEntries(Object.entries(delivered.documents).map(([where, text]) => [where, text.replaceAll("a probe of zebraword", "")])) });
  const orders = [["forward", false], ["reversed", true]] as const;
  const says = ["zebraword", "admin"].flatMap((speaker) => orders.map(([order, reversed]) => [speaker, order, reversed] as const));

  it.each(says)("358-S6-1: a real Next.js build failure in %s's run, %s, prints no folder name", async (speaker, _order, reversed) => {
    const said = quoted(nextFailure("zebraword"));
    expect(said).toContain("at <unknown> (./zebraword/app/page.jsx:1:1)");
    const delivered = await deliver(["zebraword", "web", "admin"], { web: ["zebraword"] }, { reversed, appSays: { [speaker]: said } });
    expectAbsent(outsideTitle(delivered), ["zebraword"]);
    for (const where of ["findings", "sarif", "html", "limitations"]) expect(delivered.documents[where], where).toContain("./(name-withheld)/app/page.jsx:1:1");
  });

  // The cut forms start where the tail's 400 characters can: inside the scratch copy's own folder.
  const forms: readonly (readonly [string, string, string])[] = [
    ["../", "at ../zebraword/app/page.jsx", "../(name-withheld)/app"],
    ["../../", "at ../../zebraword/app/page.jsx", "../../(name-withheld)/app"],
    ["[project]/", "at [project]/zebraword/app/page.jsx", "[project]/(name-withheld)/app"],
    ["webpack:///./", "at webpack:///./zebraword/app/page.jsx", "webpack:///./(name-withheld)/app"],
    ["a folder of the copy", `in ${COPY}/clients/acme/zebraword/app/page.jsx`, "-*/clients/acme/(name-withheld)/app"],
    ["a folder of the copy, at a line's end", `npm error path ${COPY}/clients/zebraword`, "-*/clients/(name-withheld)"],
    ...["5-*/", "-*/", "*/", "/"].map((left) => [`a cut that leaves ${left}`, `CUT${left}zebraword/app/page.jsx`, `failed: ${left}(name-withheld)/app`] as const),
    ["a cut that leaves 5-*/ and a folder", "CUT5-*/clients/zebraword/app/page.jsx", "failed: 5-*/clients/(name-withheld)/app"],
  ];
  it.each(forms.flatMap(([form, output, shown]) => orders.map(([order, reversed]) => [form, order, output, shown, reversed] as const)))("358-S6-1: a build that writes the folder after %s, %s", async (_form, _order, output, shown, reversed) => {
    const cut = output.startsWith("CUT") ? output.slice(3) : undefined;
    // The whole path is there before the cut, and the tail's length decides what of it is left.
    const said = cut === undefined ? quoted(output) : quoted(`${COPY}${cut.slice(cut.indexOf("/"))}`, cut.length);
    if (cut !== undefined) expect(said.endsWith(`failed: ${cut.startsWith("5") ? `3${cut.slice(1)}` : cut}`)).toBe(true);
    const delivered = await deliver(["zebraword", "web"], { web: ["zebraword"] }, { reversed, appSays: { zebraword: said } });
    expectAbsent(outsideTitle(delivered), ["zebraword"]);
    for (const where of ["findings", "sarif", "html", "limitations"]) expect(delivered.documents[where], where).toContain(shown.replace("5-", "3-"));
  });

  it.each(["npm install failed: ", "app-route probes FAILED to run: ", "NO probe in it reached a verdict: ", "server log tail:\n", "start [...] ", "[12 earlier characters elided] …"])("358-S6-1: a tail quoted after %j that starts inside the copy's folder prints no folder name", async (before) => {
    const evidence = ["*/", "/"].map((left) => `${before}${left}zebraword/app/page.jsx`).join("; ");
    const delivered = await deliver(["zebraword", "web"], { web: ["zebraword"] }, { says: { web: evidence } });
    expect(delivered.findings.find((f) => f.id === "M2-STUB-web")!.evidence).toBe(evidence.replaceAll("zebraword", "(name-withheld)"));
  });

  it("358-R2-1: the word stays where it is a file, a package, a route or an unprefixed import", async () => {
    const evidence = `Can't resolve './customers' in ${join(COPY, "web", "lib", "customers.ts")}; src/customers/a.ts; ${join(COPY, "node_modules", "customers", "index.js")}; GET failed: http://127.0.0.1:3000/customers/1, failed: /rest/v1/customers/1; foo./customers/x; ./web/customers/x`;
    const said = quoted(evidence, 1000);
    const delivered = await deliver(["customers", "web"], { web: ["customers"] }, { says: { web: said } });
    expect(delivered.findings.find((f) => f.id === "M2-STUB-web")!.evidence).toBe(said);
  });

  // The cost of the rule above, stated in the pull request: an import of another project is written like a bundler's path.
  it("rewrites another project's own relative import of a folder with the held name", async () => {
    const delivered = await deliver(["customers", "web"], { web: ["customers"] }, { says: { web: "web/app/page.tsx imports ./customers/list" } });
    expect(delivered.findings.find((f) => f.id === "M2-STUB-web")!.evidence).toBe("web/app/page.tsx imports ./(name-withheld)/list");
  });

  const controls = [["BEL", "Held-\u00073661x", SHORT], ["a colour", "Held-\u001b[31m3661x", SHORT], ["BEL in a word", "zebra\u0007word", "zebraword"]] as const;
  const depths = [["nested", (name: string) => `apps/${name}`], ["top-level", (name: string) => name], ["parent", (name: string) => `${name}/web`]] as const;
  it.each(controls.flatMap(([kind, folder, value]) => depths.flatMap(([depth, at]) => orders.map(([order, reversed]) => [kind, depth, order, at(folder), at(value), value, reversed] as const))))("432-S1-1: a folder name holding %s, %s, %s, is withheld in output quoted without its controls", async (_kind, _depth, _order, held, plain, value, reversed) => {
    const said = quoted(`npm error path ${COPY}/${held}\nnpm error command failed`);
    expect(said).toContain(`-*/${plain}`);
    const delivered = await deliver([held, "other"], { other: [value] }, { reversed, appSays: { [held]: said } });
    expectAbsent(delivered, [value]);
    for (const where of ["findings", "sarif", "html", "limitations"]) expect(delivered.documents[where], where).toContain(`-*/${plain.replace(value, "(name-withheld)")}`);
  });

  // Two folders that read the same without their controls keep their own numbers where each is written in full.
  it.each(orders)("a folder and its twin with a control in the name are told apart, %s", async (_order, reversed) => {
    const [plain, twin] = [`apps/${SHORT}`, "apps/Held-\u00073661x"];
    const delivered = await deliver([plain, twin, "other"], { other: [SHORT] }, { reversed, says: { other: `read ${plain}/a.ts` } });
    expectAbsent(delivered, [SHORT]);
    expect(delivered.findings.find((f) => f.id === "M2-STUB-other")!.evidence).toBe("read apps/(name-withheld-2)/a.ts");
  });

  it("a top-level folder's path is withheld from the not-assessed record", async () => {
    const delivered = await deliver(["postgres", "web"], { web: ["postgres"] }, { down: true });
    expectAbsent(delivered, ["postgres"]);
    expect(delivered.record).toContain("(name-withheld): stand-up failed for <target>/(name-withheld)");
  });

  it("a top-level folder whose name is not a word is withheld wherever a text says it", async () => {
    const delivered = await deliver([SHORT, "web"], { web: [SHORT] }, { fails: [SHORT], says: { web: `the role ${SHORT} owns the table` } });
    expectAbsent(delivered, [SHORT]);
  });

  it("keeps a folder name that holds a word-shaped value inside a longer name, and prints other names as before", async () => {
    const delivered = await deliver(["apps/postgres-admin", "apps/web"], { "apps/web": ["postgres"] });
    expect(delivered.documents.coverage).toContain("Project apps/postgres-admin:");
    expect(ids(delivered)).toEqual(["M2-STUB-apps-postgres-admin", "M2-STUB-apps-web"]);
  });
});
