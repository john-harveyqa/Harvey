import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { assembleEngagementDocument } from "../audit-report.js";
import { definerReviewFindings } from "../definer-review.js";
import { validateFindings, type Finding, type ReportMeta } from "../findings.js";
import { toSarif } from "../sarif.js";
import {
  checkEdgeFunctionVerifyJwt,
  checkMigrationDefinerAnonGrant,
  checkMigrationDefinerAuthz,
  checkMigrationDynamicSqlInjection,
  checkMigrationPolicySemantics,
  checkMigrationRlsBypass,
  checkMigrationRlsCommandCoverage,
  checkMigrationRlsInitplanStatic,
  checkMigrationRlsStatic,
  checkMigrationStorageBuckets,
  checkUnreadSqlSurfaces,
  checkOpenSignupConfig,
  inferAuthMethodsFromSource,
  type TenancyOverride,
} from "./supabase-static.js";

describe("checkMigrationRlsCommandCoverage", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigration(sql: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-rls-command-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "001.sql"), sql);
    return root;
  }

  it("flags a client write policy whose live policy set has no SELECT policy", () => {
    const findings = checkMigrationRlsCommandCoverage(writeMigration(`
create table public.events (id uuid primary key);
alter table public.events enable row level security;
create policy "insert events" on public.events for insert to authenticated with check (true);
`));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("SB-RLS-CMDGAP-events");
  });

  it("does not flag the standard read-only client policy shape", () => {
    expect(checkMigrationRlsCommandCoverage(writeMigration(`
create table public.catalog (id uuid primary key);
alter table public.catalog enable row level security;
create policy "read catalog" on public.catalog for select to authenticated using (true);
`))).toEqual([]);
  });
});

describe("checkMigrationRlsStatic", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(files: Record<string, string>): string {
    root = mkdtempSync(join(tmpdir(), "harvey-rls-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    for (const [name, sql] of Object.entries(files)) writeFileSync(join(dir, name), sql);
    return root;
  }

  it("flags a public table that never gets ENABLE RLS", () => {
    const dir = writeMigrations({
      "0001_schema.sql": "create table public.audit_logs (id uuid primary key);",
    });
    const findings = checkMigrationRlsStatic(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("public.audit_logs");
    expect(findings[0]!.precisionTier).toBe("high");
  });

  it("clears a table whose RLS is enabled in a LATER migration file", () => {
    const dir = writeMigrations({
      "0001_schema.sql": "create table public.documents (id uuid primary key);",
      "0002_rls.sql": "alter table public.documents enable row level security;",
    });
    expect(checkMigrationRlsStatic(dir)).toEqual([]);
  });

  it("clears a service-only deny-all table (RLS enabled, zero policies)", () => {
    const dir = writeMigrations({
      "0001_schema.sql": "create table public.service_state (id uuid primary key);",
      "0002_rls.sql": "alter table public.service_state enable row level security;",
    });
    expect(checkMigrationRlsStatic(dir)).toEqual([]);
  });

  it("ignores views (no RLS concept) and if-not-exists / only variants", () => {
    const dir = writeMigrations({
      "0001.sql": [
        "create view public.user_directory as select id from auth.users;",
        "create table if not exists public.reports (id uuid primary key);",
        "alter table only public.reports enable row level security;",
      ].join("\n"),
    });
    expect(checkMigrationRlsStatic(dir)).toEqual([]);
  });

  it("does not treat commented-out DDL as a real enable statement", () => {
    const dir = writeMigrations({
      "0001_schema.sql": "create table public.audit_logs (id uuid primary key);",
      "0002_rls.sql": '-- (Intentionally NO "alter table public.audit_logs enable row level security;")',
    });
    expect(checkMigrationRlsStatic(dir)).toHaveLength(1);
  });

  it("flags only the uncovered table when a migration set mixes both", () => {
    const dir = writeMigrations({
      "0001_schema.sql": [
        "create table public.notes (id uuid primary key);",
        "create table public.audit_logs (id uuid primary key);",
      ].join("\n"),
      "0002_rls.sql": "alter table public.notes enable row level security;",
    });
    const names = checkMigrationRlsStatic(dir).map((f) => f.title);
    expect(names).toHaveLength(1);
    expect(names[0]).toContain("audit_logs");
  });

  // #565 — a no-code export commits its schema as a root schema.sql, not supabase/migrations/*.sql.
  it("flags an RLS-off table read from a root schema.sql (no supabase/migrations)", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-rls-"));
    writeFileSync(join(root, "schema.sql"), "create table public.nocode_tickets (id uuid primary key);");
    const findings = checkMigrationRlsStatic(root);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("public.nocode_tickets");
    expect(findings[0]!.location).toContain("schema.sql");
    expect(findings[0]!.precisionTier).toBe("high");
  });

  it("clears a root schema.sql table that enables RLS", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-rls-"));
    writeFileSync(
      join(root, "schema.sql"),
      "create table public.nocode_safe (id uuid primary key);\nalter table public.nocode_safe enable row level security;",
    );
    expect(checkMigrationRlsStatic(root)).toEqual([]);
  });

  it("aggregates enables across supabase/migrations AND a root schema.sql", () => {
    const dir = writeMigrations({ "0002_rls.sql": "alter table public.nocode_tickets enable row level security;" });
    writeFileSync(join(dir, "schema.sql"), "create table public.nocode_tickets (id uuid primary key);");
    expect(checkMigrationRlsStatic(dir)).toEqual([]);
  });

  // #1425 — protect, then UN-protect. Aggregating only `enable` cleared the table permanently.
  describe("disable row level security (#1425)", () => {
    it("flags a table whose RLS is turned off by a LATER migration", () => {
      const dir = writeMigrations({
        "0001_schema.sql": "create table public.invoices (id uuid primary key);",
        "0002_rls.sql": "alter table public.invoices enable row level security;",
        "0047_hotfix.sql": "alter table public.invoices disable row level security;",
      });
      const findings = checkMigrationRlsStatic(dir);
      expect(findings).toHaveLength(1);
      expect(findings[0]!.id).toBe("SB-RLS-DISABLED-STATIC-invoices");
      expect(findings[0]!.precisionTier).toBe("high");
      expect(findings[0]!.severity).toBe("Critical");
      // The disable is the defect, so that is what the report points at — not the create site.
      expect(findings[0]!.location).toContain("0047_hotfix.sql");
    });

    it("clears a table disabled and then re-enabled by a later migration", () => {
      const dir = writeMigrations({
        "0001_schema.sql": "create table public.invoices (id uuid primary key);",
        "0002_rls.sql": "alter table public.invoices enable row level security;",
        "0047_backfill.sql": "alter table public.invoices disable row level security;",
        "0048_revert.sql": "alter table public.invoices enable row level security;",
      });
      expect(checkMigrationRlsStatic(dir)).toEqual([]);
    });

    it("resolves order WITHIN one file, not just across files", () => {
      const dir = writeMigrations({
        "0001_schema.sql": [
          "create table public.invoices (id uuid primary key);",
          "alter table public.invoices enable row level security;",
          "alter table public.invoices disable row level security;",
          "alter table public.invoices enable row level security;",
        ].join("\n"),
      });
      expect(checkMigrationRlsStatic(dir)).toEqual([]);
    });

    it("reports a disabled table ONCE — not also as never-enabled", () => {
      const dir = writeMigrations({
        "0001_schema.sql": "create table public.invoices (id uuid primary key);",
        "0047_hotfix.sql": "alter table public.invoices disable row level security;",
      });
      const findings = checkMigrationRlsStatic(dir);
      expect(findings.map((f) => f.id)).toEqual(["SB-RLS-DISABLED-STATIC-invoices"]);
    });

    it("ignores a disable on a non-public schema (not PostgREST-exposed)", () => {
      const dir = writeMigrations({
        "0001_schema.sql": "create table private.internal_audit (id uuid primary key);",
        "0047_hotfix.sql": "alter table private.internal_audit disable row level security;",
      });
      expect(checkMigrationRlsStatic(dir)).toEqual([]);
    });

    it("does not treat a commented-out disable as a real one", () => {
      const dir = writeMigrations({
        "0001_schema.sql": "create table public.invoices (id uuid primary key);",
        "0002_rls.sql": "alter table public.invoices enable row level security;",
        "0047_hotfix.sql": "-- alter table public.invoices disable row level security;",
      });
      expect(checkMigrationRlsStatic(dir)).toEqual([]);
    });
  });
});

describe("checkEdgeFunctionVerifyJwt", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeConfig(toml: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-verifyjwt-"));
    mkdirSync(join(root, "supabase"), { recursive: true });
    writeFileSync(join(root, "supabase", "config.toml"), toml);
    return root;
  }

  it("flags a [functions.X] section with verify_jwt = false", () => {
    const dir = writeConfig("[functions.admin-refund]\nverify_jwt = false\n");
    const findings = checkEdgeFunctionVerifyJwt(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("admin-refund");
    expect(findings[0]!.precisionTier).toBe("review");
  });

  it("clears verify_jwt = true and a bare verify_jwt = false outside any [functions.X] table", () => {
    const dir = writeConfig("[functions.user-profile]\nverify_jwt = true\n\n[auth]\nverify_jwt = false\n");
    expect(checkEdgeFunctionVerifyJwt(dir)).toEqual([]);
  });
});

describe("checkOpenSignupConfig (#588)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeConfig(toml: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-signup-"));
    mkdirSync(join(root, "supabase"), { recursive: true });
    writeFileSync(join(root, "supabase", "config.toml"), toml);
    return root;
  }

  it("flags [auth] enable_signup = true and [auth.email] enable_confirmations = false", () => {
    const dir = writeConfig("[auth]\nenable_signup = true\n\n[auth.email]\nenable_confirmations = false\n");
    const findings = checkOpenSignupConfig(dir);
    expect(findings.map((f) => f.id).sort()).toEqual(["SB-EMAIL-CONFIRM-OFF", "SB-OPEN-SIGNUP"]);
    expect(findings.every((f) => f.precisionTier === "review")).toBe(true);
  });

  it("clears the safe values (enable_signup = false, enable_confirmations = true)", () => {
    const dir = writeConfig("[auth]\nenable_signup = false\n\n[auth.email]\nenable_confirmations = true\n");
    expect(checkOpenSignupConfig(dir)).toEqual([]);
  });

  it("scopes by section — the [auth.sms] siblings are not flagged", () => {
    const dir = writeConfig("[auth]\nenable_signup = false\n\n[auth.sms]\nenable_signup = true\nenable_confirmations = false\n");
    expect(checkOpenSignupConfig(dir)).toEqual([]);
  });

  // #671 — the email-confirmation advisor is conditional on email auth actually being used.
  it("keeps SB-EMAIL-CONFIRM-OFF a Medium when email auth is in use", () => {
    const dir = writeConfig("[auth.email]\nenable_confirmations = false\n");
    const f = checkOpenSignupConfig(dir, { email: true, phone: false }).find((x) => x.id === "SB-EMAIL-CONFIRM-OFF")!;
    expect(f.severity).toBe("Medium");
    expect(f.title).not.toContain("conditional");
  });

  it("reframes SB-EMAIL-CONFIRM-OFF to an Info conditional on an OAuth-only app (email off)", () => {
    const dir = writeConfig("[auth.email]\nenable_confirmations = false\n");
    const f = checkOpenSignupConfig(dir, { email: false, phone: false }).find((x) => x.id === "SB-EMAIL-CONFIRM-OFF")!;
    expect(f.severity).toBe("Info");
    expect(f.title).toContain("conditional");
  });
});

describe("inferAuthMethodsFromSource (#671)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeRepo(files: Record<string, string>): string {
    root = mkdtempSync(join(tmpdir(), "harvey-authinfer-"));
    for (const [rel, content] of Object.entries(files)) {
      const full = join(root, rel);
      mkdirSync(join(full, ".."), { recursive: true });
      writeFileSync(full, content);
    }
    return root;
  }

  it("infers email auth in use from a signInWithPassword call", () => {
    const dir = writeRepo({ "src/login.ts": "await supabase.auth.signInWithPassword({ email, password });" });
    expect(inferAuthMethodsFromSource(dir)).toEqual({ email: true, phone: false });
  });

  it("infers email OFF (conditional) for an OAuth-only app", () => {
    const dir = writeRepo({ "src/login.ts": "await supabase.auth.signInWithOAuth({ provider: 'google' });" });
    expect(inferAuthMethodsFromSource(dir)).toEqual({ email: false, phone: false });
  });

  it("infers phone OTP in use and email off when only phone OTP is called", () => {
    const dir = writeRepo({ "src/login.ts": "await supabase.auth.signInWithOtp({ phone: '+15551234567' });" });
    expect(inferAuthMethodsFromSource(dir)).toEqual({ email: false, phone: true });
  });

  it("returns undefined for both when there is no auth evidence at all", () => {
    const dir = writeRepo({ "src/util.ts": "export const noop = () => {};" });
    expect(inferAuthMethodsFromSource(dir)).toEqual({ email: undefined, phone: undefined });
  });

  it("reads email/OAuth enablement from supabase/config.toml provider toggles", () => {
    const dir = writeRepo({
      "supabase/config.toml": "[auth.email]\nenable_signup = true\n\n[auth.external.github]\nenabled = true\n",
    });
    expect(inferAuthMethodsFromSource(dir)).toEqual({ email: true, phone: false });
  });
});

// #220 — the source-tier semantic policy review. Fixtures are modelled on the two REAL Criticals
// from the 2026-07-12 public sweep (both plain `create policy` text in committed migrations) and
// their benign lookalikes, per the #61 positive/negative-pair discipline.
describe("checkMigrationPolicySemantics", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(files: Record<string, string>): string {
    root = mkdtempSync(join(tmpdir(), "harvey-policy-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    for (const [name, sql] of Object.entries(files)) writeFileSync(join(dir, name), sql);
    return root;
  }

  const schema = "create table public.memberships (id uuid primary key, tenant_id uuid not null, user_id uuid not null);";

  // The policy verdicts, without the SB-RLS-TENANCY-MODEL assumption record (#258) that every run
  // with policies emits. These tests are about which policies get FLAGGED; the assumption record is
  // covered on its own below.
  const reviews = (dir: string) => checkMigrationPolicySemantics(dir).filter((f) => f.id !== "SB-RLS-TENANCY-MODEL");

  it("flags an INSERT policy that checks the caller but never the tenant column (the self-join Critical)", () => {
    // supabase-multi-tenant-starter …_rls_policies.sql:92-97 — WITH CHECK keys on auth.uid()
    // alone, so a member can insert a membership row into any tenant.
    const dir = writeMigrations({
      "0001.sql": schema,
      "0002.sql": "create policy memberships_insert on public.memberships for insert with check (user_id = auth.uid());",
    });
    const findings = reviews(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("tenant key");
    expect(findings[0]!.category).toBe("Multi-tenant security");
  });

  it("flags an UPDATE policy whose WITH CHECK drops the tenant constraint (the unscoped-invite Critical)", () => {
    const dir = writeMigrations({
      "0001.sql": schema,
      "0002.sql": "create policy m_update on public.memberships for update using (tenant_id = current_tenant()) with check (true);",
    });
    expect(reviews(dir)[0]!.evidence).toContain("WITH CHECK");
  });

  it("clears a correctly tenant-scoped policy — the benign lookalike", () => {
    const dir = writeMigrations({
      "0001.sql": schema,
      "0002.sql": "create policy m_all on public.memberships for all using (tenant_id = (auth.jwt() ->> 'tenant_id')::uuid) with check (tenant_id = (auth.jwt() ->> 'tenant_id')::uuid);",
    });
    expect(reviews(dir)).toEqual([]);
  });

  it("locates the finding at its migration file:line — the address a source-tier reader can act on", () => {
    const dir = writeMigrations({
      "0001.sql": schema,
      "0002.sql": "-- header\ncreate policy m_insert on public.memberships for insert with check (user_id = auth.uid());",
    });
    expect(reviews(dir)[0]!.location).toContain("supabase/migrations/0002.sql:2");
  });

  it("stays at review tier — static shape is an indicator, never a graded verdict (#227)", () => {
    const dir = writeMigrations({
      "0001.sql": schema,
      "0002.sql": "create policy m_insert on public.memberships for insert with check (user_id = auth.uid());",
    });
    expect(checkMigrationPolicySemantics(dir).every((f) => f.precisionTier === "review")).toBe(true);
  });

  it("reviews a per-user app in per-user mode rather than inventing a tenant key (the #206 FP)", () => {
    // No tenant column in the schema: id = auth.uid() is correct owner isolation here, and must
    // not be flagged for failing to reference a tenant key the app doesn't have.
    const dir = writeMigrations({
      "0001.sql": "create table public.profiles (id uuid primary key, email text);",
      "0002.sql": "create policy p_select on public.profiles for select using (id = auth.uid());",
    });
    expect(reviews(dir)).toEqual([]);
  });

  it("surfaces the own-row-with-tenant_id shape at REVIEW tier, not the free count (#257)", () => {
    // profiles is owner-scoped by its identity (id = auth.uid()) yet declares tenant_id for joins,
    // so it reviews per-tenant and the caller-identity rule fires. That FP is NOT statically
    // separable from a tenant table wrongly keyed on the user (the #206 bug the rule must keep
    // catching), so the honest resolution is to keep it at review tier — surfaced and triaged out,
    // never a graded/free-count finding — rather than narrow the rule and break the #206 tests.
    const dir = writeMigrations({
      "0001.sql": "create table public.profiles (id uuid primary key, tenant_id uuid not null, email text);",
      "0002.sql": "create policy profiles_select_self on public.profiles for select using (id = auth.uid());",
    });
    const flagged = reviews(dir).filter((f) => f.location.includes("profiles_select_self"));
    expect(flagged).toHaveLength(1);
    expect(flagged[0]!.precisionTier).toBe("review");
    expect(flagged[0]!.precisionTier).not.toBe("high");
  });

  it("reports a policy it could not parse rather than passing over it in silence", () => {
    const dir = writeMigrations({
      "0001.sql": schema,
      "0002.sql": "create policy m_broken on public.memberships for select using (tenant_id = current_tenant()",
    });
    const findings = reviews(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.title).toContain("could not be read");
    expect(findings[0]!.evidence).toContain("not assessed");
  });

  it("returns nothing for a target with no migrations at all", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-policy-"));
    expect(checkMigrationPolicySemantics(root)).toEqual([]);
  });

  // #937 — a broken policy a later migration DROPs and replaces must not be reported against the
  // final schema. Before this, migrations were read cumulatively, so a fixed schema produced output
  // byte-identical to the broken one it replaced.
  describe("drop/replace lifecycle (#937)", () => {
    const leak = "create policy documents_read on public.memberships for select using (true);";

    it("flags a leaky USING(true) policy while it is still live (the broken variant)", () => {
      const dir = writeMigrations({ "0001.sql": schema, "0002.sql": leak });
      expect(reviews(dir)).toHaveLength(1);
    });

    it("does NOT flag the leak once a later migration DROPs and replaces it (the fixed variant)", () => {
      const dir = writeMigrations({
        "0001.sql": schema,
        "0002.sql": leak,
        "0003_fix.sql": [
          "drop policy documents_read on public.memberships;",
          "create policy documents_read on public.memberships for select using (tenant_id = current_tenant());",
        ].join("\n"),
      });
      expect(reviews(dir)).toEqual([]);
    });

    it("does NOT flag the leak when a later migration simply DROPs it", () => {
      const dir = writeMigrations({
        "0001.sql": schema,
        "0002.sql": leak,
        "0003_drop.sql": "drop policy documents_read on public.memberships;",
      });
      expect(reviews(dir)).toEqual([]);
    });
  });
});

// #258 — the tenant-key inference is a fixed 6-name list. An app using another convention reviews
// every table in per-user mode, so cross-tenant findings are missed AND the miss is invisible:
// silence from a failed inference reads exactly like a clean result. The assumption must be stated.
describe("checkMigrationPolicySemantics — tenancy-model disclosure (#258)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(sql: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-tenancy-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "0001.sql"), sql);
    return root;
  }

  const model = (dir: string, override?: TenancyOverride) =>
    checkMigrationPolicySemantics(dir, override).find((f) => f.id === "SB-RLS-TENANCY-MODEL");

  it("names the tenant key it assumed for a recognised per-tenant table", () => {
    const dir = writeMigrations(
      "create table public.notes (id uuid primary key, tenant_id uuid not null);\n" +
        "create policy n_all on public.notes for all using (tenant_id = current_tenant()) with check (tenant_id = current_tenant());",
    );
    expect(model(dir)!.evidence).toContain('notes → per-tenant on "tenant_id"');
  });

  it("says a table was reviewed as per-user AND names the unrecognised scoping column (the site_id app)", () => {
    // The exact #258 failure: `site_id` is off the candidate list, so pages reviews per-user and
    // any cross-tenant bug in it is never looked for. Previously that was silent.
    const dir = writeMigrations(
      "create table public.pages (id uuid primary key, site_id uuid not null);\n" +
        "create policy p_all on public.pages for all using (site_id = current_site()) with check (site_id = current_site());",
    );
    const evidence = model(dir)!.evidence;
    expect(evidence).toContain("NOT RECOGNISED");
    expect(evidence).toContain("pages (declares site_id)");
    expect(evidence).toContain("WAS NOT LOOKED FOR");
  });

  it("does not cry wolf over an owner column or a plain per-user table", () => {
    // profiles keyed id = auth.uid() is per-user BY DESIGN, not a failed inference. Reporting it as
    // an unrecognised tenant key would bury the one table that matters.
    const dir = writeMigrations(
      "create table public.profiles (id uuid primary key, user_id uuid not null, email text);\n" +
        "create policy p_sel on public.profiles for select using (id = auth.uid());",
    );
    expect(model(dir)!.evidence).not.toContain("NOT RECOGNISED");
  });

  it("is Info-tier and never counted as a defect — an assumption made visible is not a finding", () => {
    const dir = writeMigrations(
      "create table public.pages (id uuid primary key, site_id uuid not null);\n" +
        "create policy p_all on public.pages for all using (site_id = current_site()) with check (site_id = current_site());",
    );
    const f = model(dir)!;
    expect(f.severity).toBe("Info");
    expect(f.precisionTier).toBe("review");
  });

  it("is not emitted for a migration set that declares no policies at all", () => {
    expect(model(writeMigrations("create table public.notes (id uuid primary key);"))).toBeUndefined();
  });

  it("states the two recognised signals so an empty list isn't proof of a clean result (#281)", () => {
    const dir = writeMigrations(
      "create table public.notes (id uuid primary key, tenant_id uuid not null);\n" +
        "create policy n_all on public.notes for all using (tenant_id = current_tenant()) with check (tenant_id = current_tenant());",
    );
    const evidence = model(dir)!.evidence;
    expect(evidence).toContain('names a column when it ends in "_id" OR is a foreign key to a tenant-shaped table');
    expect(evidence).toContain("is not proof");
  });

  // #301 — a bare (non-_id) scoping column with a novel name is invisible to the _id scan, but a
  // FOREIGN KEY to a tenant-shaped table is structural evidence it is the tenant key under an
  // off-list name. That FK, not the name, is what lets us surface it without flooding.
  it("names a bare non-_id column that foreign-keys to a tenant-shaped table (#301)", () => {
    const dir = writeMigrations(
      "create table public.widgets (id uuid primary key, site uuid not null references public.tenants(id), label text);\n" +
        "create policy w_sel on public.widgets for select using (site = current_tenant());",
    );
    const evidence = model(dir)!.evidence;
    expect(evidence).toContain("NOT RECOGNISED");
    expect(evidence).toContain("widgets (declares site)");
  });

  it("also recognises a table-level foreign-key constraint to a tenant table (#301)", () => {
    const dir = writeMigrations(
      "create table public.widgets (id uuid primary key, site uuid not null, label text, foreign key (site) references public.organizations(id));\n" +
        "create policy w_sel on public.widgets for select using (site = current_tenant());",
    );
    expect(model(dir)!.evidence).toContain("widgets (declares site)");
  });

  // The precision boundary: a bare column of the SAME shape whose FK targets a NON-tenant table is
  // an ordinary relation. Naming it is the false-positive flood that kept #301 open — it must not.
  it("does NOT name a bare column whose foreign key targets a non-tenant table (#301 non-flood)", () => {
    const dir = writeMigrations(
      "create table public.gadgets (id uuid primary key, city uuid not null references public.cities(id), status text);\n" +
        "create policy g_sel on public.gadgets for select using (id = auth.uid());",
    );
    expect(model(dir)!.evidence).not.toContain("NOT RECOGNISED");
  });

  // #280 — the static tier used to be able to SEE an off-list convention (via NOT RECOGNISED)
  // but never CORRECT it; --tenant-key/--tenant-mode let the operator declare it, the same shape
  // detect-deeper.ts already accepts at the connected tier.
  describe("--tenant-key / --tenant-mode override (#280)", () => {
    it("reviews a table declaring the overridden column as per-tenant on it", () => {
      const dir = writeMigrations(
        "create table public.pages (id uuid primary key, site_id uuid not null);\n" +
          "create policy p_all on public.pages for all using (site_id = current_site()) with check (site_id = current_site());",
      );
      const evidence = model(dir, { tenantKey: "site_id" })!.evidence;
      expect(evidence).toContain('pages → per-tenant on "site_id"');
      expect(evidence).not.toContain("NOT RECOGNISED");
    });

    it("leaves a table that does NOT declare the overridden column reviewed as per-user, unaffected", () => {
      const dir = writeMigrations(
        "create table public.pages (id uuid primary key, site_id uuid not null);\n" +
          "create policy p_all on public.pages for all using (site_id = current_site()) with check (site_id = current_site());\n" +
          "create table public.profiles (id uuid primary key, user_id uuid not null);\n" +
          "create policy pr_sel on public.profiles for select using (id = auth.uid());",
      );
      const evidence = model(dir, { tenantKey: "site_id" })!.evidence;
      expect(evidence).toContain("profiles");
      expect(evidence).toMatch(/per-user.*profiles/);
    });

    it("still finds the built-in candidates when the override key isn't the one a table declares", () => {
      const dir = writeMigrations(
        "create table public.notes (id uuid primary key, tenant_id uuid not null);\n" +
          "create policy n_all on public.notes for all using (tenant_id = current_tenant()) with check (tenant_id = current_tenant());",
      );
      expect(model(dir, { tenantKey: "site_id" })!.evidence).toContain('notes → per-tenant on "tenant_id"');
    });

    it("--tenant-mode per-user forces every table to per-user, overriding a recognised tenant column", () => {
      const dir = writeMigrations(
        "create table public.notes (id uuid primary key, tenant_id uuid not null);\n" +
          "create policy n_all on public.notes for all using (tenant_id = current_tenant()) with check (tenant_id = current_tenant());",
      );
      const evidence = model(dir, { mode: "per-user" })!.evidence;
      expect(evidence).toContain("(none — no table declared a recognised tenant column)");
      expect(evidence).toMatch(/per-user.*notes/);
    });

    it("no longer reads as upgrade-to-fix — the fix text points at this same tier's flag", () => {
      const dir = writeMigrations(
        "create table public.pages (id uuid primary key, site_id uuid not null);\n" +
          "create policy p_all on public.pages for all using (site_id = current_site()) with check (site_id = current_site());",
      );
      expect(model(dir)!.fix).toContain("--tenant-key");
      expect(model(dir)!.fix).toContain("quick-scan");
    });
  });
});

// #338 — usingTrueReview spares `USING (true)` on a table with no recognised tenant key (the
// public-catalog case), but a spared policy is silent exactly like a correct one. This disclosure
// names the spared tables so a reader can falsify the sparing rather than infer safety from silence.
describe("checkMigrationPolicySemantics — USING(true) unassessed disclosure (#338)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(sql: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-usingtrue-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "0001.sql"), sql);
    return root;
  }

  const disclosure = (dir: string, override?: TenancyOverride) =>
    checkMigrationPolicySemantics(dir, override).find((f) => f.id === "SB-RLS-USING-TRUE-UNASSESSED");

  it("names a table whose USING(true) was spared for want of a tenant key (the catalog shape)", () => {
    const dir = writeMigrations(
      "create table public.plans (id uuid primary key, name text);\n" +
        "create policy plans_select_public on public.plans for select using (true);",
    );
    expect(disclosure(dir)!.evidence).toContain("plans (plans_select_public)");
  });

  it("is Info-tier and non-grading — an assumption disclosure, not a finding", () => {
    const dir = writeMigrations(
      "create table public.plans (id uuid primary key, name text);\n" +
        "create policy plans_select_public on public.plans for select using (true);",
    );
    const f = disclosure(dir)!;
    expect(f.severity).toBe("Info");
    expect(f.precisionTier).toBe("review");
  });

  it("does not fire when the USING(true) table declares a tenant key — that shape is assessed and flagged, not spared", () => {
    const dir = writeMigrations(
      "create table public.documents (id uuid primary key, tenant_id uuid not null);\n" +
        "create policy d_all on public.documents for select using (true);",
    );
    expect(disclosure(dir)).toBeUndefined();
  });

  it("does not fire when the operator DECLARED per-user globally — a declaration is not an unassessed silence", () => {
    const dir = writeMigrations(
      "create table public.plans (id uuid primary key, name text);\n" +
        "create policy plans_select_public on public.plans for select using (true);",
    );
    expect(disclosure(dir, { mode: "per-user" })).toBeUndefined();
  });

  it("does not fire when no per-user table carries a USING(true) policy", () => {
    const dir = writeMigrations(
      "create table public.profiles (id uuid primary key, email text);\n" +
        "create policy p_sel on public.profiles for select using (id = auth.uid());",
    );
    expect(disclosure(dir)).toBeUndefined();
  });
});

// #264 — the static feed for definer-review.ts, whose own unit tests already cover the reviewer's
// judgment. What's tested here is what only this layer can get wrong: reaching the function bodies
// in committed SQL, and staying silent on the shapes that are not client-reachable escalations.
describe("checkMigrationDefinerAuthz", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(files: Record<string, string>): string {
    root = mkdtempSync(join(tmpdir(), "harvey-definer-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    for (const [name, sql] of Object.entries(files)) writeFileSync(join(dir, name), sql);
    return root;
  }

  const promoteToAdmin = `
create or replace function public.promote_to_admin(target_user_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  update public.profiles set role = 'admin' where id = target_user_id;
end;
$$;
grant execute on function public.promote_to_admin(uuid) to authenticated;`;

  it("flags a SECURITY DEFINER privileged write with no caller check (P-SECDEF-PRIV-WRITE-NOAUTH)", () => {
    const dir = writeMigrations({ "0001_secdef.sql": promoteToAdmin });
    const findings = checkMigrationDefinerAuthz(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.id).toBe("SB-DEFINER-AUTHZ-public.promote_to_admin(target_user_id)@0001_secdef.sql");
    // Never free-count: the body-read can't see a wrapper's own gate, so this is triage-tier.
    expect(findings[0]!.precisionTier).toBe("review");
    expect(findings[0]!.location).toContain("0001_secdef.sql:2 (public.promote_to_admin(target_user_id))");
  });

  // GitLab #3845: the seam a client's committed migration takes into the report. The value sits in a function that is
  // reported, on its own line, so the finding must still fire and must carry no part of it.
  it("hides a credential in a committed function's body from the finding (GitLab #3845)", () => {
    const planted = "madeUpValue0000Planted";
    const dir = writeMigrations({
      "0001_secdef.sql": promoteToAdmin.replace("begin\n", `begin\n  perform net.http_post(\n    url := 'https://hooks.example/x',\n    headers := jsonb_build_object('Authorization', 'Bearer ${planted}'));\n`),
    });
    const findings = checkMigrationDefinerAuthz(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("net.http_post(");
    expect(findings[0]!.evidence).toContain("update public.profiles set role = 'admin' where id = target_user_id;");
    expect(JSON.stringify(findings)).not.toContain(planted);
  });

  // GitLab #3853: the migration feed blanks `--` runs, and a key's BEGIN line and a connection string can both hold one.
  // Each row is read through both feeds: the committed migration, and the body as a connected database returns it.
  const keyLines = ["madeUpKeyLineOne0000AAAAbbbbCCCC", "madeUpKeyLineTwo1111DDDDeeeeFFFF"];
  const key = ["-----BEGIN PRIVATE", "KEY-----\n"].join(" ") + keyLines.join("\n") + ["\n-----END PRIVATE", "KEY-----"].join(" ");
  const quotedInBody: [string, string, string[]][] = [
    ["a dollar-quoted key", `  perform private.sign($k$${key}$k$);\n`, keyLines],
    ["a quoted key after a block comment holding an apostrophe", `  /* the client's key */\n  perform private.sign('${key}');\n`, keyLines],
    ["a quoted key after dollar-quoted text holding an apostrophe", `  perform private.note($n$the client's key$n$);\n  perform private.sign('${key}');\n`, keyLines],
    ["a key inside a block comment", `  /* old key:\n${key}\n  */\n`, keyLines],
    ["a dollar-quoted connection string whose value holds a double dash", "  perform private.dial($c$postgres://app:madeUpFirst--madeUpSecond@db.example/app$c$);\n", ["madeUpFirst", "madeUpSecond"]],
    // A comment between a label and its value: hidden only once the comment is blanked, so both readings are needed.
    ["a value one comment away from its label, beside a key", `  perform private.sign($k$${key}$k$);\n  password := -- set by hand\n    'madeUpValue0000Planted';\n`, [...keyLines, "madeUpValue0000Planted"]],
  ];
  const statement = "update public.profiles set role = 'admin' where id = target_user_id;";
  for (const [name, lines, planted] of quotedInBody) {
    it(`hides ${name} and keeps the privileged statement (GitLab #3853)`, () => {
      const findings = checkMigrationDefinerAuthz(writeMigrations({ "0001_secdef.sql": promoteToAdmin.replace("begin\n", `begin\n${lines}`) }));
      expect(findings).toHaveLength(1);
      expect(findings[0]!.evidence).toContain(statement);
      for (const value of planted) expect(JSON.stringify(findings)).not.toContain(value);
    });
  }
  for (const [name, lines, planted] of quotedInBody.slice(0, 5)) {
    it(`hides ${name} on the live-database feed (GitLab #3853)`, () => {
      const findings = definerReviewFindings([{ schema: "public", name: "f", argNames: [], exposedTo: ["anon"], body: `\nbegin\n${lines}  ${statement}\nend;\n` }]);
      expect(findings).toHaveLength(1);
      expect(findings[0]!.evidence).toContain(statement);
      for (const value of planted) expect(JSON.stringify(findings)).not.toContain(value);
    });
  }

  it("prints no text of a line comment, with or without a credential in the body (GitLab #3853)", () => {
    for (const lines of ["", `  perform private.sign($k$${key}$k$);\n`]) {
      const sql = promoteToAdmin.replace("begin\n", `begin\n${lines}  -- api key: madeUpNote0000\n  -- auth.uid() is checked by the caller\n`);
      const findings = checkMigrationDefinerAuthz(writeMigrations({ "0001_secdef.sql": sql }));
      expect(findings, "a comment naming auth.uid() does not clear the function").toHaveLength(1);
      expect(findings[0]!.evidence).not.toContain("madeUpNote0000");
      expect(findings[0]!.evidence).not.toContain("checked by the caller");
      expect(findings[0]!.evidence).toContain(statement);
      rmSync(root, { recursive: true, force: true });
    }
  });

  // GitLab #3854: both checks print the parameter names in the id and the location.
  const defaults: [string, string][] = [
    ["compact JSON", `p_cfg jsonb default '{"mode":"x","key":"madeUpValue0000Planted"}', target_user_id uuid default null`],
    ["a dollar-quoted value", "p_cfg text default $d$x,madeUpValue0000Planted$d$, target_user_id uuid default null"],
    ["a call holding a comma", "p_cfg jsonb default jsonb_build_object('key', 'madeUpValue0000Planted'), target_user_id uuid default null"],
    ["a value holding a bracket", "p_cfg text default 'a) b,madeUpValue0000Planted', target_user_id uuid default null"],
    ["an escape string", String.raw`p_cfg text default E'it\'s,madeUpValue0000Planted', target_user_id uuid default null`],
  ];
  for (const [name, parameters] of defaults) {
    it(`keeps a parameter default out of the id and location: ${name} (GitLab #3854)`, () => {
      const write = promoteToAdmin.replace("target_user_id uuid", () => parameters);
      const read = `
create or replace function public.dump_users(${parameters})
returns setof public.users language plpgsql security definer as $$
begin
  return query select * from public.users;
end;
$$;
grant execute on function public.dump_users(jsonb, uuid) to anon;`;
      const dir = writeMigrations({ "0001_secdef.sql": write, "0002_dump.sql": read });
      const authz = checkMigrationDefinerAuthz(dir);
      const anon = checkMigrationDefinerAnonGrant(dir);
      expect(authz.map((f) => f.id)).toEqual(["SB-DEFINER-AUTHZ-public.promote_to_admin(p_cfg, target_user_id)@0001_secdef.sql"]);
      expect(anon.map((f) => f.id)).toEqual(["SB-DEFINER-ANON-GRANT-public.dump_users(p_cfg, target_user_id)"]);
      expect(authz[0]!.location).toMatch(/0001_secdef\.sql:2 \(public\.promote_to_admin\(p_cfg, target_user_id\)\)$/);
      expect(anon[0]!.location).toMatch(/0002_dump\.sql:2 \(public\.dump_users\(p_cfg, target_user_id\)\)$/);
      expect(JSON.stringify([authz, anon])).not.toContain("madeUpValue0000Planted");
    });
  }

  // The two checks' rows as the client's document holds them, after repeated rows are dropped.
  const meta: ReportMeta = {
    client: "Acme", subtitle: "s", date: "2026-12-28", commit: "abc1234", auditor: "Harvey", confidential: false,
    overallHealth: 7, tenantIsolation: "Not assessed", authModel: "a", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
  };
  const delivered = (dir: string): Finding[] => {
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "d", reason: "r" }], { connected: false, dynamic: false, llm: false }, [...checkMigrationDefinerAuthz(dir), ...checkMigrationDefinerAnonGrant(dir)], meta);
    expect(validateFindings(document).errors.filter((error) => error.includes("duplicate id"))).toEqual([]);
    return document.findings.filter((f) => f.id.startsWith("SB-DEFINER-"));
  };
  const reader = (name: string, list: string): string => `create function public.${name}(${list}) returns setof public.orders language sql security definer as $$ select * from public.orders $$;\n`;
  const writer = (name: string, list: string): string => `create function public.${name}(${list}) returns void language sql security definer as $$ update public.orders set a = 1 $$;\n`;
  const anonGrant = "grant execute on function public.list_orders(date, date) to anon;\n";

  // 435-R1-1: a client who revokes one overload has to see the other.
  const overloads: [string, string, string][] = [
    ["a default holding brackets", "p_since timestamptz default now(), p_until timestamptz default now()", "p_since date, p_until date"],
    ["a default holding a comma", `p_cfg jsonb default '{"a":1,"b":2}'`, "p_cfg text"],
    ["a type holding a comma", "p_n numeric(10,2)", "p_n text"],
    ["an array bound", "int[3]", "int"],
    ["a plain type", "p_a uuid", "p_a text"],
    ["a list that is not read", "p_a text default {1}", "p_a text default {2}"],
  ];
  for (const [name, one, two] of overloads) {
    it(`delivers a row for each of two overloads told apart by ${name} (GitLab #3854)`, () => {
      for (const gap of ["\n", ""]) {
        const pair = (make: typeof reader): string => make("list_orders", one).trim() + gap + make("list_orders", two);
        const read = delivered(writeMigrations({ "0001.sql": `${pair(reader)}${anonGrant}` }));
        rmSync(root, { recursive: true, force: true });
        const write = delivered(writeMigrations({ "0001.sql": pair(writer) }));
        rmSync(root, { recursive: true, force: true });
        for (const rows of [read, write]) {
          expect(rows).toHaveLength(2);
          expect(new Set(rows.map((f) => f.id)).size).toBe(2);
          expect(rows.map((f) => /:(\d+) /.exec(f.location)![1]).sort()).toEqual(gap ? ["1", "2"] : ["1", "1"]);
        }
      }
    });
  }

  it("keeps one row for the same declaration written twice in a file, and one per file across files (GitLab #3854)", () => {
    const twice = reader("list_orders", "p_a uuid") + reader("list_orders", "p_a  UUID default null") + anonGrant;
    expect(delivered(writeMigrations({ "0001.sql": twice }))).toHaveLength(1);
    rmSync(root, { recursive: true, force: true });
    const rows = delivered(writeMigrations({ "0001.sql": reader("list_orders", "p_a uuid") + anonGrant, "0002.sql": reader("list_orders", "p_a uuid") + reader("list_orders", "p_a text") + anonGrant }));
    expect(rows.map((f) => f.id)).toEqual(["", "#2", "#3"].map((suffix) => `SB-DEFINER-ANON-GRANT-public.list_orders(p_a)${suffix}`));
  });

  // 435-S1-1, 435-R1-2: each spelling behind a type whose bracket ended the list main read.
  const spellings: [string, string][] = [
    ["an empty default before a block comment", "p_a text default ''/* none */, p_b text default 'it''s, plantedValue7788'"],
    ["an empty default before a line comment", "p_a text default ''-- none\n, p_b text default 'it''s, plantedValue7788'"],
    ["an empty default before an operator", "p_a boolean default ''='x', p_b text default 'it''s, plantedValue7788'"],
    ["a continued escape string", "p_a text default 'x', p_b text default E'a'\n 'it\\'s, plantedValue7788'"],
    ["a continued escape string with a line comment between", "p_a text default 'x', p_b text default E'a' -- more\n 'it\\'s, plantedValue7788'"],
  ];
  for (const [name, list] of spellings) {
    it(`names the parameters and prints no default text for ${name} (GitLab #3854)`, () => {
      const parameters = `p_n numeric(10,2), ${list}`;
      const rows = delivered(writeMigrations({ "0001.sql": reader("list_orders", parameters) + writer("set_orders", parameters) + anonGrant }));
      expect(rows.map((f) => f.id).sort()).toEqual(["SB-DEFINER-ANON-GRANT-public.list_orders(p_n, p_a, p_b)", "SB-DEFINER-AUTHZ-public.set_orders(p_n, p_a, p_b)@0001.sql"]);
      expect(rows.every((f) => f.location.endsWith("(p_n, p_a, p_b))"))).toBe(true);
      expect(JSON.stringify(rows)).not.toContain("plantedValue7788");
    });
  }

  // 435-S2-1, 435-S3-1, 435-R3-1: where the file does not show for certain what a list holds, the row names no parameter.
  const executedBy = (open: string, close: string) => (statement: string): string => `do $d$ begin execute ${open}${statement.trim().replace(/;$/, "")}${close}; end $d$;\n`;
  const uncertain: [string, string, string, (statement: string) => string][] = [
    ["a string with doubled quotes", "", "p_a text default ''-a,plantedValue7788==''", executedBy("'", "'")],
    ["a string joined with quote_literal", "", "p_a text default ' || quote_literal('-a,plantedValue7788=') || '", executedBy("'", "'")],
    ["a string joined with a dollar-quoted piece", "", "p_a text default ' || $q$'-a,plantedValue7788='$q$ || '", executedBy("'", "'")],
    ["a Unicode string with its own escape sign", "", "p_a text default !0027-a,plantedValue7788=!0027", executedBy("U&'", "' uescape '!'")],
    ["a file after COPY rows", "copy public.t from stdin;\nit's here\n\\.\n", "p_a text default '', p_b text default ''", (statement) => statement],
    ["a file after a psql command", "\\echo Don't stop\n", "p_a text default '', p_b text default ''", (statement) => statement],
  ];
  for (const [name, before, list, wrap] of uncertain) {
    for (const first of ["", "p_n numeric(10,2), "]) {
      it(`prints the placeholder for a list in ${name}${first && ", after a bracketed type"} (GitLab #3854)`, () => {
        const sql = before + wrap(reader("list_orders", first + list)) + wrap(writer("set_orders", first + list)) + anonGrant;
        const rows = delivered(writeMigrations({ "0001.sql": sql }));
        expect(rows.map((f) => f.id).sort()).toEqual(["SB-DEFINER-ANON-GRANT-public.list_orders([…])", "SB-DEFINER-AUTHZ-public.set_orders([…])@0001.sql"]);
        expect(rows.every((f) => f.location.endsWith("([…]))"))).toBe(true);
      });
    }
  }

  it("names the parameters of a declaration directly behind a byte order mark (GitLab #3854)", () => {
    const rows = delivered(writeMigrations({ "0001.sql": `\uFEFF${writer("set_note", "p_id uuid, p_note text default ''")}` }));
    expect(rows.map((f) => f.id)).toEqual(["SB-DEFINER-AUTHZ-public.set_note(p_id, p_note)@0001.sql"]);
  });

  it("prints no character run of any default over generated parameter lists (GitLab #3854)", () => {
    let seed = 3854;
    const pick = <T>(from: readonly T[]): T => { seed = (seed * 1103515245 + 12345) % 2147483648; return from[Math.floor((seed / 2147483648) * from.length)]!; };
    // `zq` marks default and comment text; no name, type or function holds it.
    const text = (quote: string): string => Array.from({ length: 1 + pick([0, 1, 2, 3]) }, () => pick(["zqA", ", zqB", ",zqC text", ") zqD", "(zqE", " -- zqF", "/* zqG", "$$zqH", '"zqI', "=zqJ", " default zqK", "[zqL", quote])).join("");
    const strings = [
      () => `'${text("''")}'`, () => `E'${text("\\'")}'`, () => `e'${text("''")}'`, () => `U&'${text("''")}'`, () => `$t$${text("'")}$t$`, () => "''",
      () => `E'${text("\\'")}'\n  '${text("\\'")}'`, () => `E'${text("\\'")}' -- it's zqM, zqN\n '${text("\\'")}'`, () => `'${text("''")}'\n'${text("''")}'`,
    ];
    const defaults = [() => pick(strings)(), () => `${pick(strings)()}::text`, () => `${pick(strings)()}||${pick(strings)()}`, () => `coalesce(${pick(strings)()}, ${pick(strings)()})`, () => `(array[${pick(strings)()},${pick(strings)()}])[1]`, () => `${pick(strings)()}=${pick(strings)()}`];
    const comments = ["", "", " ", "/* it's zqO, zqP */", "-- it's zqQ, zqR\n", "/* /* zqS */, zqT */"];
    const types = ["text", "numeric(10,2)", "text[]", "character varying(9)", "public.kind"];
    const names: string[][] = [];
    let sql = "";
    for (let i = 0; i < 1500; i++) {
      const count = pick([1, 2, 3, 4]);
      const own = Array.from({ length: count }, (_, k) => pick([`p_${k}`, `"p, ${k}"`]));
      const list = own.map((name) => `${name} ${pick(types)}${pick(comments)}${pick([" default ", " = "])}${pick(comments)}${pick(defaults)()}${pick(comments)}`).join(",");
      names.push(own);
      sql += reader(`r_${i}`, list) + writer(`w_${i}`, list) + `grant execute on function public.r_${i}(text) to anon;\n`;
    }
    const rows = delivered(writeMigrations({ "0001.sql": sql }));
    expect(rows.length).toBeGreaterThan(1500);
    for (const f of rows) {
      const [, kind, at, list] = /public\.(r|w)_(\d+)\((.*)\)\)$/.exec(f.location)!;
      expect(`${f.id} ${f.location}`, kind).not.toContain("zq");
      expect(list).toBe(names[Number(at)]!.join(", "));
    }
  });

  // #1470: the exact tree proposit ships — one function declared in an initial schema and redefined
  // by a later `create or replace` migration. Both rows are real (each names a file:line a reviewer
  // has to open), and under the old signature-only id they arrived as ONE id twice, which failed the
  // report schema and cost a 589-finding engagement its whole deliverable.
  it("distinguishes the same function redefined by a later migration (#1470)", () => {
    const dir = writeMigrations({
      "20260220000000_initial_schema.sql": promoteToAdmin,
      "20260221060933_fix_promote.sql": promoteToAdmin,
    });
    const findings = checkMigrationDefinerAuthz(dir);
    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.id)).toEqual([
      "SB-DEFINER-AUTHZ-public.promote_to_admin(target_user_id)@20260220000000_initial_schema.sql",
      "SB-DEFINER-AUTHZ-public.promote_to_admin(target_user_id)@20260221060933_fix_promote.sql",
    ]);
    expect(new Set(findings.map((f) => f.id)).size).toBe(2);
  });

  // --- Near-miss negatives: the FP shapes this rule must stay silent on ---

  it("clears the same write when the body checks the CALLER's own role first", () => {
    const dir = writeMigrations({
      "0001_secdef.sql": `
create or replace function public.promote_to_admin_checked(target_user_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.profiles where id = auth.uid() and role = 'admin') then
    raise exception 'not authorized';
  end if;
  update public.profiles set role = 'admin' where id = target_user_id;
end;
$$;`,
    });
    expect(checkMigrationDefinerAuthz(dir)).toEqual([]);
  });

  it("clears a SECURITY DEFINER function that only READS — no privileged write to escalate with", () => {
    const dir = writeMigrations({
      "0001_secdef.sql": `
create or replace function public.get_invoice_total(invoice uuid)
returns numeric language sql security definer set search_path = public as $$
  select sum(amount) from public.invoice_lines where invoice_id = invoice;
$$;`,
    });
    expect(checkMigrationDefinerAuthz(dir)).toEqual([]);
  });

  it("clears an unchecked write whose EXECUTE is revoked from the client roles", () => {
    const dir = writeMigrations({
      "0001_secdef.sql": `
create or replace function public.promote_admin(target uuid)
returns void language sql security definer set search_path = public as $$
  update public.profiles set role = 'admin' where id = target;
$$;
revoke execute on function public.promote_admin(uuid) from public;`,
    });
    expect(checkMigrationDefinerAuthz(dir)).toEqual([]);
  });

  it("still flags when EXECUTE is revoked from some OTHER role — the client can reach it", () => {
    const dir = writeMigrations({
      "0001_secdef.sql": `${promoteToAdmin}
revoke execute on function public.promote_to_admin(uuid) from reporting_readonly;`,
    });
    expect(checkMigrationDefinerAuthz(dir)).toHaveLength(1);
  });

  it("ignores a function that is not SECURITY DEFINER (it runs as the caller already)", () => {
    const dir = writeMigrations({
      "0001_secdef.sql": `
create or replace function public.touch_profile(target uuid)
returns void language sql as $$
  update public.profiles set updated_at = now() where id = target;
$$;`,
    });
    expect(checkMigrationDefinerAuthz(dir)).toEqual([]);
  });

  it("returns nothing when the target has no migrations at all", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-definer-"));
    expect(checkMigrationDefinerAuthz(root)).toEqual([]);
  });
});

describe("checkMigrationRlsInitplanStatic (#374)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(files: Record<string, string>): string {
    root = mkdtempSync(join(tmpdir(), "harvey-initplan-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    for (const [name, sql] of Object.entries(files)) writeFileSync(join(dir, name), sql);
    return root;
  }

  it("flags a bare auth.uid() in a USING clause at review tier, never the free count", () => {
    const dir = writeMigrations({
      "0001_rls.sql": `create policy orders_select_own on public.orders
  for select using (tenant_id = public.current_tenant_id() and created_by = auth.uid());`,
    });
    const findings = checkMigrationRlsInitplanStatic(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.precisionTier).toBe("review");
    expect(findings[0]!.severity).toBe("Perf");
    expect(findings[0]!.evidence).toContain("auth.uid() in USING");
    expect(findings[0]!.location).toContain("0001_rls.sql:1");
    expect(findings[0]!.location).toContain("public.orders.orders_select_own");
  });

  it("flags a bare auth.role() in a WITH CHECK clause", () => {
    const dir = writeMigrations({
      "0001_rls.sql": `create policy orders_insert on public.orders
  for insert with check (auth.role() = 'authenticated');`,
    });
    const findings = checkMigrationRlsInitplanStatic(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("auth.role() in WITH CHECK");
  });

  it("clears a call already wrapped as (select auth.uid()) — the hoisted initplan shape", () => {
    const dir = writeMigrations({
      "0001_rls.sql": `create policy events_select_own on public.events
  for select using (tenant_id = public.current_tenant_id() and actor = (select auth.uid()));`,
    });
    expect(checkMigrationRlsInitplanStatic(dir)).toEqual([]);
  });

  it("clears the wrapper regardless of case and inner whitespace: ( SELECT auth.uid() )", () => {
    const dir = writeMigrations({
      "0001_rls.sql": `create policy events_select_own on public.events
  for select using (actor = ( SELECT auth.uid() ));`,
    });
    expect(checkMigrationRlsInitplanStatic(dir)).toEqual([]);
  });

  it("still flags extra parens that are NOT a subquery: (auth.uid()) re-evaluates per row", () => {
    const dir = writeMigrations({
      "0001_rls.sql": `create policy orders_select_own on public.orders
  for select using (created_by = (auth.uid()));`,
    });
    expect(checkMigrationRlsInitplanStatic(dir)).toHaveLength(1);
  });

  it("does not let a preceding balanced pair fool the outward walk (fn() and auth.uid())", () => {
    // The paren pair of current_tenant_id() closes before the auth call — it is NOT an
    // enclosing wrapper, so the call is still bare and must be flagged.
    const dir = writeMigrations({
      "0001_rls.sql": `create policy notes_rw on public.notes
  for all using (tenant_id = public.current_tenant_id() and created_by = auth.uid());`,
    });
    expect(checkMigrationRlsInitplanStatic(dir)).toHaveLength(1);
  });

  it("treats an auth.* call inside an EXISTS (select …) subquery as hoisted — favor precision", () => {
    const dir = writeMigrations({
      "0001_rls.sql": `create policy items_select on public.items
  for select using (exists (select 1 from public.members m where m.user_id = auth.uid()));`,
    });
    expect(checkMigrationRlsInitplanStatic(dir)).toEqual([]);
  });

  it("stays silent on policies with no auth.* call at all", () => {
    const dir = writeMigrations({
      "0001_rls.sql": `create policy notes_rw on public.notes
  for all using (tenant_id = public.current_tenant_id());`,
    });
    expect(checkMigrationRlsInitplanStatic(dir)).toEqual([]);
  });

  it("rolls both clauses of one policy into a single finding", () => {
    const dir = writeMigrations({
      "0001_rls.sql": `create policy notes_rw on public.notes
  for all using (created_by = auth.uid()) with check (created_by = auth.uid());`,
    });
    const findings = checkMigrationRlsInitplanStatic(dir);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("auth.uid() in USING");
    expect(findings[0]!.evidence).toContain("auth.uid() in WITH CHECK");
  });

  it("returns nothing when the target has no migrations at all", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-initplan-"));
    expect(checkMigrationRlsInitplanStatic(root)).toEqual([]);
  });

  it("clears a bare-call policy that a LATER migration rewrote with the (select …) wrapper (#937)", () => {
    const dir = writeMigrations({
      "0001_rls.sql": "create policy orders_select_own on public.orders for select using (created_by = auth.uid());",
      "0002_fix.sql": [
        "drop policy orders_select_own on public.orders;",
        "create policy orders_select_own on public.orders for select using (created_by = (select auth.uid()));",
      ].join("\n"),
    });
    expect(checkMigrationRlsInitplanStatic(dir)).toEqual([]);
  });
});

describe("checkMigrationRlsBypass (#1190 — from the OWASP Multi-Tenant cheat sheet)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(files: Record<string, string>): string {
    root = mkdtempSync(join(tmpdir(), "harvey-rlsbypass-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    for (const [name, sql] of Object.entries(files)) writeFileSync(join(dir, name), sql);
    return root;
  }

  const enabledWithPolicy = (t: string) =>
    `create table public.${t} (id uuid primary key, tenant_id uuid not null);\n` +
    `alter table public.${t} enable row level security;\n` +
    `create policy ${t}_iso on public.${t} for all using (tenant_id = current_setting('app.current_tenant')::uuid);\n`;

  it("flags a role granted BYPASSRLS at Critical — the bypass FORCE does not close", () => {
    const dir = writeMigrations({
      "0001.sql": `${enabledWithPolicy("ledger")}create role app_worker login bypassrls;`,
    });
    const f = checkMigrationRlsBypass(dir).filter((x) => x.id.startsWith("SB-RLS-BYPASSRLS"));
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("Critical");
    expect(f[0]!.id).toBe("SB-RLS-BYPASSRLS-app_worker");
  });

  // GitLab #3848: the statement is quoted up to its keyword, and a login role's password is usually written before it.
  it("hides a role's password in the quoted statement (GitLab #3848)", () => {
    const planted = "madeUpValue0000Planted";
    const dir = writeMigrations({ "0001_role.sql": `create role app_worker with login password '${planted}' bypassrls;` });
    const f = checkMigrationRlsBypass(dir);
    expect(f.map((x) => x.id)).toEqual(["SB-RLS-BYPASSRLS-app_worker"]);
    expect(f[0]!.evidence).toMatch(/^create role app_worker with login password .* bypassrls — in /);
    expect(JSON.stringify(f)).not.toContain(planted);
  });

  // The hidden value must be gone before the cut: 400 characters are kept as a start and an end, and a cut through the
  // value would leave a part the patterns no longer recognise.
  it("hides the password before a long statement is cut (GitLab #3848)", () => {
    const planted = "madeUpValue0000Planted";
    const head = "create role app_worker with login password '";
    const filler = " ".concat("nocreatedb ".repeat(40));
    const dir = writeMigrations({ "0001_role.sql": `${head.replace("with", `with${" createrole".repeat(13)}`)}${planted}'${filler}bypassrls;` });
    const f = checkMigrationRlsBypass(dir);
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence).toContain(" … ");
    for (let i = 0; i + 8 <= planted.length; i++) expect(f[0]!.evidence).not.toContain(planted.slice(i, i + 8));
  });

  it("does NOT flag NOBYPASSRLS, which contains the same substring but is the safe form", () => {
    const dir = writeMigrations({
      "0001.sql": `${enabledWithPolicy("ledger")}alter role app_worker nobypassrls;`,
    });
    expect(checkMigrationRlsBypass(dir).filter((x) => x.id.startsWith("SB-RLS-BYPASSRLS"))).toHaveLength(0);
  });

  it("rolls missing FORCE into ONE review-tier finding rather than one per table", () => {
    // The per-table high-tier version of this check fired on 21 tables of the real corpus; the
    // rollup is the #935 shape. Three unforced tables must still yield exactly one finding.
    const dir = writeMigrations({
      "0001.sql": enabledWithPolicy("a") + enabledWithPolicy("b") + enabledWithPolicy("c"),
    });
    const f = checkMigrationRlsBypass(dir).filter((x) => x.id === "SB-RLS-NOFORCE-ROLLUP");
    expect(f).toHaveLength(1);
    expect(f[0]!.precisionTier).toBe("review");
    expect(f[0]!.evidence).toContain("a, b, c");
  });

  // #1425 — "enabled but never FORCEd" is the wrong thing to say about a table whose row security
  // is off; checkMigrationRlsStatic already reports it as exposed outright.
  it("drops a table whose RLS is finally DISABLED from the missing-FORCE rollup", () => {
    const dir = writeMigrations({
      "0001.sql": enabledWithPolicy("a") + enabledWithPolicy("b"),
      "0047_hotfix.sql": "alter table public.b disable row level security;",
    });
    const f = checkMigrationRlsBypass(dir).filter((x) => x.id === "SB-RLS-NOFORCE-ROLLUP");
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence).toContain("1 table(s)");
    // The trailing name list, anchored — a bare `not.toContain("b")` would match "but"/"table".
    expect(f[0]!.evidence).toContain("in any migration: a.");
  });

  it("clears a table that enables, polices AND forces row level security", () => {
    const dir = writeMigrations({
      "0001.sql": `${enabledWithPolicy("contracts")}alter table public.contracts force row level security;`,
    });
    expect(checkMigrationRlsBypass(dir)).toHaveLength(0);
  });

  it("ignores an RLS-enabled table with no policy — deny-all, where missing FORCE changes nothing", () => {
    const dir = writeMigrations({
      "0001.sql":
        "create table public.service_state (id uuid primary key);\nalter table public.service_state enable row level security;",
    });
    expect(checkMigrationRlsBypass(dir)).toHaveLength(0);
  });

  it("does not read commented-out DDL as a real grant", () => {
    const dir = writeMigrations({
      "0001.sql": `${enabledWithPolicy("ledger")}-- create role app_worker login bypassrls;`,
    });
    expect(checkMigrationRlsBypass(dir).filter((x) => x.id.startsWith("SB-RLS-BYPASSRLS"))).toHaveLength(0);
  });
});

// #1182 (cipherx CX-10) — buckets and storage.objects read policies declared in migration SQL.
// The connected-tier check reads a LIVE storage.buckets and the #560 semgrep rule reads
// createBucket() in app code; a bucket committed as SQL was visible to neither.
describe("checkMigrationStorageBuckets (#1182)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(sql: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-buckets-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "0001.sql"), sql);
    return root;
  }

  const buckets = (dir: string) => checkMigrationStorageBuckets(dir).filter((f) => f.id.startsWith("SB-STORAGE-PUBLIC-BUCKET"));
  const policies = (dir: string) => checkMigrationStorageBuckets(dir).filter((f) => f.id.startsWith("SB-STORAGE-ANON-READ"));

  it("flags a bucket inserted with public = true", () => {
    const dir = writeMigrations("insert into storage.buckets (id, name, public) values ('kyc', 'kyc', true);");
    expect(buckets(dir).map((f) => f.id)).toEqual(["SB-STORAGE-PUBLIC-BUCKET-kyc"]);
  });

  it("reads the flag by COLUMN INDEX, so one public row in a multi-row insert flags only itself", () => {
    // The precision claim: a positional assumption would flag both rows, or the wrong one.
    const dir = writeMigrations(
      "insert into storage.buckets (id, public, name) values ('reports', true, 'reports'), ('archive', false, 'archive');",
    );
    expect(buckets(dir).map((f) => f.id)).toEqual(["SB-STORAGE-PUBLIC-BUCKET-reports"]);
  });

  it("clears an insert that omits the public column — Postgres defaults it to false", () => {
    const dir = writeMigrations("insert into storage.buckets (id, name) values ('cache', 'cache');");
    expect(buckets(dir)).toHaveLength(0);
  });

  // GitLab #3848: the clause is quoted whole, so a value it compares a column with must not reach the finding.
  it("hides a credential in the quoted USING clause of an anonymous storage read (GitLab #3848)", () => {
    const planted = "madeUpValue0000Planted";
    const dir = writeMigrations(
      `create policy exports_key on storage.objects for select to anon using (bucket_id = 'exports' and metadata->>'x-api-key' = '${planted}');`,
    );
    const findings = checkMigrationStorageBuckets(dir);
    expect(findings.map((f) => f.id)).toEqual(["SB-STORAGE-ANON-READ-exports_key"]);
    expect(findings[0]!.evidence).toContain("bucket_id = 'exports' and metadata->>'x-api-key' = ");
    expect(JSON.stringify(findings)).not.toContain(planted);
  });

  it("flags a storage.objects SELECT policy granted to anon whose clause names no caller", () => {
    const dir = writeMigrations("create policy exports_anon on storage.objects for select to anon using (bucket_id = 'exports');");
    expect(policies(dir).map((f) => f.id)).toEqual(["SB-STORAGE-ANON-READ-exports_anon"]);
  });

  it("clears the same anon-granted policy when it binds the object to the caller's own folder", () => {
    const dir = writeMigrations(
      "create policy exports_own on storage.objects for select to anon " +
        "using (bucket_id = 'exports' and (storage.foldername(name))[1] = auth.uid()::text);",
    );
    expect(policies(dir)).toHaveLength(0);
  });

  it("clears a policy granted only to authenticated — the grantee list is the discriminator", () => {
    const dir = writeMigrations("create policy exports_auth on storage.objects for select to authenticated using (bucket_id = 'exports');");
    expect(policies(dir)).toHaveLength(0);
  });

  it("treats an omitted TO clause as PUBLIC, which is what Postgres does", () => {
    const dir = writeMigrations("create policy exports_default on storage.objects for select using (bucket_id = 'exports');");
    expect(policies(dir).map((f) => f.id)).toEqual(["SB-STORAGE-ANON-READ-exports_default"]);
  });
});

// #1183 (supatest F9) — a SPARED USING(true) SELECT is upgraded to an asserted finding when M10
// classifies the same table as holding personal data. The spare itself must survive: it is what
// keeps a world-readable catalog out of the report.
describe("checkMigrationPolicySemantics — USING(true) × M10 PII (#1183)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function writeMigrations(sql: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-usingtrue-pii-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "0001.sql"), sql);
    return root;
  }

  // One column per line: M10's column parser splits a create-table body on newlines, which is how
  // real migrations are written and how targets/calibration's fixtures are laid out.
  const openTable = (t: string, cols: string[]): string =>
    `create table public.${t} (\n  id uuid primary key,\n${cols.map((c) => `  ${c}`).join(",\n")}\n);\n` +
    `alter table public.${t} enable row level security;\n` +
    `create policy ${t}_select_all on public.${t} for select using (true);\n`;

  const upgraded = (dir: string, o?: TenancyOverride) =>
    checkMigrationPolicySemantics(dir, o).filter((x) => x.id.startsWith("SB-RLS-USING-TRUE-PII"));

  it("upgrades the spare when M10 classifies a high-confidence identifier column", () => {
    const dir = writeMigrations(openTable("subscribers", ["email text not null"]));
    const f = upgraded(dir);
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("High");
    expect(f[0]!.evidence).toContain("email (EMAIL)");
  });

  it("removes an upgraded table from the unassessed disclosure — it was assessed, not spared", () => {
    const dir = writeMigrations(openTable("subscribers", ["email text not null"]));
    expect(checkMigrationPolicySemantics(dir).find((x) => x.id === "SB-RLS-USING-TRUE-UNASSESSED")).toBeUndefined();
  });

  it("keeps the spare for a catalog whose only classified column is a LOW-confidence name", () => {
    // The whole precision argument: `name` classifies NAME? at low confidence, which is what a
    // published price list looks like. An "appears in the data map" gate would flag it.
    const dir = writeMigrations(openTable("plans", ["name text not null", "price_cents integer not null"]));
    expect(upgraded(dir)).toHaveLength(0);
    expect(checkMigrationPolicySemantics(dir).find((x) => x.id === "SB-RLS-USING-TRUE-UNASSESSED")?.evidence).toContain("plans");
  });

  it("upgrades on a regulated-category column even when M10's confidence is not high", () => {
    const dir = writeMigrations(openTable("claims", ["member_ssn text not null"]));
    expect(upgraded(dir)).toHaveLength(1);
  });

  it("does not upgrade when the operator DECLARED per-user mode — that is an assertion, not a silence", () => {
    const dir = writeMigrations(openTable("subscribers", ["email text not null"]));
    expect(upgraded(dir, { mode: "per-user" })).toHaveLength(0);
  });
});


// #1323 — #565 broadened ONE reader (checkMigrationRlsStatic, via readRlsSqlSources) to see a root
// `schema.sql`. Six sibling checks read SQL through a SECOND loader, readMigrations, which stayed
// `if (!existsSync(supabase/migrations)) return []` — so on the no-code / Vite export shape, where
// the whole schema is one root schema.sql, all six returned [] with no not-assessed row.
//
// MEASURED 2026-07-30 before the fix, by replaying targets/calibration/supabase/migrations/** (24
// files, 1180 lines) as a single root schema.sql: policy-semantics 11 -> 0, RLS-initplan 7 -> 0,
// definer-authz 2 -> 0, definer-anon-grant 1 -> 0, dynamic-SQL-injection 1 -> 0, storage-buckets
// 3 -> 2 (its bucket-insert half already read the broadened source; its storage.objects policy half
// did not).
//
// This suite was the ONLY blocking guard when it landed, because the corpus alone was not one: the
// six matching entries in b13-supa.entries.ts are review-tier, and `validate-calibration` printed a
// review-tier miss as a tracked non-fatal gap and still exited 0. MEASURED the same day: with
// readMigrations reverted, the live gate listed all five newly-dark rows under "Review-tier recall
// gaps" and exited 0. #1628 made that fatal on 2026-07-31, so the corpus now fails too — this suite
// remains the OFFLINE half of the pair, running under `pnpm verify` with no binaries at all, where
// the calibration gate needs semgrep/trufflehog/gitleaks/osv-scanner and rides in heavy-cli.
describe("root schema.sql feeds every static SQL check, not just the RLS one (#1323)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const SQL = `
create table public.invoices (id uuid primary key, tenant_id uuid not null, owner_id uuid not null);
alter table public.invoices enable row level security;
create policy invoices_read on public.invoices for select to authenticated using (true);
create policy invoices_own on public.invoices for update to authenticated using (owner_id = auth.uid());

create or replace function public.set_role(target_user_id uuid, new_role text)
returns void language plpgsql security definer as $$
begin
  update public.profiles set role = new_role where id = target_user_id;
end;
$$;

create or replace function public.search_invoices(p_filter text)
returns setof public.invoices language plpgsql security definer as $$
begin
  return query execute 'select * from public.invoices where id::text like ''%' || p_filter || '%''';
end;
$$;

create or replace function public.all_invoices()
returns setof public.invoices language plpgsql security definer as $$
begin
  return query select * from public.invoices;
end;
$$;
grant execute on function public.all_invoices() to anon;

insert into storage.buckets (id, name, public) values ('attachments', 'attachments', true);
create policy attachments_public_read on storage.objects for select to anon using (bucket_id = 'attachments');
`;

  // One case per check, each asserting the finding is LOCATED in the file under test — not merely
  // that the count is non-zero, which a finding sourced from anywhere else would also satisfy.
  //
  // checkMigrationStorageBuckets is split in two on purpose: its bucket-insert half already read the
  // broadened source (#565), so only its storage.objects-policy half went dark here. Rolled into one
  // row it would have passed the reverted control and reported the check as guarded when half of it
  // was not — measured, that is exactly what happened before this split.
  const CHECKS: [string, (dir: string) => { id: string; location: string }[]][] = [
    ["checkMigrationPolicySemantics", (d) => checkMigrationPolicySemantics(d).filter((f) => f.id !== "SB-RLS-TENANCY-MODEL")],
    ["checkMigrationDefinerAuthz", checkMigrationDefinerAuthz],
    ["checkMigrationDynamicSqlInjection", checkMigrationDynamicSqlInjection],
    ["checkMigrationDefinerAnonGrant", checkMigrationDefinerAnonGrant],
    ["checkMigrationStorageBuckets — public bucket insert", (d) => checkMigrationStorageBuckets(d).filter((f) => f.id.startsWith("SB-STORAGE-PUBLIC-BUCKET"))],
    ["checkMigrationStorageBuckets — storage.objects anon policy", (d) => checkMigrationStorageBuckets(d).filter((f) => f.id.startsWith("SB-STORAGE-ANON-READ"))],
    ["checkMigrationRlsInitplanStatic", checkMigrationRlsInitplanStatic],
  ];

  for (const [name, check] of CHECKS) {
    it(`${name} reads a root schema.sql`, () => {
      root = mkdtempSync(join(tmpdir(), "harvey-rootschema-"));
      writeFileSync(join(root, "schema.sql"), SQL);

      const found = check(root);
      expect(found.length).toBeGreaterThan(0);
      expect(found.every((f) => f.location.startsWith("schema.sql"))).toBe(true);
    });
  }

  // The other direction: the broadened reader must not have LOST the migrations path it already had.
  it("still reads supabase/migrations when that is where the schema lives", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-rootschema-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "0001.sql"), SQL);

    for (const [name, check] of CHECKS) {
      const found = check(root);
      expect(found.length, name).toBeGreaterThan(0);
      expect(found.every((f) => f.location.startsWith("supabase/migrations/0001.sql")), name).toBe(true);
    }
  });
});


// #1323 — the reader's own bound, stated. Two surfaces are read (supabase/migrations/*.sql and a
// root schema.sql); everything else is SQL nobody looked at, and an empty static-SQL section reads
// as a clean bill of health. Population is measured, not assumed: `git ls-files 'targets/**/*.sql'`
// on 2026-07-30 returns targets/calibration/public/backup.sql and targets/calibration/supabase/
// seed.sql outside the read surfaces — and `supabase/seed.sql` is a standard Supabase layout file
// that can legitimately carry `create policy` or `insert into storage.buckets`.
describe("M1-SQL-SCOPE-00 — SQL the static pass did not read is counted, not silent (#1323)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function plant(files: Record<string, string>): string {
    root = mkdtempSync(join(tmpdir(), "harvey-sqlscope-"));
    for (const [rel, body] of Object.entries(files)) {
      const full = join(root, rel);
      mkdirSync(join(full, ".."), { recursive: true });
      writeFileSync(full, body);
    }
    return root;
  }

  it("names every .sql outside the two read surfaces, and counts them", () => {
    const dir = plant({
      "schema.sql": "create table public.t (id uuid primary key);",
      "supabase/migrations/0001.sql": "alter table public.t enable row level security;",
      "db/schema.sql": "create policy t_all on public.t for select using (true);",
      "supabase/seed.sql": "insert into public.t values (gen_random_uuid());",
    });
    const [row] = checkUnreadSqlSurfaces(dir);

    expect(row?.id).toBe("M1-SQL-SCOPE-00");
    expect(row?.title).toContain("2 SQL file(s)");
    expect(row?.evidence).toContain("db/schema.sql");
    expect(row?.evidence).toContain("supabase/seed.sql");
    expect(row?.evidence).toContain("1 schema snapshot(s)");
    expect(row?.evidence).toContain("1 seed/fixture/dump file(s)");
    // The two surfaces that WERE read must not be listed as skipped, or the row cries wolf on
    // every scan and stops being read.
    expect(row?.evidence).not.toContain("supabase/migrations/0001.sql");
  });

  it("distinguishes nested migrations, retains parse failures, and does not claim deeper checks ran", () => {
    const dir = plant({
      "apps/web/supabase/migrations/001.sql": "create policy broken on public.docs using (tenant_id = x",
      "queries/report.sql": "select 1;",
    });
    const [row] = checkUnreadSqlSurfaces(dir);
    expect(row?.evidence).toContain("1 nested Supabase migration(s)");
    expect(row?.evidence).toContain("1 unrelated SQL file(s)");
    expect(row?.evidence).toContain("retained 1 parse failure(s)");
    expect(row?.evidence).toContain("does not claim the full RLS");
  });

  it("stays silent when every .sql in the tree was read, so the row means something", () => {
    const dir = plant({
      "schema.sql": "create table public.t (id uuid primary key);",
      "supabase/migrations/0001.sql": "alter table public.t enable row level security;",
    });
    expect(checkUnreadSqlSurfaces(dir)).toEqual([]);
  });

  it("is silent on a target with no SQL at all rather than announcing an empty bound", () => {
    const dir = plant({ "src/index.ts": "export const x = 1;" });
    expect(checkUnreadSqlSurfaces(dir)).toEqual([]);
  });
});

it("retains the true-policy review after same-file policy-name reuse", () => {
  const root = mkdtempSync(join(tmpdir(), "harvey-policy-reuse-"));
  const parts = ["create table public.a(id uuid); create policy p on public.a using (true);", "alter policy p on public.a rename to q;", "create policy p on public.a using (false);"];
  try {
    for (const name of ["same", "split"]) mkdirSync(join(root, name, "supabase/migrations"), { recursive: true });
    writeFileSync(join(root, "same/supabase/migrations/001.sql"), parts.join("\n"));
    parts.forEach((sql, i) => writeFileSync(join(root, `split/supabase/migrations/00${i}.sql`), sql));
    const together = checkMigrationPolicySemantics(join(root, "same")); const split = checkMigrationPolicySemantics(join(root, "split"));
    expect(together.map(row => row.id)).toEqual(split.map(row => row.id));
    expect(together.some(row => row.id === "SB-RLS-USING-TRUE-UNASSESSED" && row.evidence.includes("a (q)"))).toBe(true);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

// GitLab #3860: the finding is about the function that holds the statement, under that function's name.
describe("SECURITY DEFINER functions of one migration file (GitLab #3860)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function migration(sql: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-definer-read-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "0001.sql"), sql);
    return root;
  }
  const rows = (findings: Finding[]) => findings.map((f) => [f.id, f.location]);
  const row = (check: "AUTHZ" | "ANON-GRANT", signature: string, line: number, suffix = "") => [
    `SB-DEFINER-${check}-${signature}${check === "AUTHZ" ? "@0001.sql" : ""}${suffix}`,
    `supabase/migrations/0001.sql:${line} (${signature})`,
  ];

  const helper = "create function public.helper(p_h uuid) returns setof uuid language sql as $$ select p_h $$;\n";
  const writer = "create function public.writer(p_a uuid) returns void language plpgsql security definer as $$\nbegin update public.t set a = 1; end $$;\n";
  const reader = "create function public.reader() returns setof int language sql security definer as $$ select 1 $$;\n";

  it("names the definer function behind a plain one, and not the plain one", () => {
    expect(rows(checkMigrationDefinerAuthz(migration(helper + writer)))).toEqual([row("AUTHZ", "public.writer(p_a)", 2)]);
  });

  it("does not credit a plain helper's revoke to the definer writer behind it", () => {
    const sql = `${helper}revoke execute on function public.helper(uuid) from public, anon, authenticated;\n${writer}`;
    expect(rows(checkMigrationDefinerAuthz(migration(sql)))).toEqual([row("AUTHZ", "public.writer(p_a)", 3)]);
  });

  it("reports the definer reader granted to anon behind a plain helper", () => {
    const sql = `${helper}${reader}grant execute on function public.reader() to anon;\n`;
    expect(rows(checkMigrationDefinerAnonGrant(migration(sql)))).toEqual([row("ANON-GRANT", "public.reader()", 2)]);
  });

  // Only a `revoke execute` that reads with unquoted names clears a function; a locked one written this way keeps its row.
  it("keeps the finding after a revoke that quotes the name the declaration quotes", () => {
    const quoted = 'CREATE FUNCTION "public"."writer"() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ delete from t $$;\n';
    expect(checkMigrationDefinerAuthz(migration(quoted))).toHaveLength(1);
    rmSync(root, { recursive: true, force: true });
    expect(checkMigrationDefinerAuthz(migration(`${quoted}REVOKE EXECUTE ON FUNCTION "public"."writer"() FROM PUBLIC;\n`))).toHaveLength(1);
    rmSync(root, { recursive: true, force: true });
    expect(checkMigrationDefinerAuthz(migration(`${quoted}REVOKE EXECUTE ON FUNCTION "public"."writer"() FROM PUBLIC, "anon", "authenticated";\n`))).toHaveLength(1);
  });

  it("gives each overload its own signature, id and line", () => {
    const overload = (params: string) => `create function public.f(${params}) returns void language sql security definer as $$ delete from t $$;\n`;
    const sql = overload("p_a uuid") + overload("p_a uuid, p_b text") + overload("p_a text");
    expect(rows(checkMigrationDefinerAuthz(migration(sql)))).toEqual([
      row("AUTHZ", "public.f(p_a)", 1),
      row("AUTHZ", "public.f(p_a, p_b)", 2),
      row("AUTHZ", "public.f(p_a)", 3, "#2"),
    ]);
  });

  it("gives each anon-granted overload its own id and line", () => {
    const overload = (params: string) => `create function public.f(${params}) returns setof int language sql security definer as $$ select 1 $$;\n`;
    const sql = `${overload("p_a uuid")}${overload("p_a text")}grant execute on function public.f(uuid) to anon;\n`;
    expect(rows(checkMigrationDefinerAnonGrant(migration(sql)))).toEqual([row("ANON-GRANT", "public.f(p_a)", 1), row("ANON-GRANT", "public.f(p_a)", 2, "#2")]);
  });

  const body = (statements: string) => `create function public.f() returns void language plpgsql security definer as $$\nbegin\n${statements}\nend $$;\n`;

  it.each([
    ["a write behind a dollar-quoted value holding a double dash", "perform g($c$a--b$c$); update t set a = 1;"],
    ["a comment naming auth.uid() after a block comment with an apostrophe", "/* it's */ update t set a = 1;\n-- auth.uid() not checked"],
    ["a comment naming auth.uid() after a dollar-quoted value holding an apostrophe", "perform g($c$it's$c$);\n-- auth.uid() not checked\nupdate t set a = 1;"],
    ["a line comment naming auth.uid()", "-- auth.uid() is checked by the caller\nupdate t set a = 1;"],
    ["a block comment naming auth.uid()", "/* auth.uid() */ update t set a = 1;"],
  ])("still reports %s", (_, statements) => {
    expect(rows(checkMigrationDefinerAuthz(migration(body(statements))))).toEqual([row("AUTHZ", "public.f()", 1)]);
  });

  // Comments are blanked from the judged text, and blanking cuts a key or connection string that holds a double dash.
  it.each([
    ["a key whose header holds the dashes of a comment", "update t set k = $k$-----BEGIN PRIVATE KEY-----\nbWFkZVVwVmFsdWUwMDAwUGxhbnRlZA\n-----END PRIVATE KEY-----$k$;"],
    ["a connection string whose password holds those dashes, in a dollar-quoted value", "update t set url = $c$postgres://svc:bWFkZVVwVmFsdWUwMDAwUGxhbnRlZA--x@db.example/app$c$;"],
  ])("prints no part of %s", (_, statements) => {
    const findings = checkMigrationDefinerAuthz(migration(body(statements)));
    expect(findings).toHaveLength(1);
    expect(JSON.stringify(findings)).not.toContain("bWFkZVVwVmFsdWUwMDAwUGxhbnRlZA");
  });
});

// GitLab #3860: a COPY data row or a psql line is not SQL, so a comment opener in one must not hide what follows it.
describe("definer functions behind a line that is not SQL and holds a comment opener (GitLab #3860)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));
  const value = "obviouslyFakeValue1234Example";
  const meta: ReportMeta = {
    client: "Acme", subtitle: "s", date: "2026-12-28", commit: "abc1234", auditor: "Harvey", confidential: false,
    overallHealth: 7, tenantIsolation: "Not assessed", authModel: "a", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
  };
  const document = (sql: string) => {
    root = mkdtempSync(join(tmpdir(), "harvey-not-sql-"));
    mkdirSync(join(root, "supabase", "migrations"), { recursive: true });
    writeFileSync(join(root, "supabase", "migrations", "0001.sql"), sql);
    const found = [...checkMigrationDefinerAuthz(root), ...checkMigrationDefinerAnonGrant(root)];
    return assembleEngagementDocument([{ module: "M1", status: "partial", detail: "d", reason: "r" }], { connected: false, dynamic: false, llm: false }, found, meta);
  };
  // Parameters print as `[…]` behind such a line, as PR 435 left it, so a row is told by its check and function.
  const reported = (found: Finding[]) => found.filter((f) => f.id.startsWith("SB-DEFINER-")).map((f) => f.id.replace(/\(.*/, ""));

  const copyRow = "create table public.kinds (pattern text);\nCOPY public.kinds (pattern) FROM stdin;\nimage/*\n\\.\n";
  const lines: [string, string][] = [
    ["no such line", ""],
    ["a COPY row with no star", copyRow.replace("image/*", "image/png")],
    ["the opener in an ordinary string", "insert into public.kinds values ('image/*');\n"],
    ["a COPY data row", copyRow],
    ["a COPY data row with an apostrophe", copyRow.replace("image/*", "it's image/*")],
    ["a COPY data row in a file with CRLF line ends", copyRow.replaceAll("\n", "\r\n")],
    ["a data row behind COPY options and a comment", copyRow.replace("stdin;", "STDIN with (format csv, delimiter ';'); -- rows")],
    ["a data row of psql's own copy", "\\copy public.kinds from stdin\nimage/*\n\\.\n"],
    ["a psql line", "\\! ls seeds/*.sql\n"],
  ];
  const checks: [string, string, (comment: string) => string][] = [
    ["AUTHZ", "writer", (statements) => `create function public.writer() returns void language plpgsql security definer as $$\nbegin\n${statements}  delete from public.docs;\nend $$;\n`],
    ["ANON-GRANT", "reader", (statements) => `create function public.reader() returns setof int language plpgsql security definer as $$\nbegin\n${statements}  return query select 1;\nend $$;\ngrant execute on function public.reader() to anon;\n`],
  ];
  const cases = lines.flatMap(([name, line]) => checks.map(([check, fn, sql]) => ({ name, line, check, sql, id: `SB-DEFINER-${check}-public.${fn}` })));

  it.each(cases)("hides a credential behind a line comment in the client's document: $name, $check", ({ line, sql, id }) => {
    const delivered = document(`${line}${sql(`  api_key := -- rotate yearly\n    '${value}';\n`)}`);
    expect(reported(delivered.findings)).toEqual([id]);
    expect(JSON.stringify(delivered)).not.toContain(value);
  });

  it.each(cases)("takes no caller check from a line comment: $name, $check", ({ line, sql, id }) => {
    expect(reported(document(`${line}${sql("  -- should compare auth.uid() with the owner\n")}`).findings)).toEqual([id]);
  });

  it.each(cases)("keeps the function ahead of a comment closer in a string: $name, $check", ({ line, sql, id }) => {
    expect(reported(document(`${line}${sql("")}select cron.schedule('sweep', '*/5 * * * *', 'select 1');\n`).findings)).toEqual([id]);
  });
});

// GitLab #3860: the statements that decide who may call a function, as migrations and `pg_dump` write them.
describe("execute revokes and grants on the definer functions of a migration (GitLab #3860)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function migration(sql: string): string {
    root = mkdtempSync(join(tmpdir(), "harvey-definer-grant-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "0001.sql"), sql);
    return root;
  }
  const writer = 'CREATE FUNCTION "public"."w"("p" "uuid") RETURNS "void"\n    LANGUAGE "sql" SECURITY DEFINER\n    AS $$ delete from t $$;\n';
  const reader = 'CREATE FUNCTION "public"."r"() RETURNS SETOF "uuid"\n    LANGUAGE "sql" SECURITY DEFINER\n    AS $$ select 1 $$;\n';
  const names = [
    ["quoted", '"public"."w"("p" "uuid")', '"public"."r"()', '"anon"', '"authenticated"', '"service_role"'],
    ["plain", "public.w(p uuid)", "public.r()", "anon", "authenticated", "service_role"],
  ] as const;

  it.each(names)("reads a dump's revoke and grant of all, %s", (_, w, r, anon, authenticated, service) => {
    const fromPublic = `REVOKE ALL ON FUNCTION ${w} FROM PUBLIC;\nGRANT ALL ON FUNCTION ${w} TO ${service};\n`;
    expect(checkMigrationDefinerAuthz(migration(writer + fromPublic))).toHaveLength(1);
    rmSync(root, { recursive: true, force: true });
    const locked = `${fromPublic}REVOKE ALL ON FUNCTION ${w} FROM ${anon}, ${authenticated};\n`;
    expect(checkMigrationDefinerAuthz(migration(writer + locked))).toHaveLength(1);
    rmSync(root, { recursive: true, force: true });
    expect(checkMigrationDefinerAuthz(migration(writer + locked.replace("ALL", "ALL PRIVILEGES")))).toHaveLength(1);
    rmSync(root, { recursive: true, force: true });
    for (const role of [anon, authenticated]) {
      expect(checkMigrationDefinerAuthz(migration(`${writer}${locked}GRANT ALL ON FUNCTION ${w} TO ${role};\n`))).toHaveLength(1);
      rmSync(root, { recursive: true, force: true });
    }
    const exposed = `REVOKE ALL ON FUNCTION ${r} FROM PUBLIC;\nGRANT ALL ON FUNCTION ${r} TO ${service};\nGRANT ALL ON FUNCTION ${r} TO ${anon};\n`;
    expect(checkMigrationDefinerAnonGrant(migration(reader + exposed))).toHaveLength(1);
  });

  const plain = "create function public.w() returns void language sql security definer as $$ delete from t $$;\n";

  it.each([
    ["on a quoted function of another schema", 'revoke execute on function "app"."w"() from public;'],
    ["on a plain function of another schema", "revoke all on function app.w() from public;"],
    ["commented out, quoted", '-- revoke execute on function "public"."w"() from public;'],
    ["commented out, plain", "/* revoke all on function public.w() from public; */"],
  ])("is not cleared by a revoke %s", (_, statement) => {
    expect(checkMigrationDefinerAuthz(migration(`${plain}${statement}\n`))).toHaveLength(1);
  });

  it("finds an anon grant that follows another role's grant in a newly read form", () => {
    const grants = "grant all on function public.r() to service_role;\ngrant execute on function public.r() to anon;\n";
    expect(checkMigrationDefinerAnonGrant(migration(reader + grants))).toHaveLength(1);
    rmSync(root, { recursive: true, force: true });
    expect(checkMigrationDefinerAnonGrant(migration(`${reader}grant execute on function "public"."r"() to "authenticated";\ngrant execute on function public.r() to anon;\n`))).toHaveLength(1);
  });

  // The findings file is the findings as JSON; the SARIF export is the other file a client is sent.
  const planted = "madeUpValue0000Planted";
  const params = `p_c jsonb default '{"a":1,"k":"${planted}"}'`;
  const after = (name: string, body: string, returns = "void") => `create function ${name}(${params}) returns ${returns} as $$ ${body} $$ language sql security definer;\n`;
  it.each([
    ["with SECURITY DEFINER after the body", after("public.f", "delete from t")],
    ["with a doubled quote inside the default", `create function public.f(p_c text default 'use ''id, ${planted}''') returns void as $$ delete from t $$ language sql security definer;\n`],
    ["with an empty string joined to a second one", `create function public.f(p_c text default ''|| 'q,${planted}') returns void as $$ delete from t $$ language sql security definer;\n`],
    ["with a parameter named like a credential", `create function public.f("sk_live_51${planted}0000000000" text) returns void as $$ delete from t $$ language sql security definer;\n`],
    ["with a quoted name", `create function "public"."f"(${params}) returns void language sql security definer as $$ delete from t $$;\n`],
    ["as the first of two overloads", `create function public.f(${params}) returns void security definer as $$ delete from t $$;\ncreate function public.f() returns void security definer as $$ delete from t $$;\n`],
    ["as a reader granted to anon", `${after("public.f", "select 1", "setof int")}grant execute on function public.f(jsonb) to anon;\n`],
  ])("prints no part of a parameter default in the findings or SARIF of a function %s", (_, sql) => {
    const dir = migration(sql);
    const findings = [...checkMigrationDefinerAuthz(dir), ...checkMigrationDefinerAnonGrant(dir)];
    expect(findings.length).toBeGreaterThan(0);
    expect(JSON.stringify(findings)).not.toContain(planted);
    expect(JSON.stringify(toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }))).not.toContain(planted);
  });
});

// GitLab #3860: the rows are what PostgreSQL leaves callable after the statements, and where it is in doubt
// which function or role a statement names, the finding is kept.
describe("execute rights of a definer function, applied in order (GitLab #3860)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function migrations(...files: string[]): string {
    root = mkdtempSync(join(tmpdir(), "harvey-definer-rights-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    files.forEach((sql, i) => writeFileSync(join(dir, `000${i}.sql`), sql));
    return root;
  }
  const w = "create function public.w(p uuid) returns void language sql security definer as $$ delete from t $$;\n";
  const r = "create function public.r() returns setof int language sql security definer as $$ select 1 $$;\n";
  const revoke = (verb: string, roles: string, name = "public.w(uuid)") => `revoke ${verb} on function ${name} from ${roles};\n`;
  const grant = (verb: string, roles: string, name = "public.w(uuid)") => `grant ${verb} on function ${name} to ${roles};\n`;

  it.each([
    ["a revoke from anon alone", [w + revoke("execute", "anon")], "anon, authenticated"],
    ["a role granted before PUBLIC is revoked", [w + grant("execute", "authenticated") + revoke("execute", "public, anon")], "authenticated"],
    ["a grant in a later migration", [w + revoke("execute", "public, anon, authenticated"), grant("execute", "anon")], "anon"],
    ["a grant in an earlier migration", [grant("execute", "anon"), w + revoke("execute", "public, authenticated")], "anon"],
    ["a schema-wide grant after the revoke", [`${w}${revoke("execute", "public, anon")}grant execute on all functions in schema public to authenticated;\n`], "authenticated"],
    ["a grant listing several functions", [`${w}${revoke("execute", "public, anon")}grant execute on function public.other(), public.w(uuid) to authenticated;\n`], "authenticated"],
    ["a revoke inside a string", [`${w}select '${revoke("execute", "public")}';\n`], "anon, authenticated"],
    ["a revoke inside another function's body", [`${w}create function public.o() returns void as $b$ ${revoke("execute", "public")} $b$ language sql;\n`], "anon, authenticated"],
    ["a revoke written before the function is created", [revoke("execute", "public") + w], "anon, authenticated"],
  ])("keeps the writer finding and names who holds it after %s", (_, files, roles) => {
    const findings = checkMigrationDefinerAuthz(migrations(...files));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain(`granted to ${roles}.`);
  });

  it("clears the writer once no client role holds it", () => {
    const sql = `${w}${grant("all", "anon, authenticated")}${revoke("execute", "anon, authenticated")}${revoke("execute", "public")}`;
    expect(checkMigrationDefinerAuthz(migrations(sql))).toEqual([]);
  });

  it("keeps every overload when a revoke could name more than one", () => {
    const overloads = ["uuid", "text"].map((type) => `create function public.w(p ${type}) returns void language sql security definer as $$ delete from t $$;\n`);
    for (const order of [["uuid", "text"], ["text", "uuid"]]) {
      const acl = order.map((type) => revoke("execute", "public", `public.w(${type})`) + (type === "uuid" ? grant("all", "anon", "public.w(uuid)") : "")).join("");
      expect(checkMigrationDefinerAuthz(migrations(overloads.join("") + acl))).toHaveLength(2);
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("reports no anon grant that a later revoke took back, and keeps one PUBLIC still gives", () => {
    const reader = "public.r()";
    expect(checkMigrationDefinerAnonGrant(migrations(r + grant("all", "anon", reader) + revoke("execute", "anon, public", reader)))).toEqual([]);
    rmSync(root, { recursive: true, force: true });
    expect(checkMigrationDefinerAnonGrant(migrations(r + grant("all", "anon", reader) + revoke("execute", "anon", reader)))).toHaveLength(1);
    rmSync(root, { recursive: true, force: true });
    expect(checkMigrationDefinerAnonGrant(migrations(r + grant("all", "anon", reader) + revoke("all", "anon, public", reader)))).toHaveLength(1);
  });

  it("matches a function declared without a schema by name, in both directions", () => {
    const inApp = (body: string, returns: string) => `set search_path to app, public;\ncreate function f(p uuid) returns ${returns} language sql security definer as $$ ${body} $$;\n`;
    expect(checkMigrationDefinerAuthz(migrations(inApp("delete from t", "void") + revoke("execute", "public", "app.f(uuid)")))).toEqual([]);
    rmSync(root, { recursive: true, force: true });
    expect(checkMigrationDefinerAnonGrant(migrations(inApp("select 1", "setof int") + grant("execute", "anon", "app.f(uuid)")))).toHaveLength(1);
  });
});

// GitLab #3860: generated files, several functions and statements to a file, in every order the seed draws. The model
// gives a new function to PUBLIC, anon and authenticated, as Supabase's default privileges do, and applies each
// statement that runs to the one function it names. A callable function loses its row only where main cleared it: a
// `revoke execute` naming it, from a client role, in the file that declares it.
describe("execute rights over generated migrations (GitLab #3860)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  it("never drops the writer finding of a function a client role can still call", () => {
    let seed = 3860;
    const next = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T,>(from: readonly T[]): T => from[Math.floor(next() * from.length)]!;
    const roles = ["public", "anon", "authenticated", "service_role"];
    root = mkdtempSync(join(tmpdir(), "harvey-definer-generated-"));
    const dir = join(root, "supabase", "migrations");
    let callable = 0;
    let cleared = 0;
    for (let c = 0; c < 1200; c++) {
      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir, { recursive: true });
      const functions = ["public.f(uuid)", "public.f(text)", "public.g(uuid)", "app.f(uuid)"].filter(() => next() < 0.5);
      if (functions.length === 0) functions.push("public.g(uuid)");
      type Item = { declare: string } | { grant: boolean; target: string; roles: string[]; wrap: string };
      const files: Item[][] = [[], []];
      for (const fn of functions) pick(files).push({ declare: fn });
      for (let k = Math.floor(next() * 7); k > 0; k--) {
        const file = pick(files);
        const named = roles.filter(() => next() < 0.5);
        file.splice(Math.floor(next() * (file.length + 1)), 0, { grant: next() < 0.4, target: pick(functions), roles: named.length ? named : [pick(roles)], wrap: pick(["", "", "", "comment", "string"]) });
      }
      const held = new Map<string, Set<string>>();
      const at = new Map<string, string>();
      const written: string[] = [];
      const declaredIn = new Map<string, number>();
      files.forEach((items, i) => {
        const lines = items.map((item, n) => {
          if ("declare" in item) {
            held.set(item.declare, new Set(["public", "anon", "authenticated"]));
            declaredIn.set(item.declare, i);
            at.set(item.declare, `supabase/migrations/000${i}.sql:${n + 1}`);
            return `create function ${item.declare.replace("(", "(p ")} returns void language sql security definer as $$ delete from t $$;`;
          }
          const text = `${item.grant ? "grant" : "revoke"} ${pick(["execute", "all"])} on function ${item.target} ${item.grant ? "to" : "from"} ${item.roles.join(", ")};`;
          if (item.wrap === "comment") return `-- ${text}`;
          if (item.wrap === "string") return `select '${text}';`;
          for (const role of item.roles) held.get(item.target)?.[item.grant ? "add" : "delete"](role);
          return text;
        });
        written[i] = lines.join("\n");
        writeFileSync(join(dir, `000${i}.sql`), `${written[i]}\n`);
      });
      const reported = new Set(checkMigrationDefinerAuthz(root).map((f) => f.location.split(" ")[0]));
      for (const [fn, rolesHeld] of held) {
        const name = fn.slice(fn.indexOf(".") + 1, fn.indexOf("("));
        const first = new RegExp(`revoke execute on function \\w+\\.${name}\\([^)]*\\) from ([^;]*);`).exec(written[declaredIn.get(fn)!]!);
        const mainCleared = /public|anon|authenticated/.test(first?.[1] ?? "");
        // No other form of revoke clears a row, whether or not a client role can still call the function.
        if (!first) expect({ c, fn, reported: reported.has(at.get(fn)) }).toEqual({ c, fn, reported: true });
        if (!mainCleared && ["public", "anon", "authenticated"].some((role) => rolesHeld.has(role))) {
          callable++;
          expect({ c, fn, reported: reported.has(at.get(fn)) }).toEqual({ c, fn, reported: true });
        } else if (!reported.has(at.get(fn))) cleared++;
      }
    }
    expect(callable).toBeGreaterThan(500);
    expect(cleared).toBeGreaterThan(20);
  });
});

// GitLab #3860: a revoke written as `all`, or on a quoted name, never clears a finding, whatever roles it names. A
// function locked that way keeps a row the client has to read.
describe("a definer finding survives every revoke but a plain `revoke execute` (GitLab #3860)", () => {
  let root: string;
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  function findings(...files: string[]): Finding[] {
    root = mkdtempSync(join(tmpdir(), "harvey-definer-locked-"));
    const dir = join(root, "supabase", "migrations");
    mkdirSync(dir, { recursive: true });
    files.forEach((sql, i) => writeFileSync(join(dir, `000${i}.sql`), sql));
    return checkMigrationDefinerAuthz(root);
  }
  const declare = (name = "public.f", params = "p uuid") => `create function ${name}(${params}) returns void language sql security definer as $$ delete from t $$;\n`;
  const fromPublic = "revoke all on function public.f(uuid) from public;\n";
  const locked = "revoke all on function public.f(uuid) from public, anon, authenticated;\n";
  const defaults = "alter default privileges in schema public grant all on functions to anon, authenticated;\n";
  const dumpDefaults = 'ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "anon";\n';
  const dump = [
    dumpDefaults,
    defaults,
    'ALTER FUNCTION "public"."f"("p" "uuid") OWNER TO "postgres";\n',
    'GRANT USAGE ON SCHEMA "public" TO "anon";\ngrant anon to authenticator;\ngrant select, insert on table public.t to anon;\ngrant all on public.t to authenticated;\ngrant all on sequence public.s to anon;\n',
    "revoke grant option for execute on function public.f(uuid) from anon;\ngrant execute on function public.f(uuid) to service_role with grant option;\n",
  ].join("");

  it.each([
    ["written as all", locked],
    ["written as all privileges", locked.replace("all", "all privileges")],
    ["on a quoted name", 'revoke execute on function "public"."f"("uuid") from public, anon, authenticated;\n'],
    ["beside the grants and owners a dump writes", locked + dump],
  ])("keeps the writer of a function that is locked by a revoke %s", (_, statements) => {
    expect(findings(declare() + statements).map((f) => f.evidence)).toEqual([expect.stringContaining("granted to anon, authenticated.")]);
  });

  it.each([
    ["a revoke from PUBLIC", [declare() + fromPublic]],
    ["a revoke from PUBLIC and a grant to service_role", [declare() + fromPublic + "grant all on function public.f(uuid) to service_role;\n"]],
    ["default privileges in the same file, all form", [defaults + declare() + fromPublic]],
    ["default privileges in the same file, execute form of the grant", [defaults.replace("all", "execute") + declare() + fromPublic]],
    ["default privileges of a dump in an earlier file", [dumpDefaults, declare() + fromPublic + "grant all on function public.f(uuid) to service_role;\n"]],
    ["a revoke from a quoted role whose name holds public and anon", [declare() + 'revoke all on function public.f(uuid) from "old-public", "not-anon", authenticated;\n']],
  ])("keeps the writer after %s", (_, files) => {
    const found = findings(...files);
    expect(found).toHaveLength(1);
    expect(found[0]!.evidence).toContain("granted to anon, authenticated.");
  });

  const numeric = (second: string) => declare("public.f", `a numeric(10,2), b ${second}`);
  const defaulted = (second: string) => declare("public.f", `a timestamptz default now(), b ${second}`);
  const lockedByName = (name: string) => `revoke all on function ${name} from public, anon, authenticated;\n`;

  it.each([
    ["overloads alike up to a bracket in a type", numeric("text") + numeric("int") + lockedByName("public.f(numeric, text)")],
    ["overloads alike up to a bracket in a default", defaulted("text") + defaulted("int") + lockedByName("public.f(timestamptz, text)")],
    ["a declaration with no schema beside a public one", `set search_path to app, public;\n${declare("f", "")}${declare("public.f", "")}${lockedByName("public.f()")}`],
    ["quoted names differing in case", declare('public."F"', "") + declare("public.f", "") + lockedByName("public.f()")],
  ])("keeps both writers for %s", (_, sql) => {
    expect(findings(sql)).toHaveLength(2);
  });

  it("keeps the writer when the file holds a declaration whose name is not read", () => {
    expect(findings(declare() + 'create function "app v2".f(p uuid) returns void language sql as $$ select 1 $$;\n' + locked)).toHaveLength(1);
  });

  it.each([
    ["a grant built with format and a role placeholder", "do $$ begin execute format('grant execute on function public.f(uuid) to %I', 'anon'); end $$;\n"],
    ["a grant built with format in brackets", "do $$ begin execute (format('grant execute on function public.f(uuid) to %I', 'anon')); end $$;\n"],
    ["a loop over role names", "do $$ declare r text; begin foreach r in array array['anon','authenticated'] loop execute format('grant all on function public.f(uuid) to %I', r); end loop; end $$;\n"],
    ["a grant whose words are a placeholder", "do $$ begin execute format('grant %s on function public.f(uuid) to anon', 'execute'); end $$;\n"],
    ["a grant to a role granted to authenticated", "grant execute on function public.f(uuid) to app_user;\ngrant app_user to authenticated;\n"],
    ["a grant to a role it does not know", "grant execute on function public.f(uuid) to app_user;\n"],
    ["a client role made a member of another", "grant service_role to authenticated;\n"],
    ["a membership written with an option", "grant service_role to authenticated with inherit true;\n"],
    ["a new owner", "alter function public.f(uuid) owner to authenticated;\n"],
    ["a rename and a grant on the new name", "alter function public.f(uuid) rename to g;\ngrant execute on function public.g(uuid) to anon;\n"],
    ["a move to another schema", "alter function public.f(uuid) set schema app;\ngrant execute on function app.f(uuid) to anon;\n"],
    ["a renamed schema", "alter schema public rename to api;\n"],
    ["a grant with no role list that can be read", "grant execute on function public.f(uuid);\n"],
    ["a grant run from an escape string after a newline escape", "do $$ begin execute E'select 1;\\ngrant execute on function public.f(uuid) to anon'; end $$;\n"],
    ["a procedure of the same name revoked as a routine", "create procedure public.f(p text) language sql as $$ select 1 $$;\nrevoke all on routine public.f(text) from public, anon, authenticated;\n"],
    ["an aggregate of the same name revoked as a function", "create aggregate public.f(text) (sfunc = textcat, stype = text);\nrevoke all on function public.f(text) from public, anon, authenticated;\n"],
    ["a membership given from a string", "do $$ begin execute 'grant service_role to authenticated'; end $$;\n"],
    ["a membership given through format", "do $$ begin execute format('grant service_role to %I', 'authenticated'); end $$;\n"],
    ["a user added to a group", "grant execute on function public.f(uuid) to service_role;\nalter group service_role add user authenticated;\n"],
    ["a role created in a role with a client role", "create role mid in role service_role role authenticated;\n"],
    ["default privileges for a role created with a client role", "create role app_rw role authenticated;\nalter default privileges in schema public grant execute on functions to app_rw;\n"],
    ["a user added to a role with default privileges", "alter group app_user add user authenticated;\nalter default privileges in schema public grant execute on functions to app_user;\n"],
    ["a grant keyword built from pieces", "do $$ begin execute 'gr'||'ant execute on function public.f(uuid) to anon'; end $$;\n"],
    ["a grant keyword filled by format", "do $$ begin execute format('%sant execute on function public.f(uuid) to anon', 'gr'); end $$;\n"],
    ["a drop and a create built from pieces", "drop function public.f(uuid);\ndo $$ begin execute 'create '||'function public.f(p uuid) returns void language sql security definer as $f$ delete from t $f$'; end $$;\n"],
    ["a grant on a Unicode-escaped name", 'grant execute on function U&"\\0066"(uuid) to anon;\n'],
    ["a grant made by service_role", "grant execute on function public.f(uuid) to service_role with grant option;\nset role service_role;\ngrant execute on function public.f(uuid) to anon;\n"],
    ["an update of pg_proc", "update pg_proc set proacl = null where proname = 'f';\n"],
    ["a reassignment of what a role owns", "alter function public.f(uuid) owner to service_role;\nreassign owned by service_role to authenticated;\n"],
    ["a role made superuser", "alter role authenticated superuser;\n"],
  ])("keeps the writer when the migrations hold %s", (_, statements) => {
    expect(findings(declare() + locked + statements)).toHaveLength(1);
  });

  it.each(["rollback", "abort"])("keeps the writer when the revoke is undone by %s", (end) => {
    expect(findings(`${declare()}begin;\n${locked}${end};\n`)).toHaveLength(1);
  });

  it("reads a bare name listed beside a bracketed one", () => {
    const cleared = (name: string) => `revoke execute on function ${name} from public;\n`;
    const both = declare("public.f", "") + declare("public.g", "") + cleared("public.f()") + cleared("public.g()");
    expect(findings(both)).toEqual([]);
    rmSync(root, { recursive: true, force: true });
    expect(findings(`${both}grant execute on function public.f, public.g() to anon;\n`).map((f) => f.title)).toEqual([
      "SECURITY DEFINER public.f — caller-authorization review",
      "SECURITY DEFINER public.g — caller-authorization review",
    ]);
  });
});
