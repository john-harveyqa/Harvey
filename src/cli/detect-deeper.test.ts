// #1364: proves detect-deeper's --findings-out format is the one `pnpm record-pass --findings`
// reads, and that the resulting M1 (live) pass round-trips through the #416 read side exactly like
// the existing semantic-pass round trip in audit-pass-artifact.test.ts — the write step this file
// covers (--findings-out) and the write step record-pass.ts covers are already unit-tested
// separately; this proves the two shapes actually fit together end to end.
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { buildPassArtifact, findFreshPass, ranFromPass, writePassArtifact } from "../audit-pass-artifact.js";
import type { RunContext } from "../audit-runner.js";
import { definerFindings } from "../definer-classifier.js";

describe("detect-deeper --findings-out → record-pass → M1 (live) round trip (#1364)", () => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-detect-deeper-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("writes the same bare Finding[] shape record-pass --findings expects, and it derives ran", () => {
    // What runDetectDeeper's `findings` array actually contains — real classifier output, not a
    // hand-shaped stub, so this exercises the real M1-live finding schema.
    const findings = definerFindings([
      { function: "public.read_row", verdict: "flag", reason: "no auth check on the id parameter", exposedTo: ["authenticated"] },
    ]);
    expect(findings).toHaveLength(1);

    // --findings-out's write (mirrors src/cli/detect-deeper.ts's `writeFileSync(findingsOutPath, ...)`).
    const findingsOutPath = join(dir, "m1-live-findings.json");
    writeFileSync(findingsOutPath, `${JSON.stringify(findings, null, 2)}\n`);

    // record-pass.ts preserves this bare Finding[] path alongside completed TRIAGE.json ingestion.
    const parsed = JSON.parse(readFileSync(findingsOutPath, "utf8"));
    expect(Array.isArray(parsed)).toBe(true);

    // record-pass.ts's write (buildPassArtifact + writePassArtifact) with the M1-live pass name.
    const artifact = buildPassArtifact({ module: "M1", target: "/engagement/target", pass: "live", generatedAt: "2026-07-27T00:00:00Z", findings: parsed });
    writePassArtifact(dir, artifact);
    expect(existsSync(join(dir, "M1.pass.json"))).toBe(true);

    // The #416 read side derives ran with the findings intact.
    const ctx: RunContext = {
      targetDir: "/engagement/target",
      env: { connected: true, dynamic: false, llm: false },
      exec: async () => ({ ok: true, output: "" }),
      exists: (p) => existsSync(p),
      artifactsDir: dir,
      readArtifact: (p) => (existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : undefined),
      now: Date.parse("2026-07-27T12:00:00Z"),
    };
    // Keep both readers on the fixture clock even after the real calendar has moved on.
    const wallClock = vi.spyOn(Date, "now").mockReturnValue(Date.parse("2100-01-01T00:00:00Z"));
    try {
      const fresh = findFreshPass(ctx, "M1");
      expect(fresh.fresh).toBe(true);
      if (fresh.fresh) {
        expect(fresh.artifact.pass).toBe("live");
        const ran = ranFromPass(fresh.artifact, "mech", ctx.now);
        expect(ran.status).toBe("ran");
        expect(ran.findings).toEqual(findings);

        // Negative control: the production default still rejects stale findings.
        const staleDefault = ranFromPass(fresh.artifact, "mech");
        expect(staleDefault.findings).toBeUndefined();
        expect(staleDefault.detail).toContain("stale and therefore NOT collected");
      }
    } finally {
      wallClock.mockRestore();
    }
  });
});

// GitLab #2263 / #1985 — detect-deeper reads the client's database in one read-only transaction, on a session opened
// read-only with fetch_types off, and refuses when the server does not confirm the transaction is read-only.
const { driver } = vi.hoisted(() => ({
  driver: { opened: [] as { connection: string; options: Record<string, unknown> }[], modes: [] as string[], statements: [] as string[], readOnly: "on" },
}));
// GitLab #2344: the session is opened through openTlsSession, which reads the driver's resolution of the string from a
// first client it never connects, then opens the session's own; `options` is that resolution, as the real driver gives it.
vi.mock("postgres", async (importOriginal) => {
  const actual = await importOriginal<{ default: (url: string, opts?: object) => { options: unknown } }>();
  return {
    default: (connection: string, options: Record<string, unknown>) => {
      driver.opened.push({ connection, options });
      const tx = {
        unsafe: async (text: string) => {
          driver.statements.push(text);
          return text.includes("transaction_read_only") ? [{ readOnly: driver.readOnly }] : [];
        },
      };
      return {
        options: actual.default(connection, options).options,
        begin: async (mode: string, fn: (t: typeof tx) => unknown) => { driver.modes.push(mode); return fn(tx); },
        end: async () => {},
      };
    },
  };
});

describe("detect-deeper's session is read-only (GitLab #2263, #1985)", () => {
  beforeEach(() => { driver.opened = []; driver.modes = []; driver.statements = []; driver.readOnly = "on"; });

  it("opens the connection read-only with fetch_types off, and sends every statement inside a read-only transaction it read back first", async () => {
    const { runDetectDeeper, withReadOnlySession } = await import("./detect-deeper.js");
    await withReadOnlySession("postgresql://scanner:pw@db.example:5432/app", (sql) => runDetectDeeper(sql, new Set(), { tenantKey: "tenant_id" }));
    // The resolution client and the session's own; both read-only, fetch_types off.
    expect(driver.opened).toHaveLength(2);
    for (const opened of driver.opened) {
      expect(opened.connection).toContain("options=-c%20default_transaction_read_only%3Don");
      expect(opened.options).toMatchObject({ fetch_types: false });
    }
    expect(typeof driver.opened[1]!.options.socket).toBe("function");
    expect(driver.modes).toEqual(["read only"]);
    expect(driver.statements[0]).toContain("current_setting('transaction_read_only')");
    expect(driver.statements.some((s) => s.includes("prosecdef"))).toBe(true);
  });

  it("refuses, sending no catalog read, when the server does not confirm a read-only transaction", async () => {
    driver.readOnly = "off";
    const { runDetectDeeper, withReadOnlySession } = await import("./detect-deeper.js");
    await expect(withReadOnlySession("postgresql://scanner:pw@db.example:5432/app", (sql) => runDetectDeeper(sql))).rejects.toThrow("Refusing to run detect-deeper: the database did not confirm a read-only transaction");
    expect(driver.statements).toHaveLength(1);
  });
});

// GitLab #1245: the seam where a function the classifier cleared was dropped before the authorization review.
describe("detect-deeper hands every unproved function to the authorization review (GitLab #1245)", () => {
  const write = "UPDATE profiles SET role = 'admin' WHERE id = target;";
  const rows = [
    { name: "promote_audited", body: `BEGIN INSERT INTO audit (actor) VALUES (auth.uid()); ${write} END;` },
    { name: "read_own", body: "SELECT * FROM records WHERE owner_id = auth.uid();" },
    { name: "touch_others", body: "UPDATE profiles SET seen = true WHERE id <> auth.uid();" },
    { name: "promote_checked", body: `BEGIN IF NOT EXISTS (SELECT 1 FROM profiles WHERE id = auth.uid() AND role = 'admin') THEN RAISE EXCEPTION 'no'; END IF; ${write} END;` },
    { name: "demote_checked", body: "BEGIN IF NOT EXISTS (SELECT 1 FROM profiles WHERE id = auth.uid() AND role = 'admin') THEN RAISE EXCEPTION 'no'; END IF; UPDATE profiles SET role = 'member' WHERE banned; END;" },
    { name: "read_others", body: "SELECT * FROM records WHERE owner_id <> auth.uid();" },
  ];
  const run = async (functions: typeof rows) => {
    const { runDetectDeeper } = await import("./detect-deeper.js");
    const sql = {
      unsafe: async (text: string) => (text.includes("prosecdef")
        ? functions.map(({ name, body }) => ({ schema: "public", name, arg_names: ["target", "p_tenant_id"], full_definition: `CREATE FUNCTION public.${name}() AS $function$${body}$function$`, exposed_to: ["authenticated"] }))
        : []),
    };
    const { definer, findings } = await runDetectDeeper(sql as unknown as Parameters<typeof runDetectDeeper>[0]);
    return {
      verdicts: definer.map((v) => [v.function, v.verdict]),
      flagged: findings.filter((f) => /^M1-DEF-\d/.test(f.id)).map((f) => [f.id, f.location]),
      review: findings.filter((f) => f.id.startsWith("M1-DEF-AUTHZ-")).map((f) => [f.id, f.location]),
    };
  };

  it("keeps each function's name, place and verdict, and reviews the writes no check limits", async () => {
    const verdicts = [
      ["public.promote_audited", "ambiguous"],
      ["public.read_own", "ok"],
      ["public.touch_others", "ambiguous"],
      ["public.promote_checked", "ambiguous"],
      ["public.demote_checked", "ok"],
      ["public.read_others", "ambiguous"],
    ];
    expect(await run(rows)).toEqual({ verdicts, flagged: [], review: [["M1-DEF-AUTHZ-01", "public.promote_audited"], ["M1-DEF-AUTHZ-02", "public.touch_others"], ["M1-DEF-AUTHZ-03", "public.promote_checked"]] });
    expect(await run([...rows].reverse())).toEqual({ verdicts: [...verdicts].reverse(), flagged: [], review: [["M1-DEF-AUTHZ-01", "public.promote_checked"], ["M1-DEF-AUTHZ-02", "public.touch_others"], ["M1-DEF-AUTHZ-03", "public.promote_audited"]] });
  });

  // Each of these had a finding before GitLab #1245, and none names the caller in a way that limits the rows.
  it("keeps the findings for a list the caller sent, a signed-in test, a labelled EXIT and SQL in a condition", async () => {
    const functions = [
      { name: "bulk_promote", body: "UPDATE public.profiles p SET role = 'admin' FROM unnest(target) AS x(id) WHERE p.id = x.id;" },
      { name: "bulk_delete", body: "DELETE FROM public.members WHERE id IN (SELECT x FROM unnest(target) x);" },
      { name: "exit_label", body: "<<chk>> BEGIN IF target = 'x' THEN EXIT chk; END IF; RAISE EXCEPTION 'no'; END chk; UPDATE public.profiles SET role = 'admin' WHERE id = target;" },
      { name: "in_condition", body: "BEGIN IF dblink_exec('main', format('update public.profiles set role = 1 where id = %L', target)) = 'UPDATE 1' THEN RETURN; END IF; END;" },
      { name: "too_deep", body: `UPDATE public.profiles SET role = 'admin' WHERE id = ${"lower(".repeat(8_000)}target${")".repeat(8_000)} AND auth.uid() IS NOT NULL;` },
    ];
    const { verdicts, review } = await run(functions);
    expect(review.map(([, name]) => name)).toEqual(functions.map((f) => `public.${f.name}`));
    expect(verdicts.map(([, verdict]) => verdict)).not.toContain("ok");
    const signedIn = await run([{ name: "read_tenant", body: "BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'no'; END IF; RETURN QUERY SELECT * FROM public.records WHERE tenant_id = p_tenant_id; END;" }]);
    expect(signedIn.flagged).toEqual([["M1-DEF-01", "public.read_tenant"]]);
  });

  it("clears a cast inside a subselect, and reviews a check against a list the caller sent", async () => {
    const update = "UPDATE public.profiles SET role = 'admin' WHERE id = target;";
    expect(await run([
      { name: "listed", body: `BEGIN IF auth.uid() NOT IN (SELECT u.id FROM unnest(target) u(id)) THEN RAISE EXCEPTION 'no'; END IF; ${update} END;` },
      { name: "read_cast", body: "SELECT * FROM documents WHERE tenant_id = p_tenant_id AND owner_id = (SELECT auth.uid()::text);" },
      { name: "listed_row", body: "UPDATE public.profiles t SET role = 'admin' FROM jsonb_to_recordset(target) x(who uuid, id uuid) WHERE t.id = x.id AND auth.uid() IN (x.who);" },
    ])).toEqual({
      verdicts: [["public.listed", "ambiguous"], ["public.read_cast", "ok"], ["public.listed_row", "ambiguous"]],
      flagged: [],
      review: [["M1-DEF-AUTHZ-01", "public.listed"], ["M1-DEF-AUTHZ-02", "public.listed_row"]],
    });
  });

  it("reviews nothing when the database has no such function", async () => {
    expect(await run([])).toEqual({ verdicts: [], flagged: [], review: [] });
  });
});
