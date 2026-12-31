import { describe, expect, it } from "vitest";
import { classifyDefinerFunction, classifyDefinerFunctions, definerFindings, type DefinerFunction } from "./definer-classifier.js";

// Fixtures modeled on the ATC calibration case referenced in the issue and
// docs/example-report-atc.md F-02: auth_user_in_tenant/auth_user_can_access_conversation
// cleared caller-scoped, tenant_is_active flagged as arbitrary-ID exposure.

const callerScoped: DefinerFunction = {
  schema: "public",
  name: "get_my_conversations",
  argNames: [],
  exposedTo: ["anon", "authenticated"],
  body: "SELECT * FROM conversations WHERE user_id = auth.uid();",
};

const paramOnly: DefinerFunction = {
  schema: "public",
  name: "tenant_is_active",
  argNames: ["target_tenant_id"],
  exposedTo: ["authenticated"],
  body: "SELECT active FROM tenants WHERE id = target_tenant_id;",
};

const dynamicSql: DefinerFunction = {
  schema: "public",
  name: "admin_report",
  argNames: ["target_org_id"],
  exposedTo: ["authenticated"],
  body: "BEGIN RETURN QUERY EXECUTE format('SELECT * FROM %I WHERE org_id = $1', 'org_stats') USING target_org_id; END;",
};

describe("classifyDefinerFunction", () => {
  it("clears a function that constrains its query by auth.uid()", () => {
    const v = classifyDefinerFunction(callerScoped);
    expect(v.verdict).toBe("ok");
    expect(v.function).toBe("public.get_my_conversations");
  });

  it("flags a function that filters only by an id parameter with no caller check", () => {
    const v = classifyDefinerFunction(paramOnly);
    expect(v.verdict).toBe("flag");
    expect(v.reason).toContain("target_tenant_id");
    expect(v.reason).toContain("arbitrary IDs");
  });

  it("marks dynamic-SQL bodies ambiguous rather than guessing from the id parameter", () => {
    const v = classifyDefinerFunction(dynamicSql);
    expect(v.verdict).toBe("ambiguous");
    expect(v.reason).toContain("dynamic SQL");
  });

  it("marks a body with neither an id parameter nor an auth reference ambiguous, not OK", () => {
    const v = classifyDefinerFunction({
      schema: "public",
      name: "recent_signup_count",
      argNames: [],
      exposedTo: ["anon"],
      body: "SELECT count(*) FROM signups WHERE created_at > now() - interval '1 day';",
    });
    expect(v.verdict).toBe("ambiguous");
  });

  it("clears functions not granted to anon/authenticated without inspecting the body", () => {
    const v = classifyDefinerFunction({ ...paramOnly, exposedTo: ["service_role"] });
    expect(v.verdict).toBe("ok");
    expect(v.exposedTo).toEqual([]);
  });

  it("reports only the specific flagged function, not a blanket verdict across all functions", () => {
    const verdicts = [callerScoped, paramOnly, dynamicSql].map(classifyDefinerFunction);
    const flagged = verdicts.filter((v) => v.verdict === "flag");
    expect(flagged.map((v) => v.function)).toEqual(["public.tenant_is_active"]);
  });
});

describe("definerFindings", () => {
  it("emits a Finding only for flagged functions, naming the function in the location", () => {
    const verdicts = [callerScoped, paramOnly, dynamicSql].map(classifyDefinerFunction);
    const findings = definerFindings(verdicts);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location).toBe("public.tenant_is_active");
    expect(findings[0]?.severity).toBe("High");
  });
});

// GitLab #1245: a body that only mentions auth.uid() used to be cleared, and detect-deeper drops cleared functions before
// the authorization review.
describe("classifyDefinerFunction tells a caller constraint from a mention (GitLab #1245)", () => {
  const verdict = (body: string, argNames: string[] = [], exposedTo = ["authenticated"]) =>
    classifyDefinerFunction({ schema: "public", name: "read_tenant", argNames, exposedTo, body }).verdict;
  const GUARD = "IF NOT EXISTS (SELECT 1 FROM members m WHERE m.user_id = auth.uid() AND m.tenant_id = p_tenant_id) THEN RAISE EXCEPTION 'no'; END IF;";

  it.each([
    ["equality in WHERE", "SELECT * FROM records WHERE owner_id = auth.uid();"],
    ["equality the other way round, with casts and a subselect", "SELECT * FROM records r WHERE (SELECT auth.uid())::text = r.owner_id::text AND r.deleted_at IS NULL"],
    ["a JWT claim", "SELECT * FROM records WHERE org_id = (auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid"],
    ["every OR arm constrained", "SELECT * FROM records WHERE owner_id = auth.uid() OR editor_id = auth.uid()"],
    ["a membership subquery", "SELECT * FROM records WHERE tenant_id IN (SELECT tenant_id FROM members WHERE user_id = auth.uid())"],
    ["a membership join", "SELECT r.* FROM records r JOIN members m ON m.tenant_id = r.tenant_id WHERE m.user_id = auth.uid()"],
    ["a WITH query of the caller's rows", "WITH mine AS (SELECT tenant_id FROM members WHERE user_id = auth.uid()) SELECT r.* FROM records r JOIN mine ON mine.tenant_id = r.tenant_id"],
    ["a correlated count of a constrained row", "SELECT o.*, (SELECT count(*) FROM items i WHERE i.order_id = o.id) FROM orders o WHERE o.user_id = auth.uid()"],
    ["a returned EXISTS", "SELECT EXISTS (SELECT 1 FROM members WHERE user_id = auth.uid() AND tenant_id = p_tenant_id)"],
    ["a guard before the read", `BEGIN ${GUARD} RETURN QUERY SELECT * FROM records WHERE tenant_id = p_tenant_id; END;`],
    ["a variable holding the caller's id", "DECLARE v uuid := auth.uid(); BEGIN RETURN QUERY SELECT * FROM records WHERE owner_id = v; END;"],
    ["a parameter checked to be the caller", "SELECT * FROM records WHERE owner_id = p_user_id AND p_user_id = auth.uid()"],
    ["a lookup of the caller's tenant", "DECLARE v uuid; BEGIN SELECT tenant_id INTO v FROM profiles WHERE id = auth.uid(); RETURN QUERY SELECT * FROM records WHERE tenant_id = v; END;"],
  ])("clears %s", (_, body) => {
    expect(verdict(body, ["p_tenant_id", "p_user_id"])).toBe("ok");
  });

  it.each([
    ["inequality", "SELECT * FROM records WHERE owner_id <> auth.uid();"],
    ["a projected comparison", "SELECT owner_id = auth.uid() AS mine, secret FROM records;"],
    ["a comparison under NOT", "SELECT * FROM records WHERE NOT (owner_id = auth.uid())"],
    ["one OR arm without the caller", "SELECT * FROM records WHERE owner_id = auth.uid() OR is_public"],
    ["a comparison with itself", "SELECT * FROM records WHERE auth.uid() = auth.uid()"],
    ["a claim the user can write", "SELECT * FROM records WHERE org_id = (auth.jwt() -> 'user_metadata' ->> 'org_id')::uuid"],
    ["a claim every signed-in caller has", "SELECT * FROM records WHERE auth.jwt() ->> 'role' = 'authenticated'"],
    ["a condition of an outer join", "SELECT r.* FROM records r LEFT JOIN members m ON m.tenant_id = r.tenant_id AND m.user_id = auth.uid()"],
    ["a table the caller's row is not joined to", "SELECT r.* FROM records r, profiles p WHERE p.id = auth.uid()"],
    ["another statement's constraint", "SELECT 1 FROM profiles WHERE id = auth.uid(); SELECT * FROM records;"],
    ["one arm of a UNION", "SELECT * FROM records WHERE owner_id = auth.uid() UNION ALL SELECT * FROM records"],
    ["an unconstrained subquery in the output", "SELECT p.id, (SELECT secret FROM vault LIMIT 1) FROM profiles p WHERE p.id = auth.uid()"],
    ["a signed-in test", "BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'sign in'; END IF; RETURN QUERY SELECT * FROM records; END;"],
    ["a guard that only logs", "BEGIN IF NOT EXISTS (SELECT 1 FROM admins WHERE user_id = auth.uid() AND active) THEN RAISE NOTICE 'no'; END IF; RETURN QUERY SELECT * FROM records; END;"],
    ["a returned row read without a constraint", "DECLARE v records; BEGIN PERFORM 1 FROM profiles WHERE id = auth.uid(); SELECT * INTO v FROM records LIMIT 1; RETURN v; END;"],
    ["a caller id replaced before use", "DECLARE v uuid := auth.uid(); BEGIN v := (SELECT owner_id FROM records LIMIT 1); RETURN QUERY SELECT * FROM records WHERE owner_id = v; END;"],
    ["a quote that does not close", "SELECT * FROM records WHERE owner_id = auth.uid() AND note = 'x"],
  ])("keeps %s for review", (_, body) => {
    const v = classifyDefinerFunction({ schema: "public", name: "read_tenant", argNames: [], exposedTo: ["authenticated"], body });
    expect(v).toMatchObject({ function: "public.read_tenant", verdict: "ambiguous", exposedTo: ["authenticated"] });
    expect(v.reason).toContain("needs manual review");
  });

  it.each([
    ["a line comment", "-- owner_id = auth.uid()\nSELECT * FROM records WHERE tenant_id = target_tenant_id;"],
    ["a nested block comment", "/* /* */ owner_id = auth.uid() */ SELECT * FROM records WHERE tenant_id = target_tenant_id;"],
    ["a string", "SELECT 'owner_id = auth.uid()' FROM records WHERE tenant_id = target_tenant_id;"],
  ])("flags an id lookup whose only caller comparison is in %s", (_, body) => {
    expect(verdict(body, ["target_tenant_id"])).toBe("flag");
  });

  it("does not let a check of one parameter clear a read by another", () => {
    const body = "SELECT * FROM records WHERE id = p_doc_id AND p_user_id = auth.uid()";
    expect(verdict(body, ["p_doc_id", "p_user_id"])).toBe("ambiguous");
  });

  // Each doubles the brackets or statements; the work allowed per token is fixed, so neither the time nor the call depth grows without bound.
  it.each([
    ["nested brackets", `SELECT * FROM records WHERE ${"(".repeat(20_000)}owner_id = auth.uid()${")".repeat(20_000)}`],
    ["nested subqueries", `SELECT * FROM records WHERE ${"id IN (SELECT id FROM t WHERE ".repeat(3_000)}owner_id = auth.uid()${")".repeat(3_000)}`],
    ["nested blocks", `${"BEGIN ".repeat(20_000)}RETURN auth.uid(); ${"END; ".repeat(20_000)}`],
  ])("leaves %s too deep to follow for review instead of failing", (_, body) => {
    expect(verdict(body)).toBe("ambiguous");
  });
});

describe("classifyDefinerFunctions (GitLab #1245)", () => {
  it("returns nothing for nothing", () => {
    expect(classifyDefinerFunctions([])).toEqual([]);
  });

  it("gives every function its own verdict, in the order given, in either order", () => {
    const mention = { ...callerScoped, name: "everyone_else", body: "SELECT * FROM conversations WHERE user_id <> auth.uid();" };
    const fns = [mention, callerScoped, paramOnly, dynamicSql, { ...paramOnly, name: "internal", exposedTo: ["service_role"] }];
    const expected = [
      ["public.everyone_else", "ambiguous"],
      ["public.get_my_conversations", "ok"],
      ["public.tenant_is_active", "flag"],
      ["public.admin_report", "ambiguous"],
      ["public.internal", "ok"],
    ];
    expect(classifyDefinerFunctions(fns).map((v) => [v.function, v.verdict])).toEqual(expected);
    expect(classifyDefinerFunctions([...fns].reverse()).map((v) => [v.function, v.verdict])).toEqual([...expected].reverse());
  });
});
