import { describe, expect, it, vi } from "vitest";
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
    ["equality the other way round, with a cast and a subselect", "SELECT * FROM records r WHERE (SELECT auth.uid())::text = r.owner_id AND r.deleted_at IS NULL"],
    ["a returned EXISTS", "SELECT EXISTS (SELECT 1 FROM members WHERE user_id = auth.uid() AND tenant_id = p_tenant_id)"],
    ["a role guard on the tenant before the read", `BEGIN ${GUARD.replace("m.tenant_id = p_tenant_id", "m.tenant_id = p_tenant_id AND m.role = 'admin'")} RETURN QUERY SELECT * FROM records WHERE tenant_id = p_tenant_id; END;`],
  ])("clears %s", (_, body) => {
    expect(verdict(body, ["p_tenant_id", "p_user_id"])).toBe("ok");
  });

  // Each limits its rows, but in a form none of the four patterns names.
  it.each([
    ["a cast on the column", "SELECT * FROM records r WHERE (SELECT auth.uid())::text = r.owner_id::text AND r.deleted_at IS NULL"],
    ["a JWT claim", "SELECT * FROM records WHERE org_id = (auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid"],
    ["every OR arm constrained", "SELECT * FROM records WHERE owner_id = auth.uid() OR editor_id = auth.uid()"],
    ["a membership subquery", "SELECT * FROM records WHERE tenant_id IN (SELECT tenant_id FROM members WHERE user_id = auth.uid())"],
    ["a membership join", "SELECT r.* FROM records r JOIN members m ON m.tenant_id = r.tenant_id WHERE m.user_id = auth.uid()"],
    ["a WITH query of the caller's rows", "WITH mine AS (SELECT tenant_id FROM members WHERE user_id = auth.uid()) SELECT r.* FROM records r JOIN mine ON mine.tenant_id = r.tenant_id"],
    ["a correlated count of a constrained row", "SELECT o.*, (SELECT count(*) FROM items i WHERE i.order_id = o.id) FROM orders o WHERE o.user_id = auth.uid()"],
    ["a guard with no role condition", `BEGIN ${GUARD} RETURN QUERY SELECT * FROM records WHERE tenant_id = p_tenant_id; END;`],
    ["a role guard on no tenant before a read of the tenant the caller names", `BEGIN ${GUARD.replace("m.tenant_id = p_tenant_id", "m.role = 'admin'")} RETURN QUERY SELECT * FROM records WHERE tenant_id = p_tenant_id; END;`],
    ["a variable holding the caller's id", "DECLARE v uuid := auth.uid(); BEGIN RETURN QUERY SELECT * FROM records WHERE owner_id = v; END;"],
    ["a parameter checked to be the caller", "SELECT * FROM records WHERE owner_id = p_user_id AND p_user_id = auth.uid()"],
    ["a lookup of the caller's tenant", "DECLARE v uuid; BEGIN SELECT tenant_id INTO v FROM profiles WHERE id = auth.uid(); RETURN QUERY SELECT * FROM records WHERE tenant_id = v; END;"],
  ])("does not clear %s", (_, body) => {
    expect(verdict(body, ["p_tenant_id", "p_user_id"])).toBe("ambiguous");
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
    ["the rows of a list the caller sent", "SELECT 1 FROM profiles WHERE id = auth.uid(); SELECT r.* FROM records r JOIN unnest(p_ids) t(id) ON r.tenant_id = t.id"],
    ["a list built from another table", "SELECT 1 FROM profiles WHERE id = auth.uid(); SELECT * FROM unnest((SELECT array_agg(secret) FROM vault))"],
    ["a check a labelled EXIT goes round", "<<b>> BEGIN IF random() > 0.5 THEN EXIT b; END IF; IF auth.uid() = auth.uid() THEN RETURN; END IF; END b; RETURN QUERY SELECT * FROM records;"],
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

  it("keeps the finding for a tenant lookup behind a signed-in test", () => {
    expect(verdict("BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'sign in'; END IF; RETURN QUERY SELECT * FROM records WHERE tenant_id = p_tenant_id; END;", ["p_tenant_id"])).toBe("flag");
    expect(verdict("SELECT * FROM records WHERE tenant_id = p_tenant_id AND auth.uid() IS NOT NULL", ["p_tenant_id"])).toBe("flag");
  });

  // Nothing in the reader calls itself, so no nesting can exhaust the stack.
  it.each([
    ["nested brackets", `SELECT * FROM records WHERE ${"(".repeat(20_000)}owner_id = auth.uid()${")".repeat(20_000)}`],
    ["nested subqueries", `SELECT * FROM records WHERE ${"id IN (SELECT id FROM t WHERE ".repeat(3_000)}owner_id = auth.uid()${")".repeat(3_000)}`],
    ["nested calls", `SELECT * FROM records WHERE ${"lower(".repeat(8_000)}owner_id${")".repeat(8_000)} = auth.uid()`],
    ["nested subqueries in a long body", `SELECT * FROM records WHERE ${"id IN (SELECT id FROM t WHERE ".repeat(1_000)}owner_id = auth.uid()${")".repeat(1_000)}${";".repeat(150_000)}`],
    ["nested blocks", `${"BEGIN ".repeat(20_000)}RETURN auth.uid(); ${"END; ".repeat(20_000)}`],
  ])("leaves %s, nested thousands deep, for review instead of failing", (_, body) => {
    expect(verdict(body)).toBe("ambiguous");
  });
});

// Counts the reads of the reader's own token lists: each list it cuts from another is wrapped, so every step of every scan
// over one is a read.
describe("the caller check's work grows with the body, not with its square (GitLab #1245)", () => {
  const slice = Array.prototype.slice;
  const reads = (body: string, argNames: string[] = []): number => {
    let count = 0;
    // The proxy also sees the copying: a cut from a wrapped list reads every element it copies.
    const spy = vi.spyOn(Array.prototype, "slice").mockImplementation(function (this: unknown[], ...range: [number?, number?]) {
      return new Proxy(slice.apply(this, range), { get: (list, key, self): unknown => { count++; return Reflect.get(list, key, self); } });
    });
    try { classifyDefinerFunction({ ...callerScoped, argNames, body }); } finally { spy.mockRestore(); }
    return count;
  };

  it.each([
    ["nested calls, past the limit", (n: number) => `SELECT 1 FROM t WHERE ${"lower(".repeat(n)}a${")".repeat(n)} = auth.uid()`],
    ["a call nested to the limit, many times", (n: number) => `SELECT 1 FROM t WHERE a = auth.uid() ${`AND ${"lower(".repeat(90)}b${")".repeat(90)} = 'x' `.repeat(n / 100)}`],
    ["NOT repeated before a long list", (n: number) => `SELECT 1 FROM t WHERE ${"NOT ".repeat(4 * Math.sqrt(n))}a IN (${"b, ".repeat(n)}auth.uid())`],
    ["IS TRUE repeated after a long list", (n: number) => `SELECT 1 FROM t WHERE (a IN (${"b, ".repeat(n)}auth.uid())) ${"IS TRUE ".repeat(4 * Math.sqrt(n))}`],
    ["conditions before a long list", (n: number) => `SELECT 1 FROM t WHERE ${"c = 1 AND ".repeat(4 * Math.sqrt(n))}a IN (${"b, ".repeat(n)}auth.uid())`],
    ["coalesce nested around a long list", (n: number) => `SELECT 1 FROM t WHERE ${"coalesce(".repeat(90)}a IN (${"b, ".repeat(n)}auth.uid())${", false)".repeat(90)}`],
    ["NOT and brackets nested around a long list", (n: number) => `SELECT 1 FROM t WHERE ${"NOT (".repeat(90)}a IN (${"b, ".repeat(n)}auth.uid())${")".repeat(90)}`],
    ["statements in a row", (n: number) => `BEGIN ${"UPDATE t SET a = 1 WHERE b = auth.uid(); ".repeat(n / 10)} END;`],
    ["brackets side by side", (n: number) => `SELECT 1 FROM t WHERE a = auth.uid() ${"AND lower(b) = lower(c) ".repeat(n / 10)}`],
    ["GRANT with no TO, in a string", (n: number) => `SELECT 1 FROM t WHERE a = auth.uid() AND b = '${"grant a ".repeat(n)}'`],
    ["GRANT with no TO, in code", (n: number) => `SELECT 1 FROM t WHERE a = auth.uid(); ${"grant a ".repeat(n)}`],
    ["many bare conditions in a role guard", (n: number) => `BEGIN IF NOT EXISTS (SELECT 1 FROM t WHERE u = auth.uid() AND ${"b AND ".repeat(n)}c) THEN RAISE EXCEPTION 'no'; END IF; END;`],
    ["many own-row writes behind conditions", (n: number) => `BEGIN ${"IF x THEN DELETE FROM t WHERE u = auth.uid(); END IF; ".repeat(n / 10)} END;`],
  ])("over %s", (_, body) => {
    const [small, large] = [reads(body(1_000)), reads(body(4_000))];
    expect(large).toBeLessThanOrEqual(5 * small + 1_000);
  });

  // Every parameter a role guard names is looked up in its WHERE, and again in each later statement.
  const named = (n: number) => Array.from({ length: n }, (_, i) => `org${i}`);
  const guarded = (n: number, after: string) =>
    `BEGIN IF NOT EXISTS (SELECT 1 FROM m WHERE u = auth.uid() AND role = 'a' AND ${named(n).map((p) => `${p} = ${p}_c`).reverse().join(" AND ").replace(/(\w+) = (\w+)/g, "$2 = $1")}) THEN RAISE EXCEPTION 'no'; END IF; ${after} END;`;
  it.each([
    ["a write that uses them all", (n: number) => guarded(n, "UPDATE t SET a = 1 WHERE b = $1;")],
    ["many writes after them", (n: number) => guarded(n / 10, "UPDATE t SET a = 1 WHERE b = org0; ".repeat(n / 10))],
  ])("over thousands of parameters and guard conditions, with %s", (_, body) => {
    const [small, large] = [1_000, 4_000].map((n) => reads(body(n), named(n)));
    expect(large!).toBeLessThanOrEqual(5 * small! + 1_000);
  });

  // A lazy or greedy wildcard rescans the rest of the text from every place its first word stands, and no count sees it.
  it("asks no pattern that can scan to the end from each start", () => {
    const asked = new Set<string>();
    const test = RegExp.prototype.test;
    const spy = vi.spyOn(RegExp.prototype, "test").mockImplementation(function (this: RegExp, text: string) { asked.add(this.source); return test.call(this, text); });
    try {
      classifyDefinerFunction({ ...callerScoped, body: "SELECT 1 FROM t WHERE a = auth.uid() AND b = 'grant a'; grant a" });
      classifyDefinerFunction({ ...callerScoped, body: "BEGIN EXECUTE 'grant a'; RETURN auth.uid(); END" });
    } finally { spy.mockRestore(); }
    expect(asked.size).toBeGreaterThan(2);
    expect([...asked].filter((source) => /(\[\\s\\S\]|\.)[*+]/.test(source.replaceAll("\\.", "")))).toEqual([]);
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

// A caller limit in every spelling, beside a parameter that is used. The comparison rule before GitLab #1245 cleared
// those its pattern matched; a High finding that says there is no caller limit would be false for all of them.
describe("a caller limit is never newly flagged, whatever its spelling (GitLab #1245)", () => {
  const COMPARES = /(=|<>|!=|in\s*\()\s*auth\.(uid|jwt)\s*\(\)|auth\.(uid|jwt)\s*\(\)\s*(->>?\s*'[^']*'\s*)?(=|<>|!=|::)/i;
  const callers = [
    "auth.uid()", "auth.uid()::text", "(auth.uid())", "(auth.uid()::text)", "(SELECT auth.uid())", "(SELECT auth.uid()::text)", "(SELECT auth.uid())::text",
    "(SELECT auth.uid()::uuid AS uid)", "(SELECT auth.uid()::uuid uid)", "lower(auth.uid()::text)", "CAST(auth.uid()::text AS uuid)", "((SELECT (auth.uid()::text)))",
    "auth.jwt()->>'sub'", "(auth.jwt()->>'sub')::uuid", "(SELECT auth.jwt()->>'sub')", "(auth.jwt()::jsonb->'app_metadata'->>'uid')::uuid",
  ];
  const uses: [string, (caller: string) => string][] = [
    ["a read", (c) => `SELECT * FROM documents WHERE tenant_id = p_tenant_id AND owner_id = ${c}`],
    ["a read, turned round, with an alias", (c) => `SELECT d.* FROM documents d WHERE ${c} = d.owner_id AND d.tenant_id = p_tenant_id`],
    ["a list", (c) => `SELECT * FROM documents WHERE tenant_id = p_tenant_id AND owner_id IN (${c})`],
    ["a membership subquery", (c) => `SELECT * FROM documents d WHERE d.tenant_id = p_tenant_id AND EXISTS (SELECT 1 FROM members m WHERE m.tenant_id = d.tenant_id AND m.user_id = ${c})`],
    ["a guard, then a read", (c) => `BEGIN IF NOT EXISTS (SELECT 1 FROM members WHERE tenant_id = p_tenant_id AND user_id = ${c}) THEN RAISE EXCEPTION 'no'; END IF; RETURN QUERY SELECT * FROM documents WHERE tenant_id = p_tenant_id; END;`],
    ["a guard, then a write", (c) => `BEGIN IF NOT EXISTS (SELECT 1 FROM members WHERE ${c} = user_id AND tenant_id = p_tenant_id) THEN RAISE EXCEPTION 'no'; END IF; DELETE FROM documents WHERE tenant_id = p_tenant_id; END;`],
    ["a variable", (c) => `DECLARE v uuid := ${c}; BEGIN RETURN QUERY SELECT * FROM documents WHERE tenant_id = p_tenant_id AND owner_id = v; END;`],
  ];
  const fns = callers.flatMap((c) => uses.map(([use, body]): DefinerFunction => ({ schema: "public", name: `${use} by ${c}`, argNames: ["p_tenant_id"], exposedTo: ["authenticated"], body: body(c) })));

  it("over every spelling and use, in either order", () => {
    const verdicts = classifyDefinerFunctions(fns).map((v) => [v.function, v.verdict]);
    expect(verdicts.map(([, verdict]) => verdict === "flag")).toEqual(fns.map((fn) => !COMPARES.test(fn.body)));
    // Only the spellings a pattern names are cleared; the rest are left for review.
    expect(verdicts.filter(([, verdict]) => verdict === "ok")).toHaveLength(10);
    expect(classifyDefinerFunctions([...fns].reverse()).map((v) => [v.function, v.verdict])).toEqual([...verdicts].reverse());
  });

  it("and the same comparison the wrong way flags or is reviewed", () => {
    for (const c of callers) {
      const fn = { ...fns[0]!, body: `SELECT * FROM documents WHERE tenant_id = p_tenant_id AND owner_id <> ${c}` };
      expect(classifyDefinerFunction(fn).verdict, fn.body).not.toBe("ok");
    }
  });
});
