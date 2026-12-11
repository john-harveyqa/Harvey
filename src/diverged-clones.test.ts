import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { EVIDENCE_PLACEHOLDER } from "./scan/evidence-label.js";
import {
  divergedCloneFindings,
  divergedScopeFinding,
  M4_DIVERGED_TAXONOMY,
  M4_DIVERGED_WIDE_TAXONOMY,
  type SecurityPathFile,
  wholeRepoDivergedCloneFindings,
} from "./diverged-clones.js";

const fixtureDir = join(import.meta.dirname, "..", "targets", "calibration", "dup", "auth");
const fixture = (name: string): SecurityPathFile => ({
  path: `dup/auth/${name}`,
  source: readFileSync(join(fixtureDir, name), "utf8"),
});

// A ~50-token guard body used to build synthetic variants below.
const guardSource = (fnName: string, column: string, extraLine = ""): string => `
export async function ${fnName}(db: Db, tenantId: string, id: string): Promise<Row> {
  const row = await db.query("select * from records where id = $1 and ${column} = $2", [id, tenantId]);
  ${extraLine}
  if (row === null || row === undefined) {
    throw new Error("record not visible in tenant scope");
  }
  if (row.deletedAt !== null) {
    throw new Error("record deleted");
  }
  return row;
}
`;

describe("divergedCloneFindings — the planted calibration pair (#360)", () => {
  it("flags the tenant_id/owner_id diverged guard pair and names the drifted literal", () => {
    const findings = divergedCloneFindings([fixture("require-tenant-api.ts"), fixture("require-tenant-admin.ts")]);
    expect(findings).toHaveLength(1);
    const f = findings[0]!;
    expect(f.id).toBe("M4-DIV-01");
    expect(f.taxonomy).toBe(M4_DIVERGED_TAXONOMY);
    expect(f.severity).toBe("High");
    expect(f.precisionTier).toBe("review"); // an adjudication request, not a mechanical verdict
    expect(f.evidence).toContain('"tenant_id"');
    expect(f.evidence).toContain('"owner_id"');
    expect(f.impact).toContain("M1 authorization review");
  });

  it("does not pair either guard with the structurally-distinct api-key check in the same auth dir", () => {
    const findings = divergedCloneFindings([
      fixture("require-tenant-api.ts"),
      fixture("require-tenant-admin.ts"),
      fixture("api-key-check.ts"),
    ]);
    expect(findings).toHaveLength(1); // still only the planted pair
    expect(findings[0]!.location).not.toContain("api-key-check");
  });

  it("skips the session-check pair — a CONSISTENT rename (Type-2) is faithful duplication, not drift, and jscpd already reports it", () => {
    const findings = divergedCloneFindings([fixture("session-check-api.ts"), fixture("session-check-action.ts")]);
    expect(findings).toEqual([]);
  });
});

// #1068: decorators are partitioned, not dropped wholesale. Routing metadata (@Get/@Version) is
// excluded and a passport strategy named for its own route is normalised (the ghostfolio callback
// twins), but a guard decorator IS the authorization check and stays compared.
describe("divergedCloneFindings — method decorators (#1068)", () => {
  const twin = (decorators: string, name: string): string => `
  ${decorators}
  public async ${name}(@Req() request: Request, @Body() body: { teamId: string; amount: number }) {
    const user = request.user as { id: string };
    const team = await this.teams.findOne({ where: { id: body.teamId, ownerId: user.id } });
    if (!team) throw new HttpException("forbidden", 403);
    const result = await this.billing.charge(team.id, body.amount, { actor: user.id });
    return { ok: true, id: result.id };
  }`;
  const controller = (a: string, b: string): SecurityPathFile => ({
    path: "auth/billing.controller.ts",
    source: `@Controller("billing")\nexport class BillingController {${twin(a, "handleA")}\n${twin(b, "handleB")}\n}\n`,
  });

  it("flags a twin whose guard decorator was dropped (the planted fixture)", () => {
    const findings = divergedCloneFindings([fixture("guarded-billing.controller.ts")]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.taxonomy).toBe(M4_DIVERGED_TAXONOMY);
    expect(findings[0]!.location).toContain("guarded-billing.controller.ts:14-22");
  });

  it("flags a guard downgrade even when the route strategy literal differs from the route", () => {
    const findings = divergedCloneFindings([
      controller('@Post("charge")\n  @UseGuards(AuthGuard("jwt"))', '@Post("charge-legacy")\n  @UseGuards(AuthGuard("anonymous"))'),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain('"jwt" ↔ "anonymous"');
  });

  // Verifier probes on MR !14: when each route names its OWN non-IdP strategy, the old
  // route-segment normalisation erased the downgrade. Each shape must flag High.
  it.each([
    ["strategy as leading segment", '@Post("jwt/charge")', '@Post("anonymous/charge")'],
    ["strategy as trailing segment", '@Post("admin/jwt")', '@Post("admin/anonymous")'],
    ["strategy after the action", '@Post("charge/jwt")', '@Post("charge/anonymous")'],
  ])("flags a jwt→anonymous downgrade when each route names its own strategy (%s)", (_shape, routeA, routeB) => {
    const findings = divergedCloneFindings([
      controller(`${routeA}\n  @UseGuards(AuthGuard("jwt"))`, `${routeB}\n  @UseGuards(AuthGuard("anonymous"))`),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("High");
  });

  it("flags the planted route-named downgrade fixture", () => {
    const findings = divergedCloneFindings([fixture("route-named-strategy.controller.ts")]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("High");
    expect(findings[0]!.location).toContain("route-named-strategy.controller.ts:15-29");
  });

  it("flags a third-party IdP twin swapped for a local strategy, even when both routes name theirs", () => {
    const findings = divergedCloneFindings([
      controller('@Get("google/callback")\n  @UseGuards(AuthGuard("google"))', '@Get("jwt/callback")\n  @UseGuards(AuthGuard("jwt"))'),
    ]);
    expect(findings).toHaveLength(1);
  });

  it("does not normalise an unknown route-named strategy", () => {
    const findings = divergedCloneFindings([
      controller('@Post("partner/charge")\n  @UseGuards(AuthGuard("partner"))', '@Post("public/charge")\n  @UseGuards(AuthGuard("public"))'),
    ]);
    expect(findings).toHaveLength(1);
  });

  it("keeps an unknown custom decorator in the compared text", () => {
    const findings = divergedCloneFindings([controller('@Post("charge")\n  @RequireOwner()', '@Post("charge-legacy")')]);
    expect(findings).toHaveLength(1);
  });

  it("does not flag twins differing only in routing decorators and a route-named passport strategy (ghostfolio)", () => {
    expect(divergedCloneFindings([fixture("oauth-callbacks.controller.ts")])).toEqual([]);
    expect(
      divergedCloneFindings([
        controller('@Get("google/callback")\n  @UseGuards(AuthGuard("google"))\n  @Version(VERSION_NEUTRAL)', '@Get("oidc/callback")\n  @UseGuards(AuthGuard("oidc"))\n  @Version(VERSION_NEUTRAL)'),
      ]),
    ).toEqual([]);
  });
});

// #1400: two small handlers sharing a try/catch-to-403 template but calling DIFFERENT services
// (ghostfolio accessTokenLogin/verifyAuthentication) are two callers of different things. Every
// other shape below must keep firing — the narrowing is only as good as these.
describe("divergedCloneFindings — call-target parameterisation (#1400)", () => {
  const handler = (name: string, params: string, call: string, extra = ""): string => `
  public async ${name}(${params}) {
    try {
      this.metrics.increment(LOGIN_ATTEMPTS);
      ${extra}
      const sessionToken = await ${call};
      return { sessionToken };
    } catch {
      throw new HttpException("Forbidden", 403);
    }
  }`;
  const controller = (...handlers: string[]): SecurityPathFile => ({
    path: "auth/login.controller.ts",
    source: `export class LoginController {${handlers.join("\n")}\n}\n`,
  });
  const tokenLogin = handler("loginWithToken", "@Body() body: { token: string }", "this.tokens.exchange(body.token)");

  it("does not flag the planted fixture: same template, different call target and arguments", () => {
    expect(divergedCloneFindings([fixture("credential-login.controller.ts")])).toEqual([]);
  });

  it("does not flag the ghostfolio template with non-guard callees (type annotations differ too)", () => {
    const passkey = handler("loginWithPasskey", "@Body() body: { deviceId: string; assertion: Assertion }", "this.passkeys.verify(body.deviceId, body.assertion)");
    expect(divergedCloneFindings([controller(tokenLogin, passkey)])).toEqual([]);
  });

  // Round 2 (verifier probes on MR !44): a swapped CHECK is drift even when it is the only change.
  it("flags ghostfolio's own callees — verifyAuthentication is a guard name in harvey-route-noauth's vocabulary", () => {
    const anonymous = handler("accessTokenLogin", "@Body() body: { accessToken: string }", "this.authService.validateAnonymousLogin(body.accessToken)");
    const webauthn = handler("verifyAuthentication", "@Body() body: { deviceId: string; credential: Credential }", "this.webAuthService.verifyAuthentication(body.deviceId, body.credential)");
    expect(divergedCloneFindings([controller(anonymous, webauthn)])).toHaveLength(1);
  });

  it("flags the planted guard swap: requireOrgMember(user, org) -> requireUser(user)", () => {
    const findings = divergedCloneFindings([fixture("org-records-guard.ts")]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("High");
  });

  it.each([
    ["Supabase .eq -> .limit (the planted fixture shape)", '.eq("org_id", orgId)', ".limit(1)"],
    ["Supabase .neq -> .range", '.neq("org_id", orgId)', ".range(0, 9)"],
    ["knex .where -> .limit", '.where("org_id", orgId)', ".limit(1)"],
    ["knex .orWhereIn -> .offset", '.orWhereIn("org_id", orgIds)', ".offset(10)"],
  ])("flags a builder chain whose filter was swapped for another chained method (%s)", (_shape, filterA, filterB) => {
    const query = (name: string, filter: string): string => `
export async function ${name}(client: Client, orgId: string, orgIds: string[]) {
  const { data, error } = await client.from("invoices").select("id, total, status")${filter}.single();
  if (error) throw new HttpError("invoice not found", 404);
  return { invoice: data, fetchedAt: Date.now() };
}`;
    expect(divergedCloneFindings([{ path: "lib/auth/invoices.ts", source: query("readA", filterA) + query("readB", filterB) }])).toHaveLength(1);
  });

  it("flags the planted filter swap fixture", () => {
    const findings = divergedCloneFindings([fixture("invoice-tenant-filter.ts")]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("High");
  });

  // Type syntax is only explained ALONGSIDE a real reason (a swapped non-check call or a provider
  // id). A pair whose sole difference is a type annotation is not parameterisation of anything:
  // it stays a structural-edit finding, so the end-of-function `reason` test is load-bearing.
  it("flags a pair that differs only by a return-type annotation", () => {
    const revoke = (name: string, annotation: string): string => `
export async function ${name}(store: Store, userId: string, tokenId: string)${annotation} {
  try { await assertTokenOwner(store, userId, tokenId); await store.revoke(tokenId, { revokedBy: userId }); }
  catch { throw new AuthError("token not revocable by this user", 403); }
}`;
    expect(divergedCloneFindings([{ path: "lib/auth/revoke.ts", source: revoke("revokeA", ": Promise<void>") + revoke("revokeB", "") }])).toHaveLength(1);
  });

  it("flags the planted copy that lost a statement (same size and shell as the negative)", () => {
    const findings = divergedCloneFindings([fixture("api-token-revoke.ts")]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("% token-identical");
  });

  it("flags a copy with one statement added even when the call target ALSO changed", () => {
    const passkey = handler("loginWithPasskey", "@Body() body: { token: string }", "this.passkeys.verify(body.token)", "await this.audit.assertNotLocked(body.token);");
    expect(divergedCloneFindings([controller(tokenLogin, passkey)])).toHaveLength(1);
  });

  // Non-guard, non-filter names on purpose: a guard-named swap fires through isCheckCallee before
  // the mechanism each of these three tests pins is ever consulted.
  it("flags one call site switched while its sibling call sites were not (inconsistent target mapping)", () => {
    const twice = (name: string, second: string): string => `
  public async ${name}(@Body() body: { token: string; scope: string }) {
    try {
      await this.ledger.post(body.scope, "admin");
      const sessionToken = await this.tokens.exchange(body.token);
      await this.ledger.${second}(body.scope, "admin");
      return { sessionToken };
    } catch {
      throw new HttpException("Forbidden", 403);
    }
  }`;
    expect(divergedCloneFindings([controller(twice("issueA", "post"), twice("issueB", "postDraft"))])).toHaveLength(1);
  });

  it("flags a literal drift outside the substituted call's arguments", () => {
    const passkey = handler("loginWithPasskey", "@Body() body: { deviceId: string }", "this.passkeys.verify(body.deviceId, 1)").replace('"Forbidden", 403', '"Forbidden", 401');
    expect(divergedCloneFindings([controller(tokenLogin, passkey)])).toHaveLength(1);
  });

  // The recall hole the corpus census exposed in the first cut of this rule: an object literal
  // passed to the substituted call is where a scoping filter lives, so its contents stay compared.
  it.each([
    ["a different method, same model", "prisma.invoice.findMany", "prisma.invoice.findFirst"],
    ["a different model, same method", "prisma.invoice.findMany", "prisma.order.findMany"],
  ])("flags a copy whose scoping filter was dropped inside the call's object argument (%s)", (_shape, callA, callB) => {
    const query = (name: string, call: string, where: string): string => `
export async function ${name}(prisma: Db, session: Session, status: string) {
  try {
    const rows = await ${call}({ where: { status, ${where} }, take: 50 });
    return { rows, count: rows.length };
  } catch {
    throw new HttpException("Forbidden", 403);
  }
}`;
    const findings = divergedCloneFindings([
      { path: "lib/auth/queries.ts", source: query("listA", callA, "orgId: session.orgId") + query("listB", callB, "") },
    ]);
    expect(findings).toHaveLength(1);
  });

  // #1444: a PAYLOAD object passed to a swapped call is that call's input, explained like a plain
  // argument; an object that names scope anywhere stays compared (carriesScope).
  describe("object literals passed to a swapped call (#1444)", () => {
    const file = (source: string): SecurityPathFile => ({ path: "lib/auth/handlers.ts", source });
    it("does not flag two log calls at different levels with different payloads (inbox-zero api-middleware.ts)", () => {
      const log = (name: string, level: string, message: string, field: string): string => `
function ${name}({ logger, response, error, startedAt }: { logger: Logger; response: Response; error: unknown; startedAt: number }) {
  logger.${level}("${message}", {
    durationMs: Date.now() - startedAt,
    ${field},
  });
}`;
      const findings = divergedCloneFindings([
        file(log("logCompleted", "info", "External API request completed", "statusCode: response.status") + log("logFailed", "warn", "External API request failed", "...failureFields(error)")),
      ]);
      expect(findings).toEqual([]);
    });

    it("does not flag two sign-in mechanisms with different credential payloads (proposit login-form.tsx)", () => {
      const submit = (name: string, busy: string, call: string, payload: string): string => `
const ${name} = async (e: FormEvent) => {
  e.preventDefault();
  ${busy}(true);
  setError("");
  const supabase = createClient();
  const { error } = await supabase.auth.${call}({ ${payload} });
  if (error) {
    setError(error.message);
    ${busy}(false);
  } else {
    router.push("/dashboard");
    router.refresh();
  }
};`;
      const findings = divergedCloneFindings([
        file(submit("handlePassword", "setLoading", "signInWithPassword", "email, password") + submit("handleOtp", "setVerifying", "verifyOtp", "email, token: otpCode, type: 'email'")),
      ]);
      expect(findings).toEqual([]);
    });

    // One case per arm of carriesScope, each with no other scope name in the pair, so dropping any
    // one arm fails exactly its case.
    const write = (name: string, call: string, payload: string): string => `
export async function ${name}(db: Db, row: Row, session: Session) {
  try {
    const saved = await db.records.${call}(${payload});
    return { saved, at: Date.now() };
  } catch {
    throw new HttpException("Forbidden", 403);
  }
}`;
    it.each([
      ["a query-filter key (where)", "findMany", "{ where: { status: row.status, archived: false } }", "count", "{ where: { status: row.status } }"],
      ["a tenant key (TENANT_KEY_RE) inside string content", "upsert", '{ data: row, onConflict: "org_id,email" }', "insert", '{ data: row, onConflict: "email" }'],
      ["an owner key (TENANT_SCOPE_COLUMN, camelCase Id)", "create", "{ data: row, authorId: session.sub }", "createDraft", "{ data: row }"],
      ["an owner column named by a whole string", "upsert", '{ data: row, onConflict: "author_id" }', "insert", "{ data: row }"],
    ])("flags a swapped call whose object names scope: %s", (_arm, callA, payloadA, callB, payloadB) => {
      expect(divergedCloneFindings([file(write("saveA", callA, payloadA) + write("saveB", callB, payloadB))])).toHaveLength(1);
    });

    // MR !192 verifier probes: the team/company columns the M1 tenant detectors already treat as
    // scope (TENANT_SCOPE_COLUMN), across the ORM spellings, and a `$match` aggregation stage.
    const read = (name: string, call: string): string => `
export async function ${name}(req: Request, session: Session, id: string, t: string) {
  const user = await requireSession(req);
  const doc = await ${call};
  if (!doc) throw new HttpError("invoice not found", 404);
  return { doc, viewer: user.email, at: Date.now() };
}`;
    it.each([
      ["Mongoose filter teamId", "Invoice.findOne({ _id: id, teamId: t })", "Invoice.find({ _id: id })"],
      ["TypeORM findOneBy companyId", "repo.findOneBy({ id, companyId: t })", "repo.findBy({ id })"],
      ["Supabase insert team_id", 'supabase.from("invoices").insert({ id, total: 1, team_id: t })', 'supabase.from("invoices").upsert({ id, total: 1 })'],
      ["Supabase insert company_id", 'supabase.from("invoices").insert({ id, total: 1, company_id: t })', 'supabase.from("invoices").upsert({ id, total: 1 })'],
      ["Prisma create data.teamId", "prisma.invoice.create({ data: { id, total: 1, teamId: t } })", "prisma.invoice.createMany({ data: { id, total: 1 } })"],
      ["a $match aggregation stage", "Invoice.aggregate([{ $match: { status: t } }, { $limit: 1 }])", "Invoice.watch([{ $limit: 1 }])"],
    ])("flags a dropped scope across a swapped call: %s", (_shape, callA, callB) => {
      expect(divergedCloneFindings([file(read("readA", callA) + read("readB", callB))])).toHaveLength(1);
    });

    // GitLab #1806: carriesScope is a name test, so a scope the vocabularies have no name for read
    // as payload. A literal that is the other copy's literal minus members stays compared whatever
    // the lost member is called. Each row is one MR !192 verifier probe.
    const sb = (method: string, payload: string): string => `supabase.from("invoices").${method}(${payload})`;
    const diverged = (source: string): string[] => divergedCloneFindings([file(source)]).map((f) => f.taxonomy);
    it.each([
      ["a name outside both vocabularies: orgRef", "{ id, total: 1, orgRef: t }"],
      ["a name outside both vocabularies: workspaceSlug", "{ id, total: 1, workspaceSlug: t }"],
      ["a name outside both vocabularies: accountUuid", "{ id, total: 1, accountUuid: t }"],
      ["a scope carried only through a spread: ...scope", "{ id, total: 1, ...scope }"],
      ["a scope carried only through a spread: ...tenantFields", "{ id, total: 1, ...tenantFields }"],
      ["a codebase's own tenant key: emailAccountId (inbox-zero)", "{ id, total: 1, emailAccountId: t }"],
      ["a codebase's own tenant key as a shorthand property", "{ id, total: 1, emailAccountId }"],
    ])("flags a swapped call whose payload only lost a member: %s", (_shape, payload) => {
      expect(diverged(read("readA", sb("insert", payload)) + read("readB", sb("upsert", "{ id, total: 1 }")))).toEqual([M4_DIVERGED_TAXONOMY]);
    });

    // The same probe for the project key. TENANT_SCOPE_COLUMN names it since GitLab #1714, so these
    // two pass through carriesScope as well as through the lost-member test.
    it.each([
      ["Supabase insert project_id", sb("insert", "{ id, total: 1, project_id: t }"), sb("upsert", "{ id, total: 1 }")],
      ["TypeORM findOneBy projectId", "repo.findOneBy({ id, projectId: t })", "repo.findBy({ id })"],
    ])("flags a dropped project key across a swapped call: %s", (_shape, callA, callB) => {
      expect(diverged(read("readA", callA) + read("readB", callB))).toEqual([M4_DIVERGED_TAXONOMY]);
    });

    it("flags a member lost from a nested literal while the outer literals each keep something of their own", () => {
      const source = read("readA", 'prisma.invoice.create({ data: { id, total: 1, orgRef: t }, select: { id: true } })') + read("readB", "prisma.invoice.createMany({ data: { id, total: 1 }, skipDuplicates: true })");
      expect(diverged(source)).toEqual([M4_DIVERGED_TAXONOMY]);
    });

    // A copy made for another entity renames its parameter. The rename is not something the
    // smaller payload has of its own, so the lost member is still the only difference.
    it("flags a lost member in a copy that also renamed a parameter consistently", () => {
      const save = (name: string, entity: string, call: string): string => `
export async function ${name}(db: Db, ${entity}: Row, ref: string) {
  if (!${entity}.id) throw new HttpError("row has no id", 400);
  const saved = await db.records.${call};
  audit.write(${entity}.id, "saved");
  return { saved, id: ${entity}.id, at: Date.now() };
}`;
      const source = save("saveInvoice", "invoice", "insert({ ...invoice, orgRef: ref })") + save("saveOrder", "order", "upsert({ ...order })");
      expect(diverged(source)).toEqual([M4_DIVERGED_TAXONOMY]);
    });

    // Renames are taken from outside the swapped calls only. Inside them the token alignment pairs
    // the lost member's `t` with the kept `id`, which is no rename.
    it("flags a member lost from the middle of a literal when a kept member uses the same value", () => {
      const source = read("readA", sb("insert", "{ id, orgRef: t, total: t }")) + read("readB", sb("upsert", "{ id, total: t }"));
      expect(diverged(source)).toEqual([M4_DIVERGED_TAXONOMY]);
    });

    // A constant value does not make the lost member a setting: an option that enforces something
    // is written the same way, so it stays compared. This is the measured cost of the rule (the two
    // inbox-zero redis helpers that pass `processedStatus` and `processedTtlSeconds` to one call only).
    it("flags a lost member whose value is a constant", () => {
      const source = read("readA", 'store.fetchRows({ id, enforceTenant: true })') + read("readB", "store.fetchRowsUnchecked({ id })");
      expect(diverged(source)).toEqual([M4_DIVERGED_TAXONOMY]);
    });

    it("does not read a trailing comma as a lost member", () => {
      const source = read("readA", sb("insert", "{ id, total: 1, note: [t, id,], }")) + read("readB", sb("upsert", "{ id, total: 1, note: [t, id] }"));
      expect(diverged(source)).toEqual([]);
    });

    // carbon packages/utils/src/date.ts: one copy passes a literal where the other passes a name.
    // Nothing was lost from a literal both copies have, so it is GitLab #1400's different argument list.
    it("does not flag a literal passed where the other copy passes a plain argument (carbon date.ts)", () => {
      const formatter = (name: string, cache: string, ctor: string, options: string): string => `
function ${name}(locale: string) {
  let f = ${cache}.get(locale);
  if (f === undefined) {
    f = new Intl.${ctor}(locale, ${options});
    ${cache}.set(locale, f);
  }
  return f;
}`;
      const source = formatter("getDateFormatter", "dateFormatters", "DateTimeFormat", "defaultFormatOptions") + formatter("getRelativeFormatter", "relativeFormatters", "RelativeTimeFormat", '{ numeric: "auto" }');
      expect(diverged(source)).toEqual([]);
    });
  });

  it("flags an expression-bodied callback that lost an argument, even as the argument of a substituted call", () => {
    const read = (name: string, wrapper: string, args: string): string => `
  public async ${name}(@Body() body: { id: string }) {
    this.metrics.increment(RECORD_READS);
    const row = await this.runner.${wrapper}((tx) => tx.records.findFirst(${args}));
    if (!row) throw new HttpException("Not found", 404);
    return { row, at: Date.now() };
  }`;
    const findings = divergedCloneFindings([controller(read("readA", "runInTransaction", "body.id, tx.tenantScope"), read("readB", "runOnReplica", "body.id"))]);
    expect(findings).toHaveLength(1);
  });

  it("flags a callback body that lost a statement, even as the argument of a substituted call", () => {
    const wrapped = (name: string, wrapper: string, body: string): string => `
  public async ${name}(@Body() body: { id: string }) {
    return this.runner.${wrapper}(async (tx) => {
      ${body}
      const row = await tx.records.findFirst({ where: { id: body.id } });
      return { row };
    });
  }`;
    const findings = divergedCloneFindings([
      controller(wrapped("readA", "runInTransaction", "await tx.assertTenant(body.id);"), wrapped("readB", "runOnReplica", "")),
    ]);
    expect(findings).toHaveLength(1);
  });
});

// #1402: one call parameterised by the OAuth provider (carbon login.tsx onSignInWithGoogle/Azure).
describe("divergedCloneFindings — OAuth provider parameterisation (#1402)", () => {
  const signIn = (name: string, provider: string, extraOption = "", extraStatement = ""): string => `
export const ${name} = async (returnTo: string) => {
  ${extraStatement}
  const { error } = await authClient.auth.signInWithOAuth({
    provider: ${provider},
    options: {
      ${extraOption}
      redirectTo: window.location.origin + "/auth/callback?returnTo=" + returnTo,
    },
  });
  if (error) {
    toast.error(error.message);
  }
};`;
  const file = (...fns: string[]): SecurityPathFile => ({ path: "auth/sign-in.ts", source: fns.join("\n") });

  it("does not flag the planted fixture: provider id plus one provider-specific option", () => {
    expect(divergedCloneFindings([fixture("oauth-sign-in.tsx")])).toEqual([]);
  });

  it("does not flag two providers differing only in the provider id (aligned branch)", () => {
    expect(divergedCloneFindings([file(signIn("withGoogle", '"google"'), signIn("withGithub", '"github"'))])).toEqual([]);
  });

  it("flags an OAuth provider swapped for a local one — 'email' is not an identity provider", () => {
    expect(divergedCloneFindings([file(signIn("withGoogle", '"google"'), signIn("withEmail", '"email"'))])).toHaveLength(1);
  });

  it("flags two non-identity providers under the overloaded `provider` key", () => {
    expect(divergedCloneFindings([file(signIn("withA", '"openai"'), signIn("withB", '"anthropic"'))])).toHaveLength(1);
  });

  it("flags a provider pair that also added a statement outside the provider's options", () => {
    const findings = divergedCloneFindings([file(signIn("withGoogle", '"google"'), signIn("withAzure", '"azure"', 'scopes: "email",', "await assertNotBanned(returnTo);"))]);
    expect(findings).toHaveLength(1);
  });

  it("flags a provider pair whose options gained TWO properties", () => {
    const findings = divergedCloneFindings([file(signIn("withGoogle", '"google"'), signIn("withAzure", '"azure"', 'scopes: "email", prompt: "none",'))]);
    expect(findings).toHaveLength(1);
  });

  it("flags a provider pair that also drifted a literal elsewhere", () => {
    const azure = signIn("withAzure", '"azure"').replace('"/auth/callback?returnTo="', '"/callback?next="');
    expect(divergedCloneFindings([file(signIn("withGoogle", '"google"'), azure)])).toHaveLength(1);
  });

  // GitLab #2163: the provider-object twin of MR !311's positional rule. A consistent rename is
  // explained on the other paths, but beside a provider swap it is a scope or check that drifted.
  it.each([
    ["a tenant scope renamed: session.tenantId -> session.userId", "void db.from('accounts').eq('tenant_id', session.tenantId);", "void db.from('accounts').eq('tenant_id', session.userId);"],
    ["a role check renamed: isAdmin -> isMember", "if (!session.isAdmin) return;", "if (!session.isMember) return;"],
  ])("still flags a provider-object swap beside %s", (_shape, stmtA, stmtB) => {
    const findings = divergedCloneFindings([file(signIn("withGoogle", '"google"', "", stmtA), signIn("withGithub", '"github"', "", stmtB))]);
    expect(findings.filter((f) => f.taxonomy === M4_DIVERGED_TAXONOMY)).toHaveLength(1);
  });

  it("still spares the provider-object pair whose only rename is the declaration name, with the same statement on both sides", () => {
    const stmt = "if (!session.isAdmin) return;";
    expect(divergedCloneFindings([file(signIn("withGoogle", '"google"', "", stmt), signIn("withGithub", '"github"', "", stmt))])).toEqual([]);
  });
});

// GitLab #1803: the positional form, next-auth `signIn('github', { callbackUrl })`. boxyhq's
// components/auth/GithubButton.tsx and GoogleButton.tsx @ abc9b686 are this button, byte-identical but
// for the provider id, the icon's `data-icon`, `viewBox` and path, and the label key.
describe("divergedCloneFindings — positional OAuth provider parameterisation (#1803)", () => {
  interface Button { name?: string; provider?: string; icon?: string; viewBox?: string; path?: string; label?: string; className?: string; extra?: string }
  const GITHUB: Required<Button> = { name: "GithubButton", provider: "github", icon: "github", viewBox: "0 0 496 512", path: "M165.9 397.4c0 2-2.3 3.6-5.2 3.6z", label: "continue-with-github", className: "btn btn-outline w-full", extra: "" };
  const GOOGLE: Required<Button> = { name: "GoogleButton", provider: "google", icon: "google", viewBox: "0 0 488 512", path: "M488 261.8C488 403.3 391.1 504 248 504z", label: "continue-with-google", className: "btn btn-outline w-full", extra: "" };
  const button = (b: Required<Button>): string => `
const ${b.name} = () => {
  const { t } = useTranslation('common');
  const { invitation } = useInvitation();
  const callbackUrl = invitation ? \`/invitations/\${invitation.token}\` : env.redirectIfAuthenticated;
  ${b.extra}
  return (
    <Button
      className="${b.className}"
      onClick={() => {
        signIn('${b.provider}', {
          callbackUrl,
        });
      }}
      size="md"
    >
      <svg className="mr-2 -ml-1 h-4 w-4" aria-hidden="true" data-icon="${b.icon}" role="img" viewBox="${b.viewBox}">
        <path fill="currentColor" d="${b.path}"></path>
      </svg>
      {t('${b.label}')}
    </Button>
  );
};
`;
  const pair = (a: Button, b: Button): SecurityPathFile[] => [
    { path: "components/auth/GithubButton.tsx", source: button({ ...GITHUB, ...a }) },
    { path: "components/auth/GoogleButton.tsx", source: button({ ...GOOGLE, ...b }) },
  ];

  it("does not flag one sign-in button per identity provider (boxyhq GithubButton/GoogleButton)", () => {
    expect(divergedCloneFindings(pair({}, {}))).toEqual([]);
  });

  it.each<[string, Button, Button]>([
    ["a provider swapped for a local strategy: signIn('github') -> signIn('credentials')", {}, { provider: "credentials", icon: "credentials", label: "continue-with-credentials" }],
    ["the icon and label alone, with no provider swap", {}, { provider: "github" }],
    ["an icon swapped beside a swapped call, with no provider swap", { provider: "github", extra: "analytics.githubShown();" }, { provider: "github", label: "continue-with-github", extra: "analytics.googleShown();" }],
    ["a provider-named value in a comparison", { extra: "const linked = invitation?.provider === 'github';" }, { extra: "const linked = invitation?.provider === 'google';" }],
    ["a provider-named value passed to a query filter", { extra: "void db.from('accounts').eq('provider', 'github');" }, { extra: "void db.from('accounts').eq('provider', 'google');" }],
    ["a label that is not the other one with the provider swapped", {}, { label: "continue-as-admin" }],
    ["an attribute that is not on an SVG element", {}, { className: "btn btn-danger w-full" }],
    // MR !311 round 2 (311-S1-2): a renamed identifier beside the provider swap is not presentation.
    ["a tenant scope renamed beside the swap: session.tenantId -> session.userId", { extra: "void db.from('accounts').eq('tenant_id', session.tenantId);" }, { extra: "void db.from('accounts').eq('tenant_id', session.userId);" }],
    ["a role check renamed beside the swap: isAdmin -> isMember", { extra: "if (!session.isAdmin) return null;" }, { extra: "if (!session.isMember) return null;" }],
  ])("still flags %s", (_shape, a, b) => {
    expect(divergedCloneFindings(pair(a, b)).filter((f) => f.taxonomy === M4_DIVERGED_TAXONOMY)).toHaveLength(1);
  });

  it("still flags the planted tenant, same-file and widened-tenant positives", () => {
    for (const names of [["auth/require-tenant-api.ts", "auth/require-tenant-admin.ts"], ["auth/workspace-guard.ts"], ["stores/customer.store.ts", "stores/order.store.ts"]]) {
      const files = names.map((n) => ({ path: `dup/${n}`, source: readFileSync(join(fixtureDir, "..", n), "utf8") }));
      expect(divergedCloneFindings(files).filter((f) => f.taxonomy === M4_DIVERGED_TAXONOMY)).toHaveLength(1);
    }
  });
});

// #1443: a bare scanner reads every `}` as a block close, including one that closes a `${` — the parser
// asks it to re-scan. Without that, everything after the first substitution up to the next backtick
// was ONE literal token, so the scoping code in it was compared as a string, or not at all.
describe("divergedCloneFindings — template literals with substitutions (#1443)", () => {
  const scoped = (name: string, template: string, column: string, extra = ""): string => `
export async function ${name}(db: Db, session: Session, id: string) {
  const label = ${template};
  ${extra}
  const row = await db.query("select * from reports where id = $1 and ${column} = $2", [id, session.tenantId]);
  if (!row) throw new HttpError(label + " not visible in tenant scope", 404);
  return { row, label, at: Date.now() };
}`;
  const file = (...fns: string[]): SecurityPathFile => ({ path: "lib/auth/reports.ts", source: fns.join("\n") });

  it.each([
    ["one substitution", "`report ${id}`"],
    ["two substitutions (a template middle)", "`report ${id} for ${session.orgId}`"],
    ["braces nested inside a substitution", "`report ${{ id }.id} in ${fmt({ org: session.orgId, tag: { k: 1 } })}`"],
    ["a template nested inside a substitution", "`report ${id ? `#${id}` : \"new\"} for ${session.orgId}`"],
    ["escaped backticks between substitutions", "`report \\` ${id} \\` ${session.orgId} done`"],
    ["a block-bodied callback inside a substitution", "`${[id].map((x) => { if (x) { return x; } return \"\"; }).join(\",\")} total`"],
  ])("names the drifted scoping literal after %s, not a run of swallowed code", (_shape, template) => {
    const findings = divergedCloneFindings([file(scoped("readA", template, "tenant_id"), scoped("readB", template, "owner_id"))]);
    expect(findings).toHaveLength(1);
    // GitLab #2151: only the differing words of the SQL string print; the opening `"` still shows the
    // token is that string, not a template run that swallowed it.
    expect(findings[0]!.evidence).toContain('disagree at 1 token position(s): "… tenant_id …" ↔ "… owner_id …"');
  });

  it("reads a scoping call added after a template substitution as a statement edit, not a literal difference", () => {
    const template = "`report ${id} for ${session.orgId}`";
    const findings = divergedCloneFindings([
      file(scoped("readA", template, "tenant_id", "await assertOrgMember(session, id);"), scoped("readB", template, "tenant_id")),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("% token-identical");
  });

  // The template sits late so the function clears MIN_FN_TOKENS even under the old tokenizer,
  // which collapsed everything after it into one token.
  it("does not flag a consistent rename whose renamed identifiers sit after a template substitution", () => {
    const late = (name: string, ctx: string): string => `
export async function ${name}(db: Db, ${ctx}: Session, id: string) {
  const row = await db.query("select * from reports where id = $1 and tenant_id = $2", [id, ${ctx}.tenantId]);
  if (!row) throw new HttpError("report not visible in tenant scope", 404);
  const label = \`report \${id}\`;
  await audit.write(${ctx}.orgId, label, { row, at: Date.now() });
  return { row, label };
}`;
    expect(divergedCloneFindings([file(late("readA", "session"), late("readB", "ctx"))])).toEqual([]);
  });

  // The recall half: a template inside a substituted call's arguments swallowed the rest of the
  // function into that call's argument list, where #1400's call-target rule explains every
  // difference. The template's closing `}…\`` must also close its bracket in callShape, or the
  // call's `(` stays open and a later literal drift reads as an argument of the swapped call.
  it.each([
    ["a guard swap", "requireOrgMember(session, id)", "requireUser(session)", "tenant_id", "tenant_id"],
    ["a scoping literal drift", "audit.mark(session, id)", "audit.mark(session, id)", "tenant_id", "owner_id"],
  ])("flags %s that follows a template passed to a substituted call", (_shape, guardA, guardB, columnA, columnB) => {
    const read = (name: string, level: string, guard: string, column: string): string => `
export async function ${name}(db: Db, session: Session, id: string) {
  logger.${level}(\`reading report \${id} for \${session.orgId}\`, { at: Date.now() });
  await ${guard};
  const row = await db.query("select * from reports where id = $1 and ${column} = $2", [id, session.tenantId]);
  if (!row) throw new HttpError("report not visible in tenant scope", 404);
  return { row, at: Date.now() };
}`;
    const findings = divergedCloneFindings([file(read("readA", "info", guardA, columnA), read("readB", "debug", guardB, columnB))]);
    expect(findings).toHaveLength(1);
  });

  // The precision half of the same bracket: arguments AFTER a template in the swapped call's own
  // list are still that call's arguments (#1400's two-callers-of-different-things rule).
  it("does not flag two callers of different things whose differing arguments follow a template argument", () => {
    const call = (name: string, target: string, rest: string): string => `
export async function ${name}(client: Client, body: Body, session: Session) {
  try {
    metrics.increment(LOGIN_ATTEMPTS, { org: session.orgId });
    const sessionToken = await client.${target}(\`login:\${session.orgId}:\${body.kind}\`, ${rest});
    return { sessionToken, issuedAt: Date.now() };
  } catch {
    throw new HttpError("Forbidden", 403);
  }
}`;
    const findings = divergedCloneFindings([file(call("loginA", "exchangeStaticToken", "body.token"), call("loginB", "verifyAssertion", "body.deviceId, body.assertion"))]);
    expect(findings).toEqual([]);
  });
});

// GitLab #1802: the two other re-scans the parser asks for. A bare scanner read a regular expression
// holding a quote or backtick, and JSX text holding one, as the start of a string or template, so the
// code after it was compared as one literal. Each pair below drifts one scope reference after such a
// token (`session.tenantId` -> `session.ownerId`, with an earlier `session.tenantId` both copies
// keep); the finding must name that identifier, not a literal that swallowed it.
describe("divergedCloneFindings — regular expressions and JSX text (#1802)", () => {
  const view = (name: string, line: (scope: string) => string, scope: string): string => `
export function ${name}({ session, input, audit }: Props) {
  audit.record(session.tenantId, input.length);
  const started = Date.now();
  ${line(scope)}
  audit.finish(started, input.length);
  return { started, view };
}`;
  const BT = "`";
  it.each([
    ["a regular expression holding a quote", (s: string) => `const view = input.replace(/["']/g, "") + session.${s};`],
    ["a regular expression holding a backtick", (s: string) => `const view = input.replace(/[${BT}]/g, "");\n  view.concat(session.${s});`],
    ["a regular expression holding a brace inside a template substitution", (s: string) => `const view = ${BT}a \${input.replace(/{/g, "")} b${BT};\n  view.concat(session.${s});`],
    ["JSX text holding an apostrophe", (s: string) => `const view = <p>We've linked {input} to {session.${s}}</p>;`],
    ["JSX text holding a backtick", (s: string) => `const view = <p>Press ${BT} to open {input}</p>;\n  void session.${s};`],
  ])("names the drifted scope reference after %s, not a literal that swallowed it", (_shape, line) => {
    const findings = divergedCloneFindings([{ path: "lib/auth/view.tsx", source: view("viewA", line, "tenantId") + view("viewB", line, "ownerId") }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("disagree at 1 token position(s): tenantId ↔ ownerId.");
  });

  it("re-scans a regular expression inside a kept decorator, whose text precedes the body in the compared text", () => {
    const handler = (name: string, scope: string): string => `
  @UseGuards(new PatternGuard(/[${BT}]/))
  async ${name}(@Req() req: Request, @Body() body: Payload) {
    audit.record(req.session.tenantId, body.kind);
    const started = Date.now();
    const rows = await this.records.list(req.session.${scope}, body.kind);
    audit.finish(started, rows.length);
    return { rows, started };
  }`;
    const source = `class RecordsController {${handler("listA", "tenantId")}\n${handler("listB", "ownerId")}\n}`;
    const findings = divergedCloneFindings([{ path: "lib/auth/records.controller.ts", source }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("disagree at 1 token position(s): tenantId ↔ ownerId.");
  });

  it("reads JSX text as one literal: two copies differing only in a rendered sentence are a data-only duplicate", () => {
    const card = (name: string, text: string): string => `
export function ${name}({ session, invite }: Props) {
  const team = session.tenantId;
  const sentAt = invite.sentAt.toISOString();
  return (
    <section data-team={team}>
      <p>${text}</p>
      <time dateTime={sentAt}>{invite.sentAt.toLocaleString()}</time>
    </section>
  );
}`;
    const findings = divergedCloneFindings([{ path: "lib/auth/card.tsx", source: card("SentCard", "We've sent you a magic link") + card("ResentCard", "We have resent your invitation link") }]);
    expect(findings.map((f) => [f.id, f.taxonomy])).toEqual([["M4-DUPD-01", "M4 — Duplication"]]);
  });
});

describe("divergedCloneFindings — divergence classes", () => {
  it("flags an inconsistent identifier mapping (one call site switched a variable, the rest still match)", () => {
    const a = { path: "auth/a.ts", source: guardSource("requireRecord", "tenant_id") };
    const b = { path: "auth/b.ts", source: guardSource("requireRecord", "tenant_id").replace("[id, tenantId]", "[id, userId]") };
    const findings = divergedCloneFindings([a, b]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("tenantId ↔ userId");
  });

  it("flags a structural edit (statement added to one copy) via the similarity branch", () => {
    const a = { path: "auth/a.ts", source: guardSource("requireRecord", "tenant_id") };
    const b = { path: "auth/b.ts", source: guardSource("requireRecord", "tenant_id", 'if (row.locked) { throw new Error("locked"); }') };
    const findings = divergedCloneFindings([a, b]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.evidence).toContain("% token-identical");
  });

  it("collapses a drifted family into ONE finding — three copies are one review decision, not three pairs", () => {
    const findings = divergedCloneFindings([
      { path: "auth/a.ts", source: guardSource("requireRecord", "tenant_id") },
      { path: "auth/b.ts", source: guardSource("requireRecord", "owner_id") },
      { path: "auth/c.ts", source: guardSource("requireRecord", "org_id") },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.title).toContain("clone family (3 functions)");
    for (const p of ["auth/a.ts", "auth/b.ts", "auth/c.ts"]) expect(findings[0]!.location).toContain(p);
  });

  it("skips raw-identical copies — Type-1 exact clones are jscpd's job", () => {
    const src = guardSource("requireRecord", "tenant_id");
    expect(divergedCloneFindings([{ path: "auth/a.ts", source: src }, { path: "auth/b.ts", source: src }])).toEqual([]);
  });

  // #1095 (operator ruling 2026-07-26) reverses the previous "never compares functions within the
  // same file" behaviour. It cited #232's "self-file clones are inert DATA" rationale, measured
  // false on 2026-07-25 — so two drifted copies of a guard in ONE file, the case with the WEAKEST
  // discovery cues, were invisible to the detector that exists to catch exactly that.
  it("compares functions within the same file — a drifted copy 12 lines down is the same bug (#1095)", () => {
    const source = guardSource("requireRecordA", "tenant_id") + guardSource("requireRecordB", "owner_id");
    const findings = divergedCloneFindings([{ path: "auth/a.ts", source }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("High");
    expect(findings[0]!.evidence).toContain("tenant_id");
    expect(findings[0]!.evidence).toContain("owner_id");
    // The path is stated once, not echoed on both sides of the arrow.
    expect(findings[0]!.title).toBe("Diverged security-path clones: auth/a.ts::requireRecordA ↔ ::requireRecordB");
  });

  // The one pair only same-file comparison can produce: a nested function is a token SUBSEQUENCE
  // of its parent, which LCS scores as near-identity. Containment is not divergence.
  it("does not flag a nested function against the parent that contains it (#1095)", () => {
    const source = `
export function requireRecordOuter(req: Req, id: string) {
  const load = async (recordId: string) => {
    const session = await getSession(req);
    if (!session) throw new Error("unauthenticated");
    const row = await db.query("select * from records where id = $1 and tenant_id = $2", [recordId, session.tenantId]);
    if (!row) throw new Error("not found");
    if (row.tenant_id !== session.tenantId) throw new Error("forbidden");
    if (row.deleted_at !== null) throw new Error("gone");
    await audit.write(session.tenantId, "read", recordId);
    return row;
  };
  return load(id);
}
`;
    expect(divergedCloneFindings([{ path: "auth/a.ts", source }])).toEqual([]);
  });

  it("ignores tiny guards — below the token floor, 'same shape' is meaningless", () => {
    const small = (name: string, col: string): SecurityPathFile => ({
      path: `auth/${name}.ts`,
      source: `export const ${name} = (r: Row) => r.${col} === current();`,
    });
    expect(divergedCloneFindings([small("a", "tenantId"), small("b", "ownerId")])).toEqual([]);
  });

  it("does not flag two structurally unrelated functions of similar size", () => {
    const other = `
export function assembleAuditRow(entries: Entry[], limit: number): string[] {
  const rows: string[] = [];
  for (const entry of entries) {
    if (rows.length >= limit) break;
    rows.push(entry.actor + ":" + entry.action + "@" + String(entry.at));
  }
  return rows.reverse();
}
`;
    const findings = divergedCloneFindings([
      { path: "auth/a.ts", source: guardSource("requireRecord", "tenant_id") },
      { path: "auth/b.ts", source: other },
    ]);
    expect(findings).toEqual([]);
  });
});

// #809: the opt-in whole-repo extension. Same divergence math as divergedCloneFindings, but the
// caller need not pre-screen for security relevance — so the finding shape, severity, and
// taxonomy are generic (never the "security check" framing), and a volume cap bounds the
// otherwise-unscoped O(n^2) comparison.
describe("wholeRepoDivergedCloneFindings (#809)", () => {
  // A config object builder — deliberately NOT under an auth/guard/security path and with no
  // tenant-key-scoped supabase query, so touchesSecurityPath/touchesTenantSupabasePath would both
  // gate it OUT of divergedCloneFindings' admission — proving this pass reaches beyond that scope.
  const configSource = (fnName: string, maxRows: number): string => `
export function ${fnName}(rows: string[], format: string): Record<string, unknown> {
  const config = {
    rows,
    format,
    delimiter: ",",
    maxRows: ${maxRows},
  };
  if (rows.length === 0) {
    throw new Error("no rows to export");
  }
  return config;
}
`;

  it("flags a diverged config builder duplicated between two non-security modules", () => {
    const findings = wholeRepoDivergedCloneFindings([
      { path: "lib/export/csv.ts", source: configSource("buildExportConfig", 500) },
      { path: "lib/reports/xlsx.ts", source: configSource("buildExportConfig", 2000) },
    ]);
    expect(findings).toHaveLength(1);
    const f = findings[0]!;
    expect(f.id).toBe("M4-DIVW-01");
    expect(f.taxonomy).toBe(M4_DIVERGED_WIDE_TAXONOMY);
    expect(f.taxonomy).not.toBe(M4_DIVERGED_TAXONOMY);
    expect(f.severity).toBe("Medium"); // not High — this scope carries no security guarantee
    expect(f.precisionTier).toBe("review");
    expect(f.evidence).toContain("500 ↔ 2000");
    expect(f.title).not.toContain("security"); // generic wording, unlike divergedCloneFindings
  });

  it("does not flag two structurally unrelated non-security functions of similar size", () => {
    const unrelated = `
export function summarizeOrders(orders: { total: number }[]): number {
  let sum = 0;
  for (const order of orders) {
    if (order.total > 0) sum += order.total;
  }
  return sum;
}
`;
    const findings = wholeRepoDivergedCloneFindings([
      { path: "lib/export/csv.ts", source: configSource("buildExportConfig", 500) },
      { path: "lib/orders/summary.ts", source: unrelated },
    ]);
    expect(findings).toEqual([]);
  });

  it("discloses a truncated volume cap rather than silently dropping the excess", () => {
    // Three files' worth of functions, capped at 2 — the third file's function never enters
    // comparison, and that gap must be disclosed (M4-98), not silently absorbed.
    const findings = wholeRepoDivergedCloneFindings(
      [
        { path: "a.ts", source: configSource("buildExportConfig", 500) },
        { path: "b.ts", source: configSource("buildExportConfig", 2000) },
        { path: "c.ts", source: configSource("buildExportConfig", 9000) },
      ],
      { maxFunctions: 2 },
    );
    const capNote = findings.find((f) => f.id === "M4-98");
    expect(capNote).toBeDefined();
    expect(capNote?.evidence).toContain("only the first 2");
  });

  it("does not disclose a volume cap when every function fit under it", () => {
    const findings = wholeRepoDivergedCloneFindings(
      [
        { path: "a.ts", source: configSource("buildExportConfig", 500) },
        { path: "b.ts", source: configSource("buildExportConfig", 2000) },
      ],
      { maxFunctions: 10 },
    );
    expect(findings.some((f) => f.id === "M4-98")).toBe(false);
  });

  // GitLab #2178: MR !311 reads a regular expression as one token, which dropped these short guards
  // under the token floor and the reader below the similarity floor. runReport's unanchored
  // `/[a-z0-9-]+/` against runInline's anchored `/^[a-z0-9-]+$/` is a real guard drift, and readDoc
  // carries the same anchored guard: a regex weighs as the tokens of its text.
  it("compares the calibration guard functions whose bodies are mostly a regex (lib-guarded-*)", () => {
    const lib = (name: string): SecurityPathFile => ({ path: `lib/${name}`, source: readFileSync(join(fixtureDir, "..", "..", "lib", name), "utf8") });
    // lib-denylist-runner.js is the same guard with a negated class: its pattern shares 7 of 13 tokens,
    // below the similarity floor, so it stays out of the row as it did before MR !311.
    const findings = wholeRepoDivergedCloneFindings(["lib-denylist-runner.js", "lib-guarded-reader.js", "lib-guarded-runner.js", "lib-unanchored-runner.js"].map(lib));
    const row = findings.find((f) => f.location === "lib/lib-guarded-reader.js:6-9 ↔ lib/lib-guarded-runner.js:10-13 ↔ lib/lib-unanchored-runner.js:7-10");
    expect(findings.filter((f) => f.id.startsWith("M4-DIVW"))).toHaveLength(1);
    expect(row?.id).toMatch(/^M4-DIVW-\d+$/);
    expect(row?.evidence).toContain("Worst pair: runInline (lib/lib-guarded-runner.js) and runReport (lib/lib-unanchored-runner.js) are structurally IDENTICAL but disagree at 1 token position(s)");
    // The dropped anchors print; the letters and digits of a character range are not known names.
    const P = EVIDENCE_PLACEHOLDER;
    expect(row?.evidence).toContain(`/^[${P}-${P}-${P}-]+$/ ↔ /[${P}-${P}-${P}-]+/`);
  });

  it("compares a regex guard with its copy that added a statement, whose token counts sit outside the length window", () => {
    const guard = (fnName: string, extra: string): string => `export function ${fnName}(name) {\n  ${extra}\n  if (!/^[a-z0-9-]+$/.test(name)) return null;\n  return execSync(\`/usr/local/bin/report \${name}\`).toString();\n}\n`;
    const findings = wholeRepoDivergedCloneFindings([{ path: "a.js", source: guard("runA", "") }, { path: "b.js", source: guard("runB", 'logger.info("run", name);') }]);
    expect(findings.map((f) => f.location)).toEqual(["a.js:1-5 ↔ b.js:1-5"]);
  });

  it("does not flag two different functions that share only a long regex", () => {
    const re = "/^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/";
    const isStamp = `export function isStamp(value) {\n  if (!${re}.test(value)) return false;\n  return value.length === 20;\n}\n`;
    const stampYear = `export function stampYear(value) {\n  const m = ${re}.exec(value);\n  if (!m) throw new Error("not a stamp");\n  return Number(m[1]);\n}\n`;
    expect(wholeRepoDivergedCloneFindings([{ path: "a.js", source: isStamp }, { path: "b.js", source: stampYear }])).toEqual([]);
  });

  // Two different regexes align as one literal and score as far as their own tokens match, so a long
  // pattern does not vouch for a short one (the heavier weight would put this pair above 100% similar).
  it("does not let a long regex vouch for a short one it is aligned with", () => {
    const guard = (fnName: string, re: string, extra: string): string => `export function ${fnName}(name) {\n  ${extra}\n  if (!${re}.test(name)) return null;\n  return execSync(\`/usr/local/bin/report \${name}\`).toString();\n}\n`;
    const findings = wholeRepoDivergedCloneFindings([{ path: "a.js", source: guard("runA", "/^[a-z0-9-]+$/", "") }, { path: "b.js", source: guard("runB", "/x/", 'logger.info("run", name);') }]);
    expect(findings).toEqual([]);
  });

  it("prints a regex flag that differs (the multiline flag that lets a line through)", () => {
    const guard = (fnName: string, re: string): string => `export function ${fnName}(name) {\n  if (!${re}.test(name)) return null;\n  return execSync(\`/usr/local/bin/report \${name}\`).toString();\n}\n`;
    const [row] = wholeRepoDivergedCloneFindings([{ path: "a.js", source: guard("runReport", "/^[a-z0-9-]+$/") }, { path: "b.js", source: guard("runInline", "/^[a-z0-9-]+$/m") }]);
    const P = EVIDENCE_PLACEHOLDER;
    expect(row?.evidence).toContain(`/^[${P}-${P}-${P}-]+$/ ↔ /^[${P}-${P}-${P}-]+$/m`);
  });

  it("does not flag two one-line predicates over unrelated patterns (tanstack-com application-starter.ts)", () => {
    const predicate = (fnName: string, re: string): string => `export function ${fnName}(input) {\n  return ${re}.test(\n    input,\n  )\n}\n`;
    const findings = wholeRepoDivergedCloneFindings([
      { path: "a.ts", source: predicate("hasAuthOverlapConstraint", String.raw`/\bavoid\s+adding\s+auth\s+and\s+api\s+key\s+providers?\s+that\s+overlap\s+in\s+purpose\b/i`) },
      { path: "b.ts", source: predicate("isMinimalRequest", String.raw`/\bblank\b|\bminimal\b|\bminimum\b|\bbarebones\b|\bfrom scratch\b|\bempty\b/i`) },
    ]);
    expect(findings).toEqual([]);
  });

  // MR !334 review (334-R1-1): an identical regex at another literal slot (a reordered object key or
  // argument) counts in full. Each pair also renames ctx.tenantId to ctx.userId, so it is a real drift
  // that main and the pre-!311 pass both report.
  const slugTail = (col: string): string => `  if (!result.ok) return { ok: false, error: result.error };\n  const existing = await db.from("orgs").select("id").eq("slug", value).eq("tenant_id", ctx.${col}).maybeSingle();\n  return { ok: !existing.data };\n}\n`;
  const pathGuard = (name: string, call: string, extra: string, col: string): string => `export async function ${name}(p, ctx, db) {\n  const normalized = normalize(p);\n${extra}  if (!${call}) return { ok: false, reason: "bad path" };\n  const row = await db.from("files").select("id").eq("path", normalized).eq("tenant_id", ctx.${col}).maybeSingle();\n  return { ok: Boolean(row.data) };\n}\n`;
  it.each<[string, string, string]>([
    [
      "a regex that moved to another object key, aligned branch",
      `export async function validateTenantSlug(value, ctx, db) {\n  const result = validate(value, { pattern: /^[a-z][a-z0-9-]{2,30}[a-z0-9]$/, message: "bad slug" });\n${slugTail("tenantId")}`,
      `export async function validateOrgSlug(value, ctx, db) {\n  const result = validate(value, { kind: "slug", pattern: /^[a-z][a-z0-9-]{2,30}[a-z0-9]$/ });\n${slugTail("userId")}`,
    ],
    [
      "swapped arguments around a regex plus an added statement, structural branch",
      pathGuard("readTenantFile", `match(/^[a-zA-Z0-9_\\/.-]+$/, normalized, "path")`, "", "tenantId"),
      pathGuard("readOrgFile", `match("path", normalized, /^[a-zA-Z0-9_\\/.-]+$/)`, "  audit(p);\n", "userId"),
    ],
    [
      "reordered object keys around a regex plus an added statement, structural branch",
      pathGuard("readTenantFile", `check(normalized, { pattern: /^[a-zA-Z0-9_\\/.-]+$/, label: "path" })`, "", "tenantId"),
      pathGuard("readOrgFile", `check(normalized, { label: "path", pattern: /^[a-zA-Z0-9_\\/.-]+$/ })`, "  audit(p);\n", "userId"),
    ],
  ])("still flags a tenant drift beside %s", (_shape, a, b) => {
    const findings = divergedCloneFindings([{ path: "lib/auth/tenant-a.ts", source: a }, { path: "lib/auth/org-b.ts", source: b }]);
    expect(findings.filter((f) => f.taxonomy === M4_DIVERGED_TAXONOMY)).toHaveLength(1);
  });

  it("still skips a short function whose regex is short", () => {
    const tiny = (fnName: string, re: string): string => `export function ${fnName}(name) {\n  if (!${re}.test(name)) return null;\n  return run(\`/bin/report \${name}\`).toString();\n}\n`;
    expect(wholeRepoDivergedCloneFindings([{ path: "a.js", source: tiny("runA", "/^a$/") }, { path: "b.js", source: tiny("runB", "/a/") }])).toEqual([]);
  });
});

// #1080: the security-path pass runs ONLY over the caller's narrow (security/tenant-relevant)
// subset by default — before this, the only disclosure of that scoping was a CLI stderr line, never
// the deliverable. This is a plain scope-count disclosure, not a divergence finding.
describe("divergedScopeFinding (#1080)", () => {
  it("names the covered/eligible file counts and the remainder left unassessed", () => {
    const finding = divergedScopeFinding(12, 200);
    expect(finding.id).toBe("M4-97");
    expect(finding.taxonomy).toBe(M4_DIVERGED_WIDE_TAXONOMY);
    expect(finding.evidence).toContain("12 security/tenant-relevant file(s) of 200 eligible");
    expect(finding.evidence).toContain("188 file(s) were NOT compared");
  });
});

// #1804 (operator ruling 2026-11-10): copies with identical code structure whose only differences
// are data (message or help text, routes, entity names) are plain duplicates, not diverged checks.
// One synthetic pair per measured corpus shape, then benign-looking pairs that ARE drift.
describe("data-only substitutions are plain duplicates (#1804)", () => {
  const duplicateRows = (findings: ReturnType<typeof divergedCloneFindings>) => findings.filter((f) => f.taxonomy === "M4 — Duplication");
  const divergedRows = (findings: ReturnType<typeof divergedCloneFindings>) => findings.filter((f) => f.taxonomy === M4_DIVERGED_TAXONOMY);

  // inbox-zero bot.ts:2556-2594: the message templates carry 2 vs 1 substitutions.
  const senders = (dmTemplate: string, dmCall = "postMessage({\n    thread,\n    logger,") => `
async function sendLinkRequiredMessage({ provider, thread, logger }: { provider: "teams" | "telegram"; thread: Thread; logger: Logger }): Promise<void> {
  const providerName = provider === "teams" ? "Teams" : "Telegram";
  await postMessage({
    thread,
    logger,
    message: \`Your \${providerName} account is not linked yet. Generate a \${providerName} connect code and send it here.\`,
    errorLogMessage: "Failed to send link-required message",
    logMeta: { provider },
  });
}

async function sendDmRequiredMessage({ provider, thread, logger }: { provider: "teams" | "telegram"; thread: Thread; logger: Logger }): Promise<void> {
  const providerName = provider === "teams" ? "Teams" : "Telegram";
  await ${dmCall}
    message: ${dmTemplate},
    errorLogMessage: "Failed to send DM-required message",
    logMeta: { provider },
  });
}
`;
  const DM_TEMPLATE = "`For privacy, ${providerName} support only works in direct messages. Open a DM and try again.`";
  const inDm = (source: string, from: string, to: string): string => source.replace(new RegExp(`(sendDmRequiredMessage[\\s\\S]*?)${from.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`), `$1${to}`);

  it("reports two notification senders differing only in message text as a duplicate (bot.ts shape)", () => {
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source: senders(DM_TEMPLATE) }]);
    expect(divergedRows(findings)).toEqual([]);
    const [row] = duplicateRows(findings);
    expect(row?.id).toBe("M4-DUPD-01");
    expect(row?.location).toBe("lib/auth/bot.ts:2-11 ↔ lib/auth/bot.ts:13-22");
    expect(row?.evidence).toContain("differ only in data");
    expect(row?.evidence).toContain("GitLab #1804");
    expect(row?.precisionTier).toBe("high");
  });

  // cravab useQueries.ts:551-749: route, entity key and message per entity, renamed consistently.
  const deleteHook = (fn: string, entity: string, param: string, route: string, singular: string, dataType = entity) => `
export function ${fn}(tenantId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (${param}: string) => {
      const response = await fetch(\`${route}/\${${param}}\`, { method: "DELETE" });
      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || "Failed to delete ${singular}");
      }
    },
    onSuccess: async (_, ${param}) => {
      queryClient.removeQueries({ queryKey: queryKeys.${entity}.detail(tenantId, ${param}) });
      queryClient.invalidateQueries({ queryKey: queryKeys.${entity}.list(tenantId) });
      await cacheManager.invalidateData({ tenantId, dataType: "${dataType}", specificId: ${param} });
    },
  });
}
`;

  it("reports two per-entity delete hooks as a duplicate (useQueries.ts shape)", () => {
    const source = deleteHook("useDeleteService", "services", "serviceId", "/api/services", "service") + deleteHook("useDeleteUser", "users", "userId", "/api/company/employees", "user");
    const findings = divergedCloneFindings([{ path: "src/auth/useQueries.ts", source }]);
    expect(divergedRows(findings)).toEqual([]);
    expect(duplicateRows(findings).map((f) => f.title)).toEqual(["Duplicated code differing only in data: src/auth/useQueries.ts::useDeleteService ↔ ::useDeleteUser"]);
  });

  it("keeps an entity word no rename corroborates as drift: dataType 'services' vs 'admins'", () => {
    const source = deleteHook("useDeleteService", "services", "serviceId", "/api/services", "service") + deleteHook("useDeleteUser", "services", "userId", "/api/company/employees", "user", "admins");
    const findings = divergedCloneFindings([{ path: "src/auth/useQueries.ts", source }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  // cravab apiQueries.ts:304-329: one copy adds a parameter read only inside its route template.
  const fetchers = (firstParams: string, firstRoute: string, secondParams = "tenantId: string") => `
class Api {
  async getReportsData(${firstParams}) {
    return this.fetchWithErrorHandling(
      async () => {
        const response = await fetch(${firstRoute});
        if (!response.ok) {
          throw new Error(\`HTTP \${response.status}: \${response.statusText}\`);
        }
        return await response.json();
      },
      "Failed to fetch reports data",
    );
  }

  async getCompanySettings(${secondParams}) {
    return this.fetchWithErrorHandling(
      async () => {
        const response = await fetch('/api/company/settings');
        if (!response.ok) {
          throw new Error(\`HTTP \${response.status}: \${response.statusText}\`);
        }
        return await response.json();
      },
      "Failed to fetch company settings",
    );
  }
}
`;

  it("reports two fetchers differing only in endpoint and message as a duplicate (apiQueries.ts shape)", () => {
    const findings = divergedCloneFindings([{ path: "src/auth/apiQueries.ts", source: fetchers('tenantId: string, period: string = "30d"', "`/api/reports?period=${period}`") }]);
    expect(divergedRows(findings)).toEqual([]);
    expect(duplicateRows(findings)).toHaveLength(1);
  });

  it("keeps a route that drops a scope name from its template as drift: `/api/${workspace.slug}/reports` vs a bare route", () => {
    const both = "tenantId: string, workspace: Workspace";
    const findings = divergedCloneFindings([{ path: "src/auth/apiQueries.ts", source: fetchers(both, "`/api/${workspace.slug}/reports`", both) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps an added scope parameter as drift, even when nothing reads it", () => {
    const findings = divergedCloneFindings([{ path: "src/auth/apiQueries.ts", source: fetchers("tenantId: string, orgId: string", "'/api/reports'") }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  // cravab jarvis/chat/route.ts:354-449: a wholly replaced local keyword table plus help text.
  const helper = (fn: string, table: string, items: string, steps: string, intro: string) => `
function ${fn}(message: string) {
  const ${table} = [${items}];
  const matched = ${table}.find((entry) => message.includes(entry));
  if (matched) {
    return \`${intro} \${matched}. Here is a guide:

\${${steps}(matched)}

Would you like more help with this?\`;
  }
  return \`I can help with several topics. What specific topic would you like?\`;
}
`;

  it("reports two help-text builders with wholly replaced keyword tables as a duplicate (jarvis route.ts shape)", () => {
    const source =
      helper("getTutorialHelp", "tutorials", "'appointments', 'clients', 'services', 'calls'", "getTutorialSteps", "I can help you with") +
      helper("getTroubleshootingHelp", "commonIssues", "'login', 'appointment', 'client', 'service'", "getTroubleshootingSteps", "I can help troubleshoot");
    const findings = divergedCloneFindings([{ path: "src/app/api/auth/route.ts", source }]);
    expect(divergedRows(findings)).toEqual([]);
    expect(duplicateRows(findings)).toHaveLength(1);
  });

  it("keeps an edited allowlist entry as drift: one of four table entries changed", () => {
    const source =
      helper("getTutorialHelp", "roles", "'viewer', 'editor', 'member', 'admin'", "getTutorialSteps", "I can help you with") +
      helper("getTroubleshootingHelp", "roles", "'viewer', 'editor', 'member', 'superadmin'", "getTutorialSteps", "I can help troubleshoot");
    const findings = divergedCloneFindings([{ path: "src/app/api/auth/route.ts", source }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  // Benign-looking pairs that ARE drift: the same senders with one code change beside the text.
  it("keeps a changed operator as drift", () => {
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source: inDm(senders(DM_TEMPLATE), 'provider === "teams"', 'provider !== "teams"') }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps an added guard as drift", () => {
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source: inDm(senders(DM_TEMPLATE), '"Telegram";', '"Telegram";\n  if (!thread.isDirect) return;') }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a swapped argument order as drift", () => {
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source: senders(DM_TEMPLATE, "postMessage({\n    logger,\n    thread,") }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a changed number as drift, the M4-P-DIVERGED-WIDE class", () => {
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source: inDm(senders(DM_TEMPLATE), "logMeta: { provider }", "logMeta: { provider: 2 }").replace("logMeta: { provider }", "logMeta: { provider: 1 }") }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  const withMeta = (link: string, dm: string): string => inDm(senders(DM_TEMPLATE), "logMeta: { provider }", `logMeta: ${dm}`).replace("logMeta: { provider }", `logMeta: ${link}`);

  it("keeps a route naming a scope as drift: `?tenant_id=` vs `?owner_id=`", () => {
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source: withMeta('{ route: "/api/records?tenant_id=1" }', '{ route: "/api/records?owner_id=1" }') }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps SQL text as drift", () => {
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source: withMeta('{ query: "select name from records where active" }', '{ query: "select name from records where archived" }') }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a comparison operand as drift, even when both operands read as text", () => {
    const source = inDm(senders(DM_TEMPLATE), 'provider === "teams"', 'provider === "teams chat"').replace('provider === "teams"', 'provider === "teams app"');
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a guard argument as drift, even when both arguments read as text", () => {
    const findings = divergedCloneFindings([{ path: "lib/auth/bot.ts", source: withMeta('requireRole("billing admin")', 'requireRole("billing viewer")') }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  // MR !232 verifier probes: renames and route text that change a filter, a limit or a tenant segment.
  const lister = (name: string, params: string, route: string, msg: string, where: string, extra = "") => `
export async function ${name}(${params}) {
  const client = getClient();
  const response = await fetch(${route}, { method: "GET", headers: { accept: "application/json" } });
  if (!response.ok) {
    throw new Error(${msg});
  }
  const body = await response.json();
  const rows = await client.records.findMany({ where: ${where}, take: body.count });
  ${extra}
  return rows.map((row) => ({ id: row.id, label: row.label }));
}
`;
  const listers = (a: [string, string, string], b: [string, string, string], extra: [string, string] = ["", ""]) =>
    lister("listA", a[0], a[1], '"Failed to load services list"', a[2], extra[0]) + lister("listB", b[0], b[1], '"Failed to load users list"', b[2], extra[1]);

  it("keeps a shorthand filter key renamed with its parameter as drift: where { tenant_id } vs { owner_id }", () => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["tenant_id: string", "'/api/records'", "{ tenant_id }"], ["owner_id: string", "'/api/records'", "{ owner_id }"]) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a shorthand filter key renamed with its parameter as drift: where { tenantId } vs { userId }", () => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["tenantId: string", "'/api/records'", "{ tenantId }"], ["userId: string", "'/api/records'", "{ userId }"]) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a shorthand property renamed with its parameter as drift outside any filter key: { tenant_id } vs { owner_id }", () => {
    const extra: [string, string] = ["await audit.record({ tenant_id, action: 'list' });", "await audit.record({ owner_id, action: 'list' });"];
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["tenant_id: string", "'/api/records'", "{ active: true }"], ["owner_id: string", "'/api/records'", "{ active: true }"], extra) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a scope-named parameter renamed inside a query filter argument as drift", () => {
    const extra: [string, string] = ["await client.from('records').select('*').eq('org_id', orgId);", "await client.from('records').select('*').eq('org_id', ownerId);"];
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["orgId: string", "'/api/records'", "{ active: true }"], ["ownerId: string", "'/api/records'", "{ active: true }"], extra) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a swap of two names both copies use as drift", () => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["ctx: Ctx", "`/api/${ctx.source}/${ctx.target}`", "{ active: true }"], ["ctx: Ctx", "`/api/${ctx.target}/${ctx.source}`", "{ active: true }"]) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a number inside route text as drift: ?limit=500 vs ?limit=2000", () => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["id: string", "'/api/records?limit=500'", "{ active: true }"], ["id: string", "'/api/records?limit=2000'", "{ active: true }"]) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  // The substitution is the route's last segment, so the lost-part rule below (GitLab #1806) does
  // not also catch this pair and the number is what keeps it drift.
  it("keeps a number inside a reshaped template's substitution as drift", () => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["parts: string[]", "`/api/records/${parts[2]}`", "{ active: true }"], ["parts: string[]", "'/api/records'", "{ active: true }"]) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  it("keeps a tenant segment moved within a route as drift", () => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["tenantId: string", "`/api/${tenantId}/records`", "{ active: true }"], ["tenantId: string", "`/api/records/${tenantId}`", "{ active: true }"]) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  // GitLab #1806: the test above knows a tenant by name. A route that is the other copy's route
  // minus a substituted part stays drift whatever the value is called (`tid` is in no vocabulary).
  it.each([
    ["a path segment with a shared segment after it", "tid: string", "`/api/t/${tid}/records`", "tid: string"],
    ["the same segment when the copy dropped the parameter too", "id: string, tid: string", "`/api/t/${tid}/records`", "id: string"],
    ["a query parameter", "tid: string", "`/api/records?ref=${tid}`", "tid: string"],
  ])("keeps a route that lost a substituted part as drift: %s", (_shape, paramsA, routeA, paramsB) => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers([paramsA, routeA, "{ active: true }"], [paramsB, "'/api/records'", "{ active: true }"]) }]);
    expect(divergedRows(findings)).toHaveLength(1);
    expect(duplicateRows(findings)).toEqual([]);
  });

  // Still data under the 2026-11-10 ruling. The first is inbox-zero outlook/folders.ts: the longer
  // route only goes deeper, so nothing that scoped the shorter one was lost.
  it.each([
    ["a collection route against one of its items", "id: string", "'/me/mailFolders'", "id: string, folderId: string", "`/me/mailFolders/${folderId}/childFolders`"],
    ["two routes that each have a part of their own", "id: string", "`/api/${id}/records`", "id: string", "'/api/records/archive'"],
  ])("reports %s as a duplicate", (_shape, paramsA, routeA, paramsB, routeB) => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers([paramsA, routeA, "{ active: true }"], [paramsB, routeB, "{ active: true }"]) }]);
    expect(divergedRows(findings)).toEqual([]);
    expect(duplicateRows(findings)).toHaveLength(1);
  });

  // The lost-part rule reads addresses. Message text that happens to hold a slash is still data.
  it("reports a message that lost a substitution before a slash as a duplicate", () => {
    const params = "done: number, total: number";
    const source =
      lister("listA", params, "'/api/records'", "`${done}/${total} records loaded`", "{ active: true }") +
      lister("listB", params, "'/api/records'", "`${total} records loaded`", "{ active: true }");
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source }]);
    expect(divergedRows(findings)).toEqual([]);
    expect(duplicateRows(findings)).toHaveLength(1);
  });

  it("reports the same lister pair with only message and route text changed as a duplicate (control)", () => {
    const findings = divergedCloneFindings([{ path: "src/lib/auth/list.ts", source: listers(["id: string", "`/api/services/${id}`", "{ active: true }"], ["id: string", "`/api/users/${id}`", "{ active: true }"]) }]);
    expect(divergedRows(findings)).toEqual([]);
    expect(duplicateRows(findings)).toHaveLength(1);
  });

  it("leaves a data-only pair jscpd already reports to jscpd", () => {
    const exactClones = [{ format: "typescript", lines: 8, tokens: 80, fragment: "", firstFile: { name: "lib/auth/bot.ts", start: 2, end: 9 }, secondFile: { name: "lib/auth/bot.ts", start: 13, end: 20 } }];
    expect(divergedCloneFindings([{ path: "lib/auth/bot.ts", source: senders(DM_TEMPLATE) }], { exactClones })).toEqual([]);
  });

  it("reports a whole-repo data-only pair as a duplicate, not a diverged clone", () => {
    const findings = wholeRepoDivergedCloneFindings([{ path: "lib/bot.ts", source: senders(DM_TEMPLATE) }]);
    expect(findings.map((f) => [f.id, f.taxonomy])).toEqual([["M4-DUPDW-01", "M4 — Duplication"]]);
  });

  it("still reports the planted tenant and same-file positives as drift", () => {
    for (const names of [["require-tenant-api.ts", "require-tenant-admin.ts"], ["workspace-guard.ts"]]) {
      const findings = divergedCloneFindings(names.map(fixture));
      expect(divergedRows(findings)).toHaveLength(1);
      expect(duplicateRows(findings)).toEqual([]);
    }
  });

  // GitLab #1897: the rule admits a reshaped template (bot.ts: 2 vs 1 substitutions) and one extra
  // parameter read only inside such a template, so the evidence may not claim identical structure.
  it.each([
    ["a reshaped template (bot.ts)", "lib/auth/bot.ts", senders(DM_TEMPLATE)],
    ["an extra template-only parameter (apiQueries.ts)", "src/auth/apiQueries.ts", fetchers('tenantId: string, period: string = "30d"', "`/api/reports?period=${period}`")],
  ])("states the admitted structural differences for %s instead of claiming identical structure", (_shape, path, source) => {
    const [row] = duplicateRows(divergedCloneFindings([{ path, source }]));
    expect(row?.evidence).toContain("token structure is identical with type syntax erased, apart from template literals whose ${…} substitutions differ in number or shape and at most one extra parameter on one side that is read only inside such a template");
    expect(row?.evidence).not.toContain("identical code structure");
  });
});

// GitLab #2151: differing literals reached findings.json and the client report word for word, so a
// hard-coded credential in one copy was printed whole. Every differing token now passes one step
// (evidencePair) before any of the three finding shapes prints it. The keys are assembled at run time
// so no scanner reads this file as holding one.
describe("differing literals are redacted before they reach evidence (#2151)", () => {
  const live = ["sk", "live", ""].join("_");
  const STRIPE_A = `${live}51HxQe2Lk3VbN8yTq0wZrPmA7`;
  const STRIPE_B = `${live}51HxQe2Lk3VbN8yTq0wZrPmB9`;
  const STRIPE_SAME_DIGITS = `${live}51HxQe2Lk3VbN8yTq0wZrPmC7`; // STRIPE_A's digit runs: the data-only rule admits it
  const AWS_A = ["AKIA", "QWERTYUIOPASDFGH"].join(""); // a vendor format redactSecrets lists
  const AWS_B = ["AKIA", "ZXCVBNMLKJHGFDSA"].join("");
  const HEX_A = "a9f86d081884c7d659a2feaa0c55ad01"; // name-shaped but for its digit runs
  const HEX_B = "b60303ae22b998861bce3b28f33eec1b";
  const MIXED_A = "hJkLmNoPqRsTuVwXyZaB"; // no digits: only the segment test reads it
  const MIXED_B = "qWeRtYuIoPaSdFgHjKlZ";
  const charge = (fn: string, header: string, value: string) => `
export async function ${fn}(customerId: string, amount: number): Promise<Charge> {
  const response = await fetch("https://api.example.com/v1/charges", {
    method: "POST",
    headers: { ${header}: ${value}, Accept: "application/json" },
    body: new URLSearchParams({ customer: customerId, amount: String(amount) }),
  });
  if (!response.ok) {
    throw new Error("charge failed");
  }
  return (await response.json()) as Charge;
}
`;
  const pair = (header: string, a: string, b: string): string => charge("chargeLive", header, a) + charge("chargeBackup", header, b);
  const cases: [string, string, string, string, string[]][] = [
    ["a Bearer key (the security reviewer's probe)", "Authorization", `"Bearer ${STRIPE_A}"`, `"Bearer ${STRIPE_B}"`, [STRIPE_A, STRIPE_B]],
    ["a Bearer key with the same digits, under a header no credential name marks (data-only shape)", '"x-upstream"', `"Bearer ${STRIPE_A}"`, `"Bearer ${STRIPE_SAME_DIGITS}"`, [STRIPE_A, STRIPE_SAME_DIGITS]],
    ["a name-shaped key in a format the redactor lists", '"x-client-ref"', `"${AWS_A}"`, `"${AWS_B}"`, [AWS_A, AWS_B]],
    ["a key with letters and digits in no listed format", '"x-client-ref"', `"${HEX_A}"`, `"${HEX_B}"`, [HEX_A, HEX_B]],
    ["a mixed-case letters-only key in no listed format", '"x-client-ref"', `"${MIXED_A}"`, `"${MIXED_B}"`, [MIXED_A, MIXED_B]],
    ["a long number (an account or card number)", '"x-account"', "482910375", "739104826", ["482910375", "739104826"]],
    ["a plain-word password under a credential key", "password", '"correcthorsebattery"', '"tr0ubadorandthree"', ["correcthorsebattery", "tr0ubadorandthree"]],
  ];

  it.each(cases)("prints no part of %s in any finding", (_label, header, a, b, secrets) => {
    const source = pair(header, a, b);
    const findings = [
      ...divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]),
      ...wholeRepoDivergedCloneFindings([{ path: "lib/billing/charges.ts", source }]),
    ];
    expect(findings.map((f) => f.id.replace(/-\d+$/, "")).sort()).toEqual(expect.arrayContaining([expect.stringMatching(/^M4-(DIV|DUPD)$/), expect.stringMatching(/^M4-(DIVW|DUPDW)$/)]));
    const text = JSON.stringify(findings);
    for (const secret of secrets) expect(text).not.toContain(secret.slice(-12));
    expect(findings.every((f) => f.evidence.includes(`${EVIDENCE_PLACEHOLDER}" ↔ "`) || f.evidence.includes(`${EVIDENCE_PLACEHOLDER} ↔ `))).toBe(true);
  });

  it("reaches all three finding shapes: security drift, data-only duplicate and whole-repo drift", () => {
    const ids = cases.flatMap(([, header, a, b]) => {
      const source = pair(header, a, b);
      return [...divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]), ...wholeRepoDivergedCloneFindings([{ path: "lib/billing/charges.ts", source }])].map((f) => f.id.replace(/-\d+$/, ""));
    });
    expect(new Set(ids)).toEqual(new Set(["M4-DIV", "M4-DUPD", "M4-DIVW", "M4-DUPDW"]));
  });

  // MR !311 round 2 (311-R1-1, 311-S1-1): credentials that per-word shape tests let through, because
  // the word is name-shaped (single case, no digits) or because its context (`Bearer`, `token:`,
  // `password`, a credential-named key reached through a call, an element access or a type
  // annotation) was not beside it. The short values are name-shaped, so each isolates one rule.
  const K1 = "qmzvhxkplrtwnbcydsfgjaeuoiqmzvhx";
  const K2 = "pzlkqwmvbtrnxhcyfdsgjaueoipzlkqw";
  const call = (fn: string, stmt: string) => `
export async function ${fn}(customerId: string, amount: number): Promise<Charge> {
  const headers = new Headers();
  ${stmt}
  const response = await fetch("https://api.example.com/v1/charges", {
    method: "POST",
    headers,
    body: new URLSearchParams({ customer: customerId, amount: String(amount) }),
  });
  if (!response.ok) {
    throw new Error("charge failed");
  }
  return (await response.json()) as Charge;
}
`;
  const statementCases: [string, (v: string) => string, string, string][] = [
    ["a Bearer key set through an element access", (v) => `client.defaults.headers.common["Authorization"] = "Bearer ${v}";`, K1, K2],
    ["a Bearer key set through headers.set", (v) => `headers.set("Authorization", "Bearer ${v}");`, K1, K2],
    ["a single-case key under an unnamed header", (v) => `headers.set("x-client-ref", "${v}");`, K1, K2],
    ["an upper-case key under an unnamed header", (v) => `headers.set("x-client-ref", "${v}");`, K1.toUpperCase(), K2.toUpperCase()],
    ["a token: value inside a string", (v) => `log("token: ${v}");`, "abcdefghijklmnopqrst", "zyxwvutsrqponmlkjihg"],
    ["a typed apiKey", (v) => `const apiKey: string = "${v}";`, "correcthorsebatterystaple", "trombonelighthousepebble"],
    ["a password word inside a string", (v) => `log("password ${v}");`, "lettersonlypassword", "otherwordsecretval"],
    ["a short key after Bearer in a message (whole-literal redaction only)", (v) => `log("Bearer ${v}");`, "hunterpass", "otherpass"],
    ["a short typed apiKey (annotation skipped)", (v) => `const apiKey: string = "${v}";`, "hunterpass", "otherpass"],
    ["a short value set under a credential-named header", (v) => `headers.set("x-api-key", "${v}");`, "hunterpass", "otherpass"],
    ["a short value assigned to a credential-named element", (v) => `headers["x-api-key"] = "${v}";`, "hunterpass", "otherpass"],
    ["a short value paired with a credential-named header in a tuple", (v) => `void new Headers([["x-api-key", "${v}"]]);`, "hunterpass", "otherpass"],
    ["a key with one random part between separators", (v) => `headers.set("x-client-ref", "${v}");`, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aBcDeFgHiJkLm/Q2RSTUV/zYxWvUtSrQpOnMlKjI"],
    ["a user:password@ part", (v) => `log("${v}");`, "user:hunter@db.internal", "user:wdfjplkz@db.internal"],
    // MR !311 round 3 (311-R2-1, 311-S2-1): groupings of short parts, each name-shaped alone.
    ["a hyphen-grouped mixed-case key", (v) => `headers.set("x-client-ref", "${v}");`, "hJkLmNoPqRsT-uVwXyZaBcDeF-gHiJkLmNoP", "pQrStUvWxYzA-bCdEfGhIjKlM-nOpQrStUvW"],
    ["a dot-grouped single-case key", (v) => `headers.set("x-client-ref", "${v}");`, "qmzvhxkplrtwnb.cydsfgjaeuoiqm", "wdfjplkzrqtxmb.vnaeoiuyhgsdcf"],
    ["an xxxx-xxxx-xxxx-xxxx app password", (v) => `void smtp.login("ops@example.com", "${v}");`, "qmzv-hxkp-lrtw-nbcy", "wdfj-plkz-rqtx-mbvn"],
    ["a user:pass pair with no @", (v) => `void btoa("${v}");`, "svc:qmzvhxkplrtw", "svc:wdfjplkzrqtx"],
    ["a user:pass pair made of known names", (v) => `void client.basic("${v}");`, "admin:admin", "admin:member"],
    ["a name with two digit runs", (v) => `headers.set("x-client-ref", "${v}");`, "user482admin913", "user739admin104"],
    // MR !311 round 4 (311-S3-1): a copy carries its secret on both sides, so a literal both copies
    // share may itself be a key; one copy reusing it where the other differs must not print it.
    ["a key rotation list whose first key both copies share", (v) => `void verify(sig, ["qmzvhxkplrtwnbcyfdgs", "${v}"]);`, "qmzvhxkplrtwnbcyfdgs", "wdfjplkzrqtxmbvnhgyu"],
    ["a key shared under apiKey and reused by one copy", (v) => `const apiKey = "qmzvhxkplrtw";\n  void client.configure(apiKey, "${v}");`, "qmzvhxkplrtw", "wdfjplkzrqtx"],
    ["a mixed-case key shared and reused by one copy", (v) => `void cache.set("hJkLmNoPqRsTuV");\n  void cache.get("${v}");`, "hJkLmNoPqRsTuV", "pQrStUvWxYzAbC"],
    ["an app password shared by smtp.login and reused by imap.login", (v) => `void smtp.login("ops@example.com", "qmzv-hxkp-lrtw");\n  void imap.login("ops@example.com", "${v}");`, "qmzv-hxkp-lrtw", "wdfj-plkz-rqtx"],
    ["a key prefix reused beside a shared key with a long digit run", (v) => `void cache.set("qmzvhxkp4829");\n  void cache.get("${v}");`, "qmzvhxkp", "wdfjplkz"],
    // GitLab #2178: a regex prints its syntax, and only known names of its letters.
    ["a key inside a regular expression", (v) => `void /^${v}$/.test(customerId);`, "qmzvhxkplrtwnbcy", "wdfjplkzrqtxmbvn"],
    ["a dot-grouped key inside a regular expression", (v) => `void /^${v}$/.test(customerId);`, "qmzv\\.hxkp\\.lrtw", "wdfj\\.plkz\\.rqtx"],
  ];

  it.each(statementCases)("prints no part of %s in any finding", (_label, stmt, a, b) => {
    const source = call("chargeLive", stmt(a)) + call("chargeBackup", stmt(b));
    const findings = [
      ...divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]),
      ...wholeRepoDivergedCloneFindings([{ path: "lib/billing/charges.ts", source }]),
    ];
    expect(findings.length).toBeGreaterThanOrEqual(2);
    const text = JSON.stringify(findings);
    for (const secret of [a, b]) for (const part of secret.split(/[/:@.-]/).filter((p) => p.length >= 4 && !["user", "admin", "member"].includes(p))) expect(text).not.toContain(part);
    for (const secret of [a, b]) if (secret.includes(":") || secret.includes("-")) expect(text).not.toContain(secret);
    expect(findings.every((f) => f.evidence.includes(EVIDENCE_PLACEHOLDER))).toBe(true);
  });

  // 311-R1-2: a name joined by punctuation prints, as base printed it: a dotted column, a route segment
  // and a hyphenated header are the drift these rows exist to show.
  // 311-R2-2: a role or column whose name only contains a credential word is not a credential name,
  // so the role drift in its value prints as base printed it; a real credential name still blanks.
  const roleCases: [string, (v: string) => string][] = [
    ["after an \"authenticated\" argument", (v) => `void hasRole("authenticated", "${v}");`],
    ["in an [\"author\", …] pair", (v) => `const grant = ["author", "${v}"];\n  void grant;`],
    ["under an author: key", (v) => `const grant = { author: "${v}" };\n  void grant;`],
    ["in a .eq(\"bypass_rls\", …) filter", (v) => `void db.from("grants").eq("bypass_rls", "${v}");`],
    // GitLab #2173: the run-together suffix and prefix rules leave these words, which only contain or
    // start like a credential name, printing their role drift.
    ...["bypass", "compass", "author", "authenticated", "passport"].map((key): [string, (v: string) => string] => [`under the ${key}: key`, (v) => `const grant = { ${key}: "${v}" };\n  void grant;`]),
  ];
  it.each(roleCases)("prints the role drift %s", (_label, stmt) => {
    const source = call("chargeLive", stmt("admin")) + call("chargeBackup", stmt("member"));
    const [finding] = divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]);
    expect(finding!.evidence).toContain('"admin" ↔ "member"');
  });

  const credentialKeys: [string, (v: string) => string, string?, string?][] = [
    ["x-api-key", (v) => `headers.set("x-api-key", "${v}");`],
    ["Authorization", (v) => `headers.set("Authorization", "${v}");`],
    ["auth_token", (v) => `const grant = { auth_token: "${v}" };\n  void grant;`],
    ["apiKey", (v) => `const apiKey = "${v}";\n  void apiKey;`],
    ["accesstoken (one run-together segment)", (v) => `const grant = { accesstoken: "${v}" };\n  void grant;`],
    // MR !311 round 4 (311-R3-1): names the round-2 substring rule marked and whole segments dropped.
    ["passcode, with a six-digit value", (v) => `const passcode = "${v}";\n  void passcode;`, "482913", "739104"],
    ["rootpwd", (v) => `const grant = { rootpwd: "${v}" };\n  void grant;`],
    ["dbpass", (v) => `const grant = { dbpass: "${v}" };\n  void grant;`],
    ["apiKeys", (v) => `const grant = { apiKeys: "${v}" };\n  void grant;`],
    // GitLab #2173: run-together names round 2's substring rule blanked and the whole-segment rule did
    // not, with a short number or a known name as the value.
    ...["gpgpassphrase", "dbcredentials", "secretkey", "authkey", "authcode", "tokenvalue"].map((key): [string, (v: string) => string, string, string] => [`${key}, with a six-digit value`, (v) => `const grant = { ${key}: "${v}" };\n  void grant;`, "482913", "739104"]),
    ...["basicauth", "rsaprivatekey", "pwdhash", "dbpasses", "signingkey"].map((key): [string, (v: string) => string] => [key, (v) => `const grant = { ${key}: "${v}" };\n  void grant;`]),
  ];
  it.each(credentialKeys)("still blanks a value made of known names under %s", (_label, stmt, a = "admin", b = "member") => {
    const source = call("chargeLive", stmt(a)) + call("chargeBackup", stmt(b));
    const [finding] = divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]);
    expect(finding!.evidence).toContain(`${EVIDENCE_PLACEHOLDER} ↔ ${EVIDENCE_PLACEHOLDER}`);
    expect(finding!.evidence).not.toContain(`"${a}" ↔ "${b}"`);
  });

  // The known names besides the seed: the pair's own identifier segments, and the words of a literal
  // both copies share.
  it.each<[string, (v: string) => string, string, string]>([
    ["a word the pair's identifiers name", (v) => `const ${v} = await db.from("${v}").select("*");\n  void ${v};`, "invoices", "refunds"],
    ["a word a shared literal names", (v) => `void tags("ledger", "payroll", "${v}");`, "ledger", "payroll"],
    ["a request method the seed names", (v) => `void fetch("/api/ledger", { method: "${v}" });`, "PUT", "PATCH"],
    // MR !311 round 4 (311-R3-2): role and ownership words the seed names.
    ["a role the seed names", (v) => `void hasRole("${v}");`, "editor", "viewer"],
    ["an ownership column the seed names", (v) => `void db.from("ledger").eq("${v}", session.id);`, "tenant_id", "created_by"],
    // GitLab #2182: the counterparty and staff columns carbon's whole-repo evidence hid.
    ["a counterparty column the seed names", (v) => `void db.from("ledger").eq("${v}", session.id);`, "supplier_id", "customer_id"],
    ["a staff column the seed names", (v) => `void db.from("ledger").eq("${v}", session.id);`, "employee_id", "user_id"],
  ])("prints %s", (_label, stmt, a, b) => {
    const source = call("chargeLive", stmt(a)) + call("chargeBackup", stmt(b));
    const [finding] = divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]);
    expect(finding!.evidence).toContain(`"${a}" ↔ "${b}"`);
  });

  // GitLab #2178: the regex path keeps the whole-literal redaction: a known-name password beside a
  // credential word in the pattern prints as the placeholder.
  it("still blanks a known-name value that redactSecrets reads as a credential inside a regex", () => {
    const source = call("chargeLive", "void /^password=admin$/.test(customerId);") + call("chargeBackup", "void /^password=member$/.test(customerId);");
    const [finding] = divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]);
    expect(finding!.evidence).toContain(EVIDENCE_PLACEHOLDER);
    expect(finding!.evidence).not.toMatch(/=admin|=member/);
  });

  // MR !334 review (334-S1-1, 334-R1-2): a regex is no way around the fail-closed rule. A pattern that
  // groups runs the way a credential is grouped prints no run, a run after a credential name does not
  // print, and digits and letter escapes do not print in pieces. Each of these printed on the reviewed
  // head.
  it.each<[string, string, string, string[]]>([
    ["user:pass", "/^admin:admin$/", "/^admin:member$/", ["admin:admin", "member"]],
    ["user:pass@host", "/^admin:admin@host$/", "/^admin:member@host$/", ["admin:admin", "member"]],
    ["user:pass@db", "/^admin:admin@db$/", "/^admin:member@db$/", ["admin:admin", "member"]],
    ["an escaped DSN", "/postgres:\\/\\/admin:admin@db/", "/postgres:\\/\\/admin:editor@db/", ["admin:admin", "editor"]],
    ["auth=value", "/^auth=admin$/", "/^auth=member$/", ["=admin", "member"]],
    ["token=value", "/token=admin/", "/token=member/", ["=admin", "member"]],
    ["a value after Bearer", "/^Bearer admin$/", "/^Bearer guest$/", ["admin", "guest"]],
    ["a PIN split by a hyphen", "/^482-913$/", "/^739-104$/", ["482", "913", "739", "104"]],
    ["PINs in an alternation", "/^(?:147|258)$/", "/^(?:369|741)$/", ["147", "258", "369", "741"]],
    ["hex escapes", "/^\\x31\\x32\\x33$/", "/^\\x34\\x35\\x36$/", ["x31", "x34"]],
    ["identity escapes that spell a word", "/^\\h\\u\\n\\t\\e\\r$/", "/^\\q\\u\\e\\r\\y$/", ["\\h\\u", "\\q\\u"]],
    // MR !334 review (334-R2-1): every run after a credential name, not only the next one.
    ["the second run after a secret", "/^secret-admin-editor$/", "/^secret-admin-viewer$/", ["editor", "viewer"]],
    ["the second run after a password and a space", "/^password\\s+admin\\.editor$/", "/^password\\s+admin\\.viewer$/", ["editor", "viewer"]],
    ["the second run after passwd in a path", "/^passwd\\/admin\\/editor$/", "/^passwd\\/admin\\/viewer$/", ["editor", "viewer"]],
    ["a protocol-relative host", "/^\\/\\/admin\\.internal$/", "/^\\/\\/member\\.internal$/", ["admin", "member"]],
  ])("prints no value of %s inside a regular expression", (_label, a, b, leaks) => {
    const source = call("chargeLive", `void ${a}.test(customerId);`) + call("chargeBackup", `void ${b}.test(customerId);`);
    const findings = divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]);
    expect(findings.length).toBeGreaterThanOrEqual(1);
    const text = findings.map((f) => f.evidence).join("\n");
    for (const leak of leaks) expect(text).not.toContain(leak);
    expect(text).toContain(EVIDENCE_PLACEHOLDER);
  });

  // Group and quantifier syntax is not a credential join: role drift inside `(?:…){m,n}` still prints
  // (the counts are digit runs, which print as the placeholder like any other).
  it("prints role drift inside a non-capturing group with a counted quantifier", () => {
    const source = call("chargeLive", "void /^(?:admin|editor){1,2}$/.test(customerId);") + call("chargeBackup", "void /^(?:admin|viewer){1,2}$/.test(customerId);");
    const [finding] = divergedCloneFindings([{ path: "lib/auth/charges.ts", source }]);
    const P = EVIDENCE_PLACEHOLDER;
    expect(finding!.evidence).toContain(`/^(?:admin|editor){${P},${P}}$/ ↔ /^(?:admin|viewer){${P},${P}}$/`);
  });

  // A JSX text child that starts with `/` is text, not a regex: it takes the string rule, as on main.
  it("reads a JSX text child that starts with `/` by the string rule", () => {
    const component = (fn: string, text: string, col: string) => `
export function ${fn}({ session, tenantId }: Props) {
  if (!session || session.tenantId !== tenantId) {
    throw new HttpError("Forbidden", 403);
  }
  const rows = useRows(session.${col}, tenantId);
  return (
    <section className="panel">
      <code>${text}</code>
      <ul>{rows.map((r) => <li key={r.id}>{r.name}</li>)}</ul>
    </section>
  );
}
`;
    const source = component("ConnectHelpA", "/connect?user=admin&pass=admin", "orgId") + component("ConnectHelpB", "/connect?user=admin&pass=member", "userId");
    const [finding] = divergedCloneFindings([{ path: "lib/auth/connect-help.tsx", source }]);
    expect(finding!.evidence).toContain(`/${EVIDENCE_PLACEHOLDER} ↔ /${EVIDENCE_PLACEHOLDER}`);
    expect(finding!.evidence).not.toContain("member");
  });

  it("still prints dotted, route and hyphenated names", () => {
    const read = (name: string, col: string, seg: string, hdr: string) => `
export async function ${name}(db: Db, session: Session, id: string) {
  const res = await fetch(\`/api/${seg}/\${id}\`, { headers: { "${hdr}": session.scope } });
  const row = await db.from("members").select("*").eq("${col}", session.tenantId).single();
  if (!row) throw new HttpError("not visible in tenant scope", 404);
  if (!res.ok) throw new HttpError("upstream failed", 502);
  return { row, at: Date.now(), body: await res.json() };
}`;
    const source = read("readA", "members.tenant_id", "tenants", "x-tenant-id") + read("readB", "members.user_id", "users", "x-user-id");
    const [finding] = divergedCloneFindings([{ path: "lib/auth/members.ts", source }]);
    expect(finding!.evidence).toContain('`/api/tenants/${ ↔ `/api/users/${; "x-tenant-id" ↔ "x-user-id"; "members.tenant_id" ↔ "members.user_id"');
    expect(finding!.evidence).not.toContain(EVIDENCE_PLACEHOLDER);
  });

  // The identifier (`tenantId ↔ userId`) and short-number (`500 ↔ 2000`) controls are the
  // divergence-class and whole-repo tests above.
  it("still names the differing words of the planted tenant pair", () => {
    const [finding] = divergedCloneFindings([fixture("require-tenant-api.ts"), fixture("require-tenant-admin.ts")]);
    expect(finding!.evidence).toContain('"… tenant_id, …" ↔ "… owner_id, …"; "tenant_id" ↔ "owner_id"; "tenant …" ↔ "admin …"');
    expect(finding!.evidence).not.toContain(EVIDENCE_PLACEHOLDER);
  });
});

// GitLab #2157 (operator ruling 2026-12-11): two drawings built from one SVG vocabulary differ in what
// they draw, not in a check. The shape is carbon @ 92e19c04 docs/components/editorial/illustrations.tsx
// GetMethod/WipInflow, rewritten: boxes, arrows and captions placed and labelled differently.
describe("SVG drawings that differ only in what they draw are duplicated markup, not drift (GitLab #2157)", () => {
  // Two different illustrations built from intrinsic SVG elements only: boxes, lines, a path and
  // captions, with imported colour constants. The carbon docs illustrations this came from draw their
  // boxes with a `<Box>` component, which is code (47-R1-1), so `boxed` below keeps that shape as drift.
  const recipe = (name = "RecipeCopy", params = "") => `
function ${name}(${params}) {
  return (
    <svg viewBox="0 0 720 150" className="w-full h-auto" role="img" aria-label="Recipe copies down into the order">
      <rect x={40} y={40} width={190} height={66} rx={8} fill={PAPER} />
      <rect x={490} y={40} width={190} height={66} rx={8} fill={ACCENT} />
      {/* copy down */}
      <line x1={232} y1={62} x2={488} y2={62} stroke={INK_45} />
      <text x={360} y={52} textAnchor="middle" fontSize="12" fontWeight={600} fill={BRAND_INK} fontFamily="var(--font-mono)">
        Copy recipe
      </text>
      <g stroke={INK_45} strokeWidth={1.4} fill="none">
        <line x1={488} y1={92} x2={238} y2={92} strokeDasharray="5 4" />
        <path d="M 248 87 L 238 92 L 248 97" strokeLinecap="round" strokeLinejoin="round" />
      </g>
      <text x={360} y={108} textAnchor="middle" fontSize="11" fill={INK_45}>
        send a proven change back
      </text>
    </svg>
  );
}
`;
  const inflow = (name = "CostInflow", params = "") => `
function ${name}(${params}) {
  return (
    <svg viewBox="0 0 720 180" className="w-full h-auto" role="img" aria-label="Two streams feed the cost of an order">
      <rect x={24} y={22} width={216} height={52} rx={8} fill={PAPER} />
      <rect x={428} y={56} width={244} height={66} rx={8} fill={ACCENT} />
      {/* both streams feed the order */}
      <line x1={240} y1={48} x2={426} y2={80} stroke={INK_45} />
      <text x={336} y={58} textAnchor="middle" fontSize="10.5" fill={INK_45}>
        cost out of stock
      </text>
      <g stroke={INK_60} strokeWidth={1.2} fill="none">
        <line x1={240} y1={132} x2={426} y2={98} />
        <circle cx={426} cy={98} r={3} />
      </g>
      <text x={336} y={126} textAnchor="middle" fontSize="10.5" fill={INK_45}>
        hours at the rate
      </text>
      <text x={550} y={140} textAnchor="middle" fontSize="11" fill={INK_60}>
        cleared when the order closes
      </text>
    </svg>
  );
}
`;
  // The carbon docs shape (GetMethod/WipInflow): the boxes and arrows are components, whose props are
  // the component's code, not drawing.
  const boxed = (source: string) =>
    source.replace(/<rect x=\{(\d+)\} y=\{(\d+)\} width=\{(\d+)\} height=\{(\d+)\} rx=\{8\} fill=\{(\w+)\} \/>/g, '<Box x={$1} y={$2} w={$3} h={$4} label="$5" />').replace(/<line (x1=\{\d+\} y1=\{\d+\} x2=\{\d+\} y2=\{\d+\}) stroke=\{INK_45\} \/>/g, "<Arrow $1 />");
  const before = (source: string, anchor: string, extra: string) => source.replace(anchor, `${extra}${anchor}`);
  const PATH = "docs/components/illustrations.tsx";
  const rows = (source: string) => wholeRepoDivergedCloneFindings([{ path: PATH, source }]).map((f) => [f.id, f.taxonomy]);
  const DRIFT = [["M4-DIVW-01", M4_DIVERGED_WIDE_TAXONOMY]];

  it("reports two drawings that differ only in boxes, coordinates and captions as duplicated markup with its reason", () => {
    const findings = wholeRepoDivergedCloneFindings([{ path: PATH, source: recipe() + inflow() }]);
    expect(findings.map((f) => [f.id, f.taxonomy])).toEqual([["M4-DUPDW-01", "M4 — Duplication"]]);
    expect(findings[0]!.title).toBe(`Duplicated SVG markup differing only in what it draws: ${PATH}::RecipeCopy ↔ ::CostInflow`);
    expect(findings[0]!.evidence).toContain("every difference inside it is in intrinsic SVG elements");
    expect(findings[0]!.evidence).toContain("GitLab #2157 ruling, 2026-12-11");
  });

  // The proposit icons shape: both pass the same props through the same code; one also sets a drawn
  // attribute between two of them, which leaves the code itself the same, on the same element.
  it("spares two icons that run the same code with a drawn attribute only one sets between it", () => {
    const icon = (name: string, extra: string, d: string) => `
export const ${name} = ({ size = 16, ...props }: { size?: number } & React.SVGProps<SVGSVGElement>) => {
  return (
    <svg
      height={size}${extra}
      style={{ color: "currentcolor", ...props.style }}
      viewBox="0 0 16 16"
      width={size}
      {...props}
    >
      <path clipRule="evenodd" d="${d}" fill="currentColor" fillRule="evenodd" />
    </svg>
  );
};
`;
    const source = icon("ArrowUpIcon", '\n      strokeLinejoin="round"', "M8.7 1.39C8.31 1 7.68 1 7.29 1.39L2.21 6.46L1.68 7L2.75 8.06L3.28 7.53L7.25 3.56V14.25V15H8.75V14.25V3.56L12.71 7.53L13.25 8.06L14.31 7L13.78 6.46L8.7 1.39Z") + icon("StopIcon", "", "M3 3H13V13H3V3Z");
    expect(rows(source)).toEqual([["M4-DUPDW-01", "M4 — Duplication"]]);
  });

  // 47-R1-1: what a drawing holds that runs, links or delegates is code, by an allow-list. Each row is
  // a pair whose drawings differ in that one shape besides what they draw; each was spared as a
  // drawing by the first, deny-list form of the rule.
  const codeShapes: [string, string][] = [
    ["an event handler", recipe().replace("<g stroke", "<g onClick={openRecipe} stroke") + inflow().replace("<text x={336} y={126}", "<text onClick={openCost} x={336} y={126}")],
    ["a condition", recipe().replace("<line x1={488}", "{dashed && <line x1={488}").replace('strokeDasharray="5 4" />', 'strokeDasharray="5 4" />}') + inflow()],
    ["an attribute outside the drawing", `${recipe().replace("<svg ", '<figure className="card wide"><svg ').replace("</svg>", "</svg></figure>")}${inflow().replace("<svg ", '<figure className="card narrow"><svg ').replace("</svg>", "</svg></figure>")}`],
    ["a computed coordinate", recipe().replace("x={40}", "x={offset + 40}") + inflow()],
    ["a value the function binds", recipe("RecipeCopy", "{ tone }").replace("fill={ACCENT}", "fill={tone}") + inflow("CostInflow", "{ tone }")],
    ["the boxes drawn by a component (the carbon GetMethod/WipInflow shape)", boxed(recipe()) + boxed(inflow())],
    ["a Solid namespaced handler", recipe().replace("<text x={360} y={52}", "<text on:click={deleteAll} x={360} y={52}") + inflow().replace("<text x={336} y={58}", "<text on:click={viewAll} x={336} y={58}")],
    ["a lowercase handler", recipe().replace("<text x={360} y={52}", "<text onclick={deleteAll} x={360} y={52}") + inflow().replace("<text x={336} y={58}", "<text onclick={viewAll} x={336} y={58}")],
    ["a form action inside a foreignObject", before(recipe(), "</svg>", "<foreignObject width={90} height={30}><form action={deleteAll} /></foreignObject>") + before(inflow(), "</svg>", "<foreignObject width={90} height={30}><form action={viewAll} /></foreignObject>")],
    ["a button formAction inside a foreignObject", before(recipe(), "</svg>", "<foreignObject width={90} height={30}><button formAction={deleteAll} /></foreignObject>") + before(inflow(), "</svg>", "<foreignObject width={90} height={30}><button formAction={viewAll} /></foreignObject>")],
    ["a component's callback prop", before(recipe(), "</svg>", "<Hotspot activate={deleteAll} />") + before(inflow(), "</svg>", "<Hotspot activate={viewAll} />")],
    ["a component's string prop", before(recipe(), "</svg>", '<RequireRole role="admin"><circle cx={9} cy={9} r={4} /></RequireRole>') + before(inflow(), "</svg>", '<RequireRole role="viewer"><circle cx={9} cy={9} r={4} /></RequireRole>')],
    ["a script's text", before(recipe(), "</svg>", '<script>{"window.mode = 1"}</script>') + before(inflow(), "</svg>", '<script>{"window.mode = 2"}</script>')],
    ["an animation that sets a link", before(recipe(), "</svg>", '<set attributeName="href" to="javascript:alert(1)" />') + before(inflow(), "</svg>", '<set attributeName="href" to="#top" />')],
    ["a lowercase handler written as a string", recipe().replace("<text x={360} y={52}", '<text onclick="deleteAll()" x={360} y={52}') + inflow().replace("<text x={336} y={58}", '<text onclick="viewAll()" x={336} y={58}')],
    ["a namespaced link", before(recipe(), "</svg>", '<use xlink:href="#approve" x={9} />') + before(inflow(), "</svg>", '<use xlink:href="#revoke" x={9} />')],
    // The handler is the same text in both, so it aligns as identical; it sits on another element.
    ["one handler on a different element", recipe().replace("<rect x={40}", "<rect onClick={openRecipe} x={40}") + inflow().replace("<rect x={24} y={22} width={216} height={52}", "<ellipse onClick={openRecipe} cx={24} cy={22} rx={216} ry={52}")],
  ];
  it.each(codeShapes)("still reports a pair of drawings that also differs in %s as drift", (_shape, source) => {
    expect(rows(source)).toEqual(DRIFT);
  });
  it.each(codeShapes)("still reports a pair of drawings that also differs in %s as drift in the security-path pass", (_shape, source) => {
    expect(divergedCloneFindings([{ path: "app/auth/illustrations.tsx", source }]).map((f) => [f.id, f.taxonomy])).toEqual([["M4-DIV-01", M4_DIVERGED_TAXONOMY]]);
  });

  // The rule is judged per pair: a run holding drawings and a drifted config builder keeps each verdict,
  // in either order.
  it("keeps each pair's verdict when drawings and a drifted builder share one run, in either order", () => {
    const builder = (name: string, maxRows: number) => `
export function ${name}(rows: string[], format: string): Record<string, unknown> {
  const config = { rows, format, delimiter: ",", maxRows: ${maxRows} };
  if (rows.length === 0) {
    throw new Error("no rows to export");
  }
  return config;
}
`;
    const files = [
      { path: PATH, source: recipe() + inflow() },
      { path: "lib/export/csv.ts", source: builder("buildExportConfig", 500) },
      { path: "lib/reports/xlsx.ts", source: builder("buildExportConfig", 2000) },
    ];
    for (const order of [files, [...files].reverse()]) {
      const findings = wholeRepoDivergedCloneFindings(order);
      expect(findings.map((f) => [f.taxonomy, f.title.startsWith("Duplicated SVG markup")])).toEqual([[M4_DIVERGED_WIDE_TAXONOMY, false], ["M4 — Duplication", true]]);
      expect(findings[0]!.location).toContain("lib/export/csv.ts");
    }
  });

  it("spares the drawings in the security-path pass too, which reports them as a duplicate", () => {
    const findings = divergedCloneFindings([{ path: "app/auth/illustrations.tsx", source: recipe() + inflow() }]);
    expect(findings.map((f) => [f.id, f.taxonomy])).toEqual([["M4-DUPD-01", "M4 — Duplication"]]);
  });
});

// GitLab #2146 (operator ruling 2026-12-11): the target's own tenant key, read from its schema, names
// scope for that target, and a payload is compared when a member naming it differs between the copies.
// The rows are the issue's probes in the `read()` shell of "object literals passed to a swapped call".
describe("a target's own tenant key names scope in a swapped call's payload (GitLab #2146)", () => {
  const file = (source: string): SecurityPathFile => ({ path: "lib/auth/handlers.ts", source });
  const read = (name: string, call: string): string => `
export async function ${name}(req: Request, session: Session, id: string, t: string) {
  const user = await requireSession(req);
  const doc = await ${call};
  if (!doc) throw new HttpError("invoice not found", 404);
  return { doc, viewer: user.email, at: Date.now() };
}`;
  // inbox-zero @ 2b78f2b3 apps/web/utils/email/microsoft.ts: a method that passes its caller's arguments on.
  const op = (name: string, params: string, call: string, payload: string): string => `
class OutlookProvider {
  async ${name}(${params}): Promise<void> {
    await ${call}({
      client: this.client,
      ${payload}
      logger: this.logger,
    });
  }
}`;
  const KEY = { tenantKeys: ["emailAccountId"] };
  const ids = (source: string, opts: { tenantKeys?: string[] } = {}): string[] => divergedCloneFindings([file(source)], opts).map((f) => f.id);
  const R4 = read("readA", "mail.archiveThread({ threadId: id, ownerEmail: t })") + read("readB", "mail.moveMessages({ senders: id, ownerEmail: t, emailAccountId })");
  const MAILBOX_OPS =
    op("moveThreadToFolder", "threadId: string, ownerEmail: string, folderId: string", "archiveThread", 'threadId,\n      ownerEmail,\n      actionSource: "automation",\n      folderId,') +
    op("bulkArchiveFromSenders", "fromEmails: string[], ownerEmail: string, emailAccountId: string", "moveMessagesForSenders", 'senders: fromEmails,\n      destinationId: "archive",\n      action: "archive",\n      ownerEmail,\n      emailAccountId,');

  it("reports R4 for a target whose own tenant key is emailAccountId", () => {
    expect(ids(R4, KEY)).toEqual(["M4-DIV-01"]);
  });

  it("reads the key from the target: R4 stays spared with no key, or with another target's key", () => {
    expect(ids(R4)).toEqual([]);
    expect(ids(R4, { tenantKeys: ["workspaceRef"] })).toEqual([]);
  });

  it.each([
    ["a member whose value differs", read("readA", "mail.archiveThread({ threadId: id, emailAccountId: t })") + read("readB", "mail.moveMessages({ senders: id, emailAccountId: id })")],
    [
      "a copy that still receives the key and no longer passes it",
      op("archiveForAccount", "threadId: string, ownerEmail: string, emailAccountId: string", "archiveThread", 'threadId,\n      ownerEmail,\n      actionSource: "automation",\n      emailAccountId,') +
        op("trashForAccount", "fromEmails: string[], ownerEmail: string, emailAccountId: string", "moveMessagesForSenders", 'senders: fromEmails,\n      destinationId: "archive",\n      action: "archive",\n      ownerEmail,'),
    ],
  ])("reports %s, and only with the target's key", (_shape, source) => {
    expect(ids(source, KEY)).toEqual(["M4-DIV-01"]);
    expect(ids(source)).toEqual([]);
  });

  it("spares a payload member both copies carry alike (inbox-zero's redis lock helpers)", () => {
    const source = read("readA", "locks.markProcessed({ key: lockKey({ emailAccountId: t, id }), token: id, status: 1 })") + read("readB", "locks.clear({ key: lockKey({ emailAccountId: t, id }), token: id, ttl: 2 })");
    expect(ids(source, KEY)).toEqual([]);
  });

  it("spares two operations where only one takes the key as its own parameter (inbox-zero microsoft.ts)", () => {
    expect(ids(MAILBOX_OPS, KEY)).toEqual([]);
  });

  it("keeps each pair's verdict when R4 and the mailbox operations share one run, in either order", () => {
    for (const source of [R4 + MAILBOX_OPS, MAILBOX_OPS + R4]) {
      const findings = divergedCloneFindings([file(source)], KEY);
      expect(findings.map((f) => f.title)).toEqual(["Diverged security-path clones: lib/auth/handlers.ts::readA ↔ ::readB"]);
    }
  });

  // R1, R3b and R5 are not ruled on (2026-12-11): they stay spared under the target's key too.
  it.each([
    ["R1", read("readA", 'supabase.from("invoices").insert({ id, total: 1, orgRef: t })') + read("readB", 'supabase.from("invoices").upsert({ id, total: 1, onConflict: "id" })')],
    ["R3b", read("readA", 'supabase.from("invoices").insert({ id, total: 1 }, { scope })') + read("readB", 'supabase.from("invoices").upsert({ id, total: 1 })')],
  ])("leaves %s spared", (_row, source) => {
    expect(ids(source, KEY)).toEqual([]);
  });
});
