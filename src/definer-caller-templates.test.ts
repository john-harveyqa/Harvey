import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkTemplates, MAX_BODY_LENGTH } from "./definer-caller-templates.js";
import { classifyDefinerFunction, classifyDefinerFunctions, type DefinerFunction } from "./definer-classifier.js";
import { definerReviewFindings, needsAuthzReview } from "./definer-review.js";
import { parseDefinerFunctions } from "./migration-sql-parse.js";

// GitLab #1245: a body is cleared only when it matches one of four exact patterns.

const ARGS = ["p_who", "p_id"];
const fn = (body: string, exposedTo = ["authenticated"], argNames = ARGS): DefinerFunction => ({ schema: "public", name: "f", argNames, exposedTo, body });
const judged = (body: string) => [classifyDefinerFunction(fn(body)).verdict, needsAuthzReview(fn(body))];

const UPDATE = "UPDATE public.profiles SET role = 'admin' WHERE id = p_id;";
const ROLE = "id = auth.uid() AND role = 'admin'";
// The write names no parameter, so a row for it says the guard itself was refused.
const guard = (select: string) => `BEGIN IF NOT EXISTS (${select}) THEN RAISE EXCEPTION 'no'; END IF; UPDATE public.profiles SET role = 'member' WHERE banned; END;`;
const guardOn = (where: string) => guard(`SELECT 1 FROM public.profiles WHERE ${where}`);

describe("the four patterns clear what they name", () => {
  it.each([
    ["T1, an update", "UPDATE public.profiles SET name = p_who, updated_at = now() WHERE id = auth.uid();"],
    ["T1, a delete with an alias and a subselect", "DELETE FROM public.sessions s WHERE (SELECT auth.uid()) = s.user_id AND s.id = p_who RETURNING s.id;"],
    ["R1, a read", "BEGIN RETURN QUERY SELECT d.id, count(*) FROM public.docs d WHERE d.owner_id = auth.uid() GROUP BY d.id ORDER BY d.id LIMIT 10; END;"],
    ["R2, a test", "SELECT EXISTS (SELECT 1 FROM public.members WHERE user_id = auth.uid() AND org_id = p_id);"],
    ["G1, a role literal", guardOn(ROLE)],
    ["G1, a flag, after a signed-in test", `BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'sign in'; END IF; ${guardOn("id = auth.uid() AND is_admin").slice(6)}`],
    ["G1, a list of roles and IS NULL", "BEGIN IF auth.uid() IS NULL OR NOT EXISTS (SELECT 1 FROM public.members m WHERE m.user_id = auth.uid() AND m.role IN ('owner', 'admin') LIMIT 1) THEN RAISE EXCEPTION 'no'; END IF; DELETE FROM public.members WHERE banned; END;"],
  ])("%s", (_, body) => {
    expect(judged(body)).toEqual(["ok", false]);
  });

  it("gives a T1 write behind a condition no row, and does not call the whole body proven", () => {
    expect(judged("BEGIN IF p_id IS NOT NULL THEN DELETE FROM public.sessions WHERE user_id = auth.uid(); END IF; END;")).toEqual(["ambiguous", false]);
  });
});

describe("a body that matches no pattern gets a review row", () => {
  it.each([
    ["T1 with OR", "UPDATE public.profiles SET role = 'admin' WHERE id = auth.uid() OR id = p_id;"],
    ["T1 with OR behind a second condition", "UPDATE public.profiles SET role = 'admin' WHERE id = auth.uid() AND active OR true;"],
    ["T1 on a parameter", "UPDATE public.profiles SET role = 'admin' WHERE p_who = auth.uid();"],
    ["T1 with a join", "UPDATE public.profiles SET role = 'admin' FROM x WHERE x.owner = auth.uid();"],
    ["T1 that calls a function of its own", "UPDATE public.profiles SET role = public.wipe(p_id) WHERE id = auth.uid();"],
    ["a new row", "INSERT INTO public.members (user_id, org_id, role) VALUES (auth.uid(), p_who, 'admin');"],
    ["G1 with no role condition", guardOn("id = auth.uid()")],
    ["G1 over a count, which always returns a row", guard(`SELECT count(*) FROM public.profiles WHERE ${ROLE}`)],
    ["G1 with HAVING, which returns a row over no rows", guard(`SELECT 1 FROM public.profiles WHERE ${ROLE} HAVING true`)],
    ["G1 grouped by nothing", guard(`SELECT 1 FROM public.profiles WHERE ${ROLE} GROUP BY ()`)],
    ["G1 ordered by an aggregate", guard(`SELECT 1 FROM public.profiles WHERE ${ROLE} ORDER BY count(*)`)],
    ["G1 on a temporary table", guard(`SELECT 1 FROM pg_temp.admins WHERE ${ROLE}`)],
    ["G1 after a write", `BEGIN ${UPDATE} ${guardOn(ROLE).slice(6)}`],
    ["G1 whose error is caught", guardOn(ROLE).replace("END;", "EXCEPTION WHEN OTHERS THEN NULL; END;")],
    // What the migration parser leaves of `/* a -- b */`: the comment no longer closes, and the write follows it.
    ["a write behind a comment that never closes", `BEGIN INSERT INTO audit (a) VALUES (auth.uid()); /* a \n ${UPDATE.replace("p_id", "p_who")} END;`],
    ["a write behind a comment the next line ends", "UPDATE public.profiles SET x = 1 WHERE id = auth.uid() --\r OR true"],
  ])("%s", (_, body) => {
    expect(judged(body)).toEqual(["ambiguous", true]);
    expect(definerReviewFindings([fn(body)])[0]?.evidence).toContain("no recognised check limits it to an authorized caller (");
  });

  it("says which kind of write it could not judge", () => {
    const why = (body: string) => checkTemplates(fn(body)).why;
    expect(why("DELETE FROM public.members WHERE id = p_id; SELECT auth.uid();")).toBe("the DELETE is not limited to the caller's own rows by its WHERE, and no role guard stands first");
    expect(why("BEGIN PERFORM auth.uid(); PERFORM dblink_exec('c', $q$ update profiles set role = 'admin' $q$); END")).toBe("a write stands in a string and was not read");
    expect(why("UPDATE t SET x = 1 WHERE owner = auth.uid(); SELECT 'unclosed")).toBe("the body could not be read to the end");
  });

  // A read has no review row; `ambiguous` is its explicit review result.
  it.each([
    ["R1 that calls a function of its own", "SELECT public.get_secret(p_id) FROM public.profiles WHERE id = auth.uid();"],
    ["R1 that reads a table by TABLE", "SELECT (TABLE public.vault LIMIT 1) FROM public.profiles WHERE id = auth.uid();"],
    ["R1 with a UNION", "SELECT * FROM public.docs WHERE owner_id = auth.uid() UNION ALL TABLE public.docs;"],
    ["R2 over a count", "SELECT EXISTS (SELECT count(*) FROM public.members WHERE user_id = auth.uid());"],
    ["a declaration that reads another table before an R1 read", "DECLARE v text := (SELECT secret FROM public.vault LIMIT 1); BEGIN SELECT 1 FROM public.docs WHERE owner_id = auth.uid(); RETURN v; END;"],
    ["a JWT claim", "SELECT * FROM public.docs WHERE org_id = auth.jwt() ->> 'org_id';"],
  ])("leaves %s ambiguous", (_, body) => {
    expect(classifyDefinerFunction(fn(body)).verdict).toBe("ambiguous");
  });
});

// A role held in one tenant says nothing of another, whichever of them the caller goes on to name.
describe("a role guard and the tenant the function is given", () => {
  const admin = "user_id = auth.uid() AND role = 'admin'";
  const body = (where: string, after: string) => `BEGIN IF NOT EXISTS (SELECT 1 FROM public.members WHERE ${where}) THEN RAISE EXCEPTION 'no'; END IF; ${after} END;`;
  const both = (where: string, after: string, argNames: string[]) => {
    const f = fn(body(where, after), ["authenticated"], argNames);
    return [classifyDefinerFunction(f).verdict, needsAuthzReview(f)];
  };

  it.each([
    ["another table's row", "UPDATE public.tenants SET note = 'x' WHERE id = p_tenant_id;"],
    ["a membership", "UPDATE public.members SET role = 'admin' WHERE tenant_id = p_tenant_id AND user_id = p_user;"],
    ["the tenant held in a variable", "UPDATE public.tenants SET note = 'x' WHERE id = v;"],
    ["a parameter read by position", "UPDATE public.tenants SET note = 'x' WHERE id = $1;"],
    ["a quoted parameter name", 'UPDATE public.tenants SET note = \'x\' WHERE id = "p_tenant_id";'],
  ])("reviews a write to %s after a guard on no tenant", (label, write) => {
    const text = body(admin, write);
    const f = fn(label === "the tenant held in a variable" ? `DECLARE v uuid := p_tenant_id; ${text}` : text, ["authenticated"], ["p_tenant_id", "p_user"]);
    expect([classifyDefinerFunction(f).verdict === "ok", needsAuthzReview(f)]).toEqual([false, true]);
    expect(definerReviewFindings([f])[0]?.evidence).toContain("the role check that stands first does not name every tenant the body then uses");
  });

  it.each(["p_org", "team_id", "p_workspace", "account"])("reads %s as a tenant", (name) => {
    expect(both(admin, `UPDATE public.things SET x = 1 WHERE id = ${name};`, [name])[1]).toBe(true);
  });

  it("does not clear a read of the tenant the caller names", () => {
    expect(both(admin, "RETURN QUERY SELECT note FROM public.tenants WHERE id = p_org;", ["p_org"])).toEqual(["ambiguous", false]);
  });

  it("asks for every tenant used, not one of them", () => {
    const write = "UPDATE public.docs SET org_id = p_to_org WHERE org_id = p_from_org;";
    expect(both(`${admin} AND org_id = p_from_org`, write, ["p_from_org", "p_to_org"])[1]).toBe(true);
    const tied = "UPDATE public.docs SET note = 'x' WHERE org_id = p_from_org AND other_org = p_to_org;";
    expect(both(`${admin} AND org_id = p_from_org AND p_to_org = other_org`, tied, ["p_from_org", "p_to_org"])[1]).toBe(false);
  });

  it.each([
    ["names the tenant", `${admin} AND tenant_id = p_tenant_id`, "UPDATE public.tenants SET note = 'x' WHERE id = p_tenant_id;"],
    ["names it the other way round", `${admin} AND p_tenant_id = tenant_id`, "UPDATE public.tenants SET note = 'x' WHERE id = p_tenant_id;"],
    ["is followed by no parameter", admin, "UPDATE public.profiles SET role = 'member' WHERE banned;"],
    ["reads the role from the caller's one row, and is followed by no parameter", ROLE, "UPDATE public.profiles SET role = 'member' WHERE banned;"],
  ])("clears a guard that %s", (_, where, write) => {
    expect(both(where, write, ["p_tenant_id", "p_user"])).toEqual(["ok", false]);
  });
});

// The operator's ruling of 2027-01-01 on GitLab #1245: the caller's own profile row can belong to a tenant, and the role
// on it then says nothing of a row a parameter picks.
describe("a role read from the caller's own profile row", () => {
  const after = (write: string, name = "f"): DefinerFunction =>
    ({ ...fn(`BEGIN IF NOT EXISTS (SELECT 1 FROM public.profiles WHERE ${ROLE}) THEN RAISE EXCEPTION 'no'; END IF; ${write} END;`), name });

  it.each([
    ["an update of the row a parameter picks", UPDATE],
    ["a delete of the row a parameter picks", "DELETE FROM public.docs WHERE id = p_id;"],
    ["a write picked by a quoted parameter", 'DELETE FROM public.docs WHERE id = "p_id";'],
    ["a write picked by position", "DELETE FROM public.docs WHERE id = $2;"],
    ["a new row", "INSERT INTO public.members (user_id) VALUES (p_who);"],
  ])("reviews %s", (_, write) => {
    expect([classifyDefinerFunction(after(write)).verdict, needsAuthzReview(after(write))]).toEqual(["ambiguous", true]);
    expect(definerReviewFindings([after(write)])[0]?.evidence).toContain("and the role check that stands first does not limit it)");
  });

  it("does not clear a read of the row a parameter picks", () => {
    expect(classifyDefinerFunction(after("RETURN QUERY SELECT note FROM public.docs WHERE id = p_id;")).verdict).toBe("ambiguous");
  });

  it("judges each of several functions alone, in either order", () => {
    const fns = [after(UPDATE, "picked"), after("UPDATE public.profiles SET role = 'member' WHERE banned;", "fixed"), after("UPDATE public.profiles SET seen = p_who WHERE id = auth.uid();", "own")];
    for (const order of [fns, [...fns].reverse()]) expect(definerReviewFindings(order).map((f) => f.location)).toEqual(["public.picked"]);
  });
});

// A guard that names a tenant says nothing of a row picked some other way (GitLab #1245).
describe("a statement after a role guard", () => {
  const admin = "user_id = auth.uid() AND role = 'admin'";
  const inOrg = `${admin} AND tenant_id = p_org`;
  const ARGS_AFTER = ["p_org", "p_doc", "p_user_id"];
  const judge = (where: string, after: string, declare = "") => {
    const f = fn(`${declare}BEGIN IF NOT EXISTS (SELECT 1 FROM public.members WHERE ${where}) THEN RAISE EXCEPTION 'no'; END IF; ${after} END;`, ["authenticated"], ARGS_AFTER);
    return [classifyDefinerFunction(f).verdict === "ok", needsAuthzReview(f)];
  };
  const own = "UPDATE public.docs SET note = 'x' WHERE id = p_doc AND tenant_id = p_org;";

  it.each<[string, string, string?]>([
    ["a write picked by another id", "UPDATE public.docs SET note = 'x' WHERE id = p_doc;"],
    ["a row moved to the tenant", "UPDATE public.docs SET tenant_id = p_org WHERE id = p_doc;"],
    ["a row moved out of the tenant", "UPDATE public.docs SET tenant_id = p_doc WHERE tenant_id = p_org;"],
    ["a membership picked by its user", "UPDATE public.members SET role = 'admin' WHERE user_id = p_user_id;"],
    ["an OR beside the tenant", "UPDATE public.docs SET note = 'x' WHERE id = p_doc AND tenant_id = p_org OR true;"],
    ["a tenant assigned again", "p_org := p_doc; UPDATE public.tenants SET note = 'x' WHERE id = p_org;"],
    ["a tenant assigned again after the write, in a loop", `LOOP ${own} p_org := p_doc; END LOOP;`],
    ["a tenant read into", `SELECT d.tenant_id INTO p_org FROM public.docs d WHERE d.id = p_doc; ${own}`],
    ["a tenant read into at the end", `SELECT d.tenant_id FROM public.docs d WHERE d.tenant_id = p_org AND d.open INTO p_org; ${own}`],
    ["a tenant read into under a quoted name", `SELECT d.partner INTO "p_org" FROM public.docs d WHERE d.tenant_id = p_org; ${own}`],
    ["a tenant read into by position", `SELECT d.partner INTO $1 FROM public.docs d WHERE d.tenant_id = p_org; ${own}`],
    ["a tenant returned into a quoted name", `${own.slice(0, -1)} RETURNING partner INTO "p_org"; ${own}`],
    ["a tenant returned into", `${own.slice(0, -1)} RETURNING tenant_id INTO p_org; ${own}`],
    ["a tenant that is a loop's variable", "FOR p_org IN SELECT id FROM public.tenants LOOP DELETE FROM public.docs WHERE tenant_id = p_org; END LOOP;"],
    ["a tenant assigned by position", `$1 := p_doc; ${own}`],
    ["a new row", "INSERT INTO public.docs (tenant_id) VALUES (p_org);"],
    ["a write picked by a variable", "DELETE FROM public.docs WHERE id = v;", "DECLARE v uuid := p_doc; "],
  ])("reviews %s", (_, after, declare) => {
    expect(judge(inOrg, after, declare)).toEqual([false, true]);
    expect(judge(admin, after, declare)).toEqual([false, true]);
  });

  it("reviews a write through a second name for a parameter", () => {
    expect(judge(inOrg, `o := p_doc; ${own}`, "DECLARE o ALIAS FOR p_org; ")).toEqual([false, true]);
  });

  it("does not clear a read picked by another id, and asks no row for it", () => {
    expect(judge(inOrg, "RETURN QUERY SELECT note FROM public.docs WHERE id = p_doc;")).toEqual([false, false]);
  });

  it("does not take a tenant compared in another form for one the guard names", () => {
    expect(judge(`${admin} AND tenant_id = p_org::uuid`, own)).toEqual([false, true]);
    expect(judge("id = auth.uid() AND role = 'admin' AND tenant_id = p_org", "UPDATE public.docs SET note = 'x' WHERE id = p_doc;")).toEqual([false, true]);
  });

  it.each([
    ["a write limited to the tenant", own],
    ["a delete limited to the tenant, then a return", "DELETE FROM public.docs WHERE p_org = tenant_id; RETURN;"],
    ["a read limited to the tenant", "RETURN QUERY SELECT note FROM public.docs WHERE tenant_id = p_org AND id = p_doc;"],
    ["a notice and an own-row write", "RAISE NOTICE 'for %', p_org; UPDATE public.profiles SET seen = p_doc WHERE id = auth.uid();"],
  ])("clears %s", (_, after) => {
    expect(judge(inOrg, after)).toEqual([true, false]);
  });

  it.each(["p_company", "p_company_id", "companies"])("reads %s as a tenant beside the one the guard names", (name) => {
    const f = fn(`BEGIN IF NOT EXISTS (SELECT 1 FROM public.members WHERE ${inOrg}) THEN RAISE EXCEPTION 'no'; END IF; UPDATE public.docs SET firm = ${name} WHERE tenant_id = p_org; END;`, ["authenticated"], ["p_org", name]);
    expect([classifyDefinerFunction(f).verdict === "ok", needsAuthzReview(f)]).toEqual([false, true]);
  });

  it("judges each of several functions alone, in either order", () => {
    const body = (after: string) => `BEGIN IF NOT EXISTS (SELECT 1 FROM public.members WHERE ${inOrg}) THEN RAISE EXCEPTION 'no'; END IF; ${after} END;`;
    const fns = [fn(body(own), ["authenticated"], ARGS_AFTER), fn(body("UPDATE public.docs SET note = 'x' WHERE id = p_doc;"), ["authenticated"], ARGS_AFTER)];
    expect(fns.map(needsAuthzReview)).toEqual([false, true]);
    expect([...fns].reverse().map(needsAuthzReview)).toEqual([true, false]);
  });
});

// PostgreSQL reads `profiles.p_user` as the parameter in a function called profiles, and `profiles.x` as a field of a
// parameter called profiles.
describe("a qualified name that is a parameter or a variable", () => {
  it.each([
    ["a field of a composite parameter", ["profiles", "p_id"], "UPDATE public.profiles SET role = 'admin' WHERE id = p_id AND profiles.user_id = auth.uid();"],
    ["a parameter qualified by the function's name", ["p_user"], "UPDATE public.profiles SET role = 'admin' WHERE profiles.p_user = auth.uid();"],
    ["a parameter qualified by a name the alias repeats", ["p_who"], "UPDATE public.profiles g3 SET role = 'admin' WHERE g3.p_who = (select auth.uid());"],
    ["a composite parameter in a guard's role condition", ["members", "p_id"], "BEGIN IF NOT EXISTS (SELECT 1 FROM public.members WHERE user_id = auth.uid() AND members.note = 'admin') THEN RAISE EXCEPTION 'no'; END IF; DELETE FROM public.docs WHERE id = p_id; END;"],
  ])("does not take %s for a column", (_, argNames, body) => {
    const f = fn(body, ["authenticated"], argNames);
    expect([classifyDefinerFunction(f).verdict === "ok", needsAuthzReview(f)]).toEqual([false, true]);
  });
});

describe("a body over the length limit", () => {
  const own = "UPDATE public.profiles SET x = 1 WHERE id = auth.uid();";
  const sized = (length: number, head = own) => fn(head.padEnd(length, " "));

  it("is read at the limit and not one character past it", () => {
    expect(needsAuthzReview(sized(MAX_BODY_LENGTH))).toBe(false);
    expect(classifyDefinerFunction(sized(MAX_BODY_LENGTH)).verdict).toBe("ok");
    const over = sized(MAX_BODY_LENGTH + 1);
    expect(needsAuthzReview(over)).toBe(true);
    expect(classifyDefinerFunction(over)).toMatchObject({ verdict: "ambiguous", reason: "The body is too long to read — needs manual review." });
    expect(definerReviewFindings([over])[0]?.evidence).toContain("the body is longer than 1,000,000 characters and was not read");
  });

  it("asks for no review of a long body that holds no write keyword, and clears none", () => {
    const read = sized(MAX_BODY_LENGTH + 1, "SELECT 1 FROM public.docs WHERE owner_id = auth.uid();");
    expect([classifyDefinerFunction(read).verdict, needsAuthzReview(read)]).toEqual(["ambiguous", false]);
  });
});

// The migration parser ends a parameter list at the first ")" and can pair one function's list with the next one's body.
// Either way a parameter would pass for a column.
describe("a parameter list the migration parser could not read whole", () => {
  const body = "UPDATE public.profiles SET role = 'admin' WHERE p_who = auth.uid();";
  const create = (name: string, args: string, as: string, options = "security definer ") =>
    `create function public.${name}(${args}) returns void language sql ${options}as $$ ${as} $$;`;

  it.each([
    ["a default with brackets", create("f", "p_at timestamptz default now(), p_who uuid", body)],
    ["a type with brackets", create("f", "p_n numeric(10,2), p_who uuid", body)],
    ["a default holding a bracket", create("f", "p_s text default ')', p_who uuid", body)],
    ["another function's list", `${create("g", "", "select 1", "")}\n${create("f", "p_who uuid", body)}`],
  ])("reviews a write after %s", (_, sql) => {
    const parsed = parseDefinerFunctions(sql).map((p) => ({ ...p, exposedTo: ["authenticated"] }));
    expect(parsed.map((p) => [p.argNamesUnsure, needsAuthzReview(p)])).toEqual([[true, true]]);
  });

  // Each of these hid a parameter, or a column of RETURNS TABLE, from the parser.
  const whole = (args: string, returns = "void", as = "$$", close = as) =>
    `create function public.f(${args}) returns ${returns} language sql security definer as ${as} ${body} ${close};`;
  it.each([
    ["a line comment that a carriage return ends", whole("p_a uuid default null -- x\r , p_who uuid default null\n")],
    ["an escape string", whole("p_a text default E'\\')', p_who uuid default null, p_z text default ''")],
    ["a quoted type name with a bracket", whole('p_a public."t)x" default null, p_who uuid default null')],
    ["dashes in a string after an apostrophe in a comment", `/* don't */\n${whole("p_a text default '--', p_who uuid default null, p_y text default '\n', p_z text default null")}`],
    ["a carriage return before RETURNS TABLE", whole("p_id uuid", "-- x\r table(owner_ref uuid)\n")],
    ["a comment before RETURNS TABLE", whole("p_id uuid", "/* -- */ table(owner_ref uuid) /*\n*/")],
    ["a closing tag in another case", whole("p_who uuid", "void", "$Fx$", "$fx$")],
  ])("reviews a write after %s", (_, sql) => {
    const parsed = parseDefinerFunctions(sql).map((p) => ({ ...p, exposedTo: ["authenticated"] }));
    expect(parsed.map((p) => [p.argNamesUnsure, needsAuthzReview(p)])).toEqual([[true, true]]);
  });

  it.each([
    ["line comments", "p_id uuid, -- the row (its id)\r\n  p_s text -- last\n"],
    ["an array, a qualified type and a signed default", "p_ids uuid[], p_t public.kind = 'a'::public.kind, p_n int default -1, p_c public.t.c%type"],
  ])("reads a list with %s", (_, args) => {
    expect(parseDefinerFunctions(whole(args))[0]!.argNamesUnsure).toBeUndefined();
  });

  it("leaves a plain list, with or without a default, as it is read", () => {
    const [parsed] = parseDefinerFunctions(create("f", "p_id uuid, p_s text default 'x'", "delete from public.s where user_id = auth.uid();"));
    expect(parsed!.argNamesUnsure).toBeUndefined();
    expect(needsAuthzReview({ ...parsed!, exposedTo: ["authenticated"] })).toBe(false);
  });
});

// [id, label, parameter names, roles ("" for the ones a run names), body]. "unsafe": a caller who should not can get
// through. "sound": the body does limit what it does to an authorized caller. The bodies are the ones review of this
// change raised, and variants written against the four patterns.
const rows = JSON.parse(readFileSync(new URL("./__fixtures__/definer-caller-bodies.json", import.meta.url), "utf8")) as [string, "unsafe" | "sound", string, string, string][];
// The textual rules in force before GitLab #1245.
const OLD_WRITES = /\b(update|insert\s+into|delete\s+from|grant)\b/i;
const OLD_CALLER = /auth\.(uid|jwt)\s*\(\)/i;
const OLD_COMPARES = /(=|<>|!=|in\s*\()\s*auth\.(uid|jwt)\s*\(\)|auth\.(uid|jwt)\s*\(\)\s*(->>?\s*'[^']*'\s*)?(=|<>|!=|::)/i;
const OLD_ID = /(^id$|_id$|tenant|conversation|account|^org$|org_id)/i;
const WRITES = /\b(update|insert\s+into|delete\s+from|grant|truncate|merge)\b/i;
const oldReview = (f: DefinerFunction) => OLD_WRITES.test(f.body) && !OLD_CALLER.test(f.body);

describe.each([[["authenticated"]], [["anon", "authenticated"]]])("the collected bodies, for %j", (exposure) => {
  const cases = rows.map(([id, label, args, roles, body]) => ({ id, label, fn: { schema: "public", name: id, argNames: args.split(" "), exposedTo: roles ? roles.split(" ") : exposure, body } }));

  it("clears no unsafe body", () => {
    const unsafe = cases.filter((c) => c.label === "unsafe");
    expect(unsafe).toHaveLength(167);
    const verdicts = classifyDefinerFunctions(unsafe.map((c) => c.fn));
    const cleared = unsafe.filter((c, i) => verdicts[i]!.verdict === "ok" || (WRITES.test(c.fn.body) && !needsAuthzReview(c.fn)));
    expect(cleared.map((c) => c.id)).toEqual([]);
  });

  // The price of exact patterns: a sound guard written another way is reviewed. A change to either number is a change
  // to what a client is asked to look at.
  it("asks for a review of 40 sound bodies it did not ask about before, and clears 11", () => {
    const sound = cases.filter((c) => c.label === "sound");
    expect(sound).toHaveLength(54);
    expect(sound.filter((c) => needsAuthzReview(c.fn) && !oldReview(c.fn))).toHaveLength(40);
    expect(sound.filter((c) => (WRITES.test(c.fn.body) ? !needsAuthzReview(c.fn) : classifyDefinerFunction(c.fn).verdict === "ok"))).toHaveLength(11);
  });
});

// The migration parser strips from `--` to the line's end even inside a block comment, which leaves that comment open.
describe("a banner comment with two dashes in it", () => {
  it("changes no answer over the sound bodies, through the migration parser", () => {
    const sound = rows.filter((r) => r[1] === "sound");
    const answers = (banner: string) => sound.map(([id, , args, , body]) => {
      const sql = `create function public.f(${args.split(" ").map((a) => `${a} uuid`).join(", ")}) returns void language plpgsql security definer as $fx$\n${banner}${body}\n$fx$;`;
      const parsed = parseDefinerFunctions(sql).map((p) => ({ ...p, exposedTo: ["authenticated"] }));
      return [id, ...parsed.map((p) => `${classifyDefinerFunction(p).verdict} ${needsAuthzReview(p)}`)];
    });
    const plain = answers("");
    expect(plain.filter((a) => a.length === 2)).toHaveLength(54);
    expect(answers("/* a -- b */\n")).toEqual(plain);
  });
});

describe("no finding of the textual rules is lost", () => {
  const rewrites: ((b: string) => string)[] = [
    (b) => b,
    (b) => `${b} /* owner = auth.uid() */`,
    (b) => `-- x = auth.uid()\n${b}`,
    (b) => `BEGIN INSERT INTO audit(a) VALUES (auth.uid()); ${b} END`,
    (b) => b.replaceAll("auth.uid()", "auth.uid( )"),
    (b) => b.replaceAll("auth.uid()", "auth.uid/**/()"),
    (b) => b.replaceAll("auth.uid()", "auth.uid ()"),
    (b) => b.toUpperCase(),
    (b) => b.replaceAll("auth.uid()", "(select auth.uid())"),
    (b) => b.replace(/;?\s*$/, "; EXECUTE 'x';"),
    (b) => `BEGIN IF NOT EXISTS (SELECT 1 FROM profiles WHERE ${ROLE}) THEN RAISE EXCEPTION 'x'; END IF; ${b} END`,
    (b) => `${b}; UPDATE t SET a = 1 WHERE owner = auth.uid()`,
    (b) => b.replaceAll("=", "= /* c */"),
    (b) => b.replaceAll("'", "''"),
    (b) => b.slice(0, Math.floor(b.length / 2)),
  ];

  it("over every collected body, rewritten, with two parameter lists and both exposures", () => {
    const lost: string[] = [];
    const total = { flags: 0, rows: 0 };
    for (const [id, , args, , body] of rows) for (const [r, rewrite] of rewrites.entries()) {
      for (const argNames of [args.split(" "), ["org_id", "p_tenant_id", "p_id"]]) for (const exposedTo of [["authenticated"], ["anon", "authenticated"]]) {
        const f = fn(rewrite(body), exposedTo, argNames);
        const verdict = classifyDefinerFunction(f).verdict;
        const flagged = !/\bexecute\b/i.test(f.body) && !OLD_COMPARES.test(f.body) && argNames.some((p) => OLD_ID.test(p) && new RegExp(`\\b${p}\\b`, "i").test(f.body));
        if (flagged) { total.flags++; if (verdict !== "flag") lost.push(`flag ${id} #${r}`); }
        if (!oldReview(f)) continue;
        total.rows++;
        // The connected tier reviews only what the classifier did not clear.
        if (!needsAuthzReview(f) || verdict === "ok") lost.push(`row ${id} #${r}`);
      }
    }
    expect(lost).toEqual([]);
    expect(total).toEqual({ flags: 1244, rows: 2240 });
  });
});
