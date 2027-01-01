// GitLab #1245: does a SECURITY DEFINER body tie what it reads and writes to the caller? This is not a reader of SQL.
// It is a tokenizer and four exact patterns; a body that matches none of them is unproved and goes to review.
//
//   T1  own-row write   UPDATE t SET … WHERE col = auth.uid() [AND …]  ·  DELETE FROM t WHERE col = auth.uid() [AND …]
//   R1  own-row read    SELECT … FROM t WHERE col = auth.uid() [AND …]
//   R2  own-row test    SELECT EXISTS (R1)
//   G1  role guard      IF [auth.uid() IS NULL OR] NOT EXISTS (R1 with a role condition) THEN RAISE EXCEPTION …; END IF;
//                       before everything else the body does. It clears what follows only in one of two cases: nothing after
//                       it names a parameter or variable, or the role is read from the caller's one row (`id = auth.uid()`)
//                       and the guard names none. Otherwise each later statement is judged alone: a read or write is
//                       cleared when its WHERE compares a column with every parameter the guard's WHERE compares. A
//                       tenant the body uses (a parameter named like one) must be one of those.
//
// Each pattern also holds for a visitor, whose auth.uid() is NULL: `col = NULL` matches no row, so T1 writes nothing,
// R1 returns nothing and G1 raises. Each pass over the characters, tokens and statements is left to right and nothing
// calls itself, so the work grows with the length of the body whatever a client's migration holds.

interface TemplateCheck {
  /** The body with comments and string contents blanked. */
  code: string;
  mentionsCaller: boolean;
  /** Every statement matches T1, R1 or R2, or a role guard stands first. */
  proven: boolean;
  /** A write stands in code or in a string and no pattern covers it. */
  unprovenWrite: boolean;
  /** Why a write is unproved, for the review row. Empty when none is. */
  why: string;
  /** The body is over the length limit, and none of it was read. */
  tooLong?: true;
}

interface TemplateInput {
  body: string;
  /** The body before the feed changed its comments. Read here in place of `body`. */
  rawBody?: string;
  argNames: string[];
  /** The parameter list could not be read whole, so a parameter may look like a column. */
  argNamesUnsure?: boolean;
}

type Kind = "id" | "qid" | "str" | "num" | "op" | "caller" | "other";
/** `s` and `e` are the token's place in the body. */
interface Tok { k: Kind; v: string; s: number; e: number }

const words = (list: string): Set<string> => new Set(list.split(" "));

const WRITE_VERBS = words("update insert delete grant truncate merge");
const WRITE_WORD = /\b(update|insert|delete|grant|truncate|merge)\b/i;
/** What may not stand at the top level of a WHERE that has to be a plain AND list. */
const NOT_AN_AND_LIST = words("or between case when then else end with union intersect except from where");
/** Subqueries, at any depth. `TABLE name` is one without the word SELECT. */
const SUBQUERY = words("select table");
const TAIL = words("order limit offset for group having fetch");
const TAIL_DENY = words("union intersect except select table from where into window");
const WHERE = words("where");
const SET = words("set");
const RETURNING = words("returning");
const FROM = words("from");
const ENDS_A_WHERE = new Set([...TAIL, ...TAIL_DENY]);
/** What may not follow the table of a T1 write, and what may not follow the SELECT of an R1 read. */
const T1_DENY = words("select table from using with");
const R1_DENY = words("select table with");
/** Under EXISTS an aggregate, GROUP BY () or HAVING can return a row when no row matches, so only these may follow. */
const EXISTS_TAIL = words("limit for");
/** Words that are not column names. */
const KEYWORDS = words("where from set join on using left right inner full cross natural as and or not select returning only lateral rows table values true false null new old excluded exists in is any all some found current_user session_user user current_role current_schema current_catalog");
/** A bracket after one of these is not a function call. */
const NOT_A_CALL = words("in exists and or not select where values row any all some as on set returning return query by if elsif then else when case from is distinct");
/** Calls that compute from what they are given. Any other function may read or write rows of its own. */
const SAFE_CALLS = words("now clock_timestamp statement_timestamp transaction_timestamp date_trunc timezone gen_random_uuid uuid_generate_v4 coalesce nullif greatest least lower upper trim btrim ltrim rtrim length substring replace concat round floor ceil abs count sum min max avg bool_and bool_or array_agg array_append array_remove json_agg jsonb_agg row_to_json to_json to_jsonb json_build_object jsonb_build_object jsonb_set numeric decimal varchar char character varying timestamp timestamptz time interval");
const BEFORE_A_VALUE = words("and or not where on when then else if elsif return select set by having");
const ARG_MODES = words("in out inout variadic");
/** A parameter that picks the tenant acted on. Matched anywhere in the name: one match too many costs a review only. */
const TENANT_PARAM = /tenant|org|team|workspace|account|company|companies/i;
/** Every token is held at once, many times the size of the text, so a long enough body ends the whole scan. */
export const MAX_BODY_LENGTH = 1_000_000;

/** SQL text kept in a string (EXECUTE, dblink_exec, cron.schedule): a write statement, not the word 'UPDATE' of TG_OP. */
function stringWrites(text: string): boolean {
  const w = text.toLowerCase().split(/[^a-z_]+/).filter(Boolean);
  // 'grant ' || role || ' to x' is a statement built in pieces; 'DELETE' alone is a value TG_OP gives.
  if (w.length > 1 && WRITE_VERBS.has(w[0]!)) return true;
  return w.some((a, i) => {
    const within = (word: string, from: number, to: number) => w.slice(i + from, i + to + 1).includes(word);
    if (a === "insert" || a === "merge") return w[i + 1] === "into";
    if (a === "delete") return w[i + 1] === "from";
    if (a === "truncate") return w[i + 1] !== undefined;
    if (a === "grant") return within("to", 2, 3) || within("on", 2, 4);
    return a === "update" && within("set", 2, 4);
  });
}

interface Tokens { toks: Tok[]; code: string; readable: boolean; stringWrite: boolean; mention: boolean }

const BLANKS = " \n\t\r";
const WORD_START = /[A-Za-z_]/;
const WORD_PART = /[A-Za-z0-9_$]/;
const OPERATOR_START = "=<>!~|&:+-*/%^@#?";
const OPERATOR_PART = "=<>!~|&:+*/%^@#?";

function tokenize(body: string): Tokens {
  const toks: Tok[] = [];
  const code: string[] = [];
  let readable = true;
  let stringWrite = false;
  let mention = false;
  let kept = 0;
  const blank = (from: number, to: number) => {
    code.push(body.slice(kept, from), " ".repeat(to - from));
    kept = to;
  };
  const n = body.length;
  const functionName = (t: Tok | undefined) => t !== undefined && (t.k === "qid" || (t.k === "id" && !BEFORE_A_VALUE.has(t.v)));
  const onlyBlanks = (from: number, to: number) => {
    for (let k = from; k < to; k++) if (!BLANKS.includes(body[k]!)) return false;
    return true;
  };
  // Turns `auth.uid()` into one CALLER token, and drops brackets, `(select …)` and a uuid or text cast around it.
  // Every pass that does not return removes tokens, so the total work is linear in the tokens pushed.
  const reduce = () => {
    for (;;) {
      const m = toks.length;
      const back = (k: number) => toks[m - k];
      const a = back(1);
      if (!a) return;
      const name = back(3);
      // Written as main's own pattern reads it: nothing inside `auth.uid` or `()`, and no schema before `auth`.
      if (a.v === ")" && back(2)?.v === "(" && back(2)!.e === a.s && (name?.v === "uid" || name?.v === "jwt") && name.k === "id"
        && back(4)?.v === "." && back(5)?.k === "id" && back(5)!.v === "auth" && back(5)!.e === back(4)!.s && back(4)!.e === name.s
        && back(6)?.v !== "." && onlyBlanks(name.e, back(2)!.s)) {
        mention = true;
        const s = back(5)!.s;
        toks.length = m - 5;
        // A JWT claim is a mention of the caller and never the caller's own id.
        toks.push({ k: name.v === "uid" ? "caller" : "other", v: `auth.${name.v}()`, s, e: a.e });
        continue;
      }
      const inner = back(2);
      if (a.v === ")" && inner?.k === "caller") {
        const bracketed = back(3)?.v === "(" && !functionName(back(4));
        const selected = back(3)?.v === "select" && back(4)?.v === "(" && !functionName(back(5));
        if (bracketed || selected) {
          toks.length = m - (bracketed ? 3 : 4);
          toks.push(inner);
          continue;
        }
      }
      if (a.k === "id" && (a.v === "uuid" || a.v === "text") && back(2)?.v === "::" && back(3)?.k === "caller") {
        toks.length = m - 2;
        continue;
      }
      return;
    }
  };

  let i = 0;
  while (i < n) {
    const c = body[i]!;
    let j = i + 1;
    if (BLANKS.includes(c)) {
      i = j;
    } else if (c === "-" && body[j] === "-") {
      while (j < n && body[j] !== "\n" && body[j] !== "\r") j++;
      blank(i, j);
      i = j;
    } else if (c === "/" && body[j] === "*") {
      let depth = 1;
      j = i + 2;
      while (j < n && depth > 0) {
        if (body[j] === "/" && body[j + 1] === "*") { depth++; j += 2; }
        else if (body[j] === "*" && body[j + 1] === "/") { depth--; j += 2; }
        else j++;
      }
      if (depth > 0) readable = false;
      blank(i, j);
      i = j;
    } else if (c === "'") {
      let end = -1;
      while (j < n) {
        if (body[j] === "\\") readable = false;
        if (body[j] !== "'") j++;
        else if (body[j + 1] === "'") j += 2;
        else { end = j++; break; }
      }
      if (end < 0) { readable = false; end = n; }
      const text = body.slice(i + 1, end);
      const message = toks.at(-2)?.k === "id" && toks.at(-2)!.v === "raise" && toks.at(-1)?.k === "id";
      if (!message && stringWrites(text)) stringWrite = true;
      blank(i + 1, end);
      toks.push({ k: "str", v: text, s: i, e: j });
      i = j;
    } else if (c === "$") {
      while (j < n && WORD_PART.test(body[j]!) && body[j] !== "$") j++;
      if (body[j] !== "$" || /[0-9]/.test(body[i + 1]!)) {
        toks.push({ k: "other", v: body.slice(i, j), s: i, e: j });
        i = j;
        continue;
      }
      const tag = body.slice(i, j + 1);
      const close = body.indexOf(tag, j + 1);
      if (close < 0) { readable = false; break; }
      const text = body.slice(j + 1, close);
      if (stringWrites(text)) stringWrite = true;
      blank(j + 1, close);
      toks.push({ k: "str", v: text, s: i, e: close + tag.length });
      i = close + tag.length;
    } else if (c === '"') {
      while (j < n && body[j] !== '"') j++;
      if (j >= n || body[j + 1] === '"') { readable = false; break; }
      // Kept apart from bare names, so "Auth" is not auth and a quoted keyword is not a keyword.
      toks.push({ k: "qid", v: body.slice(i + 1, j), s: i, e: j + 1 });
      i = j + 1;
    } else if (WORD_START.test(c)) {
      while (j < n && WORD_PART.test(body[j]!)) j++;
      toks.push({ k: "id", v: body.slice(i, j).toLowerCase(), s: i, e: j });
      reduce();
      i = j;
    } else if (/[0-9]/.test(c)) {
      while (j < n && /[0-9.eE]/.test(body[j]!)) j++;
      toks.push({ k: "num", v: body.slice(i, j), s: i, e: j });
      i = j;
    } else if ("(),;.[]".includes(c)) {
      toks.push({ k: "op", v: c, s: i, e: j });
      reduce();
      i = j;
    } else if (OPERATOR_START.includes(c)) {
      while (j < n && OPERATOR_PART.includes(body[j]!) && !(body[j] === "/" && body[j + 1] === "*")) j++;
      toks.push({ k: "op", v: body.slice(i, j), s: i, e: j });
      i = j;
    } else {
      readable = false;
      i = j;
    }
  }
  code.push(body.slice(kept));
  return { toks, code: code.join(""), readable, stringWrite, mention };
}

const opens = (t: Tok) => t.k === "op" && (t.v === "(" || t.v === "[");
const shuts = (t: Tok) => t.k === "op" && (t.v === ")" || t.v === "]");
const is = (t: Tok | undefined, v: string) => t !== undefined && t.k !== "str" && t.k !== "qid" && t.v === v;

/** Statements are cut at `;` outside brackets. Null when the brackets do not pair. */
function statements(toks: Tok[]): Tok[][] | null {
  const out: Tok[][] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    if (opens(t)) depth++;
    else if (shuts(t)) {
      if (--depth < 0) return null;
    } else if (depth === 0 && is(t, ";")) {
      out.push(toks.slice(start, i));
      start = i + 1;
    }
  }
  if (depth !== 0) return null;
  if (start < toks.length) out.push(toks.slice(start));
  return out;
}

/** Where the bracket opened at `open` closes, or -1. */
function closes(st: Tok[], open: number): number {
  let depth = 0;
  for (let j = open; j < st.length; j++) {
    if (opens(st[j]!)) depth++;
    else if (shuts(st[j]!) && --depth === 0) return j;
  }
  return -1;
}

/** The first bare word at the top level, from `from`, that is in the set. */
function topLevel(st: Tok[], from: number, set: Set<string>): number {
  let depth = 0;
  for (let i = from; i < st.length; i++) {
    const t = st[i]!;
    if (opens(t)) depth++;
    else if (shuts(t)) depth--;
    else if (depth === 0 && t.k === "id" && set.has(t.v)) return i;
  }
  return -1;
}

const hasWord = (st: Tok[], from: number, set: Set<string>) => st.some((t, i) => i >= from && t.k === "id" && set.has(t.v));

function callsOnlySafeFunctions(st: Tok[]): boolean {
  return st.every((t, i) => {
    const before = st[i - 1];
    if (!is(t, "(") || !before || (before.k !== "id" && before.k !== "qid")) return true;
    if (before.k === "qid") return false;
    if (NOT_A_CALL.has(before.v)) return true;
    return SAFE_CALLS.has(before.v) && (!is(st[i - 2], ".") || st[i - 3]?.v === "pg_catalog");
  });
}

/** Parameters and declared variables: names that are not columns. */
type Variables = Set<string>;

const isName = (t: Tok | undefined) => t !== undefined && (t.k === "qid" || (t.k === "id" && !KEYWORDS.has(t.v)));
const isColumnName = (t: Tok | undefined, vars: Variables) => isName(t) && !vars.has(t!.v.toLowerCase());

/** `t` or `s.t`, then an optional alias: the name a column may be qualified with, and the next index. */
function tableRef(st: Tok[], i: number): { table: string; next: number } | null {
  if (!isName(st[i])) return null;
  let table = st[i]!.v;
  let j = i + 1;
  if (is(st[j], ".") && isName(st[j + 1])) {
    // A visitor can make a table of any name in pg_temp.
    if (table.toLowerCase().startsWith("pg_temp")) return null;
    table = st[j + 1]!.v;
    j += 2;
  }
  const as = is(st[j], "as");
  if (as) j++;
  if (isName(st[j])) return { table: st[j]!.v, next: j + 1 };
  return as ? null : { table, next: j };
}

/** `col`, or `t.col` with `t` the statement's table. */
function column(atom: Tok[], table: string, vars: Variables): boolean {
  if (atom.length === 1) return isColumnName(atom[0], vars);
  // A qualifier can be a composite parameter or record, and the function's own name qualifies its parameters.
  return atom.length === 3 && isColumnName(atom[0], vars) && atom[0]!.v === table && is(atom[1], ".") && isColumnName(atom[2], vars);
}

/** `col = CALLER` or `CALLER = col`. */
function comparesCaller(atom: Tok[], table: string, vars: Variables): boolean {
  if (atom.at(-1)?.k === "caller" && is(atom.at(-2), "=")) return column(atom.slice(0, -2), table, vars);
  return atom[0]?.k === "caller" && is(atom[1], "=") && column(atom.slice(2), table, vars);
}

/** `col = 'literal'`, `col = true`, a bare `col`, or `col IN ('a', 'b')`. */
function namesRole(atom: Tok[], table: string, vars: Variables): boolean {
  if (is(atom.at(-2), "=") && (atom.at(-1)!.k === "str" || is(atom.at(-1), "true"))) return column(atom.slice(0, -2), table, vars);
  if (column(atom, table, vars)) return true;
  const at = atom.findIndex((t) => is(t, "in"));
  return at > 0 && column(atom.slice(0, at), table, vars) && is(atom[at + 1], "(") && is(atom.at(-1), ")")
    && atom.slice(at + 2, -1).every((t, k) => (k % 2 === 0 ? t.k === "str" : is(t, ",")));
}

/** The members of a WHERE that is a plain AND list without subqueries, or null. */
function andList(where: Tok[]): Tok[][] | null {
  const atoms: Tok[][] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < where.length; i++) {
    const t = where[i]!;
    if (opens(t)) depth++;
    else if (shuts(t)) depth--;
    else if (t.k === "id" && (SUBQUERY.has(t.v) || (depth === 0 && NOT_AN_AND_LIST.has(t.v)))) return null;
    else if (depth === 0 && is(t, "and")) {
      atoms.push(where.slice(start, i));
      start = i + 1;
    }
  }
  atoms.push(where.slice(start));
  return atoms;
}

/** Does this WHERE limit the statement's rows? */
type Rows = (atoms: Tok[][], table: string) => boolean;

const ownRows = (vars: Variables): Rows => (atoms, table) => atoms.some((a) => comparesCaller(a, table, vars));

/** The members `col = name` or `name = col` for the names wanted, as name and column. One walk, however many names. */
function compared(atoms: Tok[][], table: string, vars: Variables, wanted: Set<string>): { names: Set<string>; columns: Set<string> } {
  const names = new Set<string>();
  const columns = new Set<string>();
  const add = (name: Tok | undefined, col: Tok[]) => {
    if (name?.k !== "id" || !wanted.has(name.v) || !column(col, table, vars)) return;
    names.add(name.v);
    columns.add(col.at(-1)!.v.toLowerCase());
  };
  for (const a of atoms) {
    if (is(a.at(-2), "=")) add(a.at(-1), a.slice(0, -2));
    if (is(a[1], "=")) add(a[0], a.slice(2));
  }
  return { names, columns };
}

/** T1, from the write keyword to the end of the statement. */
function ownRowWrite(st: Tok[], at: number, vars: Variables, rows: Rows): boolean {
  const write = st.slice(at);
  let i = 1;
  const update = is(write[0], "update");
  if (!update) {
    if (!is(write[0], "delete") || !is(write[1], "from")) return false;
    i = 2;
  }
  if (is(write[i], "only")) i++;
  const ref = tableRef(write, i);
  if (!ref || !is(write[ref.next], update ? "set" : "where")) return false;
  if (hasWord(write, ref.next, T1_DENY) || !callsOnlySafeFunctions(write.slice(ref.next))) return false;
  const where = update ? topLevel(write, ref.next, WHERE) : ref.next;
  if (where < 0) return false;
  const returning = topLevel(write, where + 1, RETURNING);
  const atoms = andList(write.slice(where + 1, returning < 0 ? write.length : returning));
  return atoms !== null && rows(atoms, ref.table);
}

/** R1 over exactly these tokens. Under EXISTS, `underExists`, the row count is the answer. */
function ownRowSelect(st: Tok[], underExists: boolean, rows: Rows): boolean {
  if (!is(st[0], "select") || hasWord(st, 1, R1_DENY) || !callsOnlySafeFunctions(st)) return false;
  const from = topLevel(st, 1, FROM);
  if (from < 0 || (underExists && st.slice(0, from).some((t) => is(t, "(")))) return false;
  const ref = tableRef(st, from + 1);
  if (!ref || !is(st[ref.next], "where")) return false;
  const tail = topLevel(st, ref.next + 1, ENDS_A_WHERE);
  if (tail >= 0) {
    if (!TAIL.has(st[tail]!.v) || hasWord(st, tail, TAIL_DENY)) return false;
    if (underExists && (!EXISTS_TAIL.has(st[tail]!.v) || st.slice(tail).some((t) => is(t, "(")))) return false;
  }
  const atoms = andList(st.slice(ref.next + 1, tail < 0 ? st.length : tail));
  return atoms !== null && rows(atoms, ref.table);
}

/** R1 or R2 as a whole statement, returned or not. */
function ownRowRead(st: Tok[], rows: Rows): boolean {
  let s = is(st[0], "return") ? st.slice(is(st[1], "query") ? 2 : 1) : st;
  if (is(s[0], "(") && closes(s, 0) === s.length - 1) s = s.slice(1, -1);
  if (is(s[0], "select") && is(s[1], "exists") && is(s[2], "(") && closes(s, 2) === s.length - 1) return ownRowSelect(s.slice(3, -1), true, rows);
  return ownRowSelect(s, false, rows);
}

/** The tenant parameters the body uses outside its guard, by name, or any of them by position (`$1`). */
function usedTenants(toks: Tok[], guard: Tok[], tenants: string[]): string[] {
  const inGuard = new Set(guard);
  const used = new Set<string>();
  for (const t of toks) {
    if (inGuard.has(t)) continue;
    if (t.k === "other" && t.v.startsWith("$")) return tenants;
    if (t.k === "id" || t.k === "qid") used.add(t.v.toLowerCase());
  }
  return tenants.filter((name) => used.has(name));
}

const raises = (st: Tok[], at: number) => is(st[at], "then") && is(st[at + 1], "raise") && is(st[at + 2], "exception");

/** `IF auth.uid() IS NULL THEN RAISE EXCEPTION …`: stops a visitor and nobody else. */
const signedInTest = (st: Tok[]) => is(st[0], "if") && st[1]?.k === "caller" && is(st[2], "is") && is(st[3], "null") && raises(st, 4);

/** A parameter or declared variable, by name or by position (`$1`). */
const namesOne = (st: Tok[], vars: Variables) =>
  st.some((t) => ((t.k === "id" || t.k === "qid") && vars.has(t.v.toLowerCase())) || (t.k === "other" && t.v.startsWith("$")));

interface Guard {
  /** The parameters its WHERE compares with a column. */
  checked: Set<string>;
  /** The role is read from the caller's one row, and the guard names no parameter or variable. */
  callersRowAlone: boolean;
}

/** G1's opening statement. */
function roleGuard(st: Tok[], vars: Variables, args: Set<string>): Guard | null {
  if (!is(st[0], "if")) return null;
  const i = st[1]?.k === "caller" && is(st[2], "is") && is(st[3], "null") && is(st[4], "or") ? 5 : 1;
  if (!is(st[i], "not") || !is(st[i + 1], "exists") || !is(st[i + 2], "(")) return null;
  const close = closes(st, i + 2);
  if (close < 0 || !raises(st, close + 1)) return null;
  let checked = new Set<string>();
  let byId = false;
  const role: Rows = (atoms, table) => {
    const caller = atoms.filter((a) => comparesCaller(a, table, vars));
    if (caller.length === 0 || !atoms.some((a) => !comparesCaller(a, table, vars) && namesRole(a, table, vars))) return false;
    checked = compared(atoms, table, vars, args).names;
    byId = caller.some((a) => (a[0]!.k === "caller" ? a.at(-1)! : a.at(-3)!).v === "id");
    return true;
  };
  return ownRowSelect(st.slice(i + 3, close), true, role) ? { checked, callersRowAlone: byId && !namesOne(st, vars) } : null;
}

/** A statement that reads and writes nothing: END, RETURN, NULL, or RETURN of one value. */
const idle = (st: Tok[]) =>
  st.length === 0 || (st.length === 1 && (is(st[0], "end") || is(st[0], "return") || is(st[0], "null")))
  || (st.length === 2 && is(st[0], "return") && st[1]!.k !== "op" && st[1]!.k !== "other");

const endIf = (st: Tok[] | undefined) => st?.length === 2 && is(st[0], "end") && is(st[1], "if");

function writeHeads(st: Tok[]): number[] {
  const at: number[] = [];
  st.forEach((t, i) => {
    // `FOR UPDATE` and `FOR NO KEY UPDATE` lock rows and write none.
    if (t.k === "id" && WRITE_VERBS.has(t.v) && !(t.v === "update" && (is(st[i - 1], "for") || is(st[i - 1], "key")))) at.push(i);
  });
  return at;
}

/** `INTO` a name the guard checked gives it another value. */
function writesInto(st: Tok[], checked: Set<string>): boolean {
  let into = false;
  return st.some((t) => {
    if (is(t, "into")) into = true;
    else if (is(t, "from")) into = false;
    return into && t.k === "id" && checked.has(t.v);
  });
}

/** Rows limited by everything the guard checked, which the statement does not then change. */
function checkedRows(vars: Variables, checked: Set<string>, assigned: Tok[]): Rows {
  return (atoms, table) => {
    const found = compared(atoms, table, vars, checked);
    return checked.size > 0 && found.names.size === checked.size
      && !assigned.some((t) => (t.k === "id" || t.k === "qid") && found.columns.has(t.v.toLowerCase()));
  };
}

/** A write whose WHERE is limited by what the guard checked, with no checked name before it. */
function checkedWrite(st: Tok[], at: number, vars: Variables, checked: Set<string>): boolean {
  const where = topLevel(st, at, WHERE);
  const set = is(st[at], "update") && where > 0 ? st.slice(topLevel(st, at, SET), where) : [];
  return !namesOne(st.slice(0, at), checked) && !writesInto(st, checked) && ownRowWrite(st, at, vars, checkedRows(vars, checked, set));
}

const checkedRead = (st: Tok[], vars: Variables, checked: Set<string>) =>
  !writesInto(st, checked) && ownRowRead(st, checkedRows(vars, checked, []));

/** Statements that neither read nor write a table, and give no name a value. */
const harmless = (st: Tok[]) => idle(st) || is(st[0], "raise") || endIf(st) || (st.length === 2 && is(st[0], "end") && is(st[1], "loop"));

/** Whether every later statement that names what the guard checked is one of the forms read here, so none changes it. */
function checkedNamesStand(rest: Tok[][], vars: Variables, checked: Set<string>): boolean {
  return rest.every((st) => {
    if (!namesOne(st, checked) || harmless(st)) return true;
    const heads = writeHeads(st);
    if (heads.length === 0) return checkedRead(st, vars, checked) || (!writesInto(st, checked) && ownRowRead(st, ownRows(vars)));
    const at = heads[0]!;
    return heads.length === 1 && (checkedWrite(st, at, vars, checked)
      || (!namesOne(st.slice(0, at), checked) && !writesInto(st, checked) && ownRowWrite(st, at, vars, ownRows(vars))));
  });
}

const STARTS_A_STATEMENT = words("; begin then else loop");

interface Read {
  statements: Tok[][];
  vars: Variables;
  args: Set<string>;
  tenants: string[];
  /** Every declaration is plain or initialised with one token, so none of them runs anything. */
  plainDeclarations: boolean;
  hasHandler: boolean;
}

/** The statements after the declarations, or why the body goes to review unread. */
function readBody(toks: Tok[], fn: TemplateInput): Read | string {
  // `#variable_conflict use_variable` and the like change what a bare name means.
  if (toks[0]?.v.startsWith("#")) return "the body opens with a directive";
  let rest = statements(toks);
  if (!rest) return "brackets do not pair";
  const args = fn.argNames.map((a) => a.toLowerCase());
  // `IN p_who uuid` reaches here as a parameter called `in`, and `p_who` would pass for a column.
  if (fn.argNamesUnsure || args.some((a) => ARG_MODES.has(a) || !/^[a-z_][a-z0-9_$]*$/.test(a))) return "the parameter names are not known, or the function could not be read whole";
  const vars: Variables = new Set(args);
  let plainDeclarations = true;
  if (is(rest[0]?.[0], "declare")) {
    let k = 0;
    const first = rest[0]!.slice(1);
    for (;;) {
      const d = k === 0 ? first : rest[k]!;
      if (is(d[0], "begin")) break;
      if (d[0]?.k !== "id") return "a declaration could not be read";
      vars.add(d[0].v);
      const value = d.findIndex((t) => is(t, ":=") || is(t, "=") || is(t, "default"));
      // An alias is a second name for a parameter, and an assignment to it changes the parameter.
      if ((value >= 0 && d.length - value !== 2) || d.some((t) => is(t, "alias"))) plainDeclarations = false;
      if (++k >= rest.length) return "a declaration could not be read";
    }
    rest = rest.slice(k);
  }
  if (is(rest[0]?.[0], "begin")) rest[0] = rest[0]!.slice(1);
  let hasHandler = false;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    // auth.uid() reads a session setting, so a body that sets one, or may, is not judged. A function name can be quoted,
    // and `U&"…"` can spell it in escapes.
    if ((t.k === "id" || t.k === "qid") && t.v === "set_config") return "the body changes a session setting";
    if (t.k === "qid" && is(toks[i - 1], "&") && is(toks[i - 2], "u")) return "the body holds a name written in escapes";
    if (t.k !== "id") continue;
    if (t.v === "execute") return "the body runs a statement built at run time, which can change a session setting";
    if (t.v === "declare" && i > 0) return "a nested block declares variables";
    if (t.v === "exception" && !is(toks[i - 1], "raise")) hasHandler = true;
    if ((t.v === "set" || t.v === "reset") && (i === 0 || STARTS_A_STATEMENT.has(toks[i - 1]!.v))) {
      return "the body changes a session setting";
    }
  }
  return { statements: rest, vars, args: new Set(args), tenants: args.filter((a) => TENANT_PARAM.test(a)), plainDeclarations, hasHandler };
}

const TOO_LONG = `the body is longer than ${MAX_BODY_LENGTH.toLocaleString("en-US")} characters and was not read`;

export function checkTemplates(fn: TemplateInput): TemplateCheck {
  const text = fn.rawBody ?? fn.body;
  if (text.length > MAX_BODY_LENGTH) {
    const unprovenWrite = WRITE_WORD.test(text);
    // `code` is the body as fed, so the classifier's textual rule for an id parameter answers as it did before.
    return { code: fn.body, mentionsCaller: false, proven: false, unprovenWrite, why: unprovenWrite ? TOO_LONG : "", tooLong: true };
  }
  const { toks, code, readable, stringWrite, mention } = tokenize(text);
  const read = readable ? readBody(toks, fn) : "the body could not be read to the end";
  if (typeof read === "string") {
    // Where the tokens stop early, a write can hide in what was not read, so the words of the whole body decide.
    const unprovenWrite = stringWrite || writeHeads(toks).length > 0 || (!readable && WRITE_WORD.test(text));
    return { code, mentionsCaller: mention, proven: false, unprovenWrite, why: unprovenWrite ? read : "" };
  }
  const { statements: body, vars, args, tenants, plainDeclarations, hasHandler } = read;

  /** A role guard stands first. */
  let guarded = false;
  /** What a guard checked, where each later statement has to be limited by it. */
  let checked: Set<string> | null = null;
  let leading = true;
  let untiedGuard = false;
  let proven = true;
  let why = stringWrite ? "a write stands in a string and was not read" : "";
  for (let k = 0; k < body.length; k++) {
    const st = body[k]!;
    if (leading && endIf(body[k + 1])) {
      const guard = plainDeclarations && !hasHandler ? roleGuard(st, vars, args) : null;
      if (guard) untiedGuard = usedTenants(toks, st, tenants).some((name) => !guard.checked.has(name));
      if (guard && !untiedGuard) {
        guarded = true;
        leading = false;
        k++;
        const rest = body.slice(k + 1);
        // No later statement picks anything with a value the caller sent, or the role is the caller's and no tenant's.
        if (guard.callersRowAlone || !rest.some((later) => namesOne(later, vars))) break;
        checked = checkedNamesStand(rest, vars, guard.checked) ? guard.checked : new Set();
        continue;
      }
      if (signedInTest(st)) {
        k++;
        continue;
      }
    }
    leading = false;
    const heads = writeHeads(st);
    if (heads.length === 0) {
      if (!idle(st) && !ownRowRead(st, ownRows(vars)) && !(checked && (harmless(st) || checkedRead(st, vars, checked)))) proven = false;
    } else if (heads.length === 1 && (ownRowWrite(st, heads[0]!, vars, ownRows(vars)) || (checked && checkedWrite(st, heads[0]!, vars, checked)))) {
      // Words before the write (`IF x THEN`) do not widen it, but the statement is then more than the pattern.
      if (heads[0] !== 0) proven = false;
    } else {
      const guard = checked ? "the role check that stands first does not limit it"
        : untiedGuard ? "the role check that stands first does not name every tenant the body then uses" : "no role guard stands first";
      why ||= `the ${st[heads[0]!]!.v.toUpperCase()} is not limited to the caller's own rows by its WHERE, and ${guard}`;
    }
  }
  const unprovenWrite = why !== "";
  // A body that does nothing, or never names the caller, has nothing that ties it to one.
  // A declaration that is more than one token runs before every statement, and no pattern has read it.
  if (unprovenWrite || !mention || (!guarded && (!plainDeclarations || body.every(idle)))) proven = false;
  return { code, mentionsCaller: mention, proven, unprovenWrite, why };
}
