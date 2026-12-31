// GitLab #1245: does a SECURITY DEFINER body constrain its caller, or only mention auth.uid()/auth.jwt()?
// The body is read as tokens, so a comment or a string holds no reference, and then in execution order. A read or a
// write counts as constrained in two ways: its own WHERE ties its rows to the caller on every OR arm, or an earlier IF
// stopped everyone who failed a check of the caller. Whatever does not read as one of those is unproved, and so is a
// body that names no caller at all: there the reader is not asked, and any word that writes puts the body up for review.

interface CallerCheckInput {
  name: string;
  argNames: readonly string[];
  exposedTo: readonly string[];
  body: string;
  /** Which parameter names stand for a row, a tenant or an account. */
  isIdName: (name: string) => boolean;
  /** Accept a function given auth.uid() as the check itself, as in `IF NOT is_admin(auth.uid()) THEN RAISE`. */
  acceptHelpers: boolean;
}

export interface CallerCheck {
  /** auth.uid()/auth.jwt() appears in code, not in a comment or a string. */
  mentionsCaller: boolean;
  /** The body's code on one line, without comments, casts and the text of its strings. */
  code: string;
  /** Something is constrained by the caller, and nothing is read, returned or written outside a constraint. */
  proven: boolean;
  /** The body writes or grants something, and it is not shown that a caller check covers it. */
  unprovenWrite: boolean;
}

type Kind = "word" | "name" | "string" | "number" | "param" | "caller" | "sign";
interface Token {
  kind: Kind;
  text: string;
  /** For an opening bracket, CASE or BEGIN: how many tokens on its partner is. */
  span?: number;
}
type Tokens = readonly Token[];
/**
 * caller: is the caller's id. derived: a column of the caller's own rows. held: the same, from a query that also asks for
 * something else (a role, a tenant), so finding a row says more than "signed in". solid: a count or a yes/no of that kind,
 * never NULL. own: from the caller's rows, but says nothing about what the caller may do. stored: a column of a table, read
 * without a constraint. tainted: anything else read without one. param: under the caller's control.
 */
type Known = "caller" | "derived" | "held" | "solid" | "own" | "stored" | "tainted" | "param";
type Source = Exclude<Known, "stored" | "tainted" | "param"> | "link";
/** scoped: every row is the caller's. narrowed: scoped, and the query asks for something besides the caller. */
type Outcome = "narrowed" | "scoped" | "neutral" | "open";

interface State {
  guarded: boolean;
  /** auth.uid() is known not to be NULL, so `x <> auth.uid()` does stop a caller who is not x. */
  nonNull: boolean;
  vars: Map<string, Known>;
  /** Table names and aliases whose rows are already the caller's, for a subquery inside that query. */
  links: Set<string>;
  /** The tables in reach by name, and whether their columns hold what a table stores rather than what the caller sent. */
  tables: Map<string, boolean>;
  /** WITH queries: whether every row is the caller's, and whether every column is stored. */
  ctes: Map<string, Pick<Relation, "scoped" | "stored">>;
}

interface Relation { name: string; scoped: boolean; stored: boolean; on: Tokens; outer: boolean; joined: boolean }

type Node =
  | { type: "leaf"; tokens: Tokens; declares: boolean }
  | { type: "if"; operand?: Tokens; branches: { cond?: Tokens; body: Node[] }[] }
  | { type: "block"; body: Node[]; handlers: Node[][] }
  | { type: "loop"; header: Tokens; body: Node[] };

class Unreadable extends Error {}

const MAX_NESTING = 100;
const WORK_PER_TOKEN = 400;
// Room for a short body with a few nested subqueries, each of which is read more than once.
const WORK_BASE = 200_000;
// Copying one entry of a map costs about this many token steps.
const COPY_WORK = 8;
const WRITE_TEXT = /\b(update|insert\s+into|delete\s+from|grant)\b/i;
// main's rule for a mention of the caller. A body it does not match is never cleared.
const CALLER_TEXT = /auth\.(uid|jwt)\s*\(\)/i;
const words = (list: string): Set<string> => new Set(list.split(" "));
const JOIN_WORDS = words("natural inner left right full cross outer");
const OUTER_WORDS = words("left right full");
const COMPARISONS = words("= <> != < > <= >=");
// Functions that hand back only what they are given, and the words that can stand before a bracket.
const PLAIN_CALLS = words("and or not in as on any all some exists values over filter then else when case select from where by distinct is like ilike between using union intersect except coalesce nullif greatest least now count sum min max avg bool_or bool_and every lower upper trim btrim ltrim rtrim length substring substr left right concat concat_ws replace split_part md5 round floor ceil abs mod date_trunc extract to_char to_jsonb to_json row_to_json json_build_object jsonb_build_object json_build_array jsonb_build_array json_agg jsonb_agg json_object_agg jsonb_object_agg array_agg string_agg array_length cardinality format row array cast row_number rank dense_rank gen_random_uuid interval");

// PostgreSQL's own functions on arrays, JSON and text compare the caller with what they are given; they look nothing up.
const BUILT_IN = /^(array|json|text|uuid|regexp|string|starts_with|pg_|like|hash|to_|set_config|current_setting|encode|decode|digest)/;
// Words that stand where a column could and are none.
const NOT_COLUMNS = words("true false null default array row case not user current_user session_user current_role current_date current_time current_timestamp localtime localtimestamp");

// ---------------------------------------------------------------- tokens

const BLANK = /\s+|--[^\n\r]*/y;
const WORD = /[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*/y;
const NUMBER = /\d[\w.]*|\.\d[\w]*/y;
const DOLLAR_TAG = /\$(?:[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*)?\$/y;
const POSITIONAL = /\$\d+/y;
const SIGN = /:=|::|<>|!=|<=|>=|=>|->>|->|#>>|#>|\|\||<<|>>|[^\s]/y;

function tokenize(text: string): Token[] {
  const out: Token[] = [];
  let at = 0;
  const take = (pattern: RegExp): string | undefined => {
    pattern.lastIndex = at;
    const hit = pattern.exec(text)?.[0];
    if (hit !== undefined) at += hit.length;
    return hit;
  };
  // Past the quote that closes the run opened just before `at`; a doubled quote stays inside.
  const quoted = (quote: string, escapes: boolean): string => {
    const start = at;
    for (; at < text.length; at++) {
      if (escapes && text[at] === "\\") at++;
      else if (text[at] === quote) {
        if (text[at + 1] !== quote) return text.slice(start, at++);
        at++;
      }
    }
    throw new Unreadable();
  };
  while (at < text.length) {
    if (take(BLANK) !== undefined) continue;
    if (text.startsWith("/*", at)) {
      let depth = 0;
      do {
        if (at >= text.length) throw new Unreadable();
        if (text.startsWith("/*", at)) { depth++; at += 2; }
        else if (text.startsWith("*/", at)) { depth--; at += 2; }
        else at++;
      } while (depth > 0);
      continue;
    }
    const word = take(WORD);
    if (word !== undefined) {
      if (text[at] === "'" && /^[ebxn]$/i.test(word)) { at++; out.push({ kind: "string", text: quoted("'", /^e$/i.test(word)) }); }
      else out.push({ kind: "word", text: word.toLowerCase() });
      continue;
    }
    const number = take(NUMBER);
    if (number !== undefined) { out.push({ kind: "number", text: number }); continue; }
    if (text[at] === "'") { at++; out.push({ kind: "string", text: quoted("'", false) }); continue; }
    if (text[at] === '"') { at++; out.push({ kind: "name", text: quoted('"', false).toLowerCase() }); continue; }
    const tag = take(DOLLAR_TAG);
    if (tag !== undefined) {
      const close = text.indexOf(tag, at);
      if (close < 0) throw new Unreadable();
      out.push({ kind: "string", text: text.slice(at, close) });
      at = close + tag.length;
      continue;
    }
    const positional = take(POSITIONAL);
    if (positional !== undefined) { out.push({ kind: "param", text: positional }); continue; }
    out.push({ kind: "sign", text: take(SIGN)! });
  }
  return out;
}

// auth.uid() and auth.jwt() become one token each, and `::type` is dropped: a cast changes no identity.
function normalize(raw: Tokens): Token[] {
  const out: Token[] = [];
  for (let i = 0; i < raw.length; i++) {
    const call = raw[i + 2]?.text;
    if (isName(raw[i]) && raw[i]!.text === "auth" && raw[i + 1]?.text === "." && (call === "uid" || call === "jwt") && raw[i + 3]?.text === "(" && raw[i + 4]?.text === ")") {
      out.push({ kind: "caller", text: call });
      i += 4;
      continue;
    }
    if (isSign(raw[i], "::")) {
      i++;
      while (isSign(raw[i + 1], ".")) i += 2;
      if (raw[i + 1]?.kind === "word" && (raw[i + 1]!.text === "precision" || raw[i + 1]!.text === "varying")) i++;
      if (isSign(raw[i + 1], "(")) { while (i + 1 < raw.length && !isSign(raw[i], ")")) i++; }
      if ((isWord(raw[i + 1], "with") || isWord(raw[i + 1], "without")) && isWord(raw[i + 2], "time")) i += 3;
      while (isSign(raw[i + 1], "[")) { while (i + 1 < raw.length && !isSign(raw[i], "]")) i++; }
      continue;
    }
    out.push(raw[i]!);
  }
  return out;
}

const isSetWord = (token: Token): boolean => isWord(token, "union") || isWord(token, "intersect") || isWord(token, "except");
/** Read from a table without a constraint, so not to be handed back. */
const isRead = (known: Known | undefined): boolean => known === "tainted" || known === "stored";
const isScoped = (outcome: Outcome): boolean => outcome === "scoped" || outcome === "narrowed";
const isWord = (token: Token | undefined, text: string): boolean => token?.kind === "word" && token.text === text;
const isSign = (token: Token | undefined, text: string): boolean => token?.kind === "sign" && token.text === text;
const isName = (token: Token | undefined): boolean => token?.kind === "word" || token?.kind === "name";
const opens = (token: Token): boolean => isSign(token, "(") || isSign(token, "[") || isWord(token, "case");
const closes = (token: Token): boolean => isSign(token, ")") || isSign(token, "]") || isWord(token, "end");

/**
 * Gives each opening bracket the way to its partner, so that no later step scans for it. Every recursion over an
 * expression goes one bracket deeper, so the nesting limit here also bounds the call stack.
 */
function pair(tokens: Tokens): void {
  const open: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!;
    const ended = isWord(tokens[i - 1], "end");
    if (opens(token) ? !(ended && token.text === "case") : isWord(token, "begin")) {
      if (open.push(i) > MAX_NESTING) throw new Unreadable();
      continue;
    }
    if (!closes(token)) continue;
    const top = open.length > 0 ? tokens[open.at(-1)!]! : undefined;
    if (token.text === "end") {
      // END IF and END LOOP close a statement that opens nothing here.
      if (top?.kind !== "word" || isWord(tokens[i + 1], "if") || isWord(tokens[i + 1], "loop")) continue;
    } else if (!isSign(top, token.text === ")" ? "(" : "[")) throw new Unreadable();
    top!.span = i - open.pop()!;
  }
  if (open.some((i) => tokens[i]!.kind === "sign")) throw new Unreadable();
}

/** Whether `tokens[i]` starts a statement that writes, wherever it stands: a row lock and ON CONFLICT DO UPDATE do not. */
function writesAt(tokens: Tokens, i: number): boolean {
  const token = tokens[i]!;
  const next = tokens[i + 1];
  if (token.kind !== "word" || isSign(tokens[i - 1], ".")) return false;
  if (token.text === "grant") return true;
  if (token.text === "insert" || token.text === "merge") return isWord(next, "into");
  if (token.text === "delete") return isWord(next, "from");
  return token.text === "update" && isName(next) && !["set", "of", "nowait", "skip"].includes(next!.text) && !["for", "key", "do"].includes(tokens[i - 1]?.text ?? "");
}

// ---------------------------------------------------------------- statements

function parse(tokens: Tokens): Node[] {
  let at = 0;
  const until = (stop: (token: Token) => boolean): Tokens => {
    const start = at;
    for (let depth = 0; at < tokens.length; at++) {
      const token = tokens[at]!;
      if (depth === 0 && stop(token)) return tokens.slice(start, at);
      if (opens(token)) depth++;
      else if (closes(token) && --depth < 0) throw new Unreadable();
    }
    return tokens.slice(start);
  };
  const expect = (text: string): void => { if (!isWord(tokens[at++], text)) throw new Unreadable(); };
  const endStatement = (): void => { until((t) => isSign(t, ";")); at++; };
  const branches = (first: string, next: readonly string[], depth: number, operand?: Tokens): Node => {
    const found: { cond?: Tokens; body: Node[] }[] = [];
    let word = first;
    do {
      expect(word);
      const cond = until((t) => isWord(t, "then"));
      expect("then");
      found.push({ cond, body: sequence([...next, "else", "end"], depth) });
      word = tokens[at]?.text ?? "";
    } while (next.includes(word));
    if (word === "else") { at++; found.push({ body: sequence(["end"], depth) }); }
    else found.push({ body: [] });
    expect("end");
    // END CASE closes the statement; it opens no expression.
    if (isWord(tokens[at], "case")) at++;
    endStatement();
    return { type: "if", operand, branches: found };
  };
  const sequence = (stops: readonly string[], depth: number): Node[] => {
    if (depth > MAX_NESTING) throw new Unreadable();
    const nodes: Node[] = [];
    while (at < tokens.length) {
      const token = tokens[at]!;
      if (token.kind === "word" && stops.includes(token.text)) return nodes;
      if (isSign(token, ";")) { at++; continue; }
      if (isSign(token, "<<")) { at += 3; continue; }
      if (isWord(token, "declare")) {
        at++;
        while (at < tokens.length && !isWord(tokens[at], "begin")) {
          nodes.push({ type: "leaf", declares: true, tokens: until((t) => isSign(t, ";")) });
          at++;
        }
        continue;
      }
      if (isWord(token, "begin")) {
        at++;
        if (isWord(tokens[at], "atomic")) at++;
        const body = sequence(["exception", "end"], depth + 1);
        const handlers: Node[][] = [];
        if (isWord(tokens[at], "exception")) {
          at++;
          while (isWord(tokens[at], "when")) {
            until((t) => isWord(t, "then"));
            expect("then");
            handlers.push(sequence(["when", "end"], depth + 1));
          }
        }
        expect("end");
        endStatement();
        nodes.push({ type: "block", body, handlers });
        continue;
      }
      if (isWord(token, "if")) { nodes.push(branches("if", ["elsif", "elseif"], depth + 1)); continue; }
      if (isWord(token, "case")) {
        at++;
        const operand = until((t) => isWord(t, "when"));
        nodes.push(branches("when", ["when"], depth + 1, operand.length > 0 ? operand : undefined));
        continue;
      }
      if (token.kind === "word" && ["loop", "while", "for", "foreach"].includes(token.text)) {
        const header = until((t) => isWord(t, "loop"));
        expect("loop");
        const body = sequence(["end"], depth + 1);
        expect("end");
        endStatement();
        nodes.push({ type: "loop", header, body });
        continue;
      }
      nodes.push({ type: "leaf", declares: false, tokens: until((t) => isSign(t, ";")) });
      at++;
    }
    if (stops.length > 0) throw new Unreadable();
    return nodes;
  };
  return sequence([], 0);
}

// ---------------------------------------------------------------- analysis

const isQuery = (tokens: Tokens): boolean => tokens[0]?.kind === "word" && ["select", "with", "values", "table"].includes(tokens[0].text);

function analyse(input: CallerCheckInput, tokens: Tokens): Pick<CallerCheck, "proven" | "unprovenWrite"> {
  const params = new Set(input.argNames.map((n) => n.toLowerCase()));
  const functionName = input.name.toLowerCase();
  // EXECUTE runs SQL kept in strings, and so do the dblink and pg_cron functions.
  const dynamic = tokens.some((t) => t.kind === "word" && /^(execute$|dblink|cron$)/.test(t.text));
  const result = { proof: false, open: false, unprovenWrite: false };
  /** The writes and the strings the walk below has judged. */
  const judged = new Set<Token>();

  // Client SQL is read again at each level it is nested, so the work is counted and a body that costs more is unproved.
  let work = WORK_BASE + tokens.length * WORK_PER_TOKEN;
  const spend = (amount: number): void => { if ((work -= amount + 1) < 0) throw new Unreadable(); };

  // --- token helpers

  /** A copy of part of a list, which costs its length. */
  const cut = (t: Tokens, from: number, to = t.length): Tokens => {
    const part = t.slice(from, to);
    spend(part.length);
    return part;
  };
  const closing = (t: Tokens, open: number): number => {
    const at = open + (t[open]?.span ?? t.length);
    if (at >= t.length) throw new Unreadable();
    return at;
  };
  const strip = (t: Tokens): Tokens => {
    while (isSign(t[0], "(")) {
      spend(t.length);
      if (closing(t, 0) !== t.length - 1) break;
      t = cut(t, 1, -1);
    }
    return t;
  };
  /** The index of each top-level token `match` accepts. */
  const topLevel = (t: Tokens, match: (token: Token, i: number) => boolean): number[] => {
    const found: number[] = [];
    let i = 0;
    for (; i < t.length; i++) {
      spend(1);
      if (match(t[i]!, i)) found.push(i);
      if (opens(t[i]!)) i = closing(t, i);
    }
    return found;
  };
  const splitAt = (t: Tokens, match: (token: Token) => boolean): Tokens[] => {
    const at = topLevel(t, match);
    if (at.length === 0) return [t];
    return [...at, t.length].map((end, n) => cut(t, n === 0 ? 0 : at[n - 1]! + 1, end));
  };
  const commas = (t: Tokens): Tokens[] => splitAt(t, (x) => isSign(x, ","));
  /** Every subquery not inside another one. */
  const subqueries = (t: Tokens): Tokens[] => {
    spend(t.length);
    const found: Tokens[] = [];
    for (let i = 0; i < t.length; i++) {
      if (!isSign(t[i], "(") || !isQuery(t[i + 1] ? [t[i + 1]!] : [])) continue;
      const end = closing(t, i);
      found.push(cut(t, i + 1, end));
      i = end;
    }
    return found;
  };
  const clone = (st: State): State => {
    spend(COPY_WORK * (st.vars.size + st.links.size + st.tables.size + st.ctes.size));
    return { ...st, vars: new Map(st.vars), links: new Set(st.links), tables: new Map(st.tables), ctes: new Map(st.ctes) };
  };

  // --- expressions

  /** The name an operand such as `v`, `rec.field` or `this_function.param` reads, and how many tokens it takes. */
  const reference = (t: Tokens): { base: string; qualified: boolean; length: number } | undefined => {
    if (!isName(t[0])) return undefined;
    let i = 0;
    if (t[0]!.text === functionName && isSign(t[1], ".") && isName(t[2])) i = 2;
    const qualified = isSign(t[i + 1], ".") && isName(t[i + 2]);
    return { base: t[i]!.text, qualified, length: i + (qualified ? 3 : 1) };
  };
  const isParam = (st: State, t: Tokens): boolean => {
    if (t.length === 1 && t[0]!.kind === "param") return !st.vars.has(t[0]!.text);
    const ref = reference(t);
    if (!ref || ref.length !== t.length) return false;
    const known = st.vars.get(ref.base);
    if (known !== undefined) return known === "param";
    // `t.tenant_id` is a column even where a parameter is called tenant_id; `tenant_id` alone may be either.
    return params.has(ref.base);
  };
  /** Whether any part of `t` reads one of `kinds`. */
  const mentions = (st: State, t: Tokens, kinds: readonly Known[]): boolean => {
    spend(t.length);
    return t.some((token, i) => {
      if (token.kind === "caller") return kinds.includes("caller");
      if (token.kind === "param") return kinds.includes(st.vars.get(token.text) ?? "param");
      if (!isName(token) || (isSign(t[i - 1], ".") && t[i - 2]?.text !== functionName)) return false;
      const known = st.vars.get(token.text) ?? (params.has(token.text) && !(isSign(t[i + 1], ".") && token.text !== functionName) ? "param" : undefined);
      return known !== undefined && kinds.includes(known);
    });
  };
  const DATA = ["derived", "held", "solid", "own"] as const;

  /** What a value comes from, when that is the caller. */
  const source = (raw: Tokens, st: State): Source | undefined => {
    const t = strip(raw);
    if (isQuery(t)) {
      const parts = clauses(t);
      if (isWord(t[0], "select") && parts.select && Object.keys(parts).length === 1) return source(unalias(parts.select), st);
      return isScoped(query(t, st)) && storedOutput(t, st, 1) ? "derived" : undefined;
    }
    if (isWord(t[0], "cast") && isSign(t[1], "(") && closing(t, 1) === t.length - 1) {
      const as = topLevel(cut(t, 2, -1), (x) => isWord(x, "as")).at(-1);
      return as === undefined ? undefined : source(cut(t, 2, 2 + as), st);
    }
    // The same text in another case is the same value.
    if ((isWord(t[0], "lower") || isWord(t[0], "upper") || isWord(t[0], "btrim")) && isSign(t[1], "(") && closing(t, 1) === t.length - 1) return source(cut(t, 2, -1), st);
    let kind: Source | undefined;
    let length = 1;
    if (t[0]?.kind === "caller") kind = "caller";
    else if (t[0]?.kind === "param") {
      const known = st.vars.get(t[0].text);
      if (known === "caller") kind = known;
    } else {
      if (helperCall(t, st)) return "solid";
      const ref = reference(t);
      if (!ref) return undefined;
      length = ref.length;
      const known = st.vars.get(ref.base);
      if (known !== undefined && known !== "stored" && known !== "tainted" && known !== "param") kind = known;
      else if (known === undefined && ref.qualified && st.links.has(ref.base)) kind = "link";
    }
    return isPath(t, length) ? kind : undefined;
  };
  /** Whether only a JSON path follows. user_metadata is excluded: the signed-in user can write it. */
  const isPath = (t: Tokens, from: number): boolean => {
    for (let i = from; i < t.length; i += 2) {
      if (!["->", "->>", "#>", "#>>"].includes(t[i]!.text) || !["string", "number"].includes(t[i + 1]?.kind ?? "")) return false;
      if (/user_meta/i.test(t[i + 1]!.text)) return false;
    }
    return true;
  };
  /** An output item without the name it is given. */
  const unalias = (t: Tokens): Tokens => {
    if (t.length > 2 && isWord(t.at(-2), "as")) return cut(t, 0, -2);
    return t.length > 1 && isName(t.at(-1)) && (isName(t.at(-2)) || t.at(-2)!.kind === "caller" || isSign(t.at(-2), ")")) ? cut(t, 0, -1) : t;
  };
  const items = (select: Tokens | undefined): Tokens[] => commas(select && isWord(select[0], "distinct") ? cut(select, 1) : select ?? []).map(unalias);

  /**
   * Whether `raw` is a value a table holds. Only such a value says something when it equals the caller's: whatever a
   * parameter, or a row made from one, holds is the caller's to choose. So this names what counts, and no more.
   */
  const stored = (raw: Tokens, st: State): boolean => {
    const t = strip(raw);
    if (isWord(t[0], "select")) {
      const c = clauses(t);
      if (!c.from) return Object.keys(c).length === 1 && stored(unalias(c.select ?? []), st);
      if (!storedOutput(t, st, 1)) return false;
      const inner = within(st, relations(c.from, st));
      return c.where !== undefined && conjuncts(c.where).some((f) => asks(f, inner, new Set()));
    }
    if ((isWord(t[0], "lower") || isWord(t[0], "upper") || isWord(t[0], "btrim")) && isSign(t[1], "(") && closing(t, 1) === t.length - 1) return stored(cut(t, 2, -1), st);
    const ref = reference(t);
    if (!ref || !isPath(t, ref.length)) return false;
    const known = st.vars.get(ref.base);
    if (known !== undefined) return known === "stored";
    if (ref.qualified) return st.tables.get(ref.base) ?? ref.base === "old";
    return !params.has(ref.base) && !NOT_COLUMNS.has(ref.base) && st.tables.size > 0 && [...st.tables.values()].every(Boolean);
  };
  /** Whether every column a SELECT gives is a stored value, the caller's own, or a constant. */
  const storedOutput = (t: Tokens, outer: State, columns?: number): boolean => {
    const { main, st } = withList(strip(t), outer);
    const c = clauses(main);
    if (!isWord(main[0], "select") || splitAt(main, isSetWord).length > 1) return false;
    const rels = relations(c.from ?? [], st);
    const inner = within(st, rels);
    const list = items(c.select);
    if (columns !== undefined && list.length !== columns) return false;
    return list.every((item) => storedItem(item, rels, inner, columns === undefined));
  };
  const storedItem = (item: Tokens, rels: readonly Relation[], inner: State, constants: boolean): boolean => {
    if (isSign(item.at(-1), "*")) return item.length === 1 ? rels.length > 0 && rels.every((x) => x.stored) : item.length === 3 && inner.tables.get(item[0]!.text) === true;
    if (item.length === 1 && (item[0]!.kind === "number" || item[0]!.kind === "string")) return constants;
    const from = source(item, inner);
    return from === "caller" || from === "derived" || from === "held" || stored(item, inner);
  };
  /** The state inside a query over `rels`. */
  const within = (st: State, rels: readonly Relation[]): State => {
    const inner = clone(st);
    for (const x of rels) { inner.links.delete(x.name); inner.tables.set(x.name, x.stored); }
    return inner;
  };
  const callName = (t: Tokens): { name: string; open: number } | undefined => {
    const open = isSign(t[1], "(") ? 1 : isSign(t[1], ".") && isSign(t[3], "(") ? 3 : -1;
    return open > 0 && isName(t[0]) && isName(t[open - 1]) ? { name: t[open - 1]!.text, open } : undefined;
  };
  const helperCall = (t: Tokens, st: State): boolean => {
    const call = input.acceptHelpers ? callName(t) : undefined;
    if (!call || PLAIN_CALLS.has(call.name) || BUILT_IN.test(call.name) || t[0]!.text === "pg_catalog" || closing(t, call.open) !== t.length - 1) return false;
    return commas(cut(t, call.open + 1, -1)).some((arg) => arg.length > 0 && source(arg, st) === "caller");
  };

  interface Comparison { op: string; left: Tokens[]; right: Tokens[] }
  const comparison = (t: Tokens): Comparison | undefined => {
    const at = topLevel(t, (x) => (x.kind === "sign" && COMPARISONS.has(x.text)) || isWord(x, "in") || isWord(x, "is"))[0];
    if (at === undefined || at === 0) return undefined;
    const rest = cut(t, at + 1);
    if (isWord(t[at], "is")) {
      const not = isWord(rest[0], "not") ? 1 : 0;
      if (!isWord(rest[not], "distinct") || !isWord(rest[not + 1], "from")) return undefined;
      return { op: not ? "same" : "distinct", left: [cut(t, 0, at)], right: [cut(rest, not + 2)] };
    }
    if (isWord(t[at], "in")) {
      const not = isWord(t[at - 1], "not");
      const list = strip(rest);
      return { op: not ? "<>" : "=", left: [cut(t, 0, not ? at - 1 : at)], right: isQuery(list) ? [list] : commas(list) };
    }
    const op = t[at]!.text === "!=" ? "<>" : t[at]!.text;
    const all = isWord(rest[0], "all");
    if (all || isWord(rest[0], "any") || isWord(rest[0], "some")) {
      if (op !== (all ? "<>" : "=")) return undefined;
      return { op, left: [cut(t, 0, at)], right: [cut(rest, 1)] };
    }
    return { op, left: [cut(t, 0, at)], right: [rest] };
  };

  // `expr` is known to be `value`, or, with `maybe`, known only not to be the opposite (so it may be NULL).
  type Truth = { value: boolean; maybe: boolean };
  const HOLDS: Truth = { value: true, maybe: false };
  /** The parts of a condition, and whether all of them hold or only one of them must. */
  const parts = (raw: Tokens, truth: Truth): { t: Tokens; truth: Truth; arms?: Tokens[]; every: boolean } => {
    let t = strip(raw);
    for (;;) {
      const or = splitAt(t, (x) => isWord(x, "or"));
      if (or.length > 1) return { t, truth, arms: or, every: !truth.value };
      const and = splitAt(t, (x) => isWord(x, "and"));
      if (and.length > 1) return { t, truth, arms: and, every: truth.value };
      if (isWord(t[0], "not")) {
        let nots = 1;
        while (isWord(t[nots], "not")) { spend(1); nots++; }
        t = strip(cut(t, nots));
        truth = { value: truth.value === (nots % 2 === 0), maybe: truth.maybe };
        continue;
      }
      const is = topLevel(t, (x) => isWord(x, "is"))[0];
      const not = is !== undefined && isWord(t[is + 1], "not");
      const literal = is === undefined ? undefined : t[is + (not ? 2 : 1)]?.text;
      if (is !== undefined && t.length === is + (not ? 3 : 2) && (literal === "true" || literal === "false")) {
        const holds = truth.value !== not;
        truth = { value: (literal === "true") === holds, maybe: !holds };
        t = strip(cut(t, 0, is));
        continue;
      }
      if (isWord(t[0], "coalesce") && isSign(t[1], "(") && closing(t, 1) === t.length - 1) {
        const args = commas(cut(t, 2, -1));
        const fallback = args[1]?.[0]?.text;
        if (args.length === 2 && args[1]!.length === 1 && (fallback === "true" || fallback === "false")) {
          truth = { value: truth.value, maybe: truth.value === (fallback === "true") };
          t = strip(args[0]!);
          continue;
        }
      }
      return { t, truth, every: true };
    }
  };

  /** What a condition that holds says besides "checked": the caller is not NULL, a parameter is the caller's own id. */
  const learn = (raw: Tokens, truth: Truth, st: State): void => {
    const p = parts(raw, truth);
    if (p.arms) {
      // Twice, because `x <> auth.uid() OR auth.uid() IS NULL` says it in the other order.
      if (p.every) for (let round = 0; round < 2; round++) for (const arm of p.arms) learn(arm, p.truth, st);
      return;
    }
    const { t } = p;
    const is = topLevel(t, (x) => isWord(x, "is"))[0];
    if (is !== undefined && isWord(t.at(-1), "null")) {
      const isNull = t.length === is + 2;
      if ((isNull || (t.length === is + 3 && isWord(t[is + 1], "not"))) && isNull !== p.truth.value && source(cut(t, 0, is), st) === "caller") st.nonNull = true;
      return;
    }
    const c = comparison(t);
    if (!c || c.right.length !== 1 || !equalityHolds(c.op, p.truth, st)) return;
    for (const [one, other] of [[c.left[0]!, c.right[0]!], [c.right[0]!, c.left[0]!]] as const) {
      const from = source(one, st);
      const name = strip(other);
      // One field of a parameter says nothing about its other fields.
      if ((from === "caller" || from === "derived" || from === "held") && isParam(st, name) && !reference(name)?.qualified) {
        st.vars.set(name[0]!.kind === "param" ? name[0]!.text : reference(name)!.base, from);
      }
    }
  };
  const equalityHolds = (op: string, truth: Truth, st: State, neverNull = false): boolean => {
    if (op === "same" || op === "distinct") return truth.value === (op === "same");
    return truth.value === (op === "=") && (op === "=" || op === "<>") && (!truth.maybe || st.nonNull || neverNull);
  };

  const proves = (raw: Tokens, truth: Truth, st: State): boolean => {
    const p = parts(raw, truth);
    if (p.arms) {
      if (!p.every) return p.arms.every((arm) => { const own = clone(st); learn(arm, p.truth, own); return proves(arm, p.truth, own); });
      return p.arms.some((arm) => proves(arm, p.truth, st));
    }
    const { t } = p;
    if (isWord(t[0], "exists") && isSign(t[1], "(") && closing(t, 1) === t.length - 1) return p.truth.value && query(strip(cut(t, 1)), st) === "narrowed";
    const is = topLevel(t, (x) => isWord(x, "is"))[0];
    if (is !== undefined && isWord(t.at(-1), "null")) {
      const isNull = t.length === is + 2;
      return (isNull || t.length === is + 3) && isNull !== p.truth.value && source(cut(t, 0, is), st) === "held";
    }
    const c = comparison(t);
    if (c) return c.left.every((l) => c.right.every((r) => pairProves(l, r, c.op, p.truth, st)));
    const from = source(t, st);
    return p.truth.value && (from === "solid" || ((from === "derived" || from === "held") && (!p.truth.maybe || st.nonNull)));
  };
  const pairProves = (left: Tokens, right: Tokens, op: string, truth: Truth, st: State): boolean => {
    const l = source(left, st);
    const r = source(right, st);
    if ((l === undefined) === (r === undefined)) return false;
    const from = l ?? r;
    const free = strip(l === undefined ? left : right);
    const literal = free.length === 1 ? free[0]! : undefined;
    if (isWord(literal, "null")) return false;
    const flag = isWord(literal, "true") ? 1 : isWord(literal, "false") ? 0 : undefined;
    const number = flag ?? (literal?.kind === "number" ? Number(literal.text) : undefined);
    if (number !== undefined && from !== "caller" && from !== "link") {
      // A count or a flag read from the caller's rows is a check when 0 (or false) does not get through. Any other number
      // (a balance, a quota) is not one.
      if (from === "own" || (flag === undefined && from !== "solid")) return false;
      const [a, b] = l === undefined ? [number, 0] : [0, number];
      const zeroPasses = { "=": a === b, "<>": a !== b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b, same: a === b, distinct: a !== b }[op] === truth.value;
      return !zeroPasses && (!truth.maybe || st.nonNull || from === "solid");
    }
    if (!equalityHolds(op, truth, st, from === "solid")) return false;
    // Every signed-in or anonymous caller carries these claims.
    if (literal?.kind === "string") return from !== "link" && !["authenticated", "anon", ""].includes(literal.text);
    return stored(free, st);
  };
  const conjuncts = (t: Tokens): Tokens[] => {
    const p = parts(t, HOLDS);
    return p.arms && p.every && p.truth.value ? p.arms.flatMap(conjuncts) : [t];
  };
  /** Whether a condition asks something of a stored column that is not one of `besides`. */
  const asks = (raw: Tokens, st: State, besides: ReadonlySet<string>): boolean => {
    const p = parts(raw, HOLDS);
    if (p.arms) return p.arms.every((arm) => asks(arm, st, besides));
    if (isWord(p.t[0], "exists")) return !mentions(st, p.t, ["param", "tainted"]);
    const c = comparison(p.t);
    return (c ? [...c.left, ...c.right] : [p.t]).some((side) => stored(side, st) && !besides.has(strip(side).at(-1)!.text));
  };

  // --- queries

  const CLAUSES = ["select", "into", "from", "where", "group", "having", "window", "order", "limit", "offset", "fetch", "for", "set", "using", "returning"] as const;
  type Clause = (typeof CLAUSES)[number];
  const clauses = (t: Tokens): Partial<Record<Clause, Tokens>> => {
    const names: readonly string[] = CLAUSES;
    const starts = topLevel(t, (x, i) => {
      if (x.kind !== "word" || !names.includes(x.text) || isSign(t[i - 1], ".")) return false;
      if (x.text === "from") return !(isWord(t[i - 1], "distinct") && (isWord(t[i - 2], "is") || isWord(t[i - 2], "not")));
      if (x.text === "using") return isWord(t[0], "delete");
      if (x.text === "set") return isWord(t[0], "update");
      return true;
    });
    const out: Partial<Record<Clause, Tokens>> = {};
    starts.forEach((start, n) => { out[t[start]!.text as Clause] ??= cut(t, start + 1, starts[n + 1] ?? t.length); });
    return out;
  };

  const relations = (from: Tokens, st: State): Relation[] => {
    spend(from.length);
    const found: Relation[] = [];
    let table: Token[] = [];
    let on: Token[] | undefined;
    let mods = new Set<string>();
    let using = false;
    const flush = (): void => {
      if (table.length > 0) found.push({ ...relation(table, st), on: on ?? [], outer: [...mods].some((m) => OUTER_WORDS.has(m)), joined: using || mods.has("natural") });
      table = [];
      on = undefined;
      using = false;
      mods = new Set();
    };
    for (let i = 0, depth = 0; i < from.length; i++) {
      const token = from[i]!;
      if (depth === 0) {
        if (isSign(token, ",")) { flush(); continue; }
        if (isWord(token, "join")) {
          const before = on ?? table;
          const taken = new Set<string>();
          while (before.at(-1)?.kind === "word" && JOIN_WORDS.has(before.at(-1)!.text)) taken.add(before.pop()!.text);
          flush();
          mods = taken;
          continue;
        }
        if (isWord(token, "on") && on === undefined) { on = []; continue; }
        if (isWord(token, "using") && isSign(from[i + 1], "(")) using = true;
      }
      if (opens(token)) depth++;
      else if (closes(token)) depth--;
      (on ?? table).push(token);
    }
    flush();
    return found;
  };
  const relation = (raw: Tokens, st: State): Pick<Relation, "name" | "scoped" | "stored"> => {
    let t = raw;
    while (isWord(t[0], "lateral") || isWord(t[0], "only")) t = cut(t, 1);
    const alias = (rest: Tokens, own: string): string => {
      const next = isWord(rest[0], "as") ? rest[1] : rest[0];
      return isName(next) && !isWord(next, "using") ? next!.text : own;
    };
    if (isSign(t[0], "(")) {
      const end = closing(t, 0);
      const inner = strip(cut(t, 1, end));
      return { name: alias(cut(t, end + 1), ""), scoped: isQuery(inner) && isScoped(query(inner, st)), stored: isQuery(inner) && storedOutput(inner, st) };
    }
    const call = callName(t);
    // Rows a function makes are whatever it was given, such as unnest(p_ids): never the caller's by themselves.
    if (call) return { name: alias(cut(t, closing(t, call.open) + 1), call.name), scoped: false, stored: false };
    const length = isSign(t[1], ".") ? 3 : 1;
    const own = t[length - 1]?.text ?? "";
    const cte = length === 1 ? st.ctes.get(own) : undefined;
    return { name: alias(cut(t, length), own), scoped: cte?.scoped ?? false, stored: cte?.stored ?? true };
  };

  /** Whether every row the joined tables give is tied to the caller, and whether the query asks for something besides. */
  const tied = (rels: readonly Relation[], where: Tokens | undefined, st: State): "narrowed" | "scoped" | "open" => {
    if (rels.length === 0) return "open";
    const inner = within(st, rels);
    const outerJoin = rels.some((r) => r.outer);
    const filters = [where ?? [], ...(outerJoin ? [] : rels.map((r) => r.on))].filter((t) => t.length > 0).flatMap(conjuncts);
    for (let round = 0; round < 2; round++) for (const f of filters) learn(f, HOLDS, inner);
    const parent = rels.map((_, i) => i);
    const root = (i: number): number => { while (parent[i] !== i) { parent[i] = parent[parent[i]!]!; i = parent[i]!; spend(0); } return i; };
    const byName = new Map(rels.map((r, i) => [r.name, i]));
    const columnOf = (t: Tokens): number | "plain" | undefined => {
      const operand = strip(t);
      const ref = reference(operand);
      if (!ref || ref.length !== operand.length) return undefined;
      if (!stored(operand, inner)) return undefined;
      return ref.qualified ? byName.get(ref.base) : "plain";
    };
    /** Joins two of the tables where `condition` equates a column of each. */
    const link = (condition: Tokens, own: number | undefined): boolean => {
      const c = comparison(strip(condition));
      if (!c || c.op !== "=" || c.right.length !== 1) return false;
      const a = columnOf(c.left[0]!);
      const b = columnOf(c.right[0]!);
      if (typeof a === "number" && typeof b === "number") parent[root(a)] = root(b);
      else if (a !== undefined && b !== undefined && own !== undefined && own > 0) parent[root(own)] = root(own - 1);
      else return false;
      return true;
    };
    const proving = filters.map((f) => proves(f, HOLDS, inner));
    // The columns the caller is compared with: `id = p_id` beside `id = auth.uid()` asks nothing more.
    const compared = new Set(filters.flatMap((f, i) => { const c = proving[i] ? comparison(strip(f)) : undefined; return c ? [...c.left, ...c.right].map((side) => strip(side).at(-1)?.text ?? "") : []; }));
    const narrowed = filters.some((f, i) => !proving[i] && !link(f, undefined) && asks(f, inner, compared));
    rels.forEach((r, i) => {
      if (r.joined && i > 0 && r.stored && rels[i - 1]!.stored) parent[root(i)] = root(i - 1);
      if (r.on.length > 0) for (const c of conjuncts(r.on)) link(c, i);
    });
    if (where) for (const c of conjuncts(where)) link(c, undefined);
    const marked = new Set<number>();
    if (rels.length === 1 || !outerJoin) rels.forEach((r, i) => { if (r.scoped) marked.add(root(i)); });
    const connected = rels.every((_, i) => root(i) === root(0));
    for (const [n, f] of filters.entries()) {
      if (!proving[n]) continue;
      const named = f.flatMap((token, i) => (isName(token) && isSign(f[i + 1], ".") && !isSign(f[i - 1], ".") && byName.has(token.text) ? [byName.get(token.text)!] : []));
      spend(f.length);
      if (connected) marked.add(root(0));
      else for (const i of named) marked.add(root(i));
    }
    if (!rels.every((_, i) => marked.has(root(i)))) return "open";
    return narrowed ? "narrowed" : "scoped";
  };

  /** `t` without its leading WITH list, and the state in which the rest runs. */
  const withList = (t: Tokens, st: State, visit?: (body: Tokens, st: State) => void): { main: Tokens; st: State } => {
    if (!isWord(t[0], "with")) return { main: t, st };
    const inner = clone(st);
    let i = isWord(t[1], "recursive") ? 2 : 1;
    for (;;) {
      const name = t[i++]?.text ?? "";
      if (isSign(t[i], "(")) i = closing(t, i) + 1;
      if (!isWord(t[i++], "as")) throw new Unreadable();
      if (isWord(t[i], "not")) i++;
      if (isWord(t[i], "materialized")) i++;
      if (!isSign(t[i], "(")) throw new Unreadable();
      const end = closing(t, i);
      const body = strip(cut(t, i + 1, end));
      inner.ctes.set(name, { scoped: false, stored: false });
      visit?.(body, inner);
      const read = isQuery(body);
      inner.ctes.set(name, { scoped: isScoped(read ? query(body, inner) : statementOutcome(body, inner)), stored: read && storedOutput(body, inner) });
      i = end + 1;
      if (!isSign(t[i], ",")) return { main: cut(t, i), st: inner };
      i++;
    }
  };

  const query = (raw: Tokens, outer: State): Outcome => {
    const { main, st } = withList(strip(raw), outer);
    const arms = splitAt(main, isSetWord);
    if (arms.length > 1) {
      const outcomes = arms.map((arm) => query(isWord(arm[0], "all") || isWord(arm[0], "distinct") ? cut(arm, 1) : arm, st));
      if (outcomes.includes("open")) return "open";
      return outcomes.every((o) => o === "narrowed") ? "narrowed" : outcomes.some(isScoped) ? "scoped" : "neutral";
    }
    const t = strip(main);
    if (t !== main && isQuery(t) && !isWord(t[0], "values")) return query(t, st);
    if (!isWord(t[0], "select")) return isWord(t[0], "values") ? value(cut(t, 1), st) : "open";
    const c = clauses(t);
    if (!c.from) return value([...(c.select ?? []), ...(c.where ?? [])], st);
    const rels = relations(c.from, st);
    const outcome = tied(rels, c.where, st);
    return exposesOnly([c.select, c.having, c.order], rels, st) ? outcome : "open";
  };
  /** Whether each subquery in what a constrained statement returns or stores is constrained too. */
  const exposesOnly = (exposed: readonly (Tokens | undefined)[], rels: readonly Relation[], st: State): boolean => {
    const inner = within(st, rels);
    for (const r of rels) if (r.stored) inner.links.add(r.name);
    return exposed.every((t) => t === undefined || subqueries(t).every((q) => query(q, inner) !== "open"));
  };
  /** What an expression that reads no table itself hands back. */
  const value = (t: Tokens, st: State): Outcome => {
    const inner = subqueries(t).map((q) => query(q, st));
    if (inner.includes("open") || mentions(st, t, ["tainted", "stored"])) return "open";
    for (let i = 1; i < t.length; i++) {
      if (isSign(t[i], "(") && isName(t[i - 1]) && !(PLAIN_CALLS.has(t[i - 1]!.text) && (!isSign(t[i - 2], ".") || t[i - 3]?.text === "pg_catalog"))) return "open";
    }
    return inner.some(isScoped) || mentions(st, t, DATA) ? "scoped" : "neutral";
  };

  // --- writes

  const isWrite = (t: Tokens): boolean =>
    t[0]?.kind === "word" && (t[0].text === "update" || t[0].text === "grant" || (t[0].text === "insert" && isWord(t[1], "into")) || (t[0].text === "delete" && isWord(t[1], "from")) || (t[0].text === "merge" && isWord(t[1], "into")));

  const statementOutcome = (t: Tokens, st: State): Outcome => {
    const verb = t[0]?.text;
    if (verb === "insert") return insertOutcome(cut(t, 2), st);
    if (verb !== "update" && verb !== "delete") return "open";
    const c = clauses(t);
    const target = verb === "update" ? cut(t, 1, topLevel(t, (x) => isWord(x, "set"))[0] ?? t.length) : c.from;
    if (!target || !c.where) return "open";
    const more = verb === "update" ? c.from : c.using;
    const rels = [...relations(target, st), ...(more ? relations(more, st) : [])];
    // A target that shares its name with a WITH query is still the table.
    if (rels[0]) { rels[0].scoped = false; rels[0].stored = true; }
    return exposesOnly([c.set, c.returning], rels, st) ? tied(rels, c.where, st) : "open";
  };
  // An INSERT has no rows to own yet: it is the caller's when each new row carries the caller's id and no other row,
  // tenant or account the caller could name. ON CONFLICT DO UPDATE changes a row that is already there.
  const insertOutcome = (t: Tokens, st: State): Outcome => {
    if (topLevel(t, (x, i) => isWord(x, "update") && isWord(t[i - 1], "do")).length > 0) return "open";
    const end = topLevel(t, (x, i) => isWord(x, "returning") || (isWord(x, "on") && isWord(t[i + 1], "conflict")))[0] ?? t.length;
    const start = topLevel(t, (x) => isWord(x, "values") || isWord(x, "select") || isWord(x, "with"))[0];
    if (start === undefined || start >= end) return "open";
    const rows = cut(t, start, end);
    spend(rows.length);
    const names = rows.some((token, i) => {
      if (token.kind === "param") return (st.vars.get(token.text) ?? "param") === "param";
      if (!isName(token) || isSign(rows[i - 1], ".") || isSign(rows[i + 1], ".")) return false;
      const known = st.vars.get(token.text);
      return known === undefined ? params.has(token.text) && input.isIdName(token.text) : known === "param" || known === "tainted" || known === "stored";
    });
    if (names) return "open";
    const own = (items: Tokens[]): boolean => items.some((item) => { const from = item.length > 0 ? source(item, st) : undefined; return from === "caller" || from === "derived" || from === "held"; });
    if (isWord(rows[0], "values")) return commas(cut(rows, 1)).every((row) => own(commas(strip(row)))) ? "scoped" : "open";
    const outcome = query(rows, st);
    if (outcome === "neutral") return own(items(clauses(rows).select)) ? "scoped" : "open";
    return storedOutput(rows, st) ? outcome : "open";
  };

  // --- execution order

  const record = (outcome: Outcome, st: State): void => {
    if (st.guarded || isScoped(outcome)) result.proof = true;
    else if (outcome === "open") result.open = true;
  };
  const write = (statement: Token, outcome: Outcome, st: State): void => {
    judged.add(statement);
    record(outcome, st);
    if (!st.guarded && !isScoped(outcome)) result.unprovenWrite = true;
  };
  /** Every write in a statement, those in its WITH list included. */
  const writes = (t: Tokens, st: State): void => {
    const { main, st: inner } = withList(t, st, (body, own) => { if (isWrite(body)) write(body[0]!, statementOutcome(body, own), own); });
    if (isWrite(main)) write(main[0]!, statementOutcome(main, inner), inner);
  };
  /** Whether a string holds SQL that writes. Any word that writes will do where the body runs strings. */
  const writesInText = (text: string): boolean => {
    if (dynamic) return WRITE_TEXT.test(text);
    let update = -Infinity;
    let grant = false;
    let last = "";
    let at = 0;
    for (const [word] of text.toLowerCase().matchAll(/\w+/g)) {
      spend(1);
      if ((last === "insert" && word === "into") || (last === "delete" && word === "from") || (grant && word === "to")) return true;
      // The table's name, in up to a few parts, stands between UPDATE and SET.
      if (word === "set" && at - update <= 6) return true;
      if (word === "update") update = at;
      else if (word === "grant") grant = true;
      last = word;
      at++;
    }
    return false;
  };
  const writtenInText = (t: Tokens, st: State): void => {
    for (const token of t) if (token.kind === "string") { judged.add(token); if (writesInText(token.text)) write(token, "open", st); }
  };

  // One field that holds the caller's id does not make the rest of a record the caller's.
  const assignField = (name: string, st: State): void => { st.vars.set(name, isRead(st.vars.get(name)) ? "tainted" : "param"); };
  const assign = (name: string, expr: Tokens, st: State): void => {
    const t = strip(expr);
    const from = t.length > 0 ? source(t, st) : undefined;
    let known: Known | undefined;
    if (from !== undefined && from !== "link") known = from;
    else if (t.length > 0 && proves(t, { value: true, maybe: false }, st)) known = isWord(t[0], "exists") || isWord(t[0], "coalesce") ? "solid" : "derived";
    else if (t.length > 0 && stored(t, st)) known = "stored";
    else if (mentions(st, t, ["param"])) known = "param";
    if (known === undefined || known === "param") { 
      const outcome = value(t, st);
      if (outcome === "open") known = known === "param" && subqueries(t).length === 0 ? "param" : "tainted";
      else if (known === undefined && isScoped(outcome)) known = "own";
    }
    if (known === undefined) st.vars.delete(name);
    else st.vars.set(name, known);
  };
  /** Gives each name what the query's column of that place holds; one name for several columns is a record. */
  const loaded = (t: Tokens, outcome: Outcome, names: readonly string[], outer: State): void => {
    const { main, st } = withList(strip(t), outer);
    const c = clauses(main);
    const rels = relations(c.from ?? [], st);
    const inner = within(st, rels);
    const list = items(c.select);
    const record = names.length === 1 && list.length > 1;
    const holds = (item: Tokens | undefined): Known => {
      if (!isScoped(outcome)) return item && splitAt(main, isSetWord).length === 1 && storedItem(item, rels, inner, false) ? "stored" : "tainted";
      if (!item || mentions(inner, item, ["param", "tainted", "stored"])) return "param";
      const narrowed = outcome === "narrowed";
      const call = isSign(item[1], "(") && closing(item, 1) === item.length - 1 ? item[0]!.text : "";
      if (call === "count") return narrowed ? "solid" : "own";
      if (item.length === 1 && (item[0]!.kind === "number" || isWord(item[0], "true"))) return narrowed ? "held" : "own";
      if (call === "coalesce" && isWord(item.at(-2), "false") && isSign(item.at(-3), ",")) return stored(cut(item, 2, -3), inner) ? "solid" : "own";
      return storedItem(item, rels, inner, false) ? (narrowed ? "held" : "derived") : rels.every((x) => x.stored) ? "own" : "param";
    };
    const known = list.map(holds);
    const all: Known = known.every((k) => k === "stored") ? "stored" : known.every((k) => k === "derived" || k === "held") ? "derived" : isScoped(outcome) ? "param" : "tainted";
    names.forEach((name, i) => outer.vars.set(name, record ? all : known[i] ?? holds(undefined)));
  };
  /** SELECT ... INTO, and whether the query found a row (FOUND). */
  const load = (t: Tokens, targets: readonly string[], st: State): void => {
    const outcome = query(t, st);
    const c = clauses(t);
    if (!c.from && items(c.select).length === targets.length) items(c.select).forEach((item, i) => assign(targets[i]!, item, st));
    else loaded(t, outcome, targets, st);
    const reads = (...names: string[]): boolean => c.select?.some((token) => token.kind === "word" && names.includes(token.text)) ?? false;
    // An aggregate always gives a row, so FOUND says nothing after one.
    if (outcome === "narrowed" && c.from && !reads("count", "sum", "min", "max", "avg", "bool_or", "bool_and", "array_agg", "string_agg", "json_agg", "jsonb_agg")) st.vars.set("found", "solid");
    else st.vars.delete("found");
    // An OUT parameter is returned to the caller without a RETURN that names it.
    if (targets.some((name) => params.has(name))) record(outcome, st);
  };
  const intoList = (t: Tokens): { rest: Tokens; targets: string[]; fields: string[] } | undefined => {
    const at = topLevel(t, (x) => isWord(x, "into"))[0];
    if (at === undefined) return undefined;
    let i = at + 1;
    if (isWord(t[i], "strict")) i++;
    const targets: string[] = [];
    const fields: string[] = [];
    for (;;) {
      if (!isName(t[i])) throw new Unreadable();
      targets.push(t[i++]!.text);
      if (isSign(t[i], ".")) fields.push(targets.at(-1)!);
      while (isSign(t[i], ".")) i += 2;
      if (!isSign(t[i], ",")) return { rest: [...cut(t, 0, at), ...cut(t, i)], targets, fields };
      i++;
    }
  };
  const target = (t: Tokens): { name: string; field: boolean; expr: Tokens } | undefined => {
    if (!isName(t[0])) return undefined;
    const at = topLevel(t, (x) => isSign(x, ":=") || isSign(x, "="))[0];
    if (at === undefined || cut(t, 1, at).some((x, i) => i % 2 === 0 && !isSign(x, ".") && !isSign(x, "["))) return undefined;
    const own = t[0]!.text === functionName && isSign(t[1], ".") ? 2 : 0;
    return { name: t[own]!.text, field: at > own + 1, expr: cut(t, at + 1) };
  };

  const leaf = (node: Extract<Node, { type: "leaf" }>, st: State): State | null => {
    const t = node.tokens;
    if (t.length === 0) return st;
    if (node.declares) {
      const at = topLevel(t, (x) => isSign(x, ":=") || isSign(x, "=") || isWord(x, "default"))[0];
      const name = t[0]!.text;
      writtenInText(t, st);
      if (at !== undefined) assign(name, cut(t, at + 1), st);
      else if (t.some((x) => isWord(x, "cursor"))) st.vars.set(name, "tainted");
      else if (isWord(t[1], "alias")) st.vars.set(name, "param");
      else st.vars.delete(name);
      return st;
    }
    const first = t[0]!.kind === "word" ? t[0]!.text : "";
    if (first === "raise") {
      // The message is printed, not run; what fills it in is evaluated.
      const message = t.find((x) => x.kind === "string");
      if (message) judged.add(message);
      writtenInText(t.filter((x) => x !== message), st);
      return ["notice", "warning", "info", "log", "debug"].includes(t[1]?.text ?? "") ? st : null;
    }
    writtenInText(t, st);
    if (first === "return") {
      if (isWord(t[1], "query")) {
        const q = cut(t, 2);
        writes(q, st);
        if (isWord(q[0], "execute")) record("open", st);
        else if (!isWrite(withList(q, st).main)) record(query(q, st), st);
        return st;
      }
      const next = isWord(t[1], "next");
      record(value(cut(t, next ? 2 : 1), st), st);
      return next ? st : null;
    }
    // EXIT with a label goes on after the block or loop of that name, which is not followed here.
    if (first === "exit" && isName(t[1]) && !isWord(t[1], "when")) throw new Unreadable();
    if (first === "exit" || first === "continue") return t.some((x) => isWord(x, "when")) ? st : null;
    if (first === "null" || first === "close") return st;
    if (first === "get") {
      for (const part of commas(cut(t, t.findIndex((x) => isWord(x, "diagnostics")) + 1))) {
        const found = st.vars.get("found");
        if (part[2]?.text === "row_count" && found) st.vars.set(part[0]!.text, found);
        else if (part[0]) st.vars.delete(part[0].text);
      }
      return st;
    }
    const to = target(t);
    if (to) { if (to.field) assignField(to.name, st); else assign(to.name, to.expr, st); if (params.has(to.name)) record(value(to.expr, st), st); return st; }
    if (first === "perform") {
      const q: Tokens = [{ kind: "word", text: "select" }, ...cut(t, 1)];
      load(q, [], st);
      if (!clauses(q).from) record(value(cut(t, 1), st), st);
      return st;
    }
    if (isQuery(t) || isWrite(t)) {
      const { main, st: inner } = withList(t, st);
      writes(t, st);
      if (isWrite(main)) {
        const outcome = statementOutcome(main, inner);
        if (outcome === "narrowed") st.vars.set("found", "solid");
        else st.vars.delete("found");
        const returned = intoList(cut(main, topLevel(main, (x) => isWord(x, "returning"))[0] ?? main.length));
        const output = items(returned && cut(returned.rest, 1));
        const given = isWord(main[0], "insert") ? cut(main, 0, topLevel(main, (x) => isWord(x, "returning"))[0]) : clauses(main).set ?? [];
        // A column of the row just written holds what the statement put there, unless it does not name that column.
        const untouched = (item: Tokens | undefined): boolean => item?.length === 1 && isName(item[0]) && !given.some((x) => x.text === item[0]!.text);
        returned?.targets.forEach((name, i) => st.vars.set(name, !isScoped(outcome) ? "tainted" : untouched(output[i]) && output.length === returned.targets.length ? "derived" : "param"));
        for (const name of returned?.fields ?? []) assignField(name, st);
        return st;
      }
      const into = intoList(t);
      if (into) { load(into.rest, into.targets, st); for (const name of into.fields) assignField(name, st); }
      else record(query(t, st), st);
      return st;
    }
    // A table made here can hold what the caller sent, and would read as any other table.
    if (first === "create") throw new Unreadable();
    // EXECUTE, CALL, FETCH, OPEN and whatever else is not read here.
    const into = intoList(t);
    for (const name of into?.targets ?? []) st.vars.set(name, "tainted");
    st.vars.delete("found");
    record("open", st);
    return st;
  };

  /** Names a stretch of code assigns: what they held before it is not what they hold in or after it. */
  const forget = (nodes: readonly Node[], st: State): void => {
    for (const node of nodes) {
      spend(1);
      if (node.type === "leaf") {
        const to = node.declares ? undefined : target(node.tokens);
        const into = isQuery(node.tokens) || isWord(node.tokens[0], "fetch") || isWord(node.tokens[0], "execute") ? intoList(node.tokens) : undefined;
        for (const name of [...(to ? [to.name] : []), ...(into?.targets ?? [])]) if (st.vars.has(name) || params.has(name)) st.vars.set(name, isRead(st.vars.get(name)) ? "tainted" : "param");
        if (!to) st.vars.delete("found");
      } else if (node.type === "if") for (const b of node.branches) forget(b.body, st);
      else if (node.type === "block") { forget(node.body, st); for (const h of node.handlers) forget(h, st); }
      else forget(node.body, st);
    }
  };
  const merge = (a: State | null, b: State | null): State | null => {
    if (!a || !b) return a ?? b;
    spend(COPY_WORK * (a.vars.size + b.vars.size));
    const vars = new Map<string, Known>();
    for (const name of new Set([...a.vars.keys(), ...b.vars.keys()])) {
      const x = a.vars.get(name);
      const y = b.vars.get(name);
      if (x === y) vars.set(name, x!);
      else if (isRead(x) || isRead(y)) vars.set(name, "tainted");
      else if (name === "found") continue;
      else if (x !== undefined && y !== undefined && ![x, y].some((k) => k === "caller" || k === "param")) vars.set(name, x === "own" || y === "own" ? "own" : "derived");
      else vars.set(name, "param");
    }
    return { ...a, guarded: a.guarded && b.guarded, nonNull: a.nonNull && b.nonNull, vars };
  };
  const assume = (cond: Tokens, truth: Truth, st: State): void => {
    learn(cond, truth, st);
    if (proves(cond, truth, st)) st.guarded = true;
  };

  const run = (nodes: readonly Node[], start: State): State | null => {
    let st: State | null = start;
    for (const node of nodes) {
      if (!st) return null;
      if (node.type === "leaf") st = leaf(node, st);
      else if (node.type === "block") {
        const entry: State = clone(st);
        let after = run(node.body, st);
        if (node.handlers.length > 0) {
          // The handler runs in place of whatever failed, a guard's own RAISE included.
          forget(node.body, entry);
          for (const handler of node.handlers) after = merge(after, run(handler, clone(entry)));
        }
        st = after;
      } else if (node.type === "loop") {
        writtenInText(node.header, st);
        forget(node.body, st);
        const inner = clone(st);
        loopHeader(node.header, inner);
        run(node.body, inner);
        for (const [name, known] of inner.vars) if (isRead(known) && name !== "found") st.vars.set(name, "tainted");
        st.vars.delete("found");
      } else {
        let after: State | null = null;
        const rest: State = st;
        if (node.operand) writtenInText(node.operand, rest);
        for (const { cond, body } of node.branches) {
          if (cond) writtenInText(cond, rest);
          const own = clone(rest);
          if (cond && !node.operand) {
            assume(cond, { value: true, maybe: false }, own);
            assume(cond, { value: false, maybe: true }, rest);
          }
          after = merge(after, run(body, own));
        }
        st = after;
      }
    }
    return st;
  };
  const loopHeader = (header: Tokens, st: State): void => {
    if (isWord(header[0], "while")) { assume(cut(header, 1), { value: true, maybe: false }, st); return; }
    const at = topLevel(header, (x) => isWord(x, "in"))[0];
    if (at === undefined) return;
    const over = strip(cut(header, at + 1));
    const names = cut(header, 1, at).filter(isName).map((x) => x.text);
    const read = isQuery(over) || isWrite(over);
    if (read) writes(over, st);
    if (isQuery(over)) { loaded(over, query(over, st), names, st); return; }
    const from = isWord(over[0], "array") ? source(cut(over, 1), st) : undefined;
    const known: Known = from !== undefined && from !== "link" ? "derived" : read || isWord(over[0], "execute") || value(over, st) === "open" ? "tainted" : "param";
    for (const name of names) st.vars.set(name, known);
  };

  run(parse(tokens), { guarded: false, nonNull: !input.exposedTo.includes("anon"), vars: new Map(), links: new Set(), tables: new Map(), ctes: new Map() });
  // What the walk did not come to, such as code after a RETURN, is not something it can vouch for.
  tokens.forEach((token, i) => {
    if (!judged.has(token) && (token.kind === "string" ? writesInText(token.text) : writesAt(tokens, i))) result.unprovenWrite = true;
  });
  return { proven: result.proof && !result.open && !result.unprovenWrite, unprovenWrite: result.unprovenWrite };
}

const codeOf = (tokens: Tokens): string => tokens.map((t) => (t.kind === "caller" ? `auth.${t.text}()` : t.kind === "string" ? "''" : t.text)).join(" ");

export function checkCaller(input: CallerCheckInput): CallerCheck {
  // Nothing is proved about a body that names no caller, does not parse, or costs too much to follow.
  const unproved = { proven: false, unprovenWrite: WRITE_TEXT.test(input.body) };
  const inText = CALLER_TEXT.test(input.body);
  let code = input.body;
  let mentionsCaller = inText;
  try {
    let tokens: Tokens = normalize(tokenize(input.body));
    // pg_get_functiondef gives a SQL-standard body (BEGIN ATOMIC, RETURN) as part of the whole CREATE statement.
    if (isWord(tokens[0], "create")) tokens = tokens.slice(Math.max(0, tokens.findIndex((t) => isWord(t, "begin") || isWord(t, "return"))));
    code = codeOf(tokens);
    mentionsCaller = inText && tokens.some((t) => t.kind === "caller");
    if (!mentionsCaller) return { mentionsCaller, code, ...unproved };
    pair(tokens);
    return { mentionsCaller, code, ...analyse(input, tokens) };
  } catch {
    // Whatever stopped the reader, a stack overflow or a defect in it included: the body goes to review and the scan goes on.
    return { mentionsCaller, code, ...unproved };
  }
}
