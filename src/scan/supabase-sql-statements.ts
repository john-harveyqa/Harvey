// Statement readers over client migration SQL that read in one pass (GitLab #2266). Each replaces a regex whose
// `[^;]`, `[^)]` or lazy tail retried from every start, so a run of repeated heads, or a long blank run, cost O(n^2).
import { forwardIndex, forwardMatch } from "./sql-linear.js";

const ROLE_HEAD = /(?:create|alter)\s+(role|user)\s+/gi;
// The text of a `U&"..."` name with its `\XXXX`, `\+XXXXXX` and `\\` escapes decoded. An escape that is not a valid
// scalar value (above U+10FFFF, a surrogate, NUL) is left as written: Postgres rejects the statement, a scan of the
// client's text must not throw on it, and a name with a custom UESCAPE character is shown raw for the same reason.
function decodeUnicodeEscapes(inner: string): string {
  return inner.replace(/\\(?:\\|([0-9a-f]{4})|\+([0-9a-f]{6}))/gi, (escape, four?: string, six?: string) => {
    if (four === undefined && six === undefined) return "\\";
    const code = parseInt((four ?? six)!, 16);
    return code === 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff) ? escape : String.fromCodePoint(code);
  });
}

// A plain Postgres identifier: a letter, an underscore or any non-ASCII character, then those, digits and `$`.
const PLAIN_NAME = /[a-z_\u{80}-\u{10ffff}][a-z0-9_$\u{80}-\u{10ffff}]*/iuy;
// The attribute starts a token: `svc$bypassrls` and `abçbypassrls` are one identifier each.
const BYPASSRLS_WORD = /(?<![a-z0-9_$\u{80}-\u{10ffff}])bypassrls(?![a-z0-9_$\u{80}-\u{10ffff}])/giu;

// `(?:create|alter)\s+role\s+(name)([^;]*?)\bbypassrls\b` read in one pass (GitLab #2266): a head with no
// `bypassrls` before its `;` made that pattern scan to the `;` from every `create role` in a run of them, and
// from every split of a long role name. The name is read as Postgres lexes it, a quoted identifier (`""` is an
// escaped quote) or a plain word, and the keyword is looked for after it, so `"svc"bypassrls`, which Postgres
// accepts with no blank, is found, and a role named "bypassrls" is not read as holding the attribute (the old
// pattern gave that name back to its lazy part and reported the role under the name `"`). `create user` and
// `alter user` are the same statement under another keyword and are read too; `user mapping` is a different
// statement and is not. `role` is the name Postgres resolves: a quoted name unescaped with its case kept, a plain
// name folded to lower case.
export function bypassRlsRoles(sql: string): { role: string; text: string; index: number }[] {
  const out: { role: string; text: string; index: number }[] = [];
  const head = new RegExp(ROLE_HEAD.source, "gi");
  const plain = new RegExp(PLAIN_NAME.source, "iuy");
  const semicolon = forwardIndex(sql, ";");
  const quote = forwardIndex(sql, '"');
  const bypass = forwardMatch(sql, new RegExp(BYPASSRLS_WORD.source, "giu"));
  for (let m = head.exec(sql); m; m = head.exec(sql)) {
    const nameStart = m.index + m[0].length;
    let nameEnd = -1;
    let role = "";
    const unicode = /^u&"/i.test(sql.slice(nameStart, nameStart + 3));
    if (sql[nameStart] === '"' || unicode) {
      const open = nameStart + (unicode ? 2 : 0);
      let close = quote(open + 1);
      while (close !== -1 && sql[close + 1] === '"') close = quote(close + 2);
      if (close !== -1) {
        nameEnd = close + 1;
        const inner = sql.slice(open + 1, close).replace(/""/g, '"');
        role = unicode && !/^\s*uescape\b/i.test(sql.slice(close + 1, close + 40)) ? decodeUnicodeEscapes(inner) : inner;
      }
    } else {
      plain.lastIndex = nameStart;
      const word = plain.exec(sql);
      if (word) {
        nameEnd = nameStart + word[0].length;
        // Postgres folds ASCII letters only in a UTF-8 database, so `Ädmin` is the role `Ädmin`, not `ädmin`.
        role = word[0].replace(/[A-Z]/g, (c) => c.toLowerCase());
      }
    }
    if (m[1]!.toLowerCase() === "user" && role === "mapping" && sql[nameStart] !== '"') nameEnd = -1;
    if (nameEnd === -1) {
      head.lastIndex = m.index + 1;
      continue;
    }
    const word = bypass(nameEnd);
    if (!word) break;
    const stop = semicolon(nameEnd);
    if (stop !== -1 && stop < word.index) {
      head.lastIndex = m.index + 1;
      continue;
    }
    const end = word.index + word[0].length;
    out.push({ role, text: sql.slice(m.index, end), index: m.index });
    head.lastIndex = end;
  }
  return out;
}

const STORAGE_BUCKET_HEAD = /insert\s+into\s+storage\.buckets\s*\(/gi;
const VALUES_AFTER_CLOSE = /\s*values/iy;

// `insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values` read in one pass (GitLab #2266): a run of heads with
// no `)` made that pattern scan to the end from each of them. Heads that share a `)` that no `values` follows
// are decided once.
export function storageBucketInserts(sql: string): { columns: string; index: number; end: number }[] {
  const out: { columns: string; index: number; end: number }[] = [];
  const head = new RegExp(STORAGE_BUCKET_HEAD.source, "gi");
  const close = forwardIndex(sql, ")");
  const values = new RegExp(VALUES_AFTER_CLOSE.source, "iy");
  let refused = -1;
  for (let m = head.exec(sql); m; m = head.exec(sql)) {
    const open = m.index + m[0].length;
    const at = close(open);
    if (at === -1) break;
    if (at !== refused) {
      values.lastIndex = at + 1;
      const tail = values.exec(sql);
      if (tail) {
        out.push({ columns: sql.slice(open, at), index: m.index, end: at + 1 + tail[0].length });
        head.lastIndex = at + 1 + tail[0].length;
        continue;
      }
      refused = at;
    }
    head.lastIndex = m.index + 1;
  }
  return out;
}

// `<verb>\s+execute\s+on\s+function\s+[\w.]*\b<name>\s*\([^)]*\)\s*<preposition>\s+([^;]+);` for each function name,
// read once per file in one pass (GitLab #2266). That pattern, built per function, retried a blank run before the
// role list from every split, and rescanned to the `)` and the `;` from every repeated head. The lookup answers for
// the first such statement naming the function, as the pattern's leftmost match did: whether its role list holds a
// role a client can hold (`client`: anon, authenticated, public) or the anonymous one (`anon`: anon, public).
export function executeGrantLookup(sql: string, verb: "grant" | "revoke", preposition: "from" | "to"): (name: string) => { client: boolean; anon: boolean } | undefined {
  const statements = new Map<string, { client: boolean; anon: boolean }>();
  const head = new RegExp(`${verb}\\s+execute\\s+on\\s+function\\s+([\\w.]*)\\s*\\(`, "gi");
  const tail = new RegExp(`\\s*${preposition}(?=\\s)`, "iy");
  const close = forwardIndex(sql, ")");
  const semicolon = forwardIndex(sql, ";");
  const clientRole = forwardMatch(sql, /\b(?:anon|authenticated|public)\b/gi);
  const anonRole = forwardMatch(sql, /\b(?:anon|public)\b/gi);
  let refused = -1;
  for (let m = head.exec(sql); m; m = head.exec(sql)) {
    head.lastIndex = m.index + 1;
    const at = close(m.index + m[0].length);
    if (at === -1) break;
    if (at === refused) continue;
    tail.lastIndex = at + 1;
    const found = tail.exec(sql);
    // The role list is the text after the preposition up to the `;`: it opens with a blank and holds a character more.
    const listStart = found ? at + 1 + found[0].length : -1;
    const stop = found ? semicolon(listStart) : -1;
    if (!found || stop === -1 || stop - listStart < 2 || !/\s/.test(sql[listStart]!)) {
      if (found && stop === -1) break;
      refused = at;
      continue;
    }
    const inList = (hit: RegExpExecArray | null): boolean => hit !== null && hit.index < stop;
    // The name the pattern's `[\w.]*\b<name>` matched is the token's last dotted part, and the first statement wins.
    const named = m[1]!.toLowerCase().split(".").pop()!;
    if (!statements.has(named)) statements.set(named, { client: inList(clientRole(listStart)), anon: inList(anonRole(listStart)) });
  }
  return (name) => statements.get(name.toLowerCase());
}

const EXECUTE_HEAD = /\b(grant|revoke)\s+(?:execute|all(?:\s+privileges)?)\s+on\s+(all\s+(?:functions|routines)\s+in\s+schema|function|routine)(?=[\s"])/gi;
const PREPOSITION = /(?:^|\s)(to|from)(?=[\s"])/i;

interface ExecuteStatement {
  verb: "grant" | "revoke";
  index: number;
  /** Whether a `;` ends it before the next such statement starts. */
  terminated: boolean;
  /** The functions named, in order. */
  targets: { schema?: string; name: string; listed: boolean }[];
  /** The schemas of `on all functions in schema`. */
  allIn: string[];
  /** The client roles of the role list: public, anon, authenticated. */
  roles: ("public" | "anon" | "authenticated")[];
  /** Each role of the list as Postgres names it: a quoted name keeps its case, a plain one is folded. */
  grantees: string[];
}

function outsideBrackets(list: string): string {
  let depth = 0;
  let out = "";
  for (const c of list) {
    if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (depth === 0) out += c;
  }
  return out;
}

function granteeNames(list: string): string[] {
  const names = list.split(/(?<![\w"])(?:with|granted\s+by|cascade|restrict)(?![\w"])/i)[0]!;
  return names.split(",").map((part) => {
    const name = part.trim().replace(/^group\s+/i, "");
    return name.startsWith('"') && name.endsWith('"') ? name.slice(1, -1) : name.toLowerCase();
  });
}

// Roles whose right to execute a function gives a client role nothing.
const KNOWN_GRANTEES = new Set(["public", "anon", "authenticated", "service_role", "postgres"]);
const FUNCTION_OWNERS = new Set(["postgres", "service_role", "supabase_admin", "supabase_auth_admin"]);
const CLIENT_ROLES = new Set(["public", "anon", "authenticated"]);

const GRANT_WORD = /\b(?:(with|revoke)\s+)?grant\b/gi;
const TABLE_PRIVILEGE = /\s+(?:select|insert|update|delete|truncate|references|trigger|usage|create|connect|temporary|temp|maintain)\b/iy;
const FUNCTION_PRIVILEGE = /\s+(?:execute|all(?:\s+privileges)?)\s+on\s+/iy;
const FUNCTION_OBJECT = /(?:function|routine|all\s+(?:functions|routines))(?![\w$])/iy;
// `on functions` is a default privilege, which a revoke naming the role takes back; any other name is another object.
const NAMED_OBJECT = /[a-z_"]/iy;
const ROLE_GRANT = /\s+(?:"\w+"|\w+)(?:\s*,\s*(?:"\w+"|\w+))*\s+to\s+/iy;
const ALTER_HEAD = /\balter\s+(function|routine|schema)\b/gi;

// GitLab #3860: whether a migration holds a way of reaching a function that the ordered reading of grants and revokes
// does not follow: a grant it cannot read or that runs from a string or a body, a grant to a role it does not know, a
// role given to a client role, a rename, a move, a new owner or a rollback. `code` has the comments blanked and
// `topLevel` also every string and dollar quote. Anything unsure answers yes.
export function mayRestoreExecute(code: string, topLevel: string): boolean {
  if (/\brollback\b/i.test(topLevel)) return true;
  const readable = new Set(
    executeStatements(topLevel)
      .filter((s) => s.verb === "grant" && s.grantees.every((role) => KNOWN_GRANTEES.has(role)))
      .map((s) => s.index),
  );
  const heads = [...code.matchAll(GRANT_WORD)].filter((m) => !m[1]);
  const semicolon = forwardIndex(code, ";");
  const at = (re: RegExp, from: number): RegExpExecArray | null => {
    re.lastIndex = from;
    return re.exec(code);
  };
  const until = (from: number, next: number): string => {
    const stop = semicolon(from);
    return code.slice(from, stop === -1 || stop > next ? next : stop);
  };
  for (const [n, head] of heads.entries()) {
    const start = head.index + head[0].length;
    if (at(TABLE_PRIVILEGE, start)) continue;
    const privilege = at(FUNCTION_PRIVILEGE, start);
    if (privilege) {
      const object = start + privilege[0].length;
      if (at(FUNCTION_OBJECT, object)) {
        if (!readable.has(head.index)) return true;
      } else if (!at(NAMED_OBJECT, object)) return true;
      continue;
    }
    const membership = at(ROLE_GRANT, start);
    if (!membership) return true;
    if (granteeNames(until(start + membership[0].length, heads[n + 1]?.index ?? code.length)).some((role) => CLIENT_ROLES.has(role))) return true;
  }
  const alters = [...code.matchAll(ALTER_HEAD)];
  const alterEnd = forwardIndex(code, ";");
  return alters.some((head, n) => {
    const stop = alterEnd(head.index);
    const next = alters[n + 1]?.index ?? code.length;
    const text = code.slice(head.index, stop === -1 || stop > next ? next : stop);
    if (/\brename\s+to\b/i.test(text)) return true;
    if (head[1]!.toLowerCase() === "schema") return false;
    const owner = /\bowner\s+to\s+"?(\w*)/i.exec(text)?.[1];
    return /\bset\s+schema\b/i.test(text) || (owner !== undefined && !FUNCTION_OWNERS.has(owner.toLowerCase()));
  });
}

// GitLab #3860: every grant and revoke of execute, written as `execute` or `all`, in file order. Each one is read no
// further than its `;` or the next statement of the kind, so the file is read once.
export function executeStatements(sql: string): ExecuteStatement[] {
  const heads = [...sql.matchAll(EXECUTE_HEAD)];
  const semicolon = forwardIndex(sql, ";");
  return heads.flatMap((head, n) => {
    const start = head.index + head[0].length;
    const next = heads[n + 1]?.index ?? sql.length;
    const stop = semicolon(start);
    const terminated = stop !== -1 && stop < next;
    const text = sql.slice(start, terminated ? stop : next);
    const after = text.lastIndexOf(")") + 1;
    const preposition = PREPOSITION.exec(text.slice(after));
    const verb = head[1]!.toLowerCase() as ExecuteStatement["verb"];
    if (!preposition || preposition[1]!.toLowerCase() !== (verb === "grant" ? "to" : "from")) return [];
    const list = text.slice(0, after + preposition.index);
    const grantees = granteeNames(text.slice(after + preposition.index + preposition[0].length));
    // Once each: a list that repeats a role adds nothing, and the work over targets stays in proportion to the file.
    const roles = [...new Set([...text.slice(after + preposition.index + preposition[0].length).matchAll(/\b(public|anon|authenticated)\b/gi)].map((m) => m[1]!.toLowerCase() as ExecuteStatement["roles"][number]))];
    const identity = (token: string, listed: boolean): ExecuteStatement["targets"][number] => {
      const path = token.toLowerCase().replaceAll('"', "").split(".");
      return { name: path.pop()!.trim(), schema: path.pop()?.trim(), listed };
    };
    const schemaWide = head[2]!.toLowerCase().startsWith("all");
    // With no bracket the list is bare names, which a revoke is not credited from. Argument lists are dropped first, so
    // a bare name standing beside a bracketed one is still named.
    const targets = schemaWide ? [] : outsideBrackets(list).split(",").map((token) => identity(token.trim(), list.includes("(")));
    const allIn = schemaWide ? list.split(",").map((s) => s.trim().replaceAll('"', "").toLowerCase()) : [];
    return [{ verb, index: head.index, terminated, targets, allIn, roles, grantees }];
  });
}

// Postgres truncates an identifier to its first 63 bytes; a longer name is cut here, so a hostile one does not fill a report.
const IDENTIFIER_MAX = 63;

/**
 * `name` as a Postgres identifier that names that role and nothing else: bare when it is a plain lower-case word,
 * else double-quoted with embedded quotes doubled. A character unsafe in a report (a control character, a
 * backtick) is written as a Unicode escape (`U&"..."`, `\\` doubled), so the text holds none of them raw and a name
 * holding `;` or a newline stays one identifier in one statement.
 */
export function quoteIdentifier(name: string): string {
  const bounded = [...name].slice(0, IDENTIFIER_MAX).join("");
  if (/^[a-z_][a-z0-9_$]*$/.test(bounded)) return bounded;
  if (!/[\p{Cc}\u2028\u2029`]/u.test(bounded)) return `"${bounded.replace(/"/g, '""')}"`;
  const escaped = [...bounded]
    .map((ch) => (ch === '"' ? '""' : ch === "\\" ? "\\\\" : /[\p{Cc}\u2028\u2029`]/u.test(ch) ? `\\${ch.codePointAt(0)!.toString(16).padStart(4, "0")}` : ch))
    .join("");
  return `U&"${escaped}"`;
}
