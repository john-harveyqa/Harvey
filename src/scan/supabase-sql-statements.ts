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

// `<verb>\s+(execute|all [privileges])\s+on\s+function\s+[\w."]*\b<name>"?\s*\([^)]*\)\s*<preposition>\s+([^;]+);` for
// each function name, read once per file in one pass (GitLab #2266). That pattern, built per function, retried a blank
// run before the role list from every split, and rescanned to the `)` and the `;` from every repeated head. The answer
// is whether the role list holds a role a client can hold (`client`: anon, authenticated, public) or the anonymous one
// (`anon`: anon, public). A statement naming a schema answers only for that schema.
//
// `execute` on a plain name is answered by the first such statement, as the pattern's leftmost match did. `all` and a
// quoted name, which `pg_dump` writes (GitLab #3860), are answered by any such statement: a dump revokes from public
// and then grants the client roles it left, so `at` says where the last client statement stands.
interface Roles { client: boolean; anon: boolean }
interface Statements { first?: Roles & { index: number }; other: Roles; at: number }
interface ExecuteLookup extends Roles {
  /** Where the last statement naming a client role stands. For a revoke, set only when a later grant can undo it. */
  at?: number;
}

export function executeGrantLookup(sql: string, verb: "grant" | "revoke", preposition: "from" | "to"): (name: string, schema?: string) => ExecuteLookup | undefined {
  // By name, then by the schema the statement names: "" for none, "*" for every statement of the name.
  const statements = new Map<string, Map<string, Statements>>();
  const head = new RegExp(`${verb}\\s+(execute|all(?:\\s+privileges)?)\\s+on\\s+function\\s+([\\w."]*)\\s*\\(`, "gi");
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
    const roles = { client: inList(clientRole(listStart)), anon: inList(anonRole(listStart)) };
    // The name the pattern's `[\w.]*\b<name>` matched is the token's last dotted part.
    const path = m[2]!.toLowerCase().replaceAll('"', "").split(".");
    const name = path.pop()!;
    const plain = m[1]!.toLowerCase() === "execute" && !m[2]!.includes('"');
    let bySchema = statements.get(name);
    if (!bySchema) statements.set(name, (bySchema = new Map()));
    for (const key of [path.pop() ?? "", "*"]) {
      let entry = bySchema.get(key);
      if (!entry) bySchema.set(key, (entry = { other: { client: false, anon: false }, at: -1 }));
      if (plain) entry.first ??= { ...roles, index: m.index };
      else {
        entry.other.client ||= roles.client;
        entry.other.anon ||= roles.anon;
      }
      if (roles.client) entry.at = m.index;
    }
  }
  return (name, schema) => {
    const bySchema = statements.get(name.toLowerCase());
    const found = (schema === undefined ? [bySchema?.get("*")] : [bySchema?.get(""), bySchema?.get(schema.toLowerCase())]).filter((entry) => entry !== undefined);
    if (found.length === 0) return undefined;
    const first = found.flatMap((entry) => entry.first ?? []).sort((a, b) => a.index - b.index)[0];
    const client = (first?.client ?? false) || found.some((entry) => entry.other.client);
    const anon = (first?.anon ?? false) || found.some((entry) => entry.other.anon);
    const last = Math.max(...found.map((entry) => entry.at));
    return last === -1 || (verb === "revoke" && first?.client) ? { client, anon } : { client, anon, at: last };
  };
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
