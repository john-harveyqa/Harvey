// GitLab #3893: where the dollar-quoted bodies of functions, procedures and DO blocks stand in a text of SQL statements, and
// the language each is written in, read from the statement's own words. A comment, a string and the body itself hold text of
// any kind, so a clause written in one of them is never read. No imports: the redactor and the migration parser both use it.

const TAG = String.raw`\$(?:[A-Za-z_]\w{0,62})?\$`;
const TOKEN = new RegExp(String.raw`--|\/\*|"|'|${TAG}|(?:[A-Za-z_]|(?!\s)[\u0080-\uffff])(?:[\w$]|(?!\s)[\u0080-\uffff])*|\S`, "g");
const ROUTINE = /^create (?:or replace )?(?:function|procedure)$/;

// Where the next place of a dollar-quote mark is, at or after a position; the text's length where there is none. All marks are
// collected in one pass, however many different ones the text holds. A mark can start at the dollar sign that ends another.
export function dollarMarks(text: string): (mark: string, from: number) => number {
  const places = new Map<string, number[]>();
  for (const match of text.matchAll(new RegExp(`(?=(${TAG}))`, "g"))) {
    const found = places.get(match[1]!);
    if (found === undefined) places.set(match[1]!, [match.index]);
    else found.push(match.index);
  }
  return (mark, from) => {
    const found = places.get(mark) ?? [];
    let low = 0;
    for (let high = found.length; low < high;) {
      const mid = (low + high) >> 1;
      if (found[mid]! < from) low = mid + 1;
      else high = mid;
    }
    return found[low] ?? text.length;
  };
}

// Each body by the place where its text starts, after the opening mark, with its language in lower case, or undefined where
// the statement does not state exactly one. A DO block that states none is PL/pgSQL. The scan moves forward and stops where
// the quotes or comments are in doubt, so a body from there on, or in a statement that reaches there, has no entry.
export function routineBodies(text: string): Map<number, string | undefined> {
  const bodies = new Map<number, string | undefined>();
  if (!text.includes("$")) return bodies;
  const closing = dollarMarks(text);
  let head: string[] = [];
  let languages: string[] = [];
  let found: number[] = [];
  let depth = 0;
  let before = "";
  let copied = false;
  const end = (): void => {
    const anonymous = head[0] === "do";
    const language = languages.length === 1 ? languages[0] : anonymous && languages.length === 0 ? "plpgsql" : undefined;
    for (const at of found) bodies.set(at, found.length === 1 ? language : undefined);
    head = [];
    languages = [];
    found = [];
    depth = 0;
    copied = false;
  };
  const token = new RegExp(TOKEN.source, "g");
  for (let match = token.exec(text); match; match = token.exec(text)) {
    const mark = match[0];
    const at = match.index;
    let word = mark.toLowerCase();
    if (mark === "--") {
      const line = /\r|\n|$/g;
      line.lastIndex = at;
      token.lastIndex = line.exec(text)!.index;
      continue;
    }
    if (mark === "/*") {
      const edge = /\/\*|\*\//g;
      edge.lastIndex = at + 2;
      let open = 1;
      while (open > 0) {
        const next = edge.exec(text);
        if (next === null) return bodies;
        open += next[0] === "/*" ? 1 : -1;
      }
      token.lastIndex = edge.lastIndex;
      continue;
    }
    if (mark === "'" || mark === '"') {
      const escapes = mark === "'" && /(?:^|[^\w$])e$/i.test(text.slice(Math.max(0, at - 2), at));
      let shut = text.indexOf(mark, at + 1);
      for (; shut >= 0; shut = text.indexOf(mark, shut + 1)) {
        let slashes = 0;
        while (mark === "'" && text[shut - 1 - slashes] === "\\" && shut - slashes > at + 1) slashes++;
        // Whether a backslash escapes the quote depends on a server setting, unless the literal is an E string.
        if (slashes % 2 === 1 && !escapes) return bodies;
        if (slashes % 2 === 0) {
          if (text[shut + 1] !== mark) break;
          shut++;
        }
      }
      if (shut < 0) return bodies;
      token.lastIndex = shut + 1;
      // `language 'sql'` and `language "sql"` name a language; `language E'sql'` was read as one named `e`.
      word = text.slice(at + 1, Math.min(shut, at + 65));
    } else if (mark.length > 1 && mark.startsWith("$")) {
      const start = at + mark.length;
      const shut = closing(mark, start);
      if (/[\w$]/.test(text[at - 1] ?? "") || shut === text.length) return bodies;
      if (depth === 0 && (before === "as" && ROUTINE.test(head.slice(0, head[1] === "or" ? 4 : 2).join(" ")) || /^do(?: language \S+)?$/.test(head.join(" ")))) found.push(start);
      token.lastIndex = shut + mark.length;
      word = "$";
    } else if (/\$\w*\$/.test(mark) || mark === "$" && !/\d/.test(text[at + 1] ?? "")) return bodies;
    if (before === "language" && depth === 0) languages.push(word);
    if (mark === "(") depth++;
    else if (mark === ")") depth--;
    else if (mark === ";" && depth <= 0) {
      const rows = copied;
      end();
      before = "";
      if (rows) {
        // The rows of a COPY are no SQL. They end at a line that holds `\.` alone.
        const last = text.indexOf("\n\\.", at);
        if (last < 0) return bodies;
        token.lastIndex = last + 3;
      }
      continue;
    }
    if (word === "stdin" && head[0] === "copy") copied = true;
    if (head.length < 4) head.push(word);
    before = mark === "'" || mark === '"' ? "" : word;
  }
  end();
  return bodies;
}
