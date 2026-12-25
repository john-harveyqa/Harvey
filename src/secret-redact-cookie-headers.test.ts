import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { redactedLines } from "./scan/source-excerpt.js";
import { createBoundedLineRedactor, hideQuotedValues, redactSecrets, redactSecretsKeepingNames, redactSecretsTail, redactSecretsThen, redactSecretsWithoutQuotedValues } from "./secret-redact.js";

// GitLab #2554: a cookie header's values are hidden whatever the cookies are named; the names and the attributes stay
// readable. Every planted value is built from pieces, so this file holds no whole credential-shaped literal.
const V = ["Zq9Session", "CookieValue2554"].join("");
const W = ["Rk7Second", "Qp2Lm9Xw"].join("");

const throughLines = (make: typeof createBoundedLineRedactor, text: string, chunk = 7): string => {
  let out = "";
  const redactor = make({ write: (piece) => { out += piece; } });
  for (let i = 0; i < text.length; i += chunk) redactor.write(text.slice(i, i + chunk));
  redactor.end();
  return out;
};
// Each way text reaches a report or a log. A caller that cuts text reads it through redactSecretsThen, and an excerpt line
// by line through hideQuotedValues with the file as context.
const ROUTES: [string, (text: string) => string][] = [
  ["redactSecrets", (text) => redactSecrets(text)],
  ["redactSecretsThen", (text) => redactSecretsThen(text, [], (shown) => shown)],
  ["redactSecretsKeepingNames", (text) => redactSecretsKeepingNames(text, [], () => false)],
  ["redactSecretsTail", (text) => redactSecretsTail(text, 1_000)],
  ["the line redactor", (text) => throughLines(createBoundedLineRedactor, text)],
  ["hideQuotedValues, line by line", (text) => {
    let at = 0;
    return text.split("\n").map((line) => {
      const shown = hideQuotedValues(line, line, text, at);
      at += line.length + 1;
      return shown;
    }).join("\n");
  }],
];
const H = "[REDACTED]";

// The text, and what every route prints for it.
const rows: [string, string, string][] = [
  ["a Set-Cookie header named session", `Set-Cookie: session=${V}; Path=/`, `Set-Cookie: session=${H}; Path=/`],
  ["a Cookie header", `Cookie: session=${V}`, `Cookie: session=${H}`],
  ["a lower-case header named sid", `set-cookie: sid=${V}; HttpOnly`, `set-cookie: sid=${H}; HttpOnly`],
  ["a lower-case cookie header named connect.sid", `cookie: connect.sid=s%3A${V}.${W}`, `cookie: connect.sid=${H}`],
  ["a __Host- name with every attribute", `Set-Cookie: __Host-id=${V}; Domain=app.example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Path=/a; SameSite=Lax; Secure; HttpOnly; Partitioned; Priority=High`, `Set-Cookie: __Host-id=${H}; Domain=app.example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Path=/a; SameSite=Lax; Secure; HttpOnly; Partitioned; Priority=High`],
  ["several cookies in one header", `Cookie: sid=${V}; theme=dark; __Secure-x=${W}`, `Cookie: sid=${H}; theme=${H}; __Secure-x=${H}`],
  ["several Set-Cookie headers joined by a comma", `set-cookie: a=${V}; Path=/, b=${W}; HttpOnly`, `set-cookie: a=${H}; Path=/, b=${H}; HttpOnly`],
  ["a value that holds =", `Cookie: a=${V}==; b=x=${W}=`, `Cookie: a=${H}; b=${H}`],
  ["a quoted value that holds ;", `Set-Cookie: a="${V};${W}"; Path=/`, `Set-Cookie: a=${H}; Path=/`],
  ["an unquoted value that holds ;", `Cookie: a=${V};${W}`, `Cookie: a=${H};${H}`],
  ["a value of JSON", `Cookie: prefs={"t":"${V}","u":"${W}"}; b=c`, `Cookie: prefs=${H}; b=${H}`],
  ["cookies named as attributes, with no attribute's value", `Cookie: path=${V}; Path=${W}`, `Cookie: path=${H}; Path=${H}`],
  ["a header folded after ;", `Set-Cookie: a=${V};\r\n Path=/;\r\n b=${W}\r\nHost: kept`, `Set-Cookie: a=${H};\r\n Path=/;\r\n b=${H}\r\nHost: kept`],
  ["a header folded before its value", `Set-Cookie: a=\n ${V}; Path=/\nkept`, `Set-Cookie: a=\n ${H}; Path=/\nkept`],
  ["a header folded before its first cookie", `Set-Cookie:\n a=${V}\nkept`, `Set-Cookie:\n a=${H}\nkept`],
  ["an indented header above another", `  Cookie: a=${V};\n  Host: kept`, `  Cookie: a=${H};\n  Host: kept`],
  ["a header above a stack frame", `bad Set-Cookie: a=${V}\n    at kept (/x/y.js:3)`, `bad Set-Cookie: a=${H}\n    at kept (/x/y.js:3)`],
  ["a curl log", `< Set-Cookie: a=${V}; Path=/\r\n< Host: kept\r\n`, `< Set-Cookie: a=${H}; Path=/\r\n< Host: kept\r\n`],
  ["a single-quoted curl argument", `curl -H 'Cookie: a="${V}"; b=c' https://kept.example`, `curl -H 'Cookie: a=${H}; b=${H}' https://kept.example`],
  ["a double-quoted curl argument", `curl -H "Cookie: a=${V}" https://kept.example`, `curl -H "Cookie: a=${H}" https://kept.example`],
  ["a JSON key and value", `{"cookie":"a=${V}","k":"kept"}`, `{"cookie":"a=${H}","k":"kept"}`],
  ["a JSON list on one line", `{"set-cookie":["a=${V}; Path=/","b=${W}; Secure"],"k":"kept"}`, `{"set-cookie":["a=${H}; Path=/","b=${H}; Secure"],"k":"kept"}`],
  ["a JSON list, one item a line", `{\n  "set-cookie": [\n    "a=${V}; Path=/",\n    "b=${W}; Secure"\n  ],\n  "k": "kept"\n}`, `{\n  "set-cookie": [\n    "a=${H}; Path=/",\n    "b=${H}; Secure"\n  ],\n  "k": "kept"\n}`],
  ["JSON inside a JSON string", `{\\"cookie\\":\\"a=${V}\\",\\"k\\":\\"kept\\"}`, `{\\"cookie\\":\\"a=${H}\\",\\"k\\":\\"kept\\"}`],
  ["a JSON log line", JSON.stringify({ msg: `sent Cookie: a=${V}; b="${W} x;y"`, k: "kept" }), `{"msg":"sent Cookie: a=${H}; b=${H}","k":"kept"}`],
  ["a request quoted in JSON", JSON.stringify({ raw: `GET / HTTP/1.1\r\nCookie: a=${V}\r\nHost: kept\r\n\r\n` }), `{"raw":"GET / HTTP/1.1\\r\\nCookie: a=${H}\\r\\nHost: kept\\r\\n\\r\\n"}`],
  ["a Ruby hash", `{"Set-Cookie"=>"a=${V}; path=/", "k"=>"kept"}`, `{"Set-Cookie"=>"a=${H}; path=/", "k"=>"kept"}`],
  ["a header name with a prefix", `x-middleware-set-cookie: a=${V}; Path=/`, `x-middleware-set-cookie: a=${H}; Path=/`],
  ["words after an attribute", `Set-Cookie: a=${V}; HttpOnly flag missing`, `Set-Cookie: a=${H}; HttpOnly flag missing`],
];

describe("a cookie header's values are hidden whatever the cookies are named (GitLab #2554)", () => {
  it.each(rows)("%s", (_name, text, expected) => {
    for (const [route, run] of ROUTES) expect(run(text), route).toBe(expected);
  });

  it.each([false, true])("hides every header of one text that holds them all, and keeps its lines (reversed: %s)", (reversed) => {
    const texts = rows.map((row) => row[1]);
    if (reversed) texts.reverse();
    const text = texts.join("\n");
    for (const [route, run] of ROUTES) {
      const out = run(text);
      expect(out, route).not.toContain(V);
      expect(out, route).not.toContain(W);
      expect(out.split("\n").length, route).toBe(text.split("\n").length);
    }
  });

  it("hides the value beside a credential-named cookie, whose own rule takes the `;` with it", () => {
    expect(redactSecrets(`Set-Cookie: sb-access-token=${V}; Path=/; HttpOnly; sid=${W}`)).toBe(`Set-Cookie: sb-access-token=${H} Path=/; HttpOnly; sid=${H}`);
    // Read again on the redacted text, as a caller that cuts it reads it.
    expect(redactSecretsThen(`Set-Cookie: sb-access-token=${V}; Path=/; sid=${W}`, [], (shown) => shown)).toBe(`Set-Cookie: sb-access-token=${H} Path=/; sid=${H}`);
  });

  it("hides the value behind an invisible character in the header's name", () => {
    expect(redactSecrets(`Set-Coo\u200Bkie: sid=${V}; Path=/`)).toBe(`Set-Coo\u200Bkie: sid=${H}; Path=/`);
  });

  it("hides the value in a source excerpt", () => {
    expect(redactedLines(`fetch(url, {\n  headers: { Cookie: 'sid=${V}' },\n});`)!.join("\n")).toBe(`fetch(url, {\n  headers: { Cookie: 'sid=${H}' },\n});`);
  });

  it("hides the cookies of a header that a tail's window starts inside", () => {
    // The window is the last 1,048,576 characters: each lead puts its start inside the list or the header.
    const list = `{"set-cookie": [\n${`  "a=${V}; Path=/",\n`.repeat(60)}`;
    for (const cookies of [list, `Set-Cookie: a=${V}; ${`b=${W}; `.repeat(200)}\n`]) {
      for (const back of [40, 700, 1_500]) {
        const text = `${"x\n".repeat(2_000)}${cookies}${"y ".repeat((1_048_576 - back) / 2)}`;
        const out = redactSecretsTail(text, 1_000);
        expect(out).toContain("y y y");
        expect(out).not.toContain(V);
        expect(out).not.toContain(W);
      }
    }
  });
});

describe("text that names a cookie and quotes no header value stays readable (GitLab #2554)", () => {
  it.each([
    "the session cookie is HttpOnly",
    "Set-Cookie: missing HttpOnly flag",
    "Set-Cookie is written with no Secure/HttpOnly/SameSite attributes; a session cookie = readable",
    "Cookie: none",
    "a cookie: read by parseCookie, then a = b",
    "function read(cookie: string = document.cookie) {}",
    "const x = { cookie: req.headers.cookie, y: a = b };",
    'cookie: (value) => value === "a=b"',
    "headers: { cookie: `sid=${sessionId}; HttpOnly; Secure; SameSite=Strict` },",
    'headers: { cookie: "sid=" + sessionId },',
    'res.setHeader("Set-Cookie", "sid=" + sessionId);',
    "cookies: 3, cookie_name=sid, cookieJar: x=1",
    "cookie:\n  name: session\n  secure: true",
  ])("%s", (text) => {
    for (const [route, run] of ROUTES) expect(run(text), route).toBe(text);
  });
});

// Main's redactor, pinned byte for byte (src/secret-redact-wide-shapes.test.ts says how the copy is held).
const MAIN_BLOB = "d0119683d6433c9b33863f3b36c005973432b855";
describe("the cookie rule only adds to what main hides (seeded)", () => {
  let dir: string;
  let main: { redactSecrets: typeof redactSecrets; redactSecretsTail: typeof redactSecretsTail; createBoundedLineRedactor: typeof createBoundedLineRedactor };
  beforeAll(async () => {
    const bytes = readFileSync(fileURLToPath(new URL("./__fixtures__/secret-redact-main-632be6b1e/secret-redact.ts.pinned", import.meta.url)));
    expect(createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex")).toBe(MAIN_BLOB);
    dir = mkdtempSync(join(tmpdir(), "harvey-cookie-headers-main-"));
    writeFileSync(join(dir, "secret-redact.ts"), bytes);
    main = (await import(join(dir, "secret-redact.ts"))) as typeof main;
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  let state = 2554;
  const rand = (n: number): number => {
    state = (Math.imul(state, 1_103_515_245) + 12_345) >>> 0;
    return Math.floor((state / 0x1_0000_0000) * n);
  };
  const pick = <T,>(from: readonly T[]): T => from[rand(from.length)]!;
  const planted: string[] = [];
  const value = (): string => {
    const made = `Qz${Array.from({ length: 10 }, () => pick([..."ABCdefghij0123456789"])).join("")}`;
    planted.push(made);
    return made;
  };
  const cookie = (): string => `${pick(["session", "sid", "connect.sid", "__Host-id", "sb-access-token", "password", "theme", "path", "secret_key"])}=${pick([
    () => value(), () => `"${value()}"`, () => `"${value()};${value()}"`, () => `${value()}==`, () => `{"token":"${value()}","u":"${value()}"}`, () => `${value()} ${value()}`,
  ])()}`;
  const attribute = (): string => pick(["Path=/", "HttpOnly", "Secure", "SameSite=Lax", "Max-Age=60", "Domain=app.example.com", "Expires=Wed, 21 Oct 2026 07:28:00 GMT"]);
  const header = (): string => {
    const parts = [cookie(), ...Array.from({ length: rand(4) }, () => (rand(2) ? attribute() : cookie()))];
    const line = `${pick(["Cookie", "cookie", "Set-Cookie", "set-cookie", "SET-COOKIE"])}: ${parts.join(pick(["; ", ";", ";\r\n "]))}`;
    return pick([() => line, () => line, () => `< ${line}\r`, () => JSON.stringify({ msg: line }), () => `curl -H '${line}' https://x.example`,
      () => JSON.stringify({ "set-cookie": [parts.join("; "), cookie()] }, null, 2)])();
  };
  const other = (): string => pick([
    () => `password=${value()}`, () => `token: "${value()} ${value()}"`, () => `https://user:${value()}@host.example/x?token=${value()}`, () => `Authorization: Bearer ${value()}`,
    () => `secret_key='${value()}`, () => `-----BEGIN PRIVATE KEY-----\n${value()}${value()}\n-----END PRIVATE KEY-----`, () => `passphrase:\n  ${value()}`, () => "password:", () => "plain words here",
  ])();
  const bodies = Array.from({ length: 2_000 }, () => {
    planted.length = 0;
    const text = Array.from({ length: 1 + rand(5) }, () => (rand(3) ? header() : other())).join("\n");
    return { text, planted: [...planted] };
  });
  const headersOnly = Array.from({ length: 2_000 }, () => {
    planted.length = 0;
    const text = Array.from({ length: 1 + rand(4) }, () => header()).join("\n");
    return { text, planted: [...planted] };
  });
  // Every visible piece of `head` sits inside a visible piece of `was`, in order.
  const shownInside = (head: string, was: string): boolean => {
    const theirs = was.split(H);
    let at = 0;
    let offset = 0;
    return head.split(H).every((piece) => {
      let found = theirs[at]!.indexOf(piece, offset);
      while (found < 0 && at < theirs.length - 1) {
        at++;
        offset = 0;
        found = theirs[at]!.indexOf(piece, offset);
      }
      offset = found + piece.length;
      return found >= 0;
    });
  };

  it("shows nothing main hides, through each entry point, and keeps main's lines in the line redactor", () => {
    const worse = bodies.filter(({ text }) => {
      const lines = throughLines(createBoundedLineRedactor, text);
      const mainLines = throughLines(main.createBoundedLineRedactor, text);
      return !shownInside(redactSecrets(text), main.redactSecrets(text)) || !shownInside(redactSecretsTail(text, 4), main.redactSecretsTail(text, 4))
        || !shownInside(lines, mainLines) || lines.split("\n").length !== mainLines.split("\n").length;
    });
    expect(worse).toEqual([]);
    // The bodies exercise both: text main hides something in, and text it shows a cookie of.
    expect(bodies.filter(({ text }) => main.redactSecrets(text) !== text).length).toBeGreaterThan(500);
    expect(bodies.filter((body) => body.planted.some((made) => main.redactSecrets(body.text).includes(made))).length).toBeGreaterThan(500);
  });
  it("shows no planted cookie value of any header, several to a text", () => {
    const shown = headersOnly.filter((body) => [redactSecrets(body.text), throughLines(createBoundedLineRedactor, body.text)].some((out) => body.planted.some((made) => out.includes(made))));
    expect(shown).toEqual([]);
  });
  it("counts a shown piece main hid as a failure (the comparison's own failing direction)", () => {
    expect(shownInside(`a ${V}`, `a ${H}`)).toBe(false);
    expect(shownInside(`a ${H}`, `a ${V}`)).toBe(true);
  });
  it("leaves the rules a caller decides on (redactSecretsWithoutQuotedValues) without the cookie rule", () => {
    expect(redactSecretsWithoutQuotedValues(`Cookie: sid=${V}`)).toBe(`Cookie: sid=${V}`);
  });
});
