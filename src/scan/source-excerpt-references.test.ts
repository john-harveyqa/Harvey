import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { redactSecrets } from "../secret-redact.js";
import { cpuMsPerPass } from "../cli/thread-cpu-test-support.js";
import { clip, redactedLines, snippetFor } from "./source-excerpt.js";

// GitLab #2767: a reference to a credential (`env(NAME)`, an angle-bracket placeholder) after a credential's name stays
// readable in an excerpt, and nothing else changes: every character main's redactor hides stays hidden at this tree
// unless it is one of those two shapes. Main's redactor is pinned byte for byte (git blob id of main 9f33cc921, the copy
// GitLab #2756's test loads) and run on the same bodies. Every planted value is built from pieces, so this file holds no
// whole credential-shaped literal.
const MAIN_BLOB = "af883891da807a5d9c6c354631833c83a35f9e2c";
const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), "..", "__fixtures__", "secret-redact-main-9f33cc921", "secret-redact.ts.pinned");
let mainRedact: typeof redactSecrets;
let mainDir: string;
beforeAll(async () => {
  const bytes = readFileSync(FIXTURE);
  expect(createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex"), "the pinned copy is not main's redactor").toBe(MAIN_BLOB);
  mainDir = mkdtempSync(join(tmpdir(), "harvey-references-main-"));
  writeFileSync(join(mainDir, "secret-redact.ts"), bytes);
  mainRedact = ((await import(join(mainDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets }).redactSecrets;
});
afterAll(() => {
  rmSync(mainDir, { recursive: true, force: true });
});

const V = "Zq9" + "wX7" + "vB3n";
const KEYWORD = "SENDGRID_API_" + "KEY";
const HIDDEN = "[REDACTED]";

// A line each, with the reference it holds.
const REFERENCES: [string, string][] = [
  [`${KEYWORD}: env(${KEYWORD})`, `env(${KEYWORD})`],
  [`${KEYWORD}=env(${KEYWORD})`, `env(${KEYWORD})`],
  [`const key = { api_key: env(STRIPE_API_KEY) }`, `env(STRIPE_API_KEY)`],
  [`password: env(DB_PASSWORD),`, `env(DB_PASSWORD)`],
  [`secret_token = env(WEBHOOK_SECRET_TOKEN)`, `env(WEBHOOK_SECRET_TOKEN)`],
  [`token = env(S3_ACCESS_KEY)`, `env(S3_ACCESS_KEY)`],
];

// Angle-bracket placeholders stay as main leaves them (GitLab #2851 owns showing them).
const PLACEHOLDERS: [string, string][] = [
  [`private_key: '<YOUR_PRIVATE_KEY>'`, `<YOUR_PRIVATE_KEY>`],
  [`password = <ACCOUNT_PASSWORD>`, `<ACCOUNT_PASSWORD>`],
  [`token: <ACCESS-TOKEN>`, `<ACCESS-TOKEN>`],
  [`apiKey = "<YOUR-API-KEY>"`, `<YOUR-API-KEY>`],
  [`{"password": "<YOUR_PASSWORD>"}`, `<YOUR_PASSWORD>`],
];

// Values that have the outline of a reference's name but are credentials, built at runtime: an access key, a base32 seed,
// a capital hex string, one run of capitals, and a lowercase passphrase after `your` (GitLab#2767 review).
const OUTLINES = ["AKIA" + "IOSFODNN7" + "EXAMPLE", "JBSWY3DP" + "EHPK3PXP", "DEADBEEF" + "CAFEBABE0123", "HUNTER".repeat(3), "your-correct-" + "horse-battery-staple"];
// Random chunks joined by `_` or `-` (one word from the credential vocabulary or none), digit-heavy words, and a word of
// letters and more than 3 digits.
const CHUNKS = ["Q7ZK" + "9X2M", "B4T8" + "W3NR", "H5" + "J6" + "P2V8"];
const MULTI = [`${CHUNKS[0]}_${CHUNKS[1]}`, `${CHUNKS[1]}-${CHUNKS[2]}`, `${CHUNKS[0]}_${CHUNKS[1]}_${CHUNKS[2]}`, `KEY_${CHUNKS[0]}`, `${CHUNKS[2]}-ID`, `ID_${CHUNKS[0]}-${CHUNKS[1]}`, "A1B2" + "C3_D4E5" + "F6", `API_${CHUNKS[1]!.toLowerCase()}`, "ACCESS_" + "7Q9Z" + "X3MB2K"];
const NAMES = ["password", "secret", "token", "api_key"];

// A line each that holds a literal value or text that only looks like a reference; each stays as the redactor leaves it.
const LITERALS: string[] = [
  `password = ${V}`,
  `${KEYWORD}: env(${V})`,
  `password: env(${V}x)`,
  `private_key = '<${V}>'`,
  `password = <${V.toLowerCase()}>`,
  `token: <ZQ9WX7VB3N>`,
  `password = <ACCOUNT_PASSWORD>${V}`,
  `password = env(DB_PASSWORD)${V}`,
  `password = "<PASSWORD> ${V} more words"`,
  `DB_PASSWORD: '<YOUR_KEY> ${V} more words'`,
  `password = <your-${V.toLowerCase()}>`,
  `secret_key = x<ACCOUNT_PASSWORD>`,
  `api_key = env(${V.toUpperCase()}${V.toLowerCase()})`,
  `password: env(DB_PASSWORD), api_key: ${V}`,
  ...[...OUTLINES, ...MULTI].flatMap((value) => NAMES.flatMap((name) => [`${name} = env(${value})`, `${name}: "env(${value})",`, `{ ${name}: env(${value}); }`, `${name} = <${value}>`, `${name}: '<${value}>',`])),
];

// Every visible piece of `head` sits inside a visible piece of `main`, in order: a character main hides is not shown at head.
const shownInside = (head: string, main: string): boolean => {
  const mine = head.split(HIDDEN);
  const theirs = main.split(HIDDEN);
  let at = 0;
  let offset = 0;
  for (const piece of mine) {
    let found = theirs[at]!.indexOf(piece, offset);
    while (found < 0 && at < theirs.length - 1) {
      at++;
      offset = 0;
      found = theirs[at]!.indexOf(piece, offset);
    }
    if (found < 0) return false;
    offset = found + piece.length;
  }
  return true;
};

describe("a reference after a credential's name stays readable in an excerpt (GitLab #2767)", () => {
  for (const [line, reference] of REFERENCES) {
    it(`shows ${reference} in ${line}`, () => {
      expect(mainRedact(line), "main hides it").toContain(HIDDEN);
      expect(redactedLines(line)).toEqual([line]);
      // clip has no file in view and restores nothing, as a taint-trace step needs.
      expect(clip(line)).toContain(HIDDEN);
      // The route a finding's excerpt takes: the redacted file's lines, each clipped again.
      expect(snippetFor(redactedLines(line)!, 1)!.lines).toEqual([line]);
    });
  }

  it("shows a reference on its line inside a file, and the value on the next line stays hidden", () => {
    const body = ["const a = 1;", `${KEYWORD}: env(${KEYWORD})`, `password: ${V}`, "const b = 2;"].join("\n");
    const lines = redactedLines(body)!;
    expect(lines[1]).toBe(`${KEYWORD}: env(${KEYWORD})`);
    expect(lines[2]).not.toContain(V);
    expect(lines[2]).toContain(HIDDEN);
  });

  it("keeps a quoted env name readable", () => {
    for (const line of [`password = env('DB_PASSWORD')`, `password: env("DB_PASSWORD"),`, `SENDGRID_API_KEY="env(SENDGRID_API_KEY)"`]) expect(redactedLines(line)).toEqual([line]);
  });

  it("shows several references in one line", () => {
    const line = `password: env(DB_PASSWORD), api_key: env(STRIPE_API_KEY)`;
    expect(redactedLines(line)).toEqual([line]);
  });
});

describe("an angle-bracket placeholder is hidden exactly as main hides it (GitLab #2767, GitLab #2851)", () => {
  for (const [line, placeholder] of PLACEHOLDERS) {
    it(`treats ${placeholder} in ${line} as main does`, () => {
      const main = mainRedact(line);
      expect(main, "main hides it").not.toContain(placeholder);
      const [head] = redactedLines(line)!;
      expect(head).not.toContain(placeholder);
      expect(shownInside(head!, main)).toBe(true);
      expect(snippetFor([head!], 1)!.lines[0]).not.toContain(placeholder);
      expect(clip(line)).not.toContain(placeholder);
    });
  }
});

describe("a literal value stays hidden wherever main hid it (GitLab #2767, differential against main)", () => {
  const units = [...REFERENCES.map(([line]) => line), ...LITERALS];
  const isReference = (line: string): boolean => REFERENCES.some(([l]) => l === line);

  for (const line of LITERALS) {
    it(`hides what main hides in ${line}`, () => {
      const [head] = redactedLines(line)!;
      const main = mainRedact(line);
      expect(shownInside(head!, main), `head shows a character main hides: ${head}`).toBe(true);
      // The planted value is hidden at head wherever main hides it.
      if (line.includes(V) && !main.includes(V)) expect(head).not.toContain(V);
    });
  }

  // Units that share one run: rotations of the whole list, its reverse, and seeded shuffles, each as one file.
  const orders: string[][] = [];
  for (let shift = 0; shift < units.length; shift += 5) orders.push([...units.slice(shift), ...units.slice(0, shift)]);
  orders.push([...units].reverse());
  let seed = 7;
  for (let round = 0; round < 3; round++) {
    const shuffled = [...units];
    for (let i = shuffled.length - 1; i > 0; i--) {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      const j = seed % (i + 1);
      [shuffled[i], shuffled[j]] = [shuffled[j]!, shuffled[i]!];
    }
    orders.push(shuffled);
  }

  it("shows every reference of a file of references alone, in several orders", () => {
    const lines = REFERENCES.map(([line]) => line);
    for (const order of [lines, [...lines].reverse(), [...lines.slice(4), ...lines.slice(0, 4)]]) expect(redactedLines(order.join("\n"))).toEqual(order);
  });

  orders.forEach((order, n) => {
    it(`order ${n}: every line of a file of ${order.length} units hides what main hides, but for a reference`, () => {
      const body = order.join("\n");
      const head = redactedLines(body)!;
      const main = mainRedact(body).split("\n");
      expect(head.length).toBe(order.length);
      expect(main.length).toBe(order.length);
      order.forEach((unit, i) => {
        // A reference may be left hidden when a literal of the file holds the same name (that is the fail-safe); never more.
        if (isReference(unit) && head[i] === unit) return;
        expect(shownInside(head[i]!, main[i]!), `line ${i + 1} (${unit}) shows what main hides: ${head[i]}`).toBe(true);
      });
    });
  });
});

describe("a name hidden on one line is not shown on another as a reference (GitLab #2767, review round 2)", () => {
  // Built at runtime. A name-shaped value that main hides after a credential, and the same name as an env reference.
  const NAME = "SENDGRID_API_" + "KEY";
  const pairs: string[][] = [
    [`password = ${NAME}`, `token = env(${NAME})`],
    [`secret: '${NAME}'`, `api_key: env(${NAME}),`],
    [`password = ${NAME}`, `const x = 1;`, `api_key = <${NAME}>`],
  ];
  for (const unit of pairs) {
    for (const order of [unit, [...unit].reverse()]) {
      it(`hides what main hides in ${JSON.stringify(order)}`, () => {
        const body = order.join("\n");
        const head = redactedLines(body)!;
        const main = mainRedact(body).split("\n");
        expect(head.length).toBe(main.length);
        head.forEach((line, i) => expect(shownInside(line, main[i]!), `line ${i + 1} shows what main hides: ${line}`).toBe(true));
        // The excerpt a finding carries: each redacted line clipped again.
        const clipped = snippetFor(head, 1)!.lines;
        clipped.forEach((line, i) => expect(shownInside(line, main[i]!), `clipped line ${i + 1} shows what main hides: ${line}`).toBe(true));
      });
    }
  }
});

describe("a value hidden elsewhere is not shown as an env name (GitLab #2767, review round 3)", () => {
  const NAME = "SENDGRID_API_" + "KEY";
  const LONGER = NAME + "_V2";
  // [hidden-value line, reference line]: each pair in both orders, with the reference line alone and in a file.
  const pairs: string[][] = [
    [`password = ${NAME}==`, `token = env(${NAME})`],
    [`{"password": "${NAME}": 1}`, `api_key = env(${NAME})`],
    [`secret = ${NAME}Z9`, `token: env(${NAME})`],
    [`password = ${NAME}`, `token = env(${LONGER})`],
    [`secret = ${NAME.slice(0, -2)}`, `token: env(${NAME})`],
    [`api_key = ${NAME.toLowerCase()}`, `token = <${NAME}>`],
  ];
  for (const unit of pairs) {
    for (const order of [unit, [...unit].reverse()]) {
      it(`hides what main hides in ${JSON.stringify(order)}`, () => {
        const body = order.join("\n");
        const head = redactedLines(body)!;
        const main = mainRedact(body).split("\n");
        expect(head.length).toBe(main.length);
        head.forEach((line, i) => expect(shownInside(line, main[i]!), `line ${i + 1} shows what main hides: ${line}`).toBe(true));
        snippetFor(head, 1)!.lines.forEach((line, i) => expect(shownInside(line, main[i]!), `clipped line ${i + 1} shows what main hides: ${line}`).toBe(true));
      });
    }
  }

  it("clip on a single line (a taint-trace step) restores nothing, as main", () => {
    for (const line of [`token = env(${NAME})`, `${NAME}: env(${NAME})`, `private_key: '<YOUR_PRIVATE_KEY>'`]) {
      expect(shownInside(clip(line), mainRedact(line))).toBe(true);
      expect(clip(line)).toContain(HIDDEN);
    }
  });

  it("still shows the self-referential key and its reference, in a file and in a snippet", () => {
    const line = `${NAME}: env(${NAME})`;
    expect(redactedLines(line)).toEqual([line]);
    expect(snippetFor(redactedLines(line)!, 1)!.lines).toEqual([line]);
  });
});

describe("the self-reference exemption holds only for the key at the start of its line, and near-variants of a hidden value block a restore (GitLab #2854)", () => {
  const NAME = "SENDGRID_API_" + "KEY";
  // Head never shows what main hides: a file read whole, then the excerpt a finding carries.
  const holds = (body: string): void => {
    const head = redactedLines(body)!;
    const main = mainRedact(body).split("\n");
    expect(head.length).toBe(main.length);
    head.forEach((line, i) => expect(shownInside(line, main[i]!), `line ${i + 1} shows what main hides: ${line}`).toBe(true));
    snippetFor(head, 1)!.lines.forEach((line, i) => expect(shownInside(line, main[i]!), `clipped line ${i + 1} shows what main hides: ${line}`).toBe(true));
  };

  // A credential whose value is the name, written where the key of the self-reference form would stand, quoted and unquoted.
  const SELF_CREDENTIAL = [
    `password=${NAME}: env(${NAME})`,
    `password = ${NAME}: env(${NAME})`,
    `password="${NAME}": env(${NAME})`,
    `secret: '${NAME}' = env(${NAME})`,
    `{"password": "${NAME}=env(${NAME})"}`,
  ];
  for (const line of SELF_CREDENTIAL) {
    for (const rest of [[], [`token = env(${NAME})`]]) {
      for (const order of [[line, ...rest], [...rest, line]]) {
        it(`hides what main hides in ${JSON.stringify(order)}`, () => holds(order.join("\n")));
      }
    }
  }

  // Each near-variant of the name as a hidden value, with the name as a reference on another line, in both orders.
  const VARIANTS = [
    NAME.replaceAll("_", ""),
    NAME.replaceAll("_", "-"),
    NAME.toLowerCase(),
    NAME.toLowerCase().replaceAll("_", "-"),
    "SendGrid_Api_Key",
    "SendgridApiKey",
    "sendgrid_api",
    "SendGrid",
    NAME.toLowerCase().slice(0, -1),
    NAME.slice(0, -1),
  ];
  for (const value of VARIANTS) {
    for (const unit of [[`password = ${value}`, `token = env(${NAME})`], [`secret: '${value}'`, `api_key: env(${NAME}),`]]) {
      for (const order of [unit, [...unit].reverse()]) {
        it(`hides what main hides in ${JSON.stringify(order)}`, () => {
          holds(order.join("\n"));
          // The reference itself is not shown: the value it would spell is hidden in the file.
          expect(redactedLines(order.join("\n"))!.join("\n")).not.toContain(`env(${NAME})`);
        });
      }
    }
  }

  it("does not let one line's hidden value block an unrelated reference, and shows both issue examples", () => {
    const body = [`password = ${V}`, `token = env(S3_ACCESS_KEY)`, `${KEYWORD}: env(${KEYWORD})`].join("\n");
    const head = redactedLines(body)!;
    expect(head[1]).toBe(`token = env(S3_ACCESS_KEY)`);
    expect(head[2]).toBe(`${KEYWORD}: env(${KEYWORD})`);
    expect(head[0]).not.toContain(V);
  });
});

describe("a hidden region wider than the value, an unplaced line and a swapped letter still block a reference (GitLab #2854, review round 1)", () => {
  const NAME = "SENDGRID_API_" + "KEY";
  const FRAG = NAME.toLowerCase().slice(0, -1);
  const MIXED = "SendGrid_Api_Ke";
  const holds = (body: string): void => {
    const head = redactedLines(body)!;
    const main = mainRedact(body).split("\n");
    expect(head.length).toBe(main.length);
    head.forEach((line, i) => expect(shownInside(line, main[i]!), `line ${i + 1} shows what main hides: ${line}`).toBe(true));
    snippetFor(head, 1)!.lines.forEach((line, i) => expect(shownInside(line, main[i]!), `clipped line ${i + 1} shows what main hides: ${line}`).toBe(true));
  };
  const REF_LINES = [`token = env(${NAME})`, `api_key: env(${NAME}),`];
  const both = (hiddenLine: string, title: string): void => {
    for (const refLine of REF_LINES) {
      for (const order of [[hiddenLine, refLine], [refLine, hiddenLine]]) {
        it(`${title}: hides what main hides in ${JSON.stringify(order)}`, () => holds(order.join("\n")));
      }
    }
  };

  // The redactor hides more than the value: URL userinfo with a user part, and a query with its parameter name.
  for (const scheme of ["postgres", "redis", "ftp", "smtp"]) {
    both(`DATABASE_URL=${scheme}://admin:${FRAG}@db.example/app`, `${scheme} userinfo`);
    both(`DATABASE_URL=${scheme}://admin:${MIXED}@db.example/app`, `${scheme} userinfo, mixed case`);
    both(`MAIL_URL=${scheme}://${FRAG}:pw1x@mail.example`, `${scheme} user part`);
  }
  both(`https://host.example/cb?key=${FRAG}`, "query key=");
  both(`https://host.example/x?a=1&token=${FRAG}`, "query &token=");
  // A fragment with a prefix or a suffix.
  both(`api_key: "x-${FRAG}"`, "prefixed fragment");
  both(`api_key: "${FRAG}-v2"`, "suffixed fragment");

  // A line the redactor rewrites (a URL with a # fragment) next to each variant: the file shows nothing.
  const VARIANTS = [FRAG, FRAG.replaceAll("_", ""), FRAG.replaceAll("_", "-"), NAME.toLowerCase(), MIXED, NAME.slice(0, -1)];
  for (const value of VARIANTS) both(`password = ${value} https://h.example/x#a`, `a # fragment line with ${value}`);

  // One letter swapped for another letter, or for a look-alike.
  const SWAPS = [NAME.toLowerCase().replace("api", "apx"), NAME.toLowerCase().replace("e", "\u0435"), NAME.toLowerCase().replace("i", "\u0131"), NAME.replace("D", "B")];
  for (const value of SWAPS) both(`password = ${value}`, `swap ${JSON.stringify(value)}`);

  it("keeps the issue's examples readable beside an unrelated hidden value", () => {
    const body = [`password = ${V}`, `token = env(S3_ACCESS_KEY)`, `${NAME}: env(${NAME})`].join("\n");
    const head = redactedLines(body)!;
    expect(head[1]).toBe(`token = env(S3_ACCESS_KEY)`);
    expect(head[2]).toBe(`${NAME}: env(${NAME})`);
  });
});

describe("a long name's fragment, a middle swap, two swaps and leet digits still block a reference (GitLab #2854, review round 2)", () => {
  const holds = (body: string): void => {
    const head = redactedLines(body)!;
    const main = mainRedact(body).split("\n");
    expect(head.length).toBe(main.length);
    head.forEach((line, i) => expect(shownInside(line, main[i]!), `line ${i + 1} shows what main hides: ${line}`).toBe(true));
    snippetFor(head, 1)!.lines.forEach((line, i) => expect(shownInside(line, main[i]!), `clipped line ${i + 1} shows what main hides: ${line}`).toBe(true));
  };
  const both = (name: string, value: string): void => {
    const refs = [`token = env(${name})`, `api_key: env(${name}),`];
    for (const hiddenLine of [`password = ${value}`, `secret: '${value}'`]) {
      for (const ref of refs) {
        for (const order of [[hiddenLine, ref], [ref, hiddenLine]]) {
          it(`hides what main hides in ${JSON.stringify(order)}`, () => holds(order.join("\n")));
        }
      }
    }
  };
  const mixed = (text: string): string => [...text].map((c, i) => (i % 2 === 0 ? c.toUpperCase() : c)).join("");

  // A 28-letter name: fragments of 8, 11 and 13 letters, lowercase, mixed case and separated.
  const LONG = "GOOGLE_APPLICATION_" + "CREDENTIALS";
  const longFolded = LONG.replaceAll("_", "").toLowerCase();
  for (const size of [8, 11, 13]) {
    const fragment = longFolded.slice(0, size);
    both(LONG, fragment);
    both(LONG, mixed(fragment));
    both(LONG, LONG.toLowerCase().replaceAll("_", "-").slice(0, size + 1));
    both(LONG, longFolded.slice(-size));
  }
  const AZURE = "AZURE_STORAGE_ACCOUNT_ACCESS_" + "KEY";
  both(AZURE, AZURE.toLowerCase().replaceAll("_", "").slice(5, 17));

  // A 15-letter name with its middle letter swapped: an ASCII letter, and look-alikes the fold does not map.
  const MIDDLE = "STRIPE_SECRET_" + "KEY";
  const middleFolded = MIDDLE.replaceAll("_", "").toLowerCase();
  for (const swap of ["x", "ɩ", "ӏ"]) {
    const value = middleFolded.slice(0, 7) + swap + middleFolded.slice(8);
    both(MIDDLE, value);
    both(MIDDLE, `${middleFolded.slice(0, 6)}-${middleFolded.slice(6, 7)}${swap}${middleFolded.slice(8)}`);
  }

  // The 14-letter name with two swaps, and with digits for letters.
  const NAME = "SENDGRID_API_" + "KEY";
  both(NAME, "sexdgridapxkey");
  both(NAME, "sendgrqdapqkey");
  both(NAME, "s3ndgr1dap1key");
  both(NAME, "S3NDGR1D_4P1_K3Y");
  both(NAME, "s3ndgridapikey");
  both(NAME, "sendgrid4pikey");
});

describe("a short name and a dense hidden value finish, and show nothing main hides (GitLab #2854, review round 3)", () => {
  // The reference of an unrelated name may be shown (it is a reference, not the value); the hidden value never is.
  const holds = (body: string): void => {
    const head = redactedLines(body)!;
    const main = mainRedact(body).split("\n");
    expect(head.length).toBe(main.length);
    head.forEach((line, i) => {
      if (/env\(/.test(line)) expect(line).toBe(body.split("\n")[i]);
      else expect(shownInside(line, main[i]!), `line ${i + 1} shows what main hides: ${line}`).toBe(true);
    });
    snippetFor(head, 1)!.lines.forEach((line, i) => {
      if (!/env\(/.test(line)) expect(shownInside(line, main[i]!), `clipped line ${i + 1} shows what main hides: ${line}`).toBe(true);
    });
  };
  // A name of 3 or 4 folded characters beside an unrelated hidden value: the repro that hung the anchor loop.
  const hidden = "Zq9" + "wX7" + "vB3n" + "K2mP";
  for (const name of ["DB_ID", "X_KEY", "GH_ID", "S3_ID", "DB_KEY"]) {
    for (const refLine of [`token = env(${name})`, `api_key: env(${name}),`]) {
      for (const order of [[`password = ${hidden}`, refLine], [refLine, `password = ${hidden}`]]) {
        it(`finishes and hides what main hides in ${JSON.stringify(order)}`, () => holds(order.join("\n")), 5000);
      }
    }
  }

  // A 100 kB hidden value that repeats a third of the name densely: head takes no more than six times main plus 10 ms.
  it("reads a 100 kB value dense with the name's parts in proportion to main's redaction", () => {
    const name = "SENDGRID_API_" + "KEY";
    const value = "sendg".repeat(20_000);
    const body = `password = ${value}\ntoken = env(${name})`;
    const times = [Infinity, Infinity];
    for (let attempt = 0; attempt < 3; attempt++) {
      times[0] = Math.min(times[0]!, cpuMsPerPass(() => void redactedLines(body)));
      times[1] = Math.min(times[1]!, cpuMsPerPass(() => void mainRedact(body)));
    }
    expect(times[0], `${times[0]!.toFixed(2)} ms against main's ${times[1]!.toFixed(2)} ms of CPU`).toBeLessThan(6 * times[1]! + 10);
    holds(body);
  }, 20_000);
});
