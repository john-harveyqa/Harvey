import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { redactSecrets } from "../secret-redact.js";
import { cpuMsPerPass } from "../cli/thread-cpu-test-support.js";
import { redactedLines } from "./source-excerpt.js";

// GitLab #2861: building an excerpt for a file of many `env(NAME)` references was quadratic: nameIsFree read the whole file
// once per reference line, and the hidden-run check (spelledByHidden) put every distinct name against every hidden run.
// Two things are held here.
//  - The verdicts did not change. The source-excerpt.ts of main 26e26556e, the one before the change, is pinned byte for
//    byte and run beside this tree's on generated files; a line the old code showed may only be hidden by the new one
//    (a shortcut that does not decide hides), a line the old code hid is never shown.
//  - The work is in proportion to the file, timed against main's own redactor over the same text (the row of
//    src/secret-redact-wide-shapes.test.ts): six times main's CPU plus 10 ms.
const BEFORE_BLOB = "227f46f29f42dff9c1e485ddcd5cb7543aba250f";
const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURES = join(HERE, "..", "__fixtures__");
const gitBlobId = (bytes: Buffer): string => createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");

let before: typeof redactedLines;
let mainRedact: typeof redactSecrets;
let workDir: string;
beforeAll(async () => {
  workDir = mkdtempSync(join(tmpdir(), "harvey-excerpt-linear-"));
  const pinned = readFileSync(join(FIXTURES, "source-excerpt-before-2861", "source-excerpt.ts.pinned"));
  expect(gitBlobId(pinned), "the pinned copy is not main 26e26556e's source-excerpt.ts byte for byte").toBe(BEFORE_BLOB);
  writeFileSync(
    join(workDir, "source-excerpt.ts"),
    pinned.toString("utf8")
      .replace(/from "\.\.\/([^"]+)"/g, (_m, path: string) => `from "${join(HERE, "..", path)}"`)
      .replace(/from "\.\/([^"]+)"/g, (_m, path: string) => `from "${join(HERE, path)}"`),
  );
  before = ((await import(join(workDir, "source-excerpt.ts"))) as { redactedLines: typeof redactedLines }).redactedLines;
  const main = readFileSync(join(FIXTURES, "secret-redact-main-9f33cc921", "secret-redact.ts.pinned"));
  expect(gitBlobId(main), "the pinned redactor is not main's").toBe("af883891da807a5d9c6c354631833c83a35f9e2c");
  writeFileSync(join(workDir, "secret-redact.ts"), main);
  mainRedact = ((await import(join(workDir, "secret-redact.ts"))) as { redactSecrets: typeof redactSecrets }).redactSecrets;
});
afterAll(() => {
  rmSync(workDir, { recursive: true, force: true });
});

// A small deterministic generator: the same files on every run.
const rng = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const WORDS = ["SENDGRID", "STRIPE", "WEBHOOK", "DATABASE", "GITHUB", "SLACK", "TWILIO", "MAILGUN", "AWS", "S3", "DB", "GH", "X", "SERVICE", "PAYMENT", "ANALYTICS"];
const TAILS = ["API_KEY", "SECRET_TOKEN", "PASSWORD", "ACCESS_KEY", "CLIENT_SECRET", "AUTH_TOKEN", "ID", "KEY", "PRIVATE_KEY", "CREDENTIALS"];
const ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

function generate(next: () => number, lineCount: number): string {
  const pick = <T>(list: readonly T[]): T => list[Math.floor(next() * list.length)]!;
  const random = (n: number): string => Array.from({ length: n }, () => pick([...ALNUM])).join("");
  const names: string[] = [];
  const nameOf = (): string => {
    const name = next() < 0.15 && names.length > 0 ? pick(names) : `${pick(WORDS)}_${next() < 0.3 ? `${pick(WORDS)}_` : ""}${pick(TAILS)}`;
    names.push(name);
    return name;
  };
  // A value that is, or is close to, the folded name: whole, a piece, two edits, leet, padded, or one that repeats a third of it.
  const near = (name: string): string => {
    const folded = name.replaceAll("_", "").toLowerCase();
    switch (Math.floor(next() * 9)) {
      case 0: return folded;
      case 1: return folded.slice(Math.floor(next() * 4), folded.length - Math.floor(next() * 4));
      case 2: return random(Math.floor(next() * 5)) + folded + random(Math.floor(next() * 5));
      case 3: { const at = Math.floor(next() * folded.length); return folded.slice(0, at) + folded.slice(at + 1); }
      case 4: { const at = Math.floor(next() * folded.length); return folded.slice(0, at) + pick([...ALNUM]) + folded.slice(at + 1); }
      case 5: return folded.replace(/[aeios]/g, (c) => ({ a: "4", e: "3", i: "1", o: "0", s: "5" })[c]!);
      case 6: return folded.slice(0, Math.max(2, Math.floor(folded.length / 3))).repeat(8 + Math.floor(next() * 90));
      case 7: return `${random(4)}${folded.slice(2, 2 + Math.max(4, Math.floor(folded.length / 2)))}${random(6)}`;
      default: return random(8 + Math.floor(next() * 20));
    }
  };
  const lines: string[] = [];
  for (let i = 0; i < lineCount; i++) {
    const roll = next();
    const name = nameOf();
    if (roll < 0.3) lines.push(`${pick(["password", "secret", "api_key"])} = "${next() < 0.5 ? near(name) : random(8 + Math.floor(next() * 20))}"`);
    else if (roll < 0.65) lines.push(`${pick(["token", "password", "api_key", "secret"])}${pick([": ", " = ", "="])}env(${name})${pick(["", ",", ";"])}`);
    else if (roll < 0.75) lines.push(`${name}: env(${name})`);
    else if (roll < 0.82) lines.push(`# ${pick([name, name.toLowerCase(), name.slice(2), name.replaceAll("_", "")])} is read at start`);
    else if (roll < 0.9) lines.push(`password = env(${pick(["DB_ID", "X_KEY", "GH_ID", "S3_ID", "DB_KEY", "AB_ID"])})`);
    else lines.push(`const x${i} = ${random(5)};`);
  }
  return lines.join("\n");
}

const compare = (text: string, tally: { same: number; hiddenMore: number; shown: number; hiddenBoth: number }): void => {
  const raw = text.split("\n");
  const old = before(text)!;
  const now = redactedLines(text)!;
  expect(now.length).toBe(old.length);
  now.forEach((line, i) => {
    if (line === old[i]) {
      tally.same++;
      if (old[i] === raw[i] && raw[i]!.includes("env(")) tally.shown++;
      else if (raw[i]!.includes("env(") && old[i]!.includes("[REDACTED]")) tally.hiddenBoth++;
      return;
    }
    // Only one direction is allowed: the old code showed the reference and this tree hides it.
    expect(old[i], `line ${i + 1} is shown here and hidden by the code before the change: ${line}`).toBe(raw[i]);
    tally.hiddenMore++;
  });
};

describe("the verdicts are the verdicts of the code before the change (GitLab #2861)", () => {
  it("agrees on generated files of references and hidden values, in the order written and reversed", () => {
    const tally = { same: 0, hiddenMore: 0, shown: 0, hiddenBoth: 0 };
    const next = rng(2861);
    for (let i = 0; i < 900; i++) {
      const text = generate(next, 2 + Math.floor(next() * 14));
      compare(text, tally);
      compare(text.split("\n").reverse().join("\n"), tally);
    }
    for (let i = 0; i < 40; i++) compare(generate(next, 60 + Math.floor(next() * 80)), tally);
    // The rows are not trivially equal: the generated files show references and hide others, and nothing here is hidden that the old code showed.
    expect(tally.shown).toBeGreaterThan(500);
    expect(tally.hiddenBoth).toBeGreaterThan(500);
    expect(tally.hiddenMore).toBe(0);
  });
});

describe("a reference that cannot be decided cheaply stays hidden (GitLab #2861)", () => {
  // Every hidden run holds the first piece of the name: past 1024 runs the check is not made run by run, and the reference
  // is left hidden. The code before the change reads each of them and shows it, so the only difference is the safe one.
  const NAME = "SENDGRID_API_" + "KEY";
  const file = (runs: number): string => [...Array.from({ length: runs }, (_, i) => `password = "x${"send"}y${i.toString(36)}Q7${"z".repeat(i % 5)}"`), `token = env(${NAME})`].join("\n");
  it.each([[50, true], [1200, false]] as const)("with %i hidden runs that hold a piece of the name, the reference is shown: %s", (runs, shown) => {
    const text = file(runs);
    const raw = text.split("\n");
    const last = raw.length - 1;
    expect(before(text)![last], "the code before the change shows it").toBe(raw[last]);
    expect(redactedLines(text)![last] === raw[last]).toBe(shown);
    const tally = { same: 0, hiddenMore: 0, shown: 0, hiddenBoth: 0 };
    compare(text, tally);
    expect(tally.hiddenMore).toBe(shown ? 0 : 1);
  });
});

// A file of line pairs, each pair its own name: the shape the review measured.
const encode = (n: number): string => {
  let out = "";
  for (let rest = n + 1; rest > 0; rest = Math.floor((rest - 1) / 26)) out = String.fromCharCode(65 + ((rest - 1) % 26)) + out;
  return out;
};
const nameFor = (i: number): string => `${encode(i * 7 + 3)}_${encode(i)}_API_KEY`;
const valueFor = (i: number): string => {
  const next = rng(i + 1);
  return Array.from({ length: 24 }, () => ALNUM[Math.floor(next() * ALNUM.length)]).join("");
};
const manyReferences = (bytes: number): string => {
  const lines: string[] = [];
  for (let size = 0, i = 0; size < bytes; i++) {
    const pair = [`password = env(${nameFor(i)})`, `api_key: env(${nameFor(i)})`];
    lines.push(...pair);
    size += pair.join("\n").length + 2;
  }
  return lines.join("\n");
};
const alternating = (bytes: number): string => {
  const lines: string[] = [];
  for (let size = 0, i = 0; size < bytes; i++) {
    const pair = [`password = "${valueFor(i)}"`, `api_key: env(${nameFor(i)})`];
    lines.push(...pair);
    size += pair.join("\n").length + 2;
  }
  return lines.join("\n");
};

// Two long hidden values (as long as the references that follow them together) and many distinct hidden reference lines: the
// few runs take the direct path, whose work is names times the characters of the runs (security review 83-R2-1).
const fewLongValues = (bytes: number): string => {
  const next = rng(2874);
  const long = (n: number): string => Array.from({ length: n }, () => ALNUM[Math.floor(next() * ALNUM.length)]).join("");
  const lines = [`password = "${long(bytes / 2)}"`, `secret = "${long(bytes / 2)}"`, `token = env(${"SENDGRID_API_" + "KEY"})`];
  for (let size = 0, i = 0; size < bytes; i++) {
    const line = `token = env(${nameFor(i)})`;
    lines.push(line);
    size += line.length + 1;
  }
  return lines.join("\n");
};

// Reference names that are each a suffix of the next once folded (AAA, AAAA, ...), half the file, and a line of the same letter
// for the other half: at each position of that line the name matcher matches as many names as are shorter (GitLab #2874). The
// names stay under the budget of name characters, so the file is read.
const nestedNames = (bytes: number): string => {
  const lines = [`password = "qzxwvuts"`];
  let size = 0;
  for (let k = 3; size < bytes / 2; k++) {
    const line = `token = env(A_${"A".repeat(k - 1)})`;
    lines.push(line);
    size += line.length + 1;
  }
  lines.push(`# ${"A".repeat(Math.max(0, bytes - size))}`);
  return lines.join("\n");
};

// Two long hidden values holding two-edit copies of some names (only a third of the name is whole in them), then the references:
// the references that are copies are spelled through the index at the places the matcher recorded, the others are shown.
const plantedCopies = (bytes: number): string => {
  const next = rng(515);
  const caps = (n: number): string => Array.from({ length: n }, () => String.fromCharCode(65 + Math.floor(next() * 26))).join("");
  const names = Array.from({ length: Math.floor(bytes / 24) }, () => `${caps(4 + Math.floor(next() * 4))}_${caps(4 + Math.floor(next() * 5))}_${["KEY", "ID", "TOKEN"][Math.floor(next() * 3)]}`);
  const copies = names.filter(() => next() < 0.15).map((name) => {
    const folded = name.replaceAll("_", "").toLowerCase();
    const third = Math.floor(folded.length / 3);
    const kind = Math.floor(next() * 3);
    if (kind === 0) return folded.slice(0, third) + "q" + folded.slice(third + 1, 2 * third + 1) + folded.slice(2 * third + 2);
    if (kind === 1) return folded.slice(0, third) + folded.slice(third + 1, 2 * third) + "q" + folded.slice(2 * third + 1);
    return folded.slice(0, third + 1) + folded.slice(third + 2, 2 * third + 3) + folded.slice(2 * third + 4);
  });
  const value = (mine: string[]): string => mine.map((copy) => caps(Math.floor(bytes / 4 / (mine.length + 1))).toLowerCase() + copy).join("");
  const half = Math.ceil(copies.length / 2);
  return [`password = "${value(copies.slice(0, half))}"`, `secret = "${value(copies.slice(half))}"`, ...names.map((name) => `token = env(${name})`)].join("\n");
};

// Every set into a Map is a trie node or an index entry: counted, not timed.
const mapSets = (run: () => void): number => {
  const { set } = Map.prototype;
  let sets = 0;
  Map.prototype.set = function (this: Map<unknown, unknown>, key: unknown, value: unknown) {
    sets++;
    return set.call(this, key, value);
  };
  try {
    run();
  } finally {
    Map.prototype.set = set;
  }
  return sets;
};

// Work, not wall time (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows"): a stand-in for RegExp.prototype.exec and
// the string searches charges each call the characters it scanned, and the work per input character may grow at most 1.5
// times when the file doubles. The rescans of #2861 (the whole file per reference, every hidden run per name) grow it twice.
describe("the string searches grow in proportion to the file (GitLab #2861)", () => {
  const scannedBy = (run: () => void): number => {
    const { exec } = RegExp.prototype;
    const { indexOf, lastIndexOf, includes } = String.prototype;
    let scanned = 0;
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const from = this.global || this.sticky ? this.lastIndex : 0;
      const match = exec.call(this, text);
      scanned += 1 + (match ? match.index + match[0].length - from : this.sticky ? 0 : text.length - from);
      return match;
    };
    String.prototype.indexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, position ?? 0);
      const at = indexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? at + search.length - from : this.length - from);
      return at;
    };
    String.prototype.includes = function (this: string, search: string, position?: number) {
      const from = Math.max(0, position ?? 0);
      const at = indexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? at + search.length - from : this.length - from);
      return at >= 0;
    };
    String.prototype.lastIndexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, Math.min(position ?? this.length, this.length));
      const at = lastIndexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? from - at : from);
      return at;
    };
    try {
      run();
    } finally {
      RegExp.prototype.exec = exec;
      String.prototype.indexOf = indexOf;
      String.prototype.lastIndexOf = lastIndexOf;
      String.prototype.includes = includes;
    }
    return scanned;
  };
  const SIZES = [6_000, 12_000, 24_000] as const;
  const growth = (make: (bytes: number) => string, run: (text: string) => void, sizes: readonly number[] = SIZES): number => {
    const perByte = sizes.map((bytes) => {
      const text = make(bytes);
      return scannedBy(() => run(text)) / text.length;
    });
    return Math.max(...perByte.slice(1).map((work, i) => work / perByte[i]!));
  };
  const SHAPES = [
    ["line pairs of distinct reference names", manyReferences],
    ["alternating hidden values and distinct references", alternating],
  ] as const;
  it.each(SHAPES)("reads each byte a bounded number of times: %s", (_name, make) => {
    expect(growth(make, (text) => void redactedLines(text))).toBeLessThan(1.5);
  });
  // The direct path (a few runs) does names times run characters of work up to DIRECT_WORK, so the sizes start past it.
  it("reads each byte a bounded number of times: two long hidden values and distinct references", () => {
    expect(growth(fewLongValues, (text) => void redactedLines(text), [100_000, 200_000, 400_000])).toBeLessThan(1.5);
  });
  it.each(SHAPES)("counts the code before the change as growing (the instrument's own failing direction): %s", (_name, make) => {
    expect(growth(make, (text) => void before(text))).toBeGreaterThan(1.5);
  });
});

// GitLab #2861, security review 83-S1-1: a file near the 2 MB cap whose lines each name a long reference. The tries over the
// names and over their pieces are held to a budget of characters; past it the file's references are left hidden and nothing throws.
describe("a file of long names is read within a budget (GitLab #2861)", () => {
  const caps = (next: () => number, n: number): string => Array.from({ length: n }, () => String.fromCharCode(65 + Math.floor(next() * 26))).join("");
  const longNames = (bytes: number, length: number, hiddenLines: number): string => {
    const next = rng(83);
    const lines = [...Array.from({ length: hiddenLines }, (_, i) => `password = "Zq9wX7vB${i}n${caps(next, 6)}"`), `token = env(${"SENDGRID_API_" + "KEY"})`];
    for (let size = 0; size < bytes; ) {
      const line = `x = env(${caps(next, length)}_KEY)`;
      lines.push(line);
      size += line.length + 1;
    }
    return lines.join("\n");
  };
  it.each([
    ["names of 195 characters, one hidden value (the names pass the budget)", 2_000_000, 195, 1],
    ["names of 100 characters, 40 hidden values (the pieces of the names pass the budget)", 400_000, 100, 40],
  ] as const)("hides the reference, builds a bounded index and takes no more than six times main's redaction plus 10 ms: %s", (_name, bytes, length, hiddenLines) => {
    const text = longNames(bytes, length, hiddenLines);
    const at = text.split("\n").findIndex((line) => line.startsWith("token = env("));
    expect(before(text)![at], "the code before the change shows it").toContain("env(");
    let out: string[] | undefined;
    const sets = mapSets(() => void (out = redactedLines(text)));
    expect(out![at], "past the budget the reference is hidden, not shown").not.toContain("env(");
    expect(sets, "entries put into maps").toBeLessThan(3_500_000);
    const least: [number, number] = [Infinity, Infinity];
    for (let attempt = 0; attempt < 3; attempt++) {
      least[0] = Math.min(least[0], cpuMsPerPass(() => void redactedLines(text)));
      least[1] = Math.min(least[1], cpuMsPerPass(() => void mainRedact(text)));
    }
    expect(least[0], `${least[0].toFixed(2)} ms against main's ${least[1].toFixed(2)} ms of CPU`).toBeLessThan(6 * least[1] + 10);
  });
});

describe("an excerpt is built in proportion to the file (GitLab #2861)", () => {
  // CPU time of this thread, least of three, head and main's redactor taken alternately, as src/secret-redact-wide-shapes.test.ts.
  const ATTEMPTS = 3;
  const cpu = (text: string): [number, number] => {
    const least: [number, number] = [Infinity, Infinity];
    for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
      least[0] = Math.min(least[0], cpuMsPerPass(() => void redactedLines(text)));
      least[1] = Math.min(least[1], cpuMsPerPass(() => void mainRedact(text)));
    }
    return least;
  };
  it.each([
    ["line pairs of distinct reference names", manyReferences],
    ["alternating hidden values and distinct references", alternating],
    ["two long hidden values and distinct references", fewLongValues],
  ] as const)("takes no more than six times main's redaction plus 10 ms, at 100 and 200 kB: %s", (_name, make) => {
    for (const bytes of [100_000, 200_000]) {
      const text = make(bytes);
      const [head, main] = cpu(text);
      expect(head, `${head.toFixed(2)} ms against main's ${main.toFixed(2)} ms of CPU at ${bytes} bytes`).toBeLessThan(6 * main + 10);
    }
  });
  it("takes no more than six times main's redaction plus 10 ms for names that are each a suffix of the next, at 400 kB and the 2 MB cap (GitLab #2874)", () => {
    for (const bytes of [400_000, 2_000_000]) {
      const text = nestedNames(bytes);
      // One pass each: the counting before the change takes seconds a pass here, and the bound is several times above what this tree takes.
      const head = cpuMsPerPass(() => void redactedLines(text));
      const main = cpuMsPerPass(() => void mainRedact(text));
      expect(head, `${head.toFixed(2)} ms against main's ${main.toFixed(2)} ms of CPU at ${text.length} bytes`).toBeLessThan(6 * main + 10);
    }
  });
  it("shows the references of those files (the timed work is the work that decides)", () => {
    for (const make of [manyReferences, alternating]) {
      const text = make(20_000);
      const raw = text.split("\n");
      const out = redactedLines(text)!;
      const shown = out.filter((line, i) => line === raw[i] && line.includes("env(")).length;
      expect(shown, "most references are shown").toBeGreaterThan(raw.length / 4);
    }
  });
  // GitLab #2881: the references the code before the change shows, the file with two long hidden values shows too, at the sizes
  // the review measured (files of 200 kB and 400 kB). The counts are what the pinned code shows on these generated files,
  // measured by running it (3,092 and 6,340); a change that hid every reference, or the later ones, fails them.
  it.each([
    [100_000, 3_092],
    [200_000, 6_340],
  ] as const)("shows every reference the code before the change shows: two long hidden values, %i characters of the file's text in each (GitLab #2881)", (bytes, shownBefore) => {
    const text = fewLongValues(bytes);
    const raw = text.split("\n");
    const out = redactedLines(text)!;
    const shown = out.filter((line, i) => line === raw[i] && line.includes("env(")).length;
    expect(shown, "references shown in a file of two long hidden values").toBe(shownBefore);
  });
  // GitLab #2886: at the 2 MB cap (two values of 1,000,000 characters and the references after them, 2,000,063 characters) the
  // file shows every reference its decision shows with no budget: 31,020, measured by lifting EDIT_CHECKS. At 5,000,000 checks
  // the budget was reached and 24,206 were shown. The row counts, it does not time: a budget that hides references again fails it.
  it("shows every reference at the 2 MB cap: two long hidden values (GitLab #2886)", () => {
    const text = fewLongValues(1_000_000);
    expect(text.length, "the file is at the cap").toBeGreaterThan(2_000_000);
    expect(text.length).toBeLessThan(2_100_000);
    const raw = text.split("\n");
    const out = redactedLines(text)!;
    const shown = out.filter((line, i) => line === raw[i] && line.includes("env(")).length;
    expect(shown, "references shown in a 2 MB file of two long hidden values").toBe(31_020);
  });
  // GitLab #2889: the two-edit checks a file may make are held to 16 for each character of its hidden values (never over 7,500,000),
  // so a small file cannot spend the budget of a large one. Hidden values that each hold 64 copies of a 23-character name with a
  // letter changed at offsets 7, 15 and 22 (only the first third whole, three edits, so no check returns true), and names that
  // share all three thirds, send every place through 25 checks, so a file of this shape spends the whole of a fixed budget.
  const nearCopies = (runs: number, copies: number, names: number): string => {
    const copy = "keyabcdZfghijklYnopqrmX";
    const lines = Array.from({ length: runs }, (_, r) => `password = "${copy.repeat(copies)}${r.toString(36)}"`);
    for (let i = 0; i < names; i++) lines.push(`token = env(KEY_ABCDEFGHIJKLMNOPQR_${LETTERS[i % 26]}${LETTERS[Math.floor(i / 26) % 26]})`);
    return lines.join("\n");
  };
  // Counted, not timed: each two-edit check slices the run once. This file may make 16 checks for each character of its hidden
  // values; with the fixed budget of 7,500,000 it makes more than five times as many slices.
  it("makes two-edit checks in proportion to the size of the file, not up to the one budget (GitLab #2889)", () => {
    const text = nearCopies(56, 64, 676);
    expect(text.length, "about 100 kB").toBeLessThan(115_000);
    const { slice } = String.prototype;
    let slices = 0;
    String.prototype.slice = function (this: string, ...args: [number?, number?]) {
      slices++;
      return slice.apply(this, args);
    };
    try {
      redactedLines(text);
    } finally {
      String.prototype.slice = slice;
    }
    expect(slices, "slices of the text, one for each two-edit check and some for the rest").toBeLessThan(2_000_000);
  });
  // The references past the budget are hidden, not shown, in the order written and reversed: the pinned code shows them all, so
  // each hidden one is a line the old decision showed (compare allows that direction only) and the ones the budget reached are shown.
  it("hides the references past the budget of a small file and shows the ones before it (GitLab #2889)", () => {
    // More than DIRECT_RUNS values: the references are decided through the index, where the budget is read.
    const text = nearCopies(17, 16, 24);
    const names = text.split("\n").slice(17);
    for (const [order, lines] of [["written", text.split("\n")], ["reversed", text.split("\n").reverse()]] as const) {
      const joined = lines.join("\n");
      const tally = { same: 0, hiddenMore: 0, shown: 0, hiddenBoth: 0 };
      compare(joined, tally);
      expect(tally.shown, `references shown before the budget ran out, ${order}`).toBeGreaterThan(5);
      expect(tally.hiddenMore, `references hidden past the budget that the pinned code shows, ${order}`).toBeGreaterThan(5);
      expect(tally.hiddenBoth, `the pinned code shows every reference, ${order}`).toBe(0);
      expect(tally.shown + tally.hiddenMore, `every reference is counted, ${order}`).toBe(names.length);
    }
    // In the order written the budget runs out on the way: the last reference, which the pinned code shows, is past it.
    const lines = text.split("\n");
    expect(redactedLines(text)![lines.length - 1], "past the budget it is hidden, not shown").not.toContain("env(");
  });
  // GitLab #2881 (the review of the budget before it was scaled): the file with the most references the budget lets through. Every
  // name's thirds occur 21 times in each of 1,024 hidden values; the pinned code shows 880 of the 1,000, the budget of 7,500,000
  // shows 70 and one of 5,000,000 shows 40. Scaling the budget to the file keeps the 7,500,000 here: a rule that took less shows fewer.
  it("shows no fewer references than the budget of 7,500,000 shows, on a file that spends all of it (GitLab #2889)", () => {
    const lines: string[] = [];
    const thirds = ["keyabc", "defghi", "jklmno"];
    for (let r = 0; r < 1024; r++) lines.push(`password = "${Array.from({ length: 21 }, (_, k) => thirds.map((t) => `${t}${"zyxw"[k % 4]}${"vuts"[(k + r) % 4]}${"2678"[r % 4]}`).join("")).join("")}${r.toString(36)}"`);
    for (let i = 0; i < 1000; i++) lines.push(`token = env(KEY_ABCDEFGHIJKLMNO_${"PQRSTUVWXY"[i % 10]}${"PQRSTUVWXY"[Math.floor(i / 10) % 10]})`);
    const text = lines.join("\n");
    expect(text.length).toBe(632_955);
    const out = redactedLines(text)!;
    expect(out.filter((line, i) => line === lines[i] && line.includes("env(")).length, "references shown on the file that spends the whole budget").toBe(70);
  });
  // The same shape small enough to run the pinned code beside this tree's (a few seconds): the lines are the same, in the order
  // written and reversed, and for values that hold two-edit copies of names (the check at the places the index recorded).
  it.each([
    ["two long hidden values", fewLongValues, [8_000, 16_000]],
    ["two long hidden values holding two-edit copies of names", plantedCopies, [10_000, 20_000]],
  ] as const)("gives the lines of the code before the change, in both orders: %s (GitLab #2881)", (_name, make, sizes) => {
    const tally = { same: 0, hiddenMore: 0, shown: 0, hiddenBoth: 0 };
    for (const bytes of sizes) {
      const text = make(bytes);
      for (const order of [text, text.split("\n").reverse().join("\n")]) {
        expect(redactedLines(order)).toEqual(before(order));
        compare(order, tally);
      }
    }
    expect(tally.hiddenMore).toBe(0);
    expect(tally.shown, "references are shown").toBeGreaterThan(100);
    expect(tally.hiddenBoth, "references are hidden by the values").toBeGreaterThan(20);
  });
});

describe("names that are each a suffix of the next are counted in proportion to the file (GitLab #2874)", () => {
  // The old matcher put one entry into a map for each name it matched at each position of a text: names times text. Now the
  // visits of each node are summed once, so the entries put into maps stay near the number of names.
  it("puts fewer entries into maps than the file has characters", () => {
    const text = nestedNames(100_000);
    const sets = mapSets(() => void redactedLines(text));
    expect(sets, "entries put into maps").toBeLessThan(text.length);
  });
});

// The places the hidden-run index records for each third of a name are held to a total for the file (GitLab #2881, defect review
// 89-R1-1, security review 89-S1-1). Two files near the 2 MB cap put tens of millions of places into the index without it.
const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const cycle = (phase: number, length: number): string => Array.from({ length }, (_, i) => LETTERS[(phase + i) % 26]).join("");
// Names L...L_ID whose first two thirds are L repeated t times, and a thousand hidden values per letter that hold L a hundred and thirty times.
const nestedRuns = (bytes: number): string => {
  const lines: string[] = [];
  let size = 0;
  for (const letter of "BCDEFGHJKLMNOPRTUVWXYZ") {
    if (size >= bytes) break;
    for (let t = 2; 3 * t <= 200; t++) {
      const line = `token = env(${letter.repeat(3 * t - 2)}_ID)`;
      lines.push(line);
      size += line.length + 1;
    }
    for (let r = 0; r < 1024 && size < bytes; r++) {
      const line = `password = "${letter.toLowerCase().repeat(130)}Q${r.toString(36)}"`;
      lines.push(line);
      size += line.length + 1;
    }
  }
  return lines.join("\n");
};
// A thousand hidden values that are stretches of one cycle of letters, and names that are stretches of the same cycle: every cyclic third of 2 to 66 characters is registered.
const cyclicStretches = (): string => {
  const lines = ["token = env(SENDGRID_API_KEY)"];
  for (let k = 2; k <= 66; k++) for (let phase = 0; phase < 26; phase++) lines.push(`x = env(${cycle(phase, 3 * k).replace(/^(.)/, "$1_")})`);
  for (let i = 0; i < 1000; i++) lines.push(`password = "${cycle(i % 26, 1700 + Math.floor(i / 26)).toLowerCase()}"`);
  return lines.join("\n");
};
describe("the places the hidden-run index records are bounded for the file (GitLab #2881)", () => {
  // Each place is a push into an array: counted, not timed. The code without the total pushes tens of millions.
  const pushes = (run: () => void): number => {
    const { push } = Array.prototype;
    let count = 0;
    Array.prototype.push = function (this: unknown[], ...items: unknown[]) {
      count += items.length;
      return push.apply(this, items);
    };
    try {
      run();
    } finally {
      Array.prototype.push = push;
    }
    return count;
  };
  it.each([
    ["nested thirds in a thousand hidden values per letter", () => nestedRuns(2_000_000)],
    ["every cyclic third of 2 to 66 characters", cyclicStretches],
  ] as const)("holds the entries put into arrays for %s near the number of lines", (_name, make) => {
    const text = make();
    const count = pushes(() => void redactedLines(text));
    expect(count, `${count} entries pushed into arrays, for ${text.split("\n").length} lines`).toBeLessThan(3_000_000);
  });
  it("leaves a name hidden whose third did not fit, and shows it in a file where it fits", () => {
    // A name whose first third is in one run of a file, with no two-edit copy of it: the code before the change shows it.
    const trigger = "QWERTYUIOPAS_ZXCVBN_KEY";
    const small = [
      ...Array.from({ length: 20 }, (_, i) => `password = "zz${"x7q9".repeat(10 + i)}"`),
      `password = "mm4qwertyuww8k"`,
      `token = env(${trigger})`,
    ].join("\n");
    const at = small.split("\n").length - 1;
    expect(before(small)![at], "the code before the change shows it").toContain("env(");
    expect(redactedLines(small)![at], "it fits in a small file").toContain("env(");
    // The same lines after enough nested runs to fill the index's total: the third is left over and the name stays hidden.
    const flooded = [nestedRuns(2_000_000), ...small.split("\n")].join("\n");
    const out = redactedLines(flooded)!;
    expect(out[out.length - 1], "past the total the reference is hidden, not shown").not.toContain("env(");
  });
});
