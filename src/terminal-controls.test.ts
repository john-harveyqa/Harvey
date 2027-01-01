import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import ts from "typescript";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { passLabel } from "./audit-pass-artifact.js";
import { coverageLedger } from "./audit-report.js";
import { formatFailures, type ModuleRunner, runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { capacityUnavailableFinding } from "./capacity-findings.js";
import { trackedFiles } from "./coverage-census.js";
import { heldNameMask, recordM2NotAssessed, redactChildOutput } from "./dynamic-validate.js";
import { redactJsonReport } from "./journey-run-report.js";
import { clientFailureExcerpt, detectDryRunFailure, dryRunFailureFinding, projectText, readDryRunFailure } from "./mutation-scan.js";
import { environmentCredentialValues, heldCredentials, hideDottedPasswdThrough, redactSecrets, redactSecretsWithoutQuotedValues } from "./secret-redact.js";
import { heldRedactor, heldSpellings, NODE_REMOVED, redactTerminalText, stripTerminalControls } from "./terminal-controls.js";
import { childOutputExcerpt, clientPathText } from "./terminal-text.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
// Made-up values. HELD is held by its value alone; the others are found by the pattern rules.
const HELD = "Zq9lineOneBody77\r\nWx4lineTwoBody88\r\nKp2lineThree99";
const BODY = "Zk4nBy6cQx7vLm2pRt9wAbCd";
const VENDOR = ["glpat", BODY].join("-");
const CLOUD = ["AK", "IAZK4NBY6CQX7VLM2P"].join("");

// stripVTControlCharacters's pattern on each Node line, as Node writes it.
const NODE_FUNCTIONS = {
  // eslint-disable-next-line no-control-regex, no-useless-escape -- copied from Node as it is written
  "22.22 and 24.19": /[\u001B\u009B][[\]()#;?]*(?:(?:(?:(?:;[-a-zA-Z\d\/\#&.:=?%@~_]+)*|[a-zA-Z\d]+(?:;[-a-zA-Z\d\/\#&.:=?%@~_]*)*)?(?:\u0007|\u001B\u005C|\u009C))|(?:(?:\d{1,4}(?:;\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~]))/g,
  // eslint-disable-next-line no-control-regex -- copied from Node as it is written
  "24.24": /(?:\u001B\][\s\S]*?(?:\u0007|\u001B\u005C|\u009C))|[\u001B\u009B][[\]()#;?]*(?:\d{1,4}(?:[;:]\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~]/g,
};

/** Each row: what a child printed, and the parts of the planted value no reader may show. */
const ROWS: [string, string, string[]][] = [
  ["row 1", `start ${HELD} end`, HELD.split("\r\n")],
  ["row 2", `start word\x07${VENDOR} end`, [BODY]],
  ["row 3", `start word\r${VENDOR} end`, [BODY]],
  ["row 4", `start word\x1b[31m${VENDOR}\x1b[0m end`, [BODY]],
  ["row 5", `start ${CLOUD.slice(0, 7)}\x1b${CLOUD.slice(7)} end`, [CLOUD.slice(9)]],
  ["row 6", `start ${VENDOR.slice(0, 14)}\x07${VENDOR.slice(14)} end`, [BODY.slice(0, 8), BODY.slice(8)]],
];

beforeEach(() => { vi.stubEnv("FIXTURE_PRIVATE_KEY", HELD); });
afterEach(() => { vi.unstubAllEnvs(); });

const context = (over: Partial<RunContext> = {}): RunContext => ({
  targetDir: "/target",
  env: { connected: false, dynamic: false, llm: false },
  exec: async () => ({ ok: true, output: "" }),
  exists: () => true,
  isGitRepoRoot: () => true,
  detectOrm: () => "unknown",
  mayHoldSupabase: () => true,
  ...over,
});
/** The registry with `runner` in its module's place and a row that ran in every other one. */
const registryWith = (runner: ModuleRunner): ModuleRunner[] =>
  AUDIT_MODULES.map((module) => (module === runner.module ? runner : { module, producers: [], run: () => ({ status: "ran", detail: "x" }) }));
const reasonOf = async (module: AuditModule, runner: ModuleRunner, ctx: RunContext): Promise<string> => {
  const { recorded } = await runAudit(registryWith(runner), ctx);
  return coverageLedger(recorded).find((row) => row.module === module)?.reason ?? "";
};
const registered = (module: AuditModule): ModuleRunner => AUDIT_RUNNERS.find((runner) => runner.module === module)!;
const NOW = "2026-12-25T00:00:00.000Z";
const m2Record = (text: string, targetDir = "/target"): string => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-controls-"));
  try {
    const path = recordM2NotAssessed({ artifactsDir: dir, targetDir, now: () => NOW, path: "Supabase", reason: text });
    return (JSON.parse(readFileSync(path, "utf8")) as { reason: string }).reason;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};
const m4Reason = (text: string, over: Partial<RunContext> = {}): Promise<string> => reasonOf("M4", registered("M4"), context({ exec: async () => ({ ok: false, output: text }), ...over }));

const READERS: [string, (text: string) => string | Promise<string>][] = [
  ["the M4 not-assessed reason", (text) => m4Reason(text)],
  ["the reason of a runner that failed", (text) => reasonOf("M7", { module: "M7", producers: [], run: () => { throw new Error(text); } }, context())],
  ["the M2 reason read from a stored record", (text) => reasonOf("M2", registered("M2"), context({
    artifactsDir: "/artifacts",
    exists: (path) => path.endsWith("M2.not-assessed.json"),
    readArtifact: () => ({ module: "M2", target: "/target", generatedAt: NOW, reason: text, provenance: "MEASURED", falsifier: "run it again" }),
    now: Date.parse(NOW),
  }))],
  ["the M2 record a failed validation writes", (text) => m2Record(text)],
  ["a stand-up child's output", (text) => redactChildOutput(text, [])],
  ["a recorded pass's label", (text) => passLabel({ module: "M2", pass: "dynamic", generatedAt: NOW, summary: text } as Parameters<typeof passLabel>[0])],
  ["the M8 dry-run detail", (text) => detectDryRunFailure(`There were failed tests in the initial test run.\n✗ ${text.replaceAll("\n", " ")}\n`).detail ?? ""],
  ["a stored journey report", (text) => (JSON.parse(redactJsonReport(JSON.stringify({ message: text }), heldRedactor(environmentCredentialValues(process.env), redactSecretsWithoutQuotedValues))) as { message: string }).message],
  ["the console line of a runner that failed", (text) => formatFailures([{ module: "M4", error: text }])],
  ["a ledger row's detail and notes", (text) => {
    const [row] = coverageLedger(AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: text, notes: [text] })));
    return [row?.detail, ...(row?.notes ?? [])].join("\n");
  }],
  ["the capacity tier's reason", (text) => capacityUnavailableFinding(text, "MEASURED: fixture.", "run it again", environmentCredentialValues(process.env)).evidence],
];

describe("every reader of a child's text goes through redactTerminalText (GitLab #3614)", () => {
  // The dry-run detail is one line, and the capacity tier holds only values without white space, so row 1 is no input of either.
  it.each(READERS.flatMap(([reader, read]) => ROWS.filter(([row]) => !(row === "row 1" && /dry-run|capacity/.test(reader))).map(([row, text, parts]) => [reader, row, read, text, parts] as const)))(
    "%s keeps the planted value of %s out", async (_reader, _row, read, text, parts) => {
      const printed = await read(text);
      expect(printed).toContain("start ");
      const plain = stripTerminalControls(printed);
      for (const part of parts) for (const reading of [printed, plain]) expect(reading).not.toContain(part);
    });

  it.each(READERS)("%s shows ordinary coloured text whole, without its controls", async (_reader, read) => {
    const printed = stripTerminalControls(await read("\x1b[31mError:\x1b[0m the build step\x07 stopped at src/app.ts:12"));
    expect(printed).toContain("Error: the build step stopped at src/app.ts:12");
    expect(printed).not.toContain("REDACTED");
  });

  it("prints a project's own text whole or not at all", () => {
    for (const [row, text, parts] of ROWS) for (const part of parts) expect(projectText(text), row).not.toContain(part);
    expect(projectText("\x1b[31mbuild\x1b[0m the app")).toBe("build the app");
  });

  it("masks a file name whose readings differ", () => {
    expect(heldNameMask([])(`word\x07${VENDOR}.sql`)).toBe("[REDACTED]");
    expect(heldNameMask([])("001\x07_init.sql")).toBe("001\x07_init.sql");
  });

  it.each([
    ["a code frame that declares a name", "\x1b[90m 11 |\x1b[39m   \x1b[36mconst\x1b[39m password \x1b[33m=\x1b[39m faker\x1b[33m.\x1b[39minternet"],
    ["a title above a coloured line", "  reset password\n    \x1b[32m✓\x1b[39m \x1b[2mworks (2 ms)\x1b[22m"],
    ["a message that ends in a coloured word", "  \x1b[2m3:7\x1b[22m  \x1b[31merror\x1b[39m  Parsing error: Unexpected token  \x1b[2mnull\x1b[22m"],
  ])("prints %s and the last line after it as they print without colour", async (_name, shape) => {
    const text = `start\n${shape}\n\x1b[31mERROR\x1b[39m the final reason is here`;
    for (const [reader, read] of READERS) {
      const printed = stripTerminalControls(await read(text));
      expect(printed, reader).toContain("the final reason is here");
      // A stored report is redacted as it is written, its colours in place; a ledger text without controls prints as recorded.
      if (!/stored journey|ledger/.test(reader)) expect(printed, reader).toBe(stripTerminalControls(await read(stripTerminalControls(text))));
    }
  });
});

// Two planted values in one text: one stands before or after a place the reader cuts at, the other beside a control. The
// distance between them is swept over the cut, and what prints is compared with the same text holding no control.
describe("a reader cuts a text with controls where it cuts the text without them (GitLab #3614)", () => {
  const FILL = "the step ran over a tree and wrote rows ok ".repeat(50);
  const SPACED = "Dk4n By6c Qx7v Lm2p Tz8w Hn3r";
  const SECOND: [string, string, string][] = [["a quoted value", `password: "${SPACED}"`, SPACED], ["an assigned value", `DB_PASS=${BODY}`, BODY], ["a JSON value", `{"client_secret":"${BODY}"}`, BODY]];
  const BESIDE = `word\x1b[31m${VENDOR.replace("Zk4n", "Yj5m")}\x1b[0m`;
  const partsOf = (value: string): string[] => Array.from({ length: value.length - 5 }, (_, i) => value.slice(i, i + 6));
  const before = (value: string, gap: string, cut: number): string => `start ${value} ${gap} ${BESIDE} ${FILL.slice(0, cut + 40)}`;
  const after = (value: string, gap: string): string => `${BESIDE} ${gap} ${value} end`;
  const CUTS: [string, number, (text: string) => string | Promise<string>, typeof before][] = [
    ["the M4 not-assessed reason", 200, (text) => m4Reason(text), before],
    ["a stand-up child's tail", 400, (text) => redactChildOutput(text, []).slice(-400), before],
    ["the M2 record of a failed build", 400, (text) => m2Record(`npm run build failed: ${redactChildOutput(text, []).slice(-400)}`), before],
    ["a stand-up child's head", 300, (text) => redactChildOutput(text, []).slice(0, 300), after],
  ];

  it.each(CUTS.flatMap(([reader, cut, read, textOf]) => SECOND.map(([name, value, body]) => [reader, name, cut, read, textOf, value, body] as const)))("%s, with %s near the cut", async (_reader, _name, cut, read, textOf, value, body) => {
    vi.unstubAllEnvs();
    const more: number[] = [];
    for (let gap = Math.max(0, cut - 130); gap <= cut + 20; gap += 3) {
      const text = textOf(value, FILL.slice(0, gap), cut);
      const [printed, plain] = [await read(text), await read(stripTerminalControls(text))];
      if (partsOf(body).some((part) => printed.includes(part) && !plain.includes(part))) more.push(gap);
      expect(printed).not.toContain("Yj5mBy6c");
    }
    expect(more).toEqual([]);
  });

  it.each<[string, (text: string, targetDir: string) => string | Promise<string>]>([
    ["the M4 not-assessed reason", (text, targetDir) => m4Reason(text, { targetDir })],
    ["the M2 record a failed validation writes", (text, targetDir) => m2Record(text, targetDir)],
  ])("%s writes a local path as it writes it without controls", async (_reader, read) => {
    const targetDir = "/home/someone/My Project";
    const printed = await read(`failed at ${targetDir}/src/word\x1b[31m${VENDOR}\x1b[0m/a.ts here`, targetDir);
    expect(printed).not.toContain("someone");
    expect(printed).not.toContain(BODY);
    expect(printed).toContain("here");
  });
});

describe("the M8 dry-run detail (GitLab #3614)", () => {
  const FAILED = "There were failed tests in the initial test run.";

  it("reads a line that holds a character-set sequence, where another line's readings differ", () => {
    const detail = detectDryRunFailure(`One or more tests failed in the initial test run:\n\tlogs in\n\t\texpected password:\x1b(B\x1b[m "Dk4n By6c Qx7v Lm2p"\n${FAILED}\nsee word\x1b[31m${VENDOR}\x1b[0m\n`).detail;
    expect(detail).toBe("logs in: expected password: \"[REDACTED]\"");
  });

  it("names the failing test whatever stands before it in the output", () => {
    const list = `One or more tests failed in the initial test run:\n\tadds tax\n\t\texpected 3 to be 4\n${FAILED}\n`;
    for (const start of ["", `see word\x1b[31m${VENDOR}\x1b[0m\n`, "  reset password\n    \x1b[32m✓\x1b[39m \x1b[2mworks\x1b[22m\n"]) expect(detectDryRunFailure(start + list)).toEqual({ failed: true, kind: "tests-failed", detail: "adds tax: expected 3 to be 4" });
  });

  const UNQUOTED = "initial test run failed";
  // Made-up letters that no rule knows by their shape.
  const PLAIN = "Qzkfjwmvbrtplxnh";
  const LIST = "One or more tests failed in the initial test run:\n\t";
  /** The detail as main's reader prints it under each Node line's own function. */
  const readings = (output: string): string[] => Object.values(NODE_FUNCTIONS).map((pattern) => readDryRunFailure(output, (text) => text.replace(pattern, "")).detail);
  const isSubsequence = (part: string, whole: string): boolean => {
    let found = 0;
    for (const character of whole) if (character === part[found]) found++;
    return found === part.length;
  };
  const beyondEither = (outputs: string[]): string[] => outputs.filter((output) => {
    const { detail } = detectDryRunFailure(output);
    return detail !== UNQUOTED && !readings(output).every((reading) => isSubsequence(detail!, reading));
  }).map((output) => JSON.stringify(output));

  it("prints no more than the reading under either Node line, for generated hostile output", () => {
    const atoms = ["\x1b", "\x9b", "\x1b]", "\x1b[", "\x07", "\x1b\\", "\x9c", "\r", "\u2028", "\n", "\n\t", " ", "a", "1", ";", "?", "0;", "password: ", PLAIN, PLAIN, "✖ ", "FAIL ", "INFO", "x", "\x1b]0;", "\x1b[31m", "\x1b]8;;http://a/b?c=1\x07", "@h", "https://u:"];
    const heads = ["", LIST, "One or more tests resulted in an error:\n\t", `${LIST}All tests\n`];
    let seed = 7;
    const pick = (from: string[]): string => from[(seed = (seed * 48_271) % 2_147_483_647) % from.length]!;
    const outputs = Array.from({ length: 1_000 }, (_, n) => `${pick(heads)}${Array.from({ length: 4 + (n % 14) }, () => pick(atoms)).join("")}\n${FAILED}\n`);
    expect(beyondEither(outputs).slice(0, 5)).toEqual([]);
    // The bound is not met by printing nothing.
    expect(outputs.filter((output) => detectDryRunFailure(output).detail !== UNQUOTED).length).toBeGreaterThan(500);
  });

  // The shapes of the review findings on GitHub PR 494 that are named in each row.
  it.each<[string, string[]]>([
    ["494-S5-1, a bare escape and bracket before a label", ["\x1b[", "\x1b[?"].flatMap((opener) => ["password: ", "secret: ", "api_key="].map((label) => `✖ adds tax ${opener}${label}${PLAIN}\n${FAILED}\n`))],
    ["494-S5-2, a label in a title on the line above, or a cut that drops what follows", [
      `${LIST}one \x1b]0;my password:\x07\n\t${PLAIN}\n${FAILED}\n`,
      `✖ https://user:${PLAIN}\x1b]0;a\rb\x07@db.local/x\n${FAILED}\n`,
      `✖ ${VENDOR.slice(0, 14)}\x1b]0;a\rb\x07${VENDOR.slice(14)}\n${FAILED}\n`,
      `✖ ${HELD.slice(0, 9)}\x1b]0;a\rb\x07${HELD.slice(9, 17)}\n${FAILED}\n`,
    ]],
    ["494-S4-1, text before the failure mark", ["\r", "\u2028", "\u2029"].map((end) => `${PLAIN}\x1b]0;a${end}b\x07✖ adds tax\n${FAILED}\n`)],
    ["494-R4-1, several removed line ends and a mark completed by the next part", ["ED ", "URE "].map((rest) => `FAIL\x1b]0;\r\x07${rest}\x1b]0;\r\x07✖ ${PLAIN}\n${FAILED}\n`)],
    ["494-R4-2, text that only a removal of one Node line drops", ["\x1b?", "\x1b[?"].flatMap((stray) => ["\x1b[38:5:1m", "\x1b[1:2m"].map((colour) => `✖ see \x1b]${stray}${colour}12${PLAIN}\n${FAILED}\n`))],
  ])("prints no terminal control, and no more than either Node line's reading, for %s", (_finding, outputs) => {
    expect(beyondEither(outputs)).toEqual([]);
    for (const output of outputs) {
      const { detail } = detectDryRunFailure(output);
      // eslint-disable-next-line no-control-regex -- the controls are what is looked for
      expect(detail, JSON.stringify(output)).not.toMatch(/[\x00-\x1f\x7f-\x9f]/);
      for (const value of [PLAIN, BODY]) if (readings(output).some((reading) => !reading.includes(value))) expect(detail, JSON.stringify(output)).not.toContain(value);
    }
  });

  const MARKER = "[REDACTED]";
  const HIDDEN = ["9f3a6c1e8b2d4075af1c9e6b3d80a2f4", "Qk7mZ2vR9tLp4XwB8nHs", "Qzkfjwmvbrtplxnh"];
  /** The values printed that the reading under either Node line replaced with the marker. */
  const unhidden = (output: string, values: readonly string[]): string[] => {
    const { detail } = detectDryRunFailure(output);
    return values.filter((value) => detail!.includes(value) && readings(output).some((reading) => reading.includes(MARKER) && !reading.includes(value)));
  };
  // A title ending in a label, the value, and a title that spells the value in order: one reading hides the value behind
  // the label and keeps both titles' text, the other drops both titles and leaves the value with no label.
  const spelled = (value: string): string => `see ${[...value].join(".")} at the end`;
  const behindALabel = (value: string, label: string, second = spelled(value)): string => `✖ adds tax \x1b]0;${label}\x07${value}\x1b]0;${second}\x07\n${FAILED}\n`;

  it("prints no value that either Node line's reading replaced with the marker, for generated titles", () => {
    const filler = ["see ", "the ", ".", " ", "a", "password: ", "token=", "x y "];
    let seed = 11;
    const next = (below: number): number => (seed = (seed * 48_271) % 2_147_483_647) % below;
    const rows = Array.from({ length: 300 }, (_, n) => {
      const value = HIDDEN[n % HIDDEN.length]!;
      const second = [...value].map((character) => `${filler[next(filler.length)]}${character}`).join("");
      return { value, output: behindALabel(value, `${filler[next(filler.length)]}${["password: ", "secret: ", "api_key="][n % 3]}`, n % 7 === 0 ? "short one" : second) };
    });
    expect(rows.flatMap(({ value, output }) => unhidden(output, [value]).map(() => JSON.stringify(output))).slice(0, 5)).toEqual([]);
  });

  it.each(HIDDEN)("keeps %s hidden where a later title spells it", (value) => {
    for (const label of ["npm password: ", "my secret: "]) {
      const output = behindALabel(value, label);
      expect(readings(output).some((reading) => reading.includes(MARKER) && !reading.includes(value)), "a reading hides it").toBe(true);
      expect(unhidden(output, [value]), JSON.stringify(output)).toEqual([]);
    }
  });

  // Each reading marks one value, a different one: the counts and the order of the characters agree.
  it("keeps a value one reading hid where the other marks a different one", () => {
    const [value, first] = ["Qk7mZ2vR9tLp4XwB8nHs", "Hd8sPq3LzR6vTn2Kc9Wm"];
    const output = `✖ adds tax pass\x1b]0;z z\x07word: ${first}; \x1b]0;password: \x07${value}\x1b]0;see ${[...value].join(".")} end\x07\n${FAILED}\n`;
    const [older, newer] = readings(output);
    expect([older!.includes(value), newer!.includes(value)], "one reading hides it").toEqual([false, true]);
    expect(unhidden(output, [value]), JSON.stringify(output)).toEqual([]);
  });

  // The output's own "[REDACTED]" stands where the other reading's mark stands.
  it("keeps a value one reading hid where the output spells a mark of its own", () => {
    const value = "Qk7mZ2vR9tLp4XwB8nHs";
    const output = `✖ adds tax and \x1b]0;${[...value].join(" ")}\x07\x1b]0;; secret: \x07${value}[REDACTED] and ; \x1b[31m[REDACTED]pass\n${FAILED}\n`;
    const [older, newer] = readings(output);
    expect([older!.includes(value), newer!.includes(value)], "one reading hides it").toEqual([false, true]);
    expect(unhidden(output, [value]), JSON.stringify(output)).toEqual([]);
  });

  // The older reading's mark lies past the cut, and a title before it spells the value.
  it("prints no value the other reading hid past the cut", () => {
    const value = "Qk7mZ2vR9tLp4XwB8nHs";
    const output = `✖ adds tax \x1b]0;see ${[...value].join(".")}\x07\x1b]0;${"pad ".repeat(1_100)}password: \x07${value}\n${FAILED}\n`;
    const older = readDryRunFailure(output, (text) => text.replace(NODE_FUNCTIONS["22.22 and 24.19"], ""), undefined, Number.POSITIVE_INFINITY).detail;
    expect([older.includes(MARKER), older.includes(value)], "the whole older reading hides it").toEqual([true, false]);
    expect(detectDryRunFailure(output).detail).not.toContain(value);
  });

  it("quotes nothing, rather than nothing at all, where a reading is blank", () => {
    for (const output of [`One or more tests resulted in an error:\n\t\x1b[2K\x1b[1G\x1b\\\nSomething went wrong in the initial test run\n`, `\x1b]✖\x07\n${FAILED}\n`]) {
      expect(detectDryRunFailure(output).detail?.trim(), JSON.stringify(output)).not.toBe("");
    }
  });

  // Ordinary lines longer than the 4,096 characters a detail holds, with a sequence the two Node lines remove differently.
  const long = `adds tax: expected [${Array.from({ length: 1_200 }, (_, i) => i).join(", ")}]`;
  it.each<[string, (line: string) => string]>([
    ["a window title", (line) => `\x1b]0;npm run test\x07${line}`],
    ["a link whose address holds parentheses", (line) => `\x1b]8;;file:///work/src/(app)/page.test.tsx\x07${line}\x1b]8;;\x07`],
    ["a link whose address holds a space", (line) => `\x1b]8;;file:///work/my app/page.test.tsx\x1b\\${line}\x1b]8;;\x1b\\`],
    ["a colour written with colons", (line) => `\x1b[38:2::255:0:0m${line}\x1b[0m`],
    ["a colour written with colons after the mark", (line) => line.startsWith("✖ ") ? `✖ \x1b[38:2::255:0:0m${line.slice(2)}\x1b[0m` : `\x1b[38:2::255:0:0m${line}\x1b[0m`],
  ])("names the test on a long line with %s, in the marked-line and list forms", (_shape, decorate) => {
    for (const output of [`${decorate(`✖ ${long}`)}\n${FAILED}\n`, `${LIST}${decorate(long)}\n${FAILED}\n`]) {
      const { detail } = detectDryRunFailure(output);
      expect(detail, JSON.stringify(output.slice(0, 80))).toContain("adds tax: expected [0, 1, 2,");
      expect(detail!.length).toBeGreaterThan(3_900);
      expect(detail!.length).toBeLessThanOrEqual(4_096);
      expect(beyondEither([output])).toEqual([]);
    }
  });

  it("quotes nothing where terminal titles open inside one another past the bound, which it quotes up to there", () => {
    const titles = (openers: number): string => `✖ adds tax ${"\x1b]".repeat(openers)}x\x07end\n${FAILED}\n`;
    expect(detectDryRunFailure(titles(9)).detail).toMatch(/^✖ adds tax/);
    expect(detectDryRunFailure(titles(10)).detail).toBe(UNQUOTED);
    expect(beyondEither([titles(9), titles(10), titles(40)])).toEqual([]);
  });

  it("reads ordinary coloured, linked and titled output as the same line under both Node lines", () => {
    for (const line of ["\x1b[31m✖\x1b[39m adds tax", "\x1b]8;;file:///work/a.test.ts\x07✖ adds tax\x1b]8;;\x07", "\x1b[2K\x1b[1G✖ adds tax\x1b]0;done\x07", "\x1b]0;npm run test\x07✖ adds tax"]) {
      expect(detectDryRunFailure(`${line}\n${FAILED}\n`).detail, JSON.stringify(line)).toBe("✖ adds tax");
    }
  });

  it("marks what it leaves out of the line it names", () => {
    const { detail } = detectDryRunFailure(`One or more tests failed in the initial test run:\n\tword\x07${VENDOR}\n${FAILED}\n`);
    expect(detail).toContain("[REDACTED]");
    expect(detail).not.toContain(BODY);
  });
});

describe("a later redaction of a reader's result (GitLab #3614)", () => {
  // The later one finds the quoted value by a label that stands in a word the first one hides.
  const text = `x \x1b[31passw\x1b]0;t\x07ord=Zk4nBy6cQx7vx=\x1b[31mpassword: "Dk4n By6c Qx7v Lm2p" and the end`;
  it.each<[string, () => string]>([
    ["a stand-up child's output", () => redactChildOutput(text, [])],
    ["a stored journey report", () => (JSON.parse(redactJsonReport(JSON.stringify({ message: text }), heldRedactor([], redactSecretsWithoutQuotedValues))) as { message: string }).message],
  ])("finds in %s what it finds in the text as written", (_reader, read) => {
    const printed = redactSecrets(stripTerminalControls(read()));
    expect(redactSecrets(redactSecretsWithoutQuotedValues(stripTerminalControls(text)))).not.toContain("Dk4n By6c");
    expect(printed).not.toContain("Dk4n By6c");
    expect(printed).toContain("the end");
  });
});

/** The M2 reason a client reads after `npm run build` failed with `output`: the child's tail, the stored record, the report's row. */
const m2BuildReason = (output: string): Promise<string> => {
  const reason = m2Record(`npm run build failed: ${redactChildOutput(output, []).slice(-400)}`);
  return reasonOf("M2", registered("M2"), context({
    artifactsDir: "/artifacts",
    exists: (path) => path.endsWith("M2.not-assessed.json"),
    readArtifact: () => ({ module: "M2", target: "/target", generatedAt: NOW, reason, provenance: "MEASURED", falsifier: "run it again" }),
    now: Date.parse(NOW),
  }));
};
const m8Finding = (output: string): string => {
  const { detail } = detectDryRunFailure(output);
  return dryRunFailureFinding(detail!, []).evidence;
};

// A text is redacted where it is read and again where it is recorded. One output holds the same value several times here, and
// what a reader prints is compared with what it prints of the same text without its controls.
describe("a text that several steps redact (GitLab #3614)", () => {
  // With no held value, a text without controls is read once, as it was before this reader.
  beforeEach(() => { vi.unstubAllEnvs(); });
  const colour = (text: string): string => `\x1b[36m${text}\x1b[39m`;
  const stretchesOf = (value: string): string[] => Array.from({ length: value.length - 5 }, (_, i) => value.slice(i, i + 6)).filter((part) => part.trim() === part);
  const CHAINS: [string, (text: string) => string | Promise<string>][] = [
    ["the M2 reason of a failed build", m2BuildReason],
    ["the M4 not-assessed reason", (text) => m4Reason(text)],
    ["a recorded pass's label", (text) => redactSecrets(passLabel({ module: "M2", pass: "dynamic", generatedAt: NOW, summary: text } as Parameters<typeof passLabel>[0]))],
    ["the M8 finding of a failed dry run", (text) => redactSecrets(m8Finding(`There were failed tests in the initial test run.\n✗ ${text.replaceAll("\n", " ")}\n`))],
  ];

  it.each([
    ["on one line", `${colour("cookie")}: d=\nsecret "${BODY}" DB_PASS=${BODY}`],
    ["on two lines", `${colour("cookie")}: d=\nsecret "${BODY}"\nDB_PASS=${BODY}`],
    ["after two ordinary lines", `${colour("Password")}: "\nthe build\nsecret:${BODY}' cookie: d=${BODY}`],
  ])("prints as much of a repeated text %s as without controls, through the M2 reason", async (_name, text) => {
    const [printed, plain] = [await m2BuildReason(text), await m2BuildReason(stripTerminalControls(text))];
    expect(printed).toContain("npm run build failed:");
    expect(plain).not.toContain(BODY.slice(0, 8));
    for (const part of stretchesOf(BODY)) expect(printed, part).not.toContain(part);
  });

  it("prints no part of a value a reader leaves out of the same text without controls", async () => {
    const values = [BODY, "Dk4n By6c Qx7v Lm2p", "hunter2hunter2", "Dk4n By6c\nQx7v Lm2p"];
    const labels = ["password: \"", "token ", "secret='", "DB_PASS=", "cookie: d=", "api_key = `", "--password ", "key ", "secret \"", "cookie:d="];
    const lines = [`${colour("Authorization")}: header missing`, `${colour("cookie")}: d=`, `  ${colour("✓")} resets the password`, `${colour("token")}:`, `${colour("password")}`, `${colour("Password")}: "`, "npm ERR! code ELIFECYCLE", `const ${colour("secret")} = read()`, ""];
    let seed = 3614;
    const next = (below: number): number => (seed = (seed * 48_271) % 2_147_483_647) % below;
    const more: string[] = [];
    for (let n = 0; n < 240; n++) {
      const value = values[next(values.length)]!;
      const parts: string[] = [lines[next(lines.length)]!];
      for (let k = 2 + next(3); k > 0; k--) {
        const label = labels[next(labels.length)]!;
        const at = next(value.length);
        const written = next(3) === 0 ? `${value.slice(0, at)}\x1b[0m${value.slice(at)}` : value;
        parts.push(`${next(3) === 0 ? colour(label.slice(0, 5)) + label.slice(5) : label}${written}${/["'`]$/.exec(label)?.[0] ?? ""}${next(4) === 0 ? " " + colour("x") : ""}`, ...(next(2) === 0 ? [lines[next(lines.length)]!] : []));
      }
      const text = parts.join("\n");
      for (const [reader, read] of CHAINS) {
        const [printed, plain] = [await read(text), await read(stripTerminalControls(text))];
        if (value.split("\n").flatMap(stretchesOf).some((part) => printed.includes(part) && !plain.includes(part))) more.push(`${reader}: ${n}`);
      }
    }
    expect(more).toEqual([]);
  });

  // tsc --pretty writes one of these for each name it does not find in a template string.
  const listing = (name: string, column: number): string => `${`\x1b[96mrules.ts\x1b[0m:\x1b[93m1\x1b[0m:\x1b[93m${column}\x1b[0m - \x1b[91merror\x1b[0m\x1b[90m TS2304: \x1b[0m`}Cannot find name '${name}'.\n\n\x1b[7m1\x1b[0m export const password = \`password: \${first} password \${last}\`;\n\x1b[7m \x1b[0m \x1b[91m${" ".repeat(column - 1)}${"~".repeat(name.length)}\x1b[0m\n`;
  it("prints a compiler's errors in the M2 reason as it prints them without colour", async () => {
    for (const output of [`${listing("first", 38)}\n${listing("last", 56)}`, `${listing("last", 56)}\n${listing("first", 38)}\n${listing("last", 56)}`]) {
      const reason = await m2BuildReason(output);
      expect(reason).toContain("error TS2304: Cannot find name 'last'.");
      expect(reason).toBe(await m2BuildReason(stripTerminalControls(output)));
    }
  });

  it("names the failing test in the M8 finding whatever an earlier test's message quotes", () => {
    const header = ["-----BEGIN RSA PRIVATE", "KEY-----"].join(" ");
    const list = "One or more tests failed in the initial test run:\n\tcheckout adds tax\n\t\texpected 3 to be 4\nThere were failed tests in the initial test run.\n";
    const quoted = `\x1b[31mAssertionError\x1b[39m: expected '' to contain '${header}'\n    at \x1b[90msrc/keys.test.ts:7:11\x1b[39m\n`;
    expect(m8Finding(`${quoted}${list}`)).toContain("checkout adds tax: expected 3 to be 4");
    expect(m8Finding(`${quoted}${list}`)).toBe(m8Finding(list));
  });
});

describe("redactTerminalText", () => {
  const redact = (text: string): string => redactSecrets(text, environmentCredentialValues(process.env));
  const same = { redact, read: redact };

  it.each([
    "", "plain words", `a ${VENDOR} b`, "password=Zk4nBy6cQx7v\tnext\nline", 'api_key: "two words here"\n\n', "Größe ✓ — naïve\n",
  ])("returns text that holds no control as `redact` returns it, called once: %j", (text) => {
    const calls = vi.fn(redact);
    expect(redactTerminalText(text, { redact: calls, read: calls })).toBe(redact(text));
    expect(calls).toHaveBeenCalledTimes(1);
  });

  it("returns the text without its controls where the readings agree", () => {
    const text = `\x1b[1mlogin\x1b[0m failed for ${VENDOR}\x1b[0m at step 2\r\n`;
    expect(redactTerminalText(text, same)).toBe("login failed for [REDACTED] at step 2\n");
  });

  it("writes one mark for what a reading hides and keeps the text around it", () => {
    const text = `first ok\nsecond word\x07${VENDOR} third`;
    expect(redactTerminalText(text, same)).toBe("first ok\nsecond word[REDACTED] third");
    const kept = redactTerminalText(text, same, { sameLength: true });
    expect(kept).toHaveLength(stripTerminalControls(text).length);
    expect(kept).toMatch(/^first ok\nsecond word\*+ third$/);
  });

  it("prints no stretch the site's own steps leave out", () => {
    const text = `password=${BODY} word\x07${VENDOR} the last words of it`;
    const cut = (whole: string): string => whole.slice(-20);
    expect(redactTerminalText(text, same, { cut })).toBe("the last words of it");
    expect(redactTerminalText(`${text}\x07${VENDOR}`, same, { cut })).toBe("[REDACTED]");
  });

  it("marks one of two equal words, the one its place in the text marks", () => {
    // `read` hides the word after a bell; the same word stands before it and after it.
    const read = (value: string): string => value.replace(/(bell )same/, "$1[REDACTED]");
    const text = "same first bell\x07same last same";
    expect(redactTerminalText(text, { redact: String, read, later: [] })).toBe("same first bell[REDACTED] last same");
    expect(redactTerminalText(text, { redact: String, read, later: [] }, { rewrite: (whole) => whole.replaceAll("first", "1st"), cut: (whole) => whole.slice(5) })).toBe("1st bell[REDACTED] last same");
  });

  it("hides what a rewrite makes of a marked word, and a whole result a cut changes for a mark", () => {
    const read = (value: string): string => value.replace(/(bell )same/, "$1[REDACTED]");
    const text = "one bell\x07same two";
    const redactor = { redact: String, read, later: [] };
    expect(redactTerminalText(text, redactor, { rewrite: (whole) => whole.replaceAll("same", "another") })).toBe("one bell[REDACTED] two");
    expect(redactTerminalText(text, redactor, { cut: (whole) => (whole.includes("same") ? whole : "changed") })).toBe("[REDACTED]");
  });

  it("hides the rest of what a later step finds by a label that is marked", () => {
    const text = `password\x1b[31mpassword: "Dk4n By6c\nQx7v Lm2p" done`;
    for (const site of [{}, { sameLength: true }]) {
      const printed = redactSecrets(redactTerminalText(text, same, site).replaceAll("\n", " | "));
      expect(printed).toContain("done");
      for (const part of ["Dk4n", "By6c", "Qx7v", "Lm2p"]) expect(printed).not.toContain(part);
    }
  });

  it.each(["word\n", 'token: "next"\n'])("reads a stored text of several lines that comes out as one, before %j", (after) => {
    const raw = `${BODY.slice(0, 8)}\x1b]8\x07${BODY.slice(8)}\n${after}`;
    const stored = (JSON.parse(redactJsonReport(JSON.stringify({ message: raw }), heldRedactor([BODY], redactSecrets))) as { message: string }).message;
    expect(stored).toHaveLength(raw.length);
    expect(stored.endsWith(`*\n${after}`)).toBe(true);
    for (const part of [BODY.slice(0, 8), BODY.slice(8)]) expect(stored).not.toContain(part);
  });

  it("reads only the ends of a long text whose ends are all that prints", () => {
    const seen: number[] = [];
    const read = (value: string): string => { seen.push(value.length); return redact(value); };
    const line = "\x1b[32mok\x1b[39m the step wrote rows\n";
    const text = `word\x07${VENDOR} first\n${line.repeat(60_000)}last word\x07${VENDOR}`;
    const printed = redactTerminalText(text, { redact, read }, { sameLength: true, ends: true });
    expect(Math.max(...seen)).toBeLessThan(text.length / 4);
    expect(printed).toHaveLength(stripTerminalControls(text).length);
    expect(printed.slice(0, 60)).toMatch(/^word\*+ first\nok the step/);
    expect(printed.slice(-60)).toMatch(/\nlast word\*+$/);
    expect(redactTerminalText(text, { redact, read }, { ends: true, cut: (whole) => whole.slice(-120) })).toMatch(/\nlast word\[REDACTED\]$/);
  });

  it("reads texts of several rows in one call, in either order", () => {
    const held = heldRedactor(environmentCredentialValues(process.env), redactSecrets);
    for (const rows of [ROWS, [...ROWS].reverse()]) {
      const printed = redactTerminalText(rows.map(([, text]) => text).join("\n"), held);
      expect(printed.match(/start /g)).toHaveLength(rows.length);
      expect(printed.match(/ end/g)).toHaveLength(rows.length);
      for (const [, , parts] of rows) for (const part of parts) expect(printed).not.toContain(part);
    }
  });

  it("takes out what the pinned Node's own function takes out", () => {
    const parts = ["\x1b", "\x9b", "[", "]", "(", ")", "#", ";", "?", "0", "31", "1234", "m", "B", "7", "8", "c", "=", ">", "K", "a", "/", "\x07", "\\", "\x9c", " ", "word", "~", "h"];
    let seed = 3614;
    for (let n = 0; n < 20_000; n++) {
      const text = Array.from({ length: 1 + (n % 9) }, () => parts[(seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648) % parts.length]!).join("");
      const joined = NODE_REMOVED.reduce((rest, sequences) => rest.replace(sequences, ""), text);
      expect(joined, JSON.stringify(text)).toBe(text.replace(NODE_FUNCTIONS["22.22 and 24.19"], ""));
    }
  });

  it("has each Node line's own function as one of the two the M8 detail is read under", () => {
    const parts = ["\x1b", "\x9b", "[", "]", "(", "#", ";", ":", "?", "0", "31", "m", "q", "=", "a", "/", "\x07", "\\", "\x9c", "\r", " ", "word"];
    let seed = 4014;
    const texts = Array.from({ length: 20_000 }, (_, n) => Array.from({ length: 1 + (n % 11) }, () => parts[(seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648) % parts.length]!).join(""));
    const unknown = texts.filter((text) => !Object.values(NODE_FUNCTIONS).some((pattern) => text.replace(pattern, "") === stripVTControlCharacters(text)));
    expect(unknown.slice(0, 5)).toEqual([]);
  });

  it.each([
    ["the M4 reason", "of plain text", "the step wrote rows ok\nerror: it stopped", (text: string) => m4Reason(text)],
    ["the M4 reason", "of coloured text", "the step wrote rows ok\n\x1b[31merror\x1b[0m: it stopped", (text: string) => m4Reason(text)],
    ["the M2 record", "of plain text", "the step wrote rows ok\nerror: it stopped", (text: string) => m2Record(text)],
    ["the M2 record", "of coloured text", "the step wrote rows ok\n\x1b[31merror\x1b[0m: it stopped", (text: string) => m2Record(text)],
  ])("writes the excerpt once for %s %s", async (_reader, _text, text, read) => {
    const replace = String.prototype.replace;
    let written = 0;
    // The step that writes an excerpt's paths is known by the capture folder it looks for.
    String.prototype.replace = function (this: string, ...args: unknown[]): string {
      if (args[0] instanceof RegExp && args[0].source.includes("harvey-audit-") && this.includes("the step wrote rows ok")) written++;
      return Reflect.apply(replace, this, args) as string;
    } as typeof replace;
    try {
      expect(await read(text)).toContain("the step wrote rows ok | error: it stopped");
    } finally {
      String.prototype.replace = replace;
    }
    expect(written).toBe(1);
  });

  // GitLab #2100: these sites hide a dotted key's value after the cut, so the cut stands where it does without that value hidden.
  describe("a result that is redacted again", () => {
    const VALUE = ["Quartz", "lime7x"].join("");
    const excerpt = (message: string, limit: number): string =>
      hideDottedPasswdThrough(() => clientPathText(redactSecrets(message, heldCredentials()), []), (text) => childOutputExcerpt(text, limit), (text) => redactSecrets(text, heldCredentials()));
    const message = (name: string): string => `the first line of it\nrefused ${name}=${VALUE} and then the rest of what it wrote`;

    it("is cut and hidden as by hideDottedPasswdThrough", () => {
      for (let limit = 20; limit < 110; limit++) expect(clientFailureExcerpt(message("db.passwd"), limit, []), `${limit}`).toBe(excerpt(message("db.passwd"), limit));
      const paths = "open /tmp/harvey-ab-Xy12Zq/tmp/harvey-other/a.json";
      expect(clientFailureExcerpt(paths, 200, [])).toBe("open <tmp>/harvey-ab-*<tmp>/harvey-other/a.json");
      expect(clientFailureExcerpt(paths, 200, [])).toBe(excerpt(paths, 200));
      expect(clientFailureExcerpt(message("db.passwd"), 45, [])).toContain("elided] …[REDACTED] and then the rest of what it wrote");
    });

    it("is the same whatever else is held", () => {
      const text = `password=/x/harvey-audit-Xy12Zq/out.jsonapp.pwd: ${VALUE}/privatepassword=.pass.jsonPk4n#y6cQx7v`;
      const held = clientFailureExcerpt(text, 600, []);
      vi.unstubAllEnvs();
      expect(clientFailureExcerpt(text, 600, [])).toBe(held);
    });

    it.each([["a colour", "\x1b[31mdb.passwd\x1b[0m"], ["a control in the key", "db.pa\x07sswd"], ["a colour in the key", "db.\x1b[1mpasswd\x1b[0m"]])("shows no value written with %s", (_name, name) => {
      const dryRun = detectDryRunFailure(`There were failed tests in the initial test run.\n\u2716 ${message(name).split("\n")[1]}`).detail!;
      for (const text of [dryRun, ...Array.from({ length: 90 }, (_, i) => clientFailureExcerpt(message(name), 20 + i, []))]) {
        for (let i = 0; i + 4 <= VALUE.length; i++) expect(text).not.toContain(VALUE.slice(i, i + 4));
      }
      expect(dryRun).toContain("and then the rest of what it wrote");
    });
  });

  it("makes a step's result once, and only where it is asked for", () => {
    const rewrite = vi.fn((text: string) => text.toUpperCase());
    const cut = vi.fn((text: string) => text.slice(0, 5));
    expect(redactTerminalText("plain text", heldRedactor([], redactSecrets), { rewrite, cut, finish: (_shown, text) => text })).toBe("plain text");
    expect([rewrite.mock.calls.length, cut.mock.calls.length]).toEqual([0, 0]);
    expect(redactTerminalText("plain text", heldRedactor([], redactSecrets), { rewrite, cut, finish: (shown) => `${shown()}${shown()}` })).toBe("PLAINPLAIN");
    expect([rewrite.mock.calls.length, cut.mock.calls.length]).toEqual([1, 1]);
  });

  it("does work proportional to a long run", () => {
    const seen: number[] = [];
    const text = `a\x07${"x".repeat(400_000)}`;
    const started = performance.now();
    const count = (value: string): string => { seen.push(value.length); return value.startsWith("ax") ? value : `${value.slice(0, -1)}[REDACTED]`; };
    redactTerminalText(text, { redact: count, read: count });
    expect(seen.length).toBeLessThanOrEqual(8);
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it.each([["U+0090", "\x90"], ["U+0098", "\x98"], ["U+009E", "\x9e"], ["U+009F", "\x9f"], ["escape", "\x1b"], ["U+009B", "\x9b"], ["escape ;?", "\x1b;?"]])("reads a long run of %s once", (_name, opener) => {
    const text = opener.repeat(1_000_000 / opener.length);
    const started = performance.now();
    expect(redactChildOutput(`start ${text} end`, [])).toContain("end");
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it("lists each held value as held and without its controls, once", () => {
    expect(heldSpellings(["abcde\x07fghi", "plain", "abcdefghi", "\x07"])).toEqual(["abcde\x07fghi", "plain", "abcdefghi", "\x07"]);
    expect(heldSpellings(["abcd\r\nefgh"])).toEqual(["abcd\r\nefgh", "abcd\nefgh"]);
    // Too few characters are left to search a whole output for.
    expect(heldSpellings(["a\r\nb"])).toEqual(["a\r\nb"]);
  });
});

// Whole tree: a removal of terminal controls that is not inside a call of the shared reader is reviewed here. That counts
// the excerpt functions of src/terminal-text.ts, which remove them too, so a new one, or one more in a reviewed file, fails.
describe("terminal controls are removed inside a call of src/terminal-controls.ts's reader (GitLab #3614)", () => {
  const REMOVES = new Set(["stripTerminalControls", "stripVTControlCharacters", "NODE_STRIPS", "childOutputText", "childOutputExcerpt", "clientPathText"]);
  const READS = new Set(["redactTerminalText", "redactTerminalDocument"]);
  // An inline removal: a pattern that names escapes or the control range, in a file that also calls a redaction.
  const INLINE = /\\x1b|\\u001b|\\x00-|\\u0000-|\\p\{Cc\}|fromCharCode\((?:0x1b|27)\)/gi;
  const REDACTS = /\b(?:redact[A-Z]\w*|safeNativeDiagnostic|gitRefusalSummary)\(/;

  function removals(text: string): number {
    const code = text.split("\n").filter((line) => !/^\s*(?:\/\/|\*|\/\*|import\b|export \{)/.test(line)).join("\n");
    let count = REDACTS.test(code) ? code.match(INLINE)?.length ?? 0 : 0;
    if (![...REMOVES].some((name) => text.includes(name))) return count;
    const source = ts.createSourceFile("a.ts", text, ts.ScriptTarget.Latest, true);
    // The name a file gives each of them where it is imported under another one.
    const named = new Map([...REMOVES, ...READS].map((name) => [name, name]));
    const rename = (node: ts.Node): void => {
      if ((ts.isImportSpecifier(node) || ts.isBindingElement(node)) && node.propertyName && ts.isIdentifier(node.propertyName) && ts.isIdentifier(node.name) && named.has(node.propertyName.text)) named.set(node.name.text, node.propertyName.text);
      ts.forEachChild(node, rename);
    };
    rename(source);
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node) || ts.isObjectBindingPattern(node)) return;
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && READS.has(named.get(node.expression.text) ?? "")) {
        // Its steps may remove controls; the text it is given is the raw one.
        if (node.arguments[0]) visit(node.arguments[0]);
        return;
      }
      if (ts.isIdentifier(node) && REMOVES.has(named.get(node.text) ?? "") && !(ts.isFunctionDeclaration(node.parent) && node.parent.name === node)) count++;
      ts.forEachChild(node, visit);
    };
    visit(source);
    return count;
  }

  const REVIEWED: Record<string, { count: number; why: string }> = {
    "src/audit-pass-artifact.ts": { count: 1, why: "the console line of a record that was refused" },
    "src/audit-report.ts": { count: 1, why: "the check that a ledger text holds no control and prints as recorded" },
    "src/capacity-findings.ts": { count: 1, why: "what the conversion redactTerminalDocument reads does to each string" },
    "src/cli/quality-scan.ts": { count: 3, why: "the window rule, which redacts the output with its controls and without them" },
    "src/client-git.ts": { count: 1, why: "the check that a push URL holds no control character; nothing is removed" },
    "src/client-path-text.ts": { count: 1, why: "a folder name printed percent-encoded" },
    "src/dynamic-validate.ts": { count: 1, why: "the file name heldNameMask compares with its redaction" },
    "src/fix/detector-rerun.ts": { count: 1, why: "inside the `cut` of the re-run's reason" },
    "src/guard-mutation-bundle.ts": { count: 1, why: "a bundle of Harvey's own guard-mutation run" },
    "src/journey-run-report.ts": { count: 2, why: "the colour a diagnostic's call removes, and the check that a quoted text holds no control" },
    "src/lighthouse-provenance.ts": { count: 1, why: "a character class that ends a URL; nothing is removed" },
    "src/mutation-scan.ts": { count: 20, why: "the two Node lines' removals and the patterns that name the escapes in them; under each, the failing lines are looked up, read as they were written, and quoted text is checked to print whole or not at all" },
    "src/mutation-workspace-runner.ts": { count: 1, why: "a lookup of Stryker's plugin error; only a checked plugin name is quoted" },
    "src/review-threads-github.ts": { count: 2, why: "patterns that recognise escapes in a comment; nothing is removed" },
    "src/sandbox-denials.ts": { count: 1, why: "the sandbox's own denial lines" },
    "src/secret-redact.ts": { count: 3, why: "the URL parser's own trim, and the redactor's view without invisible characters" },
    "src/terminal-text.ts": { count: 3, why: "the excerpt functions themselves; each call of them is counted where it stands" },
  };

  it("finds each removal in a reviewed place", () => {
    const found = new Map<string, number>();
    let inspected = 0;
    for (const { path } of trackedFiles(ROOT)) {
      if (!/^(?:src|tools)\/.*\.(?:ts|mts|mjs|js)$/.test(path) || /\.test\.|\.d\.ts$|\/__fixtures__\//.test(path) || path === "src/terminal-controls.ts") continue;
      inspected++;
      const count = removals(readFileSync(join(ROOT, path), "utf8"));
      if (count > 0) found.set(path, count);
    }
    expect(inspected).toBeGreaterThan(300);
    expect(Object.fromEntries(found), "pass the raw text to redactTerminalText (src/terminal-controls.ts) with the removal in its steps, or review the removal here")
      .toEqual(Object.fromEntries(Object.entries(REVIEWED).map(([path, { count }]) => [path, count])));
  });

  it("sees a removal beside a redaction however it is written", () => {
    expect(removals("const a = redactSecrets(stripTerminalControls(output), held);")).toBe(1);
    expect(removals("const a = lines.map(stripTerminalControls);")).toBe(1);
    expect(removals("const a = childOutputExcerpt(output);")).toBe(1);
    expect(removals("const a = redactSecrets(childOutputText(output, root), held);")).toBe(1);
    expect(removals("const a = redactSecrets(clientPathText(message, roots), held);")).toBe(1);
    expect(removals('const a = redactSecrets(output.replace(/\\x1b\\[[0-9;]*m/g, ""));')).toBe(1);
    expect(removals('const plain = output.replace(/[\\p{Cc}]/gu, "");\nreturn redactHeldKeepingNames(plain, dir);')).toBe(1);
    expect(removals("const a = redactTerminalText(output, redactor);")).toBe(0);
    expect(removals("const a = redactTerminalText(output, redactor, { cut: (whole) => childOutputExcerpt(whole) });")).toBe(0);
    expect(removals("const a = redactTerminalText(stripTerminalControls(output), redactor);")).toBe(1);
    expect(removals('import { stripTerminalControls as plain } from "./terminal-controls.js";\nconst a = redactSecrets(plain(output), held);')).toBe(1);
    expect(removals('const { stripTerminalControls: plain } = await import("./terminal-controls.js");\nconst a = redactSecrets(plain(output), held);')).toBe(1);
    expect(removals('import { stripTerminalControls } from "./terminal-controls.js";')).toBe(0);
  });
});
