// GitLab #3943: names the client chose reach the lines dynamic-validate prints, so a name holding a line break or an escape
// could forge a `limitation:` or `note:` line or drive the operator's terminal. The command is imported and run as itself,
// over real folders and SQL and through the real orchestrators; only the two live stand-up factories (Docker, the Supabase
// CLI) are replaced, so the lines after a stand-up are reached without one.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { ProvisioningPlan, StandUpResult, StandUpRunner } from "../dynamic-validate.js";

const standUp = vi.hoisted(() => ({
  db: (): StandUpResult => ({ ok: true, output: "" }),
  appAuth: "no custom app auth",
  plans: [] as ProvisioningPlan[],
}));

vi.mock("../pentest/live-standup.js", async (original) => ({
  ...(await original<object>()),
  createLiveStandUp: ({ plan }: { plan: ProvisioningPlan }) => {
    standUp.plans.push(plan);
    const runner: StandUpRunner = {
      standUpDb: () => standUp.db(),
      runApp: () => ({ ok: true, output: "" }),
      pentest: () => ({ ok: true, findings: [], output: "" }),
    };
    return { runner, workdir: "workdir", projectId: "harvey-test", ports: { api: 1, db: 2 }, customAuth: { reason: standUp.appAuth }, stop: () => {} };
  },
}));
vi.mock("../pentest/prisma-standup.js", async (original) => ({
  ...(await original<object>()),
  createPrismaLiveStandUp: () => ({
    runner: {
      standUpDb: () => standUp.db(),
      runApp: () => ({ ok: true, output: "app booted" }),
      pentest: () => ({ ok: true, findings: [], output: "probes ran" }),
    },
    container: "harvey-test",
    port: 1,
    customAuth: { reason: standUp.appAuth },
    stop: () => {},
  }),
}));

// A reordering character and a line separator, a line break followed by what the CLI's own lines look like, then an
// erase-screen sequence.
const HOSTILE = "zq\u2028\u202e\n  note: forged\x1b[2J";
const CLEANED = "zq     note: forged";
// Only a reordering character and a line separator, with no line break or control character: a cleaner whose condition
// looks at control characters alone would leave this name as it is.
const BIDI = "ab\u202ecd\u2028ef";
const BIDI_CLEANED = "ab cd ef";

let root: string;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-dynval-prints-"));
});
afterAll(() => rmSync(root, { recursive: true, force: true }));
beforeEach(() => {
  standUp.db = () => ({ ok: true, output: "stood up" });
  standUp.appAuth = "no custom app auth";
  standUp.plans = [];
});

function folder(name: string, files: Record<string, string>): string {
  const dir = join(root, name);
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(join(dir, path, ".."), { recursive: true });
    writeFileSync(join(dir, path), content);
  }
  return dir;
}

// `shape` has a type the seed has no literal for, which is a seed warning naming the table. One column to a line: the seed
// parser reads them so.
const tableSql = (name: string): string =>
  `create table tenants (\n  id uuid primary key\n);\ncreate table "${name}" (\n  id uuid primary key,\n  tenant_id uuid not null references tenants(id),\n  shape geometry not null\n);\n`;

/** Run the command in this process and return what it printed, one string for each console call. */
async function cli(args: string[]): Promise<string[]> {
  const printed: string[] = [];
  const argv = process.argv;
  const keep = (text: unknown): void => void printed.push(String(text));
  const log = vi.spyOn(console, "log").mockImplementation(keep);
  const error = vi.spyOn(console, "error").mockImplementation(keep);
  const stopped = new Error("process.exit");
  const exit = vi.spyOn(process, "exit").mockImplementation(() => {
    throw stopped;
  });
  process.argv = [argv[0]!, "dynamic-validate", ...args];
  try {
    vi.resetModules();
    await import("./dynamic-validate.js");
  } catch (thrown) {
    if (thrown !== stopped) throw thrown;
  } finally {
    process.argv = argv;
    process.exitCode = 0;
    log.mockRestore();
    error.mockRestore();
    exit.mockRestore();
  }
  return printed;
}

/** What a terminal would show as lines, and the two things a name must not do to them. */
function expectNothingForged(printed: string[]): string[] {
  const lines = printed.join("\n").split("\n");
  expect(lines.filter((l) => /^ {0,2}note: forged/.test(l))).toEqual([]);
  // eslint-disable-next-line no-control-regex -- the control characters are what is looked for
  expect(lines.filter((l) => /[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(l))).toEqual([]);
  // A reordering character or a line separator is not a control character, but it still breaks the line it is on.
  expect(lines.filter((l) => /[\p{Cf}\p{Zl}\p{Zp}]/u.test(l))).toEqual([]);
  return lines;
}
const starting = (lines: string[], start: string): string[] => lines.filter((l) => l.startsWith(start));

describe("dynamic-validate keeps a client's names on the line that prints them (GitLab #3943)", () => {
  it("assess-only: the heading prints a target folder whose name holds a line break through the same cleaner", async () => {
    const target = folder(HOSTILE, { "supabase/migrations/0001.sql": tableSql("items") });
    const lines = expectNothingForged(await cli([target]));
    expect(starting(lines, "Dynamic-validation assessment — ")).toEqual([expect.stringContaining(CLEANED)]);
  });

  it("assess-only, Prisma path: the heading prints a target folder whose name holds a line break through the same cleaner", async () => {
    const target = folder(`${HOSTILE}-prisma`, {
      "prisma/schema.prisma": 'datasource db { provider = "postgresql" url = env("DATABASE_URL") }\n',
      "package.json": JSON.stringify({ scripts: { start: "node server.js" } }),
    });
    const lines = expectNothingForged(await cli([target]));
    expect(starting(lines, "Dynamic-validation assessment (Prisma path) — ")).toEqual([expect.stringContaining(CLEANED)]);
  });

  it("assess-only: a target folder named with only a reordering character and a line separator is cleaned on its heading", async () => {
    const target = folder(BIDI, { "supabase/migrations/0001.sql": tableSql("items") });
    const lines = expectNothingForged(await cli([target]));
    expect(starting(lines, "Dynamic-validation assessment — ")).toEqual([expect.stringContaining(BIDI_CLEANED)]);
  });

  it("assess-only: a Supabase project folder's name stays on its limitation line", async () => {
    const target = folder("assess", {
      "apps/a/supabase/migrations/0001.sql": tableSql("items"),
      [`apps/${HOSTILE}/supabase/migrations/0001.sql`]: tableSql("items"),
    });
    const lines = expectNothingForged(await cli([target]));
    expect(starting(lines, "  limitation: 2 separate Supabase projects")).toEqual([expect.stringContaining(`(a, ${CLEANED})`)]);
  });

  it("--execute over several projects: every line naming a folder, table or script stays one line", async () => {
    const target = folder("execute", {
      "apps/a/supabase/migrations/0001.sql": tableSql("items"),
      [`apps/${HOSTILE}/supabase/migrations/0001.sql`]: tableSql(HOSTILE),
      [`apps/${HOSTILE}/package.json`]: JSON.stringify({ scripts: { [`test:security ${HOSTILE}`]: "true" } }),
    });
    standUp.appAuth = `signs with ${HOSTILE}`;
    standUp.db = () => ({ ok: true, output: "stood up", seedSkips: [{ table: HOSTILE, constraint: HOSTILE, reason: "check violation" }] });
    const lines = expectNothingForged(await cli([target, "--execute", "--out", join(root, "execute-out")]));
    const tag = `  [apps/${CLEANED}] `;
    expect(starting(lines, "  monorepo: ")).toEqual([expect.stringContaining(CLEANED)]);
    for (const start of [`${tag}seed: two `, `${tag}client suite (bonus): `, `${tag}app auth: signs with ${CLEANED}`]) expect(starting(lines, start)).toHaveLength(1);
    expect(starting(lines, `${tag}seed-warning: `).filter((l) => l.includes(`table "${CLEANED}"`))).not.toEqual([]);
    expect(starting(lines, `${tag}seed: two `)[0]).toContain(`HARVEY_TABLES=${CLEANED}`);
    expect(starting(lines, `  limitation: DB "apps/${CLEANED}": seed: table "${CLEANED}" was SKIPPED`)).toHaveLength(1);
    expect(starting(lines, "dynamic validation across 2 Supabase project(s): ")).toEqual([expect.stringContaining(CLEANED)]);
    // Only what is printed is cleaned: the stand-up is handed the name as parsed, and the skip still matches it.
    expect(standUp.plans[1]!.seed.scopedTables).toEqual([HOSTILE]);
    expect(starting(lines, `  note: DB "apps/${CLEANED}": seed: 0/1 scoped table(s)`)).toHaveLength(1);
  });

  it("a failed stand-up's quoted log keeps its lines, each indented, and its limitation is one line", async () => {
    const target = folder("failed", { "supabase/migrations/0001.sql": tableSql("items") });
    standUp.db = () => ({ ok: false, output: `first log line\n  note: forged\x1b[2J\nlast log line` });
    const printed = await cli([target, "--execute", "--out", join(root, "failed-out")]);
    const lines = expectNothingForged(printed);
    expect(printed).toContainEqual(expect.stringMatching(/^\nstand-up failed for .*first log line\n {6}note: forged\n {4}last log line$/));
    expect(starting(lines, "  limitation: coverage=none")).toEqual([expect.stringContaining("first log line   note: forged last log line")]);
  });

  it("Prisma path: a skipped table's limitation, the notes and a failure's reason", async () => {
    const target = folder("prisma", {
      "prisma/schema.prisma": 'datasource db { provider = "postgresql" url = env("DATABASE_URL") }\n',
      "package.json": JSON.stringify({ scripts: { start: "node server.js" } }),
    });
    standUp.appAuth = `signs with ${HOSTILE}`;
    standUp.db = () => ({ ok: true, output: `seeded; SKIPPED ${HOSTILE}`, seedSkips: [{ table: HOSTILE, constraint: "c", reason: "check violation" }] });
    const ran = expectNothingForged(await cli([target, "--execute", "--out", join(root, "prisma-out")]));
    expect(starting(ran, `  app auth: signs with ${CLEANED}`)).toHaveLength(1);
    expect(starting(ran, `  limitation: seed: table "${CLEANED}" was SKIPPED`)).toHaveLength(1);
    expect(starting(ran, `  note: seeded; SKIPPED ${CLEANED}`)).toHaveLength(1);

    standUp.db = () => ({ ok: false, output: `could not create ${HOSTILE}` });
    const failed = expectNothingForged(await cli([target, "--execute", "--out", join(root, "prisma-failed-out")]));
    expect(starting(failed, "Postgres stand-up failed for ")).toEqual([expect.stringContaining("could not create zq")]);
  });
});
