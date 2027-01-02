// GitLab #4049 — what an install's caller is told about the processes it left. The run is a stand-in here, so that an end
// Harvey could not reach can be asked for; src/client-run-sync.test.ts has the real processes.
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { RunGroupEnd } from "./run-group-end.js";

const run = vi.hoisted(() => ({ ownedRunSync: vi.fn() }));
vi.mock("./client-run-sync.js", () => run);
vi.mock("./client-sandbox.js", async (original) => ({ ...(await original<typeof import("./client-sandbox.js")>()), clientSandbox: () => ({ kind: "seatbelt", nodeFiles: [] }) }));

const { appInstallFailure, createStandUpCommands, installAppDependencies, newAddressProblem } = await import("./pentest/live-standup.js");

let dir: string;
beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-install-leftovers-")));
  writeFileSync(join(dir, "package.json"), "{}\n");
  vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});
function install(status: number, end: RunGroupEnd): ReturnType<typeof installAppDependencies> {
  run.ownedRunSync.mockReturnValue({ status, output: "npm said this", end });
  const result = installAppDependencies(createStandUpCommands("live-standup").sh, dir, undefined, [], { target: dir, checkoutRoot: undefined }, { url: "postgresql://postgres:postgres@127.0.0.1:55999/postgres" });
  if (result.copy !== undefined) rmSync(result.copy, { recursive: true, force: true });
  return result;
}

const LIMIT = "A process that moved to a process group of its own is not found or ended";
const STUCK: RunGroupEnd = { state: "not-stopped", reason: "a made-up reason" };

it("goes on in the copy once every process the install left was ended, and the stand-up's note says so", () => {
  expect(install(0, { state: "ended", processes: 2 })).toMatchObject({ ok: true, installNote: `Harvey ended 2 processes the install left running. ${LIMIT}` });
});

it("notes nothing when the install left nothing", () => {
  expect(install(0, { state: "none" })).not.toHaveProperty("installNote");
});

it("does not go on in the copy when a process the install left may still run in it", () => {
  const result = install(0, STUCK);
  expect(result).toMatchObject({ ok: false, installNote: `processes the install left may still be running (a made-up reason). ${LIMIT}` });
  expect(appInstallFailure(result, (text) => text)).toContain("npm install failed: the install itself ended, but Harvey could not end every process it left running, so nothing else was run in the copy The install ran inside Harvey's client-code sandbox");
});

it("keeps the install's own failure as the reason when it also left a process", () => {
  expect(install(1, STUCK)).toMatchObject({ ok: false, output: "npm said this", installNote: expect.stringContaining("may still be running") });
});

// GitLab #4219 (646-S1-2): under the sandbox the server reaches the stand-up's ports only, so a file the build wrote is
// settled like the others and named in the record, and the app still starts.
it("replaces an address the build wrote into the sandboxed copy, and adds it to what the record names", () => {
  run.ownedRunSync.mockReturnValue({ status: 0, output: "", end: { state: "none" } });
  const installed = installAppDependencies(createStandUpCommands("live-standup").sh, dir, undefined, [], { target: dir, checkoutRoot: undefined }, { url: "postgresql://postgres:postgres@127.0.0.1:55999/postgres" });
  try {
    writeFileSync(join(installed.copy!, ".env"), "DATABASE_URL=postgresql://u:p@client-database.invalid/app\n");
    const replaced: NonNullable<typeof installed.replaced> = [];
    expect(newAddressProblem(installed, replaced, dir)).toBeUndefined();
    expect(replaced).toEqual([{ name: "DATABASE_URL", file: ".env", kind: "database", root: dir }]);
    expect(readFileSync(join(installed.copy!, ".env"), "utf8")).toBe("DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:55999/postgres\n");
  } finally {
    rmSync(installed.copy!, { recursive: true, force: true });
  }
});

// GitLab #4414: a large file a script only names is left unread and said; it is not an address the build wrote, even with no sandbox.
it("does not refuse the start over a file that was only too large to read, and adds it to what the record names", () => {
  const unread = { name: "", file: "data/geo.mmdb", kind: "not-read" as const, root: dir };
  const replaced: (typeof unread)[] = [];
  expect(newAddressProblem({ sandboxed: false, settleAgain: () => [unread] }, replaced, dir)).toBeUndefined();
  expect(replaced).toEqual([unread]);
  const written = { name: "DATABASE_URL", file: ".env", kind: "database" as const, root: dir };
  expect(newAddressProblem({ sandboxed: false, settleAgain: () => [unread, written] }, [], dir)).toContain("the app was not started: its build wrote settings");
});

it("offers no way round a refused install, and says nothing of what the sandbox let it do", () => {
  expect(appInstallFailure({ output: "nothing was copied", sandboxed: true, notRun: true }, (text) => text)).toBe("npm install was not run: nothing was copied");
});
