// GitLab #4049 — what a build or command-line step's caller is told about the processes the step left. The run is a
// stand-in here, so that an end Harvey could not reach can be asked for; src/client-step-leftovers.test.ts has the real
// processes.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { SuiteRun } from "./client-run-sync.js";
import type { ClientSandbox } from "./client-sandbox.js";

const run = vi.hoisted(() => ({ ownedRunSync: vi.fn() }));
vi.mock("./client-run-sync.js", async (original) => ({ ...(await original<typeof import("./client-run-sync.js")>()), ...run }));

const { runClientStep, sandboxStepNote } = await import("./client-app-run.js");

let logged: ReturnType<typeof vi.spyOn>;
beforeEach(() => { logged = vi.spyOn(console, "error").mockImplementation(() => {}); });
afterEach(() => vi.restoreAllMocks());

const NONE: ClientSandbox = { kind: "none", reason: "made up for this test" };
const LIMIT = "A process that moved to a process group of its own is not found or ended";
function step(ended: Partial<SuiteRun>): ReturnType<typeof runClientStep> {
  run.ownedRunSync.mockReset().mockReturnValue({ status: 0, signal: null, stdout: "built\n", stderr: "a warning\n", end: { state: "none" }, ...ended });
  return runClientStep(NONE, { copy: undefined, ports: { connect: [] } }, "npm", ["run", "build"], "/made-up-copy", { ZQ_GRANT: "granted" });
}

it("hands the step its program, folder, grants and output limit, and returns what it printed", () => {
  expect(step({})).toEqual({ ok: true, output: "built\n" });
  expect(run.ownedRunSync).toHaveBeenCalledExactlyOnceWith("npm", ["run", "build"], { cwd: "/made-up-copy", env: expect.objectContaining({ ZQ_GRANT: "granted" }), suite: { streamBytes: 32 * 1024 * 1024 } });
  expect(logged).not.toHaveBeenCalled();
});

it("says what the step left running and was ended, in its result and in the operator's log", () => {
  const leftover = `Harvey ended 2 processes the npm step left running. ${LIMIT}`;
  expect(step({ end: { state: "ended", processes: 2 } })).toEqual({ ok: true, output: "built\n", leftover });
  expect(logged).toHaveBeenCalledExactlyOnceWith(`GitLab #4049: ${leftover}`);
});

it("is not ok when a process the step left may still run where the app is served next", () => {
  expect(step({ end: { state: "not-stopped", reason: "a made-up reason" } })).toEqual({
    ok: false,
    output: "npm itself ended, but Harvey could not end every process it left running, so nothing else was run after it",
    leftover: `processes the npm step left may still be running (a made-up reason). ${LIMIT}`,
  });
});

it("keeps the step's own failure as the reason when it also left a process", () => {
  const ended = { state: "ended", processes: 1 } as const;
  const leftover = `Harvey ended 1 process the npm step left running. ${LIMIT}`;
  expect(step({ status: 1, stderr: "it broke", end: ended })).toEqual({ ok: false, output: "it broke", leftover });
  expect(step({ status: 1, stderr: "", end: ended })).toEqual({ ok: false, output: "built\n", leftover });
});

it("says how a step that printed nothing failed", () => {
  const silent = { stdout: "", stderr: "" };
  expect(step({ ...silent, status: 3 })).toEqual({ ok: false, output: "npm ended with exit code 3" });
  expect(step({ ...silent, status: null, signal: "SIGKILL" })).toEqual({ ok: false, output: "npm was ended by SIGKILL" });
  expect(step({ ...silent, status: null, errorCode: "ENOENT" })).toEqual({ ok: false, output: "npm did not run to completion (ENOENT)" });
  // A step stopped at its output limit can still exit with 0.
  expect(step({ status: 0, stderr: "", errorCode: "ENOBUFS" })).toEqual({ ok: false, output: "built\n" });
});

it("tells the client that what a step leaves is ended, and which process is not found", () => {
  const note = sandboxStepNote("The target's build", "checkout-packages", { connect: [], registry: true });
  expect(note).toContain("Harvey ends what a build or command-line step leaves running in its process group when that step ends; a process that moved to a process group of its own is not found or ended, and keeps that access.");
  expect(note).not.toContain("is not ended when that step ends");
});
