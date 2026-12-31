// GitLab #4049 — what the reason Lighthouse gives for measuring nothing says about the processes the target's build left
// running. The real CLI runs in this process; the build and the server are stand-ins, so nothing is started and an end
// Harvey could not reach can be asked for.
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { SuiteRun } from "../client-run-sync.js";
import type { Finding } from "../findings.js";

const run = vi.hoisted(() => ({ ownedRunSync: vi.fn(), startClientApp: vi.fn() }));
vi.mock("../client-run-sync.js", async (original) => ({ ...(await original<typeof import("../client-run-sync.js")>()), ownedRunSync: run.ownedRunSync }));
vi.mock("../client-app-run.js", async (original) => ({ ...(await original<typeof import("../client-app-run.js")>()), startClientApp: run.startClientApp }));
vi.mock("../client-sandbox.js", async (original) => ({ ...(await original<typeof import("../client-sandbox.js")>()), clientSandbox: () => ({ kind: "seatbelt", nodeFiles: [] }) }));
vi.mock("lighthouse", () => ({ default: vi.fn() }));
vi.mock("chrome-launcher", () => ({ launch: vi.fn() }));
vi.mock("@puppeteer/browsers", () => ({}));

let dir: string;
const argv = process.argv;
beforeEach(() => {
  dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-lighthouse-leftovers-")));
  mkdirSync(join(dir, "app"));
  writeFileSync(join(dir, "app", "package.json"), "{}\n");
  run.startClientApp.mockReset().mockReturnValue({ refused: "a made-up refusal" });
  vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
  vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  process.argv = argv;
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});

async function evidence(build: Partial<SuiteRun>): Promise<string> {
  run.ownedRunSync.mockReset().mockReturnValue({ status: 0, signal: null, stdout: "", stderr: "", end: { state: "none" }, ...build });
  const out = join(dir, "findings.json");
  process.argv = ["node", "lighthouse-scan.ts", join(dir, "app"), "--out", out];
  vi.resetModules();
  await import("./lighthouse-scan.js");
  return (JSON.parse(readFileSync(out, "utf8")) as Finding[]).find((finding) => finding.id === "M7L-00")!.evidence;
}

const LIMIT = "A process that moved to a process group of its own is not found or ended.";
const FAILED = "`npm run build` in the target failed — no servable build to audit";
const MAY_RUN = `processes the npm step left may still be running (a made-up reason). ${LIMIT}`;
const STUCK = { end: { state: "not-stopped", reason: "a made-up reason" } } as const;

it("does not call a build that worked a failed one when Harvey could not end what it left", async () => {
  const said = await evidence(STUCK);
  expect(said).toContain("`npm run build` in the target itself worked, but Harvey could not end every process it left running, so its build was not served or audited");
  expect(said).not.toContain("failed");
  expect(said.endsWith(MAY_RUN)).toBe(true);
  expect(run.startClientApp).not.toHaveBeenCalled();
});

it("ends a failed build's reason with what may still run, and adds nothing when nothing was left", async () => {
  const said = await evidence({ status: 1, ...STUCK });
  expect(said).toContain(FAILED);
  expect(said.endsWith(MAY_RUN)).toBe(true);
  const none = await evidence({ status: 1 });
  expect(none).toContain(FAILED);
  expect(none).not.toContain("npm step");
});

it("ends the reason of a server that was not started with what the build left and Harvey ended", async () => {
  const unserved = await evidence({ end: { state: "ended", processes: 2 } });
  expect(unserved).toContain("the target's server was not started: a made-up refusal");
  expect(unserved.endsWith(`Harvey ended 2 processes the npm step left running. ${LIMIT}`)).toBe(true);
});
