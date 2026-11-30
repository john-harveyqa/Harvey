// GitLab #2344 — every Harvey database connection takes its TLS from the one rule the scan's own session follows
// (src/scan/session-tls.ts: requiredSessionTls, opened by openTlsSession or dialled by sessionDialer), refuses before any
// credential is sent when the server does not give that TLS, and ends with a reason when the server keeps closing the
// connection before sign-in.
//
// The sites run in-process, their real entry points with the real database driver, against local listeners that stand in
// for a PostgreSQL server and record every byte they receive, so "no password was sent" is read from the wire. Fake
// credentials only; nothing here leaves the loopback interface.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const PASSWORD = "Fake-2344-pw-sentinel";
const ROLE = "harvey_probe_2344";
const SSL_REQUEST = Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]);
const REPO = fileURLToPath(new URL("..", import.meta.url));

// GitLab #2344, criterion 1: the connection sites are found by reading the source, not from a list. A file that loads
// postgres.js and sends anything through it (a query, a transaction, a reserved connection) must take its session from
// session-tls.ts; a file that only reads the driver's resolution of a string sends nothing and is held to that instead.
describe("every file that loads postgres.js takes its session TLS from session-tls.ts (GitLab #2344)", () => {
  const loaders = ["src", "tools"]
    .flatMap((dir) => readRecursiveSafe(join(REPO, dir)).map((file) => `${dir}/${file.split("\\").join("/")}`))
    .filter((file) => /\.(m?ts|mjs|js)$/.test(file) && !/\.test\.(m?ts|mjs)$/.test(file) && !file.endsWith(".d.ts") && !file.includes("/__fixtures__/"))
    .map((file) => ({ file, text: readFileSync(join(REPO, file), "utf8") }))
    .filter(({ text }) => /from "postgres"|import\("postgres"\)|require\("postgres"\)/.test(text));
  const SENDS = /\.unsafe\(|\.begin\(|\.reserve\(|\bsql`|\.file\(/;
  const WIRED = /session-tls\.js["']/;
  const OPENS = /\bopenTlsSession\(|\bsessionDialer\(/;

  it("finds the three sites the issue names, the scan's own, and nothing it does not classify", () => {
    const senders = loaders.filter(({ file, text }) => SENDS.test(text) && file !== "src/scan/session-tls.ts").map(({ file }) => file).sort();
    expect(senders).toEqual(expect.arrayContaining(["src/capacity-postgres.ts", "src/cli/detect-deeper.ts", "src/scan/supabase.ts", "tools/pii-classify.mjs"]));
  });

  it.each(loaders.filter(({ file }) => file !== "src/scan/session-tls.ts").map(({ file, text }) => [file, text] as const))("%s", (file, text) => {
    if (SENDS.test(text)) {
      expect(WIRED.test(text), `${file} sends SQL through postgres.js but does not load session-tls.js`).toBe(true);
      expect(OPENS.test(text), `${file} sends SQL through postgres.js but opens no session through openTlsSession or sessionDialer`).toBe(true);
    } else {
      // Parse-only: the driver's resolution of a string is read and the client is ended without a query.
      expect(text, `${file} loads postgres.js, sends nothing and reads no resolution`).toMatch(/\.options\b/);
    }
  });
});

interface Wire { server: Server; port: number; connections: number; received: Buffer[] }
type Behaviour = "no-tls" | "hang-up" | "signs-in";

// "no-tls": a server without TLS. `N` to the SSL request; to a plain startup message, a request for a cleartext password;
// then a FATAL 28P01. "hang-up": closes each connection as soon as the client's first message arrives. "signs-in": signs
// the client in with no password (AuthenticationOk, ReadyForQuery), records the first statement it sends and hangs up.
async function listen(behaviour: Behaviour): Promise<Wire> {
  const wire: Wire = { server: undefined as unknown as Server, port: 0, connections: 0, received: [] };
  wire.server = createServer((socket: Socket) => {
    wire.connections++;
    socket.on("error", () => {});
    let asked = false;
    socket.on("data", (chunk: Buffer) => {
      wire.received.push(Buffer.from(chunk));
      if (behaviour === "hang-up") { socket.destroy(); return; }
      if (chunk.equals(SSL_REQUEST)) { socket.write("N"); return; }
      if (behaviour === "signs-in") {
        if (asked) { socket.destroy(); return; }
        asked = true;
        socket.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 0, 0x5a, 0, 0, 0, 5, 0x49]));
        return;
      }
      if (!asked) {
        asked = true;
        socket.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 3]));
        return;
      }
      const body = Buffer.from("SFATAL\0C28P01\0Mpassword authentication failed\0\0");
      const fatal = Buffer.alloc(5 + body.length);
      fatal.write("E");
      fatal.writeUInt32BE(4 + body.length, 1);
      body.copy(fatal, 5);
      socket.end(fatal);
    });
  });
  await new Promise<void>((resolve) => wire.server.listen(0, "127.0.0.1", resolve));
  wire.port = (wire.server.address() as { port: number }).port;
  return wire;
}

const wires: Wire[] = [];
const scratch: string[] = [];
const argv = process.argv;
const sent = (wire: Wire): Buffer => Buffer.concat(wire.received);
const sentPassword = (wire: Wire): boolean => sent(wire).includes(Buffer.from(PASSWORD));
const sentStartup = (wire: Wire): boolean => sent(wire).includes(Buffer.from(`user\0${ROLE}`));
const url = (ports: number[], query = ""): string => `postgresql://${ROLE}:${PASSWORD}@${ports.map((port) => `127.0.0.1:${port}`).join(",")}/postgres${query}`;

beforeEach(() => {
  vi.resetModules();
  // A shell's own libpq variables, and a root certificate in the real home, would change what each case expects.
  const home = mkdtempSync(join(tmpdir(), "harvey-2344-home-"));
  scratch.push(home);
  vi.stubEnv("HOME", home);
  for (const name of ["PGSSLMODE", "PGSSLROOTCERT", "PGSSL", "PGHOST", "PGPORT", "PGCONNECT_TIMEOUT", "SUPABASE_DB_URL"]) vi.stubEnv(name, undefined);
});

afterEach(async () => {
  process.argv = argv;
  process.exitCode = undefined;
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  for (const wire of wires.splice(0)) await new Promise<void>((resolve) => wire.server.close(() => resolve()));
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});

async function start(behaviour: Behaviour): Promise<Wire> {
  const wire = await listen(behaviour);
  wires.push(wire);
  return wire;
}

// Runs a CLI's own entry point in-process and returns what it wrote to stderr once `done` matches it.
async function runCli(path: string, done: RegExp): Promise<string> {
  const written: string[] = [];
  vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => { written.push(args.join(" ")); });
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
  process.argv = ["node", path];
  await import(path);
  await vi.waitFor(() => expect(written.join("\n")).toMatch(done), { timeout: 15_000, interval: 20 });
  return written.join("\n");
}

const DETECT_DEEPER = fileURLToPath(new URL("./cli/detect-deeper.ts", import.meta.url));
const PII_CLASSIFY = fileURLToPath(new URL("../tools/pii-classify.mjs", import.meta.url));

// GitLab #2344, criterion 2. The TLS the session asks for, by where it is asked: PGSSLMODE with no sslmode in the string,
// PGSSLMODE stronger than the string's own, and the string alone. Each must stop at the SSL request.
const FLOORS = [
  ["PGSSLMODE=require, no sslmode in the string", "require", ""],
  ["PGSSLMODE=verify-full, no sslmode in the string", "verify-full", ""],
  ["PGSSLMODE=require over the string's sslmode=prefer", "require", "?sslmode=prefer"],
  ["the string's own sslmode=require, no PGSSLMODE", undefined, "?sslmode=require"],
] as const;

describe("each connection site refuses before any credential when the TLS floor is not met (GitLab #2344)", () => {
  describe.each(FLOORS)("%s", (_label, mode, query) => {
    beforeEach(() => { if (mode) vi.stubEnv("PGSSLMODE", mode); });

    it("detect-deeper: only the SSL request reaches the server, and its output names the TLS refusal", async () => {
      const wire = await start("no-tls");
      vi.stubEnv("SUPABASE_DB_URL", url([wire.port], query));
      const out = await runCli(DETECT_DEEPER, /M1 detect-deeper failed/);
      expect(out).toMatch(/must use TLS \(sslmode (require|verify-full)[^)]*\) and the TLS connection to the server was not completed \(SERVER_HAS_NO_TLS\)/);
      expect(out).not.toContain(PASSWORD);
      expect(sent(wire)).toEqual(SSL_REQUEST);
    });

    it("pii-classify: only the SSL request reaches the server, and its output names the TLS refusal and its cause", async () => {
      const wire = await start("no-tls");
      vi.stubEnv("SUPABASE_DB_URL", url([wire.port], query));
      const out = await runCli(PII_CLASSIFY, /M10-CAUSE: /);
      expect(out).toMatch(/M10 assessment failed; no clean result is inferred\. .*Cause: the scan's database session must use TLS/);
      expect(out).toMatch(/^M10-CAUSE: SERVER_HAS_NO_TLS\b/m);
      expect(out).not.toContain(PASSWORD);
      expect(sent(wire)).toEqual(SSL_REQUEST);
    });

    it("the capacity collector: only the SSL request reaches the server, and the open fails with the TLS refusal", async () => {
      const wire = await start("no-tls");
      const { openCapacitySqlSession } = await import("./capacity-postgres.js");
      const { SessionTlsRefused } = await import("./scan/session-tls.js");
      const failure = await openCapacitySqlSession(url([wire.port], query), { host: "127.0.0.1", port: wire.port, name: "postgres" }).then(() => undefined, (e: unknown) => e);
      expect(failure).toBeInstanceOf(SessionTlsRefused);
      expect((failure as Error).message).toContain("SERVER_HAS_NO_TLS");
      expect(sent(wire)).toEqual(SSL_REQUEST);
      expect(wire.connections).toBe(1);
    });
  });

  // The GitLab #2344 note of 2026-11-28 (#2359's host check): pii-classify passed SUPABASE_DB_URL to the driver with no host
  // check, so a numeric host not written in plain dotted-decimal form was dialled as the resolver reads it.
  it("pii-classify refuses a host spelled 0177.0.0.1 before any connection, and says why", async () => {
    const wire = await start("no-tls");
    vi.stubEnv("SUPABASE_DB_URL", `postgresql://${ROLE}:${PASSWORD}@0177.0.0.1:${wire.port}/postgres`);
    const out = await runCli(PII_CLASSIFY, /M10-CAUSE: /);
    expect(out).toContain("names a host in a form it will not dial (host 1 of 1: a numeric IPv4 address not written as four plain decimal numbers)");
    expect(out).toMatch(/^M10-CAUSE: HOST_NOT_CANONICAL_IPV4\b/m);
    expect(out).not.toContain(PASSWORD);
    expect(wire.connections).toBe(0);
  });

  // Controls: the same listener, with no TLS asked for anywhere, is signed in to in the clear, password and all, so the
  // listener would have recorded a password had a site sent one above.
  it.each([
    ["detect-deeper", async (port: number) => { vi.stubEnv("SUPABASE_DB_URL", url([port])); await runCli(DETECT_DEEPER, /M1 detect-deeper failed/); }],
    ["pii-classify", async (port: number) => { vi.stubEnv("SUPABASE_DB_URL", url([port])); await runCli(PII_CLASSIFY, /M10-CAUSE: /); }],
    ["the capacity collector", async (port: number) => {
      const { openCapacitySqlSession } = await import("./capacity-postgres.js");
      await openCapacitySqlSession(url([port]), { host: "127.0.0.1", port, name: "postgres" }).catch(() => undefined);
    }],
  ] as const)("control, %s: with no TLS asked for, the startup message and the password reach the server", async (_site, run) => {
    const wire = await start("no-tls");
    await run(wire.port);
    expect(sentStartup(wire)).toBe(true);
    expect(sentPassword(wire)).toBe(true);
  });
});

// GitLab #2271, criterion 1: pii-classify's session has fetch_types off. With it on, postgres.js's first statement after
// sign-in is its own array-type read of pg_type, which compares with an unqualified `=`; here the first statement on the
// wire is the run's own check.
describe("pii-classify's live session sends no type-catalog read (GitLab #2271)", () => {
  it("its first statement after sign-in is the run's own, not postgres.js's pg_type read", async () => {
    const wire = await start("signs-in");
    vi.stubEnv("SUPABASE_DB_URL", url([wire.port]));
    await runCli(PII_CLASSIFY, /M10-CAUSE: /);
    const text = sent(wire).toString("latin1");
    expect(sentStartup(wire)).toBe(true);
    expect(text).toContain("select 1");
    expect(text).not.toContain("typarray");
  });

  // GitLab #2344, found en route: postgres.js's end() with no timeout never resolves once the server dropped the
  // connection under a statement, so a bare end() in a `finally` held the run open with its error unreported (the
  // pii-classify case above is the same shape). endSession bounds it.
  it.each([
    ["detect-deeper", async (connection: string) => (await import("./cli/detect-deeper.js")).withReadOnlySession(connection, async () => 1)],
    ["the scan's own session (validate-connected's read)", async (connection: string) => (await import("./scan/supabase.js")).readLocalExtensions(connection)],
  ] as const)("%s: a server that signs the session in and drops it under the first statement ends the call with that error", async (_site, run) => {
    const wire = await start("signs-in");
    await expect(run(url([wire.port]))).rejects.toMatchObject({ code: "CONNECTION_CLOSED" });
    expect(wire.connections).toBe(1);
  });
});

// GitLab #2344, criterion 3. A server that hangs up before sign-in: postgres.js alone redials it with no limit (MEASURED
// on main: about 28,000 connections in 40 seconds). Through boundedDial each host is tried at most three times in a row.
// The capacity collector holds its own bound of three connections (capacity-postgres.test.ts, "stops after three
// connections when the endpoint accepts and then closes before login").
describe("a server that hangs up before sign-in ends the session with a reason (GitLab #2344)", () => {
  const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 200));

  it("detect-deeper: three connections, then the reason, and nothing more", async () => {
    const wire = await start("hang-up");
    const { withReadOnlySession } = await import("./cli/detect-deeper.js");
    await expect(withReadOnlySession(url([wire.port]), async () => 1)).rejects.toMatchObject({ code: "CONNECTION_CLOSED_BEFORE_SIGN_IN", message: expect.stringContaining("closed the connection before sign-in completed, 3 times in a row") });
    await settle();
    expect(wire.connections).toBe(3);
  });

  it("pii-classify: the run's output names the cause", async () => {
    const wire = await start("hang-up");
    vi.stubEnv("SUPABASE_DB_URL", url([wire.port]));
    const out = await runCli(PII_CLASSIFY, /M10-CAUSE: /);
    expect(out).toContain("closed the connection before sign-in completed, 3 times in a row");
    expect(out).toMatch(/^M10-CAUSE: CONNECTION_CLOSED_BEFORE_SIGN_IN\b/m);
    await settle();
    expect(wire.connections).toBe(3);
  });

  it("the scan's own session (validate-connected's read): three connections, then the reason", async () => {
    const wire = await start("hang-up");
    const { readLocalExtensions } = await import("./scan/supabase.js");
    await expect(readLocalExtensions(url([wire.port]))).rejects.toMatchObject({ code: "CONNECTION_CLOSED_BEFORE_SIGN_IN" });
    await settle();
    expect(wire.connections).toBe(3);
  });

  // The several-host cases (the GitLab #2344 notes of 2026-11-28): each host in turn, three times each in a row at most.
  it("a host list whose every host hangs up: three connections to each host, then the reason", async () => {
    const [a, b] = [await start("hang-up"), await start("hang-up")];
    const { withReadOnlySession } = await import("./cli/detect-deeper.js");
    await expect(withReadOnlySession(url([a.port, b.port]), async () => 1)).rejects.toMatchObject({ code: "CONNECTION_CLOSED_BEFORE_SIGN_IN", message: expect.stringContaining("6 times in a row") });
    await settle();
    expect([a.connections, b.connections]).toEqual([3, 3]);
  });

  it.each([
    ["an IP-address list under PGSSLMODE=require", "require", (ports: number[]) => url(ports)],
    ["a host-name list under PGSSLMODE=verify-full", "verify-full", (ports: number[]) => `postgresql://${ROLE}:${PASSWORD}@${ports.map((port) => `localhost:${port}`).join(",")}/postgres`],
  ] as const)("%s where TLS fails on every host: one connection to each host, then the TLS refusal, and no credential", async (_label, mode, connection) => {
    const [a, b] = [await start("no-tls"), await start("no-tls")];
    vi.stubEnv("PGSSLMODE", mode);
    const { withReadOnlySession } = await import("./cli/detect-deeper.js");
    const { SessionTlsRefused } = await import("./scan/session-tls.js");
    const failure = await withReadOnlySession(connection([a.port, b.port]), async () => 1).then(() => undefined, (e: unknown) => e);
    expect(failure).toBeInstanceOf(SessionTlsRefused);
    await settle();
    expect([a.connections, b.connections]).toEqual([1, 1]);
    expect([sent(a), sent(b)]).toEqual([SSL_REQUEST, SSL_REQUEST]);
  });

  it("control: a host list whose first host hangs up and second signs the client in reaches the second", async () => {
    const [a, b] = [await start("hang-up"), await start("no-tls")];
    const { withReadOnlySession } = await import("./cli/detect-deeper.js");
    await expect(withReadOnlySession(url([a.port, b.port]), async () => 1)).rejects.toMatchObject({ code: "28P01" });
    expect(a.connections).toBeGreaterThanOrEqual(1);
    expect(sentStartup(b)).toBe(true);
  });
});
