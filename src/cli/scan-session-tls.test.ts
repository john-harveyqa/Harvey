// GitLab #2261 (operator ruling 2026-11-27): the scan's own database session honours PGSSLMODE, at least as strictly as
// the connection string, and refuses before the password is sent when the server does not give it that TLS.
//
// The scan CLI and the validate-connected gate run in-process, their real entry points, with the real database driver,
// against a local listener that stands in for a PostgreSQL server: by default one without TLS, which answers the SSL
// request with `N`, as such a server does, and asks any client that goes on to sign in in the clear for its password.
// The listener records every byte it receives, so the claim "no password was sent" is read from the wire, not from the
// scan's own report. Fake credentials only; nothing here leaves the loopback interface or a Unix socket under /tmp.
import { execFile, execFileSync } from "node:child_process";
import dns from "node:dns";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, isIP, Socket as NetSocket, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TLSSocket } from "node:tls";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { CONDITIONAL_SCANS } from "../conditional-scan.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import type { Finding, FindingsDocument, ReportMeta } from "../findings.js";

const PASSWORD = "Fake-2261-pw-sentinel";
const ROLE = "harvey_probe_2261";
const SSL_REQUEST = Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]);

const RENDER_META: ReportMeta = {
  client: "Acme", subtitle: "Supabase pass", date: "2026-11-27", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 6, tenantIsolation: "Not verified", authModel: "Supabase",
  headline: "Supabase local scan", scope: "the local stack", methodology: "M1", outOfScope: "infrastructure",
};

interface Wire { received: Buffer[]; startupViaTls: boolean[]; server: Server; port: number; connections: number }
interface Behaviour {
  // A Unix socket in a short directory under /tmp (the path limit is about 100 characters), not a TCP port.
  socketDir?: string;
  // A server with TLS: `S` to the SSL request, then a handshake with this throwaway key and certificate.
  tls?: { key: string; cert: string };
  // Answers the SSL request with a byte that is neither `S` nor `N`, then stays silent.
  garbage?: boolean;
  // Completes TLS, reads the startup message and the password, and then says nothing.
  stallAfterPassword?: boolean;
  // How the server misbehaves around the SSL request (365-R3-1): resets the connection on accept; accepts and never
  // answers; closes after reading the SSL request; answers `S` and then resets, says nothing or sends garbage; answers `E`.
  fake?: "reset" | "silent" | "close" | "s-reset" | "s-silent" | "s-garbage" | "e";
}
let wire: Wire | undefined;
let outDir: string;
let home: string;
const scratch: string[] = [];
const execFileAsync = promisify(execFile);
// psql is the reference for libpq's behaviour where it is installed; its cases are skipped, with that title, where it is not.
const psqlOnPath = ((): string | undefined => { try { return execFileSync("sh", ["-c", "command -v psql"], { encoding: "utf8" }).trim() || undefined; } catch { return undefined; } })();

// A server without TLS (by default): `N` to the SSL request; to a plain startup message, a request for a cleartext
// password; every later byte is recorded and the connection ends in a FATAL 28P01, as a server ends a sign-in it
// refuses. `tls` serves the same exchange over a TLS handshake after `S`, and records what the client sends through it.
async function listen(behaviour: Behaviour): Promise<Wire> {
  const received: Buffer[] = [];
  const startupViaTls: boolean[] = [];
  const server = createServer((socket: Socket) => {
    let first = true;
    let asked = false;
    socket.on("error", () => {});
    if (behaviour.fake === "reset") { socket.resetAndDestroy(); return; }
    if (behaviour.fake === "silent") { socket.on("data", (chunk) => received.push(Buffer.from(chunk))); return; }
    const serve = (stream: Socket | TLSSocket) => (chunk: Buffer): void => {
      received.push(Buffer.from(chunk));
      if (!asked && chunk.includes(Buffer.from(`user\0${ROLE}`))) {
        asked = true;
        if (stream instanceof TLSSocket) startupViaTls.push(true);
        stream.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 3]));
        return;
      }
      // The password has arrived: a pooler waiting on its backend says nothing more.
      if (behaviour.stallAfterPassword) return;
      // The password message (or anything else) is the last thing read: a FATAL 28P01, so the scan's sign-in fails at once.
      const body = Buffer.from("SFATAL\0C28P01\0Mpassword authentication failed\0\0");
      const fatal = Buffer.alloc(5 + body.length);
      fatal.write("E");
      fatal.writeUInt32BE(4 + body.length, 1);
      body.copy(fatal, 5);
      stream.end(fatal);
    };
    const onFirst = (chunk: Buffer): void => {
      if (first && chunk.equals(SSL_REQUEST)) {
        first = false;
        received.push(Buffer.from(chunk));
        if (behaviour.garbage) { socket.write("Z"); return; }
        if (behaviour.fake === "close") { socket.end(); return; }
        if (behaviour.fake === "e") { socket.write("E"); return; }
        if (behaviour.fake === "s-silent") { socket.write("S"); return; }
        if (behaviour.fake === "s-reset") { socket.write("S"); setTimeout(() => socket.resetAndDestroy(), 50); return; }
        if (behaviour.fake === "s-garbage") { socket.write("S"); setTimeout(() => socket.write("garbage garbage garbage"), 50); return; }
        if (!behaviour.tls) { socket.write("N"); return; }
        socket.removeListener("data", onFirst);
        socket.write("S");
        const secure = new TLSSocket(socket, { isServer: true, key: behaviour.tls.key, cert: behaviour.tls.cert });
        secure.on("error", () => {});
        secure.on("data", serve(secure));
        return;
      }
      first = false;
      if (behaviour.garbage || behaviour.fake) { received.push(Buffer.from(chunk)); return; }
      serve(socket)(chunk);
    };
    socket.on("data", onFirst);
  });
  if (behaviour.socketDir) {
    await new Promise<void>((resolve) => server.listen(join(behaviour.socketDir!, ".s.PGSQL.54999"), resolve));
    return { received, startupViaTls, server, port: 54999, connections: 0 };
  }
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { received, startupViaTls, server, port: (server.address() as { port: number }).port, connections: 0 };
}

// Starts the listener and points the scan at it; a socket server is named the way libpq names one, PGHOST and PGPORT.
async function start(behaviour: Behaviour = {}, query = "", hosts: string[] = ["127.0.0.1"]): Promise<void> {
  wire = await listen(behaviour);
  wire.server.on("connection", () => { wire!.connections++; });
  if (behaviour.socketDir) {
    vi.stubEnv("PGHOST", behaviour.socketDir);
    vi.stubEnv("PGPORT", String(wire.port));
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", "postgresql:///postgres");
  } else {
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@${hosts.map((host) => `${host}:${wire!.port}`).join(",")}/postgres${query}`);
  }
}

// Throwaway certificates for the TLS listeners, made once with the openssl on PATH: a private CA and a server certificate
// it signed, a second CA that signed nothing here, and a self-signed server certificate; both server certificates name
// 127.0.0.1. `match` is the root file that vouches for each server, `other` the one that does not.
interface Fixtures {
  dir: string;
  // `lh` is signed by the same CA and names only DNS:localhost.
  servers: Record<"private" | "self" | "lh", { key: string; cert: string; match: string }>;
  other: string;
}
let fixtures: Fixtures;
function makeFixtures(): Fixtures {
  const dir = mkdtempSync(join(tmpdir(), "harvey-2261-cert-"));
  const openssl = (...args: string[]): void => { execFileSync("openssl", args, { cwd: dir, stdio: "ignore" }); };
  const san = "subjectAltName=IP:127.0.0.1";
  writeFileSync(join(dir, "san.cnf"), `${san}\n`);
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Fake-2261-CA", "-days", "1");
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "other.key", "-out", "other.pem", "-subj", "/CN=Fake-2261-Other-CA", "-days", "1");
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "private.key", "-out", "private.csr", "-subj", "/CN=127.0.0.1");
  openssl("x509", "-req", "-in", "private.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "private.pem", "-days", "1", "-extfile", "san.cnf");
  writeFileSync(join(dir, "lh.cnf"), "subjectAltName=DNS:localhost\n");
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "lh.key", "-out", "lh.csr", "-subj", "/CN=localhost");
  openssl("x509", "-req", "-in", "lh.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "lh.pem", "-days", "1", "-extfile", "lh.cnf");
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "self.key", "-out", "self.pem", "-subj", "/CN=127.0.0.1", "-days", "1", "-addext", san);
  const read = (name: string): string => readFileSync(join(dir, name), "utf8");
  return {
    dir,
    servers: {
      private: { key: read("private.key"), cert: read("private.pem"), match: join(dir, "ca.pem") },
      self: { key: read("self.key"), cert: read("self.pem"), match: join(dir, "self.pem") },
      lh: { key: read("lh.key"), cert: read("lh.pem"), match: join(dir, "ca.pem") },
    },
    other: join(dir, "other.pem"),
  };
}
beforeAll(() => { fixtures = makeFixtures(); });
afterAll(() => rmSync(fixtures.dir, { recursive: true, force: true }));

// What reached the listener, in the words of the cases: the SSL request and nothing else; a startup message over TLS;
// one in the clear; or no connection at all.
type Outcome = "no-connection" | "ssl-request-only" | "tls-startup" | "plain-startup";
function outcome(): Outcome {
  if (sentStartup()) return wire!.startupViaTls.length > 0 ? "tls-startup" : "plain-startup";
  return received().length > 0 ? "ssl-request-only" : "no-connection";
}

const argv = process.argv;

beforeEach(() => {
  outDir = mkdtempSync(join(tmpdir(), "harvey-session-tls-"));
  home = mkdtempSync(join(tmpdir(), "harvey-2261-home-"));
  vi.resetModules();
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
  // A shell's own libpq variables, and a root certificate in the real home, would change what each case expects.
  vi.stubEnv("HOME", home);
  for (const name of ["PGSSLMODE", "PGSSLROOTCERT", "PGSSL", "PGHOST", "PGPORT", "PGCONNECT_TIMEOUT"]) vi.stubEnv(name, undefined);
});

afterEach(async () => {
  process.argv = argv;
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  if (wire) await new Promise<void>((resolve) => wire!.server.close(() => resolve()));
  wire = undefined;
  for (const dir of [outDir, home, ...scratch.splice(0)]) rmSync(dir, { recursive: true, force: true });
});

// Runs `scan --supabase local` as its entry point: the findings it wrote, or the error it ended with.
let lastErrors: string[] = [];
async function runScan(): Promise<{ findings?: Finding[]; failure?: string }> {
  const path = fileURLToPath(new URL("./scan.ts", import.meta.url));
  const out = join(outDir, "findings.json");
  process.argv = ["node", path, "--supabase", "local", "--out", out, "--rest-url", "http://127.0.0.1:1"];
  const errors: string[] = [];
  lastErrors = errors;
  vi.mocked(console.error).mockImplementation((...args: unknown[]) => { errors.push(args.join(" ")); });
  const exited = new Promise<string>((resolve) => {
    vi.mocked(process.exit).mockImplementation(((code?: number) => { resolve(errors.join("\n") || `exit ${code}`); }) as never);
  });
  await import("./scan.js");
  const deadline = Date.now() + 20_000;
  while (!existsSync(out) && Date.now() < deadline) {
    const ended = await Promise.race([exited, new Promise<undefined>((resolve) => setTimeout(() => resolve(undefined), 50))]);
    if (ended !== undefined) return { failure: ended };
  }
  return existsSync(out) ? { findings: JSON.parse(readFileSync(out, "utf8")) as Finding[] } : { failure: "no output" };
}

const received = (): Buffer[] => wire!.received;
const sentPassword = (): boolean => received().some((chunk) => chunk[0] === 0x70 || chunk.includes(Buffer.from(PASSWORD)));
const sentStartup = (): boolean => received().some((chunk) => chunk.includes(Buffer.from(`user\0${ROLE}`)));
const sentSslRequestFirst = (): boolean => received()[0]?.equals(SSL_REQUEST) === true;

describe("the scan's own session honours PGSSLMODE (GitLab #2261)", () => {
  it("control: with no TLS asked for anywhere, the same server is signed in to in the clear, password and all", async () => {
    await start();
    await runScan();
    expect(sentStartup()).toBe(true);
    expect(sentPassword()).toBe(true);
  });

  it.each(["require", "verify-ca", "verify-full"])("PGSSLMODE=%s against a server without TLS: an SSL request and nothing else reaches the server, and the deliverable carries the reason", async (mode) => {
    await start();
    vi.stubEnv("PGSSLMODE", mode);
    const { findings, failure } = await runScan();
    expect(failure).toBeUndefined();

    // On the wire: the SSL request first, then only the handshake the driver started over it; never a startup message
    // (which names the role) or a password message.
    expect(sentSslRequestFirst()).toBe(true);
    expect(sentStartup()).toBe(false);
    expect(sentPassword()).toBe(false);

    const row = findings!.find((f) => f.id === "SB-SESSION-TLS-00")!;
    expect(row).toBeDefined();
    expect(row.category).toBe("Coverage");
    expect(row.evidence).toContain(`sslmode ${mode === "require" ? "require" : "verify-full"}`);
    expect(row.evidence).toContain("The scan stopped before it sent a password or any query");
    expect(row.coverageClass).toBe("core-not-run");
    expect(JSON.stringify(findings)).not.toContain(PASSWORD);
    expect(findings!.some((f) => f.id === "SB-SPLINTER-FAIL-00")).toBe(false);

    // 365-R1-2: the checks that need no database session did not run either, and SB-SCOPE-00 still says so. Read from the
    // checks conditional-scan.ts declares scanLocal omits, so a fourth omission fails here as it does there.
    const scope = findings!.find((f) => f.id === "SB-SCOPE-00")!;
    expect(scope).toBeDefined();
    const declared = CONDITIONAL_SCANS.flatMap((c) => c.disclosures.filter((d) => d.rowId === "SB-SCOPE-00").flatMap((d) => d.omits.map((o) => o.namedInRow)));
    expect(declared).toContain("GoTrue auth configuration");
    for (const named of declared) expect(scope.evidence).toContain(named);
    expect(scope.evidence).toContain("PostgREST-exposed schemas");
    expect(scope.evidence).toContain("GraphQL introspection");

    // Followed to the assembled document the client reads.
    const doc = { meta: RENDER_META, findings } as FindingsDocument;
    const html = buildHtml(doc);
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    expect(html).toContain(esc("The local scan did not read your database."));
    expect(html).toContain(esc("the strictest of the PGSSLMODE and PGSSLROOTCERT environment variables on the operator machine, the connection string"));
    expect(html).toContain(esc("GoTrue auth configuration"));
  });

  it("a connection string that asks for TLS is held to it by a weaker PGSSLMODE: the stricter of the two wins", async () => {
    await start({}, "?sslmode=require");
    vi.stubEnv("PGSSLMODE", "allow");
    const { findings } = await runScan();
    expect(sentSslRequestFirst()).toBe(true);
    expect(sentStartup()).toBe(false);
    expect(findings!.some((f) => f.id === "SB-SESSION-TLS-00")).toBe(true);
  });

  it.each(["disable", "allow"])("PGSSLMODE=%s asks for nothing a session without TLS lacks: the scan signs in as before", async (mode) => {
    await start();
    vi.stubEnv("PGSSLMODE", mode);
    await runScan();
    expect(sentStartup()).toBe(true);
  });

  it("PGSSLMODE=prefer tries TLS first and, on a server without it, goes on in the clear, as libpq does", async () => {
    await start();
    vi.stubEnv("PGSSLMODE", "prefer");
    await runScan();
    expect(sentSslRequestFirst()).toBe(true);
    expect(sentStartup()).toBe(true);
  });

  it("a PGSSLMODE libpq would not accept ends the scan before any connection, without echoing the value", async () => {
    await start();
    vi.stubEnv("PGSSLMODE", "dummy-2261-strict");
    const { findings, failure } = await runScan();
    expect(findings).toBeUndefined();
    expect(failure).toContain("the PGSSLMODE environment variable is not one of disable, allow, prefer, require, verify-ca or verify-full");
    expect(failure).not.toContain("dummy-2261-strict");
    expect(received()).toEqual([]);
  });

  // 365-R1-1: libpq ignores sslmode on a Unix socket, where a server never offers TLS, so the scan connects as libpq does
  // and as it did before. Reached with a host-less URL and PGHOST, MEASURED 2026-11-28 (postgres.js resolves
  // `postgresql:///postgres` with PGHOST=/dir to the socket path; a URL with userinfo and no host is "Invalid URL").
  it("a Unix-socket server is signed in to under PGSSLMODE=require, with no SSL request and no TLS row", async () => {
    const socketDir = mkdtempSync(join("/tmp", "h2261-"));
    scratch.push(socketDir);
    await start({ socketDir });
    vi.stubEnv("PGSSLMODE", "require");
    const { findings, failure } = await runScan();
    expect(received().length).toBeGreaterThan(0);
    expect(sentSslRequestFirst()).toBe(false);
    expect(received()[0]!.includes(Buffer.from("user\0"))).toBe(true);
    expect(findings?.some((f) => f.id === "SB-SESSION-TLS-00") ?? false).toBe(false);
    expect(failure ?? "").not.toContain("TLS");
  });

  // A server that answers the SSL request with a byte that is neither `S` nor `N` and says no more is refused at once, as
  // the TLS refusal it is, not after the driver's connect timeout (365 round 2).
  it("a server that answers the SSL request with garbage and stays silent ends in the TLS row, at once", async () => {
    await start({ garbage: true });
    vi.stubEnv("PGSSLMODE", "require");
    const { findings, failure } = await runScan();
    expect(failure).toBeUndefined();
    expect(sentStartup()).toBe(false);
    expect(findings!.find((f) => f.id === "SB-SESSION-TLS-00")!.evidence).toContain("SSL_ANSWER_UNEXPECTED");
  });

  // 365-R2-1: a timeout after TLS completed and the password was sent is an ordinary connect timeout. The TLS row says
  // TLS was not completed and no password was sent, and both would be false here.
  it("a server that completes TLS, takes the startup message and the password, and stalls is a plain timeout, not the TLS row", async () => {
    await start({ tls: fixtures.servers.private, stallAfterPassword: true });
    vi.stubEnv("PGSSLMODE", "require");
    vi.stubEnv("PGCONNECT_TIMEOUT", "2");
    const { findings, failure } = await runScan();
    expect(outcome()).toBe("tls-startup");
    expect(sentPassword()).toBe(true);
    expect(findings).toBeUndefined();
    expect(failure).toContain("CONNECT_TIMEOUT");
    expect(failure).not.toContain("did not read your database");
    expect(failure).not.toContain("before it sent a password");
  });

  // 365-R2-2: a root certificate file the scan has no use for is refused before any connection, with a row that says so.
  describe("a root certificate file that is not usable", () => {
    it.each([
      ["a file that does not exist, under verify-full", () => join(home, "missing.pem"), "verify-full", "ROOT_CERTIFICATE_UNREADABLE", "could not be read"],
      ["a directory, under require", () => home, "require", "ROOT_CERTIFICATE_UNREADABLE", "could not be read"],
      ["a file with no certificate, under require", () => { writeFileSync(join(home, "empty.pem"), "not a certificate\n"); return join(home, "empty.pem"); }, "require", "ROOT_CERTIFICATE_EMPTY", "holds no PEM certificate"],
      ["a file whose certificate does not parse, under verify-ca", () => { writeFileSync(join(home, "bad.pem"), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"); return join(home, "bad.pem"); }, "verify-ca", "ROOT_CERTIFICATE_UNPARSABLE", "could not be parsed"],
    ] as const)("%s: no connection is made and the row says so", async (_label, place, mode, code, words) => {
      await start({ tls: fixtures.servers.private });
      vi.stubEnv("PGSSLMODE", mode);
      vi.stubEnv("PGSSLROOTCERT", place());
      const { findings, failure } = await runScan();
      expect(failure).toBeUndefined();
      expect(outcome()).toBe("no-connection");
      const row = findings!.find((f) => f.id === "SB-SESSION-TLS-00")!;
      expect(row.evidence).toContain(code);
      expect(row.evidence).toContain(words);
      expect(row.evidence).toContain("The scan made no connection");
      expect(row.fix).toContain("corrects the root certificate file");
    });
  });

  // 365-R2-2: ~/.postgresql/root.crt, and a connection string's own require, follow the same rule as PGSSLROOTCERT.
  describe("~/.postgresql/root.crt and a connection string's own sslmode=require", () => {
    const place = (path: string): void => { mkdirSync(join(home, ".postgresql")); writeFileSync(join(home, ".postgresql", "root.crt"), readFileSync(path)); };
    it.each([
      ["PGSSLMODE=require, a root.crt that vouches for the server", "", "match", "tls-startup"],
      ["PGSSLMODE=require, a root.crt that does not", "", "other", "ssl-request-only"],
      ["sslmode=require in the string, a root.crt that vouches for the server", "?sslmode=require", "match", "tls-startup"],
      ["sslmode=require in the string, a root.crt that does not", "?sslmode=require", "other", "ssl-request-only"],
    ] as const)("%s", async (_label, query, which, expected) => {
      await start({ tls: fixtures.servers.private }, query);
      if (query === "") vi.stubEnv("PGSSLMODE", "require");
      place(which === "match" ? fixtures.servers.private.match : fixtures.other);
      const { findings } = await runScan();
      expect(outcome()).toBe(expected);
      expect(findings?.some((f) => f.id === "SB-SESSION-TLS-00") ?? false).toBe(expected === "ssl-request-only");
    });
  });
});

// 365-R3-1: what the dialer does at each point of its state machine. Every case is the real scan against a fake server, on
// the path every ordinary scan takes whose connection string says sslmode=require (no PGSSLMODE), and again with
// PGSSLMODE=require alone. Before the server's one-byte answer to the SSL request has been read, nothing says the cause
// is TLS, so a reset, a close or a silence is an ordinary connection error, in main's shape; from the answer on it is TLS's.
describe("the dialer's state machine: stage reached, then outcome (GitLab #2261, 365-R3-1)", () => {
  const plainCases = [
    ["accepts, then resets", { fake: "reset" }, "ECONNRESET"],
    ["accepts, never answers", { fake: "silent" }, "CONNECT_TIMEOUT 127.0.0.1"],
    ["closes after reading the SSL request", { fake: "close" }, "CONNECTION_CLOSED 127.0.0.1"],
  ] as const;
  const rowCases = [
    ["answers N", {}, "SERVER_HAS_NO_TLS"],
    ["answers E", { fake: "e" }, "SSL_ANSWER_UNEXPECTED"],
    ["answers a byte that is neither S nor N, then silence", { garbage: true }, "SSL_ANSWER_UNEXPECTED"],
    ["answers S, then resets", { fake: "s-reset" }, "ECONNRESET"],
    ["answers S, then silence", { fake: "s-silent" }, "TLS_HANDSHAKE_TIMEOUT"],
    ["answers S, then garbage", { fake: "s-garbage" }, "ERR_SSL_"],
  ] as const;
  const sources = [["sslmode=require in the connection string, no PGSSLMODE", "?sslmode=require", false], ["PGSSLMODE=require, no sslmode in the string", "", true]] as const;
  const configure = async (behaviour: Behaviour, query: string, env: boolean): Promise<void> => {
    await start(behaviour, query);
    if (env) vi.stubEnv("PGSSLMODE", "require");
    vi.stubEnv("PGCONNECT_TIMEOUT", "2");
  };

  describe.each(sources)("%s", (_source, query, env) => {
    it.each(plainCases)("before an answer: the server %s is an ordinary connection error (%s), exit non-zero, no TLS row", async (_name, behaviour, text) => {
      await configure(behaviour, query, env);
      const { findings, failure } = await runScan();
      expect(findings).toBeUndefined();
      expect(failure).toContain(text);
      expect(failure).not.toContain("did not read your database");
      expect(wire!.connections).toBe(1);
      expect(sentStartup()).toBe(false);
    });

    it.each(rowCases)("from the answer on: the server %s is the TLS row (%s), and nothing but the SSL request was sent", async (_name, behaviour, code) => {
      await configure(behaviour, query, env);
      const { findings, failure } = await runScan();
      expect(failure).toBeUndefined();
      expect(findings!.find((f) => f.id === "SB-SESSION-TLS-00")!.evidence).toContain(code);
      expect(sentStartup()).toBe(false);
      expect(sentPassword()).toBe(false);
    });
  });
});

// 365-S3-1: several hosts, and the host name a certificate is checked against. A list of hosts is refused before any
// connection wherever a certificate has to be checked (the session would otherwise be handed to postgres.js's own TLS,
// which checks against `localhost` for an IP host); a single host is checked against the host dialled; and where no check
// is asked for (plain require) the list still gets TLS. psql, where it is on PATH, is the reference for what is right.
describe("several hosts, and the name a certificate is checked against (GitLab #2261, 365-S3-1)", () => {
  const IPS = ["127.0.0.1", "127.0.0.1"];
  const NAMES = ["localhost", "localhost"];
  type Server = "private" | "self" | "lh";
  const cases: readonly (readonly [string, string[], Server, { mode?: string; root?: "ca" | "system" }, "refused-several" | "refused-tls" | "reached", boolean])[] = [
    // label, hosts, server certificate, environment, what the scan does, whether psql sends the startup message
    ["IP hosts, certificate naming the IP, verify-full with the CA file", IPS, "private", { mode: "verify-full", root: "ca" }, "refused-several", true],
    ["IP hosts, certificate naming only localhost, verify-full with the CA file", IPS, "lh", { mode: "verify-full", root: "ca" }, "refused-several", false],
    ["name hosts, certificate naming localhost, verify-full with the CA file", NAMES, "lh", { mode: "verify-full", root: "ca" }, "reached", true],
    ["IP hosts, require with the CA file (verify-ca)", IPS, "private", { mode: "require", root: "ca" }, "refused-several", true],
    ["IP hosts, PGSSLROOTCERT=system", IPS, "private", { root: "system" }, "refused-several", false],
    ["IP hosts, plain require (no check asked for), private-CA certificate", IPS, "private", { mode: "require" }, "reached", true],
    ["IP hosts, plain require (no check asked for), self-signed certificate", IPS, "self", { mode: "require" }, "reached", true],
    // 365-R4-1: a list of host NAMES is verified through postgres.js's own TLS, which sets the server name for a name, as on
    // main; only a list holding an IP address is refused. (A list of names whose certificate fails the check is not run here:
    // postgres.js then retries without end, as on main, GitLab #2344.)
    ["name hosts, require with the CA file (verify-ca), certificate naming only the IP", NAMES, "private", { mode: "require", root: "ca" }, "reached", true],
    ["mixed list (a name and an IP), certificate naming localhost, verify-full with the CA file", ["localhost", "127.0.0.1"], "lh", { mode: "verify-full", root: "ca" }, "refused-several", true],
    ["mixed list (an IP and a name), certificate naming localhost, verify-full with the CA file", ["127.0.0.1", "localhost"], "lh", { mode: "verify-full", root: "ca" }, "refused-several", false],
    // one host: checked against the host dialled
    ["one IP host, certificate naming only localhost, verify-full with the CA file", ["127.0.0.1"], "lh", { mode: "verify-full", root: "ca" }, "refused-tls", false],
    ["one name host, certificate naming localhost, verify-full with the CA file", ["localhost"], "lh", { mode: "verify-full", root: "ca" }, "reached", true],
  ];
  const environment = (root: "ca" | "system" | undefined): string | undefined => (root === "ca" ? fixtures.servers.private.match : root);

  it.each(cases)("the scan: %s", async (_label, hosts, server, { mode, root }, expected) => {
    await start({ tls: fixtures.servers[server] }, "", [...hosts]);
    if (mode) vi.stubEnv("PGSSLMODE", mode);
    const file = environment(root);
    if (file) vi.stubEnv("PGSSLROOTCERT", file);
    const { findings, failure } = await runScan();
    const row = findings?.find((f) => f.id === "SB-SESSION-TLS-00");
    if (expected === "reached") {
      expect(failure).toContain("password authentication failed");
      expect(outcome()).toBe("tls-startup");
      expect(row).toBeUndefined();
      return;
    }
    expect(failure).toBeUndefined();
    expect(sentStartup()).toBe(false);
    expect(sentPassword()).toBe(false);
    if (expected === "refused-several") {
      expect(wire!.connections).toBe(0);
      expect(row!.evidence).toContain("lists several hosts");
      expect(row!.evidence).toContain("SEVERAL_HOSTS");
      expect(row!.fix).toContain("names the one host to be scanned");
    } else {
      expect(row!.evidence).toMatch(/ERR_TLS_CERT_ALTNAME_INVALID|UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT/);
      expect(row!.evidence).not.toContain("lists several hosts");
    }
  });

  // 365-R4-1: the shapes the rule reads. Bracketed IPv6 in a list and a `hostaddr` keyword are refused earlier, by the
  // connection-string guards, before any connection; a list of names is not refused (the `name hosts` cells above).
  it("a bracketed IPv6 host list never reaches a connection: the guard on the string refuses it", async () => {
    await start({ tls: fixtures.servers.lh }, "", ["[::1]", "[::2]"]);
    vi.stubEnv("PGSSLMODE", "verify-full");
    vi.stubEnv("PGSSLROOTCERT", fixtures.servers.private.match);
    const { findings, failure } = await runScan();
    expect(findings).toBeUndefined();
    expect(failure).toContain("IPv6 address written in brackets");
    expect(wire!.connections).toBe(0);
  });

  it("a `hostaddr` keyword beside a list of names is refused before any connection", async () => {
    await start({ tls: fixtures.servers.lh }, "?hostaddr=127.0.0.1,127.0.0.1", NAMES);
    vi.stubEnv("PGSSLMODE", "verify-full");
    vi.stubEnv("PGSSLROOTCERT", fixtures.servers.private.match);
    const { findings, failure } = await runScan();
    expect(findings).toBeUndefined();
    expect(failure).toContain("hostaddr");
    expect(wire!.connections).toBe(0);
  });

  // The scan refuses a list of hosts under verification even where psql would accept it (fail closed); it never accepts
  // what psql refuses. This half reads the listener for psql itself.
  it.skipIf(!psqlOnPath).each(cases)("psql: %s", async (_label, hosts, server, { mode, root }, _expected, psqlSends) => {
    await start({ tls: fixtures.servers[server] }, "", [...hosts]);
    const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: home, PGCONNECT_TIMEOUT: "5" };
    if (mode) env.PGSSLMODE = mode;
    const file = environment(root);
    if (file) env.PGSSLROOTCERT = file;
    const list = hosts.join(",");
    const ports = hosts.map(() => wire!.port).join(",");
    await execFileAsync("psql", [`host=${list} port=${ports} user=${ROLE} dbname=postgres`, "-w", "-X", "-c", "select 1"], { env, timeout: 15_000 }).catch(() => undefined);
    expect(sentStartup()).toBe(psqlSends);
  });
});

// 365-R2-2, 365-S2-1: the trust matrix. Every cell runs the real scan against a TLS listener and, where psql is on PATH,
// psql itself with the same environment against a fresh one; what the scan sends must match what psql sends wherever the
// scan is meant to follow libpq. They differ in one place, disclosed below: without a mode, psql asks for TLS (its
// default is prefer) and the scan, as on main, asks for none.
const MODES = ["", "prefer", "require", "verify-ca", "verify-full"] as const;
const ROOTS = ["none", "match", "mismatch", "system"] as const;
const SERVERS = ["private", "self"] as const;
type Mode = (typeof MODES)[number];
type Root = (typeof ROOTS)[number];

// What libpq does, as the cells' expectation: whether the startup message is sent at all.
function libpqSendsStartup(mode: Mode, root: Root): boolean {
  if (root === "system") return false; // verify-full against the system store, which holds neither certificate; weaker modes are refused
  if (mode === "" || mode === "prefer") return true; // no certificate check
  if (root === "none") return mode === "require"; // verify-* needs a root file, and ~/.postgresql/root.crt is absent
  return root === "match"; // require with a file is verify-ca; verify-ca and verify-full check the chain against it
}


describe("the trust matrix: PGSSLMODE x root certificate x server certificate, against local TLS listeners (GitLab #2261)", () => {
  const rootFile = (root: Root, server: "private" | "self"): string | undefined => root === "match" ? fixtures.servers[server].match : root === "mismatch" ? fixtures.other : root === "system" ? "system" : undefined;
  const cells = MODES.flatMap((mode) => ROOTS.flatMap((root) => SERVERS.map((server) => [mode, root, server] as const)));

  it.each(cells)("the scan, PGSSLMODE='%s', root file %s, %s-signed server", async (mode, root, server) => {
    await start({ tls: fixtures.servers[server] });
    if (mode !== "") vi.stubEnv("PGSSLMODE", mode);
    const file = rootFile(root, server);
    if (file) vi.stubEnv("PGSSLROOTCERT", file);
    const { findings, failure } = await runScan();
    const reached = libpqSendsStartup(mode, root);
    // Where the startup message is sent the listener refuses the sign-in (28P01) and the scan ends with that error.
    if (reached) expect(failure).toContain("password authentication failed");
    else expect(failure).toBeUndefined();
    expect(outcome()).toBe(reached ? (mode === "" ? "plain-startup" : "tls-startup") : "ssl-request-only");
    const row = findings?.find((f) => f.id === "SB-SESSION-TLS-00");
    expect(row !== undefined).toBe(!reached);
    if (!row) return;
    // The row's reason is true in this cell: it names the check the session actually made, and says no password was sent.
    expect(row.evidence).toContain("The scan stopped before it sent a password or any query");
    expect(sentPassword()).toBe(false);
    const checked = root === "system" ? "because PGSSLROOTCERT is system" : root === "none" ? "a public certificate authority in Node's built-in list" : "the root certificate file from PGSSLROOTCERT";
    expect(row.evidence).toContain(checked);
    if (root === "match" || root === "mismatch") expect(row.evidence).toContain(mode === "verify-full" ? "sslmode verify-full" : "sslmode verify-ca");
    // Its fix can clear the refusal: it names the file and the variables the cell turned on.
    expect(row.fix).toContain("PGSSLROOTCERT");
    expect(row.fix).toContain("unsets PGSSLMODE");
  });

  // psql is run asynchronously: this process is the listener, and a blocked event loop would never answer it.
  it.skipIf(!psqlOnPath).each(cells)("psql, same environment (skipped, disclosed, where psql is not on PATH): PGSSLMODE='%s', root file %s, %s-signed server", async (mode, root, server) => {
    await start({ tls: fixtures.servers[server] });
    const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: home, PGCONNECT_TIMEOUT: "5" };
    if (mode !== "") env.PGSSLMODE = mode;
    const file = rootFile(root, server);
    if (file) env.PGSSLROOTCERT = file;
    await execFileAsync("psql", [`host=127.0.0.1 port=${wire!.port} user=${ROLE} dbname=postgres`, "-w", "-X", "-c", "select 1"], { env, timeout: 15_000 }).catch(() => undefined);
    // The listener says what arrived; a refused or failed sign-in is a non-zero exit and is not itself the result.
    expect(sentStartup()).toBe(libpqSendsStartup(mode, root));
  });
});

// 365-R1-4: the validate-connected gate opens a session of its own to read extensions, before the scan runs.
describe("the live-corpus gate honours PGSSLMODE on its own session (GitLab #2261)", () => {
  async function runGate(): Promise<{ code: number | undefined; out: string }> {
    const path = fileURLToPath(new URL("./validate-connected.ts", import.meta.url));
    // GitLab #2272: the gate reads the connection string start() put in SUPABASE_LOCAL_DB_URL; --db refuses a password.
    process.argv = ["node", path, "--rest-url", "http://127.0.0.1:1/rest/v1"];
    const written: string[] = [];
    vi.mocked(console.log).mockImplementation((...args: unknown[]) => { written.push(args.join(" ")); });
    vi.mocked(console.error).mockImplementation((...args: unknown[]) => { written.push(args.join(" ")); });
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("fetch failed"); }));
    class Exit extends Error { constructor(readonly code: number | undefined) { super(`exit ${code}`); } }
    vi.mocked(process.exit).mockImplementation(((code?: number) => { throw new Exit(code); }) as never);
    try {
      await import("./validate-connected.js");
      return { code: undefined, out: written.join("\n") };
    } catch (e) {
      if (e instanceof Exit) return { code: e.code, out: written.join("\n") };
      throw e;
    } finally {
      vi.unstubAllGlobals();
    }
  }

  it("under PGSSLMODE=require against a server without TLS it sends no password, and reports the TLS refusal as the cause, not detector misses", async () => {
    await start();
    vi.stubEnv("PGSSLMODE", "require");
    const { code, out } = await runGate();
    expect(sentStartup()).toBe(false);
    expect(sentPassword()).toBe(false);
    expect(code).toBe(2);
    expect(out).toContain("UNAVAILABLE: ");
    expect(out).toContain("did not give the TLS the session must use");
    expect(out).not.toContain("NOT caught by any rule");
    expect(out).not.toContain("VENUE local      — connected");
  });

  it("control: with no PGSSLMODE the gate's own session signs in in the clear", async () => {
    await start();
    await runGate();
    expect(sentStartup()).toBe(true);
  });
});

// GitLab #2359 (operator ruling 2026-11-28): a host written as a numeric IPv4 address in any form but four plain decimal
// numbers is dialled as one address and certificate-checked as another (the OS resolver reads 0177.0.0.1 as 177.0.0.1; the
// certificate check reads it as 127.0.0.1), so it is refused before any connection, whatever TLS is asked for.
//
// SAFETY: a spelling such as 0177.0.0.1 is dialled as a PUBLIC address on this OS, and as another one elsewhere (glibc reads
// a leading zero as octal). So these cases never let a socket connect: Socket.prototype.connect, the one call every
// net.connect and tls.connect ends in, is replaced by a recorder that throws, and every case asserts it was not reached
// for the database. With the refusal removed the cases fail on that assertion, and nothing is dialled.
describe("a numeric host that is not plain dotted-decimal is refused before any connection (GitLab #2359)", () => {
  let dialled: string[];
  beforeEach(() => {
    dialled = [];
    vi.spyOn(NetSocket.prototype, "connect").mockImplementation(function (this: unknown, ...args: unknown[]) {
      dialled.push(JSON.stringify(args));
      (this as NetSocket).destroy(Object.assign(new Error("blocked by the #2359 test: no socket may be opened"), { code: "ECONNREFUSED" }));
      return this;
    } as never);
  });
  const SPELLINGS = ["0127.0.0.1", "0177.0.0.1", "010.0.0.1", "127.000.000.001", "127.1", "0x7f.0.0.1", "0x7f000001", "2130706433", "017700000001", "127.0.0.1."];
  const dialledForDatabase = (): string[] => dialled.filter((call) => call.includes(String(wire!.port)));
  type Form = "url" | "url-list" | "host-keyword" | "pghost";
  const FORMS: readonly Form[] = ["url", "url-list", "host-keyword", "pghost"];
  async function configure(form: Form, host: string): Promise<void> {
    await start({ tls: fixtures.servers.private });
    const port = wire!.port;
    if (form === "url") vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@${host}:${port}/postgres`);
    if (form === "url-list") vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@localhost:${port},${host}:${port}/postgres`);
    if (form === "host-keyword") vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@localhost:${port}/postgres?host=${encodeURIComponent(host)}`);
    if (form === "pghost") {
      vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql:///postgres?user=${ROLE}&password=${PASSWORD}&port=${port}`);
      vi.stubEnv("PGHOST", host);
    }
  }
  const cases = SPELLINGS.flatMap((host) => FORMS.flatMap((form) => [[host, form, ""], [host, form, "verify-full"]] as const));

  it.each(cases)("the scan, host %s through the %s form, PGSSLMODE='%s'", async (host, form, mode) => {
    await configure(form, host);
    if (mode) {
      vi.stubEnv("PGSSLMODE", mode);
      vi.stubEnv("PGSSLROOTCERT", fixtures.servers.private.match);
    }
    const { findings, failure } = await runScan();
    expect(dialledForDatabase()).toEqual([]);
    expect(wire!.connections).toBe(0);
    expect(sentPassword()).toBe(false);
    // The driver reads no host from a `host=` query parameter: it sends it as a server setting, which the scan already
    // refuses before any connection, so that form never gets as far as a host to spell.
    if (form === "host-keyword") {
      expect(failure).toContain("`host` parameter");
      return;
    }
    expect(failure).toBeUndefined();
    const row = findings!.find((f) => f.id === "SB-SESSION-TLS-00")!;
    expect(row).toBeDefined();
    expect(row.category).toBe("Coverage");
    expect(row.title).toContain("a form the scan will not dial");
    expect(row.title).not.toContain("TLS");
    expect(row.evidence).toContain(`host ${form === "url-list" ? "2 of 2" : "1 of 1"}: a numeric IPv4 address not written as four plain decimal numbers`);
    expect(row.evidence).not.toContain(`\`${host}\``);
    expect(row.evidence).toContain("HOST_NOT_CANONICAL_IPV4");
    expect(row.evidence).not.toContain("PGSSLMODE");
    expect(row.fix).toContain("127.0.0.1");
    expect(JSON.stringify(findings)).not.toContain(PASSWORD);
    expect(JSON.stringify(findings)).not.toContain(ROLE);
  });

  it("the row is in the assembled report, whole, as the other session refusals are", async () => {
    await configure("url-list", "0177.0.0.1");
    const { findings } = await runScan();
    expect(dialledForDatabase()).toEqual([]);
    const doc = { meta: RENDER_META, findings } as FindingsDocument;
    const html = buildHtml(doc);
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    expect(html).toContain(esc("The local scan did not read your database."));
    expect(html).toContain(esc("(the host is identified by its position and the reason only, never by its text): host 2 of 2: a numeric IPv4 address not written as four plain decimal numbers"));
    expect(html).toContain(esc("or with the host named, reads the database, and this row is absent"));
  });

  it("names every refused host of a list, and not the ones it accepts", async () => {
    await start({});
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@127.0.0.1:${wire!.port},0127.0.0.1:${wire!.port},db1:${wire!.port},127.1:${wire!.port}/postgres`);
    const { findings } = await runScan();
    expect(dialledForDatabase()).toEqual([]);
    const row = findings!.find((f) => f.id === "SB-SESSION-TLS-00")!;
    expect(row.evidence).toContain("host 2 of 4: a numeric IPv4 address not written as four plain decimal numbers; host 4 of 4: a numeric IPv4 address not written as four plain decimal numbers");
    expect(row.evidence).not.toContain("host 1 of 4");
    expect(row.evidence).not.toContain("host 3 of 4");
  });

  it("control: a canonical IPv4 host is not refused and is dialled", async () => {
    vi.mocked(NetSocket.prototype.connect).mockRestore();
    await start({}, "", ["127.0.0.1"]);
    const { failure } = await runScan();
    expect(failure).toContain("password authentication failed");
    expect(wire!.connections).toBeGreaterThan(0);
  });


  // 371-S1-1: the resolver folds Unicode into ASCII before it looks a host up, so the host is judged as written and refused if
  // it holds anything but printable ASCII. Reached through a host list in the URL and through PGHOST, the two routes the
  // driver hands a raw non-ASCII host through (a single URL host stays percent-encoded and never resolves).
  const UNICODE: readonly string[] = [
    "０１７７．０．０．１", "0177。0。0。1", "0177｡0｡0｡1", "0177。0.0.1",
    "0177.0.0.1​", "0177.0.0.1­", "01­77.0.0.1", "٠١٧٧.0.0.1", "०१७७.0.0.1",
    "①②⑦.0.0.1", "127․0.0.1", "127﹒0.0.1", "0177.0.0.1 ", "0177.0.0.1 ", " 0177.0.0.1", "0177.0.0.1\t",
    "0177.0.0.1\n", "0177.0.0.1\0", "﻿0177.0.0.1", "127.0.0.1́", "db1​", "münchen.example",
  ];
  const unicodeCases = UNICODE.flatMap((host) => (["url-list", "pghost"] as const).filter((form) => form === "url-list" || !host.includes("\0")).map((form) => [JSON.stringify(host), form, host] as const));
  it.each(unicodeCases)("the scan, host %s through the %s form, is refused before any connection", async (_shown, form, host) => {
    await start({ tls: fixtures.servers.private });
    const port = wire!.port;
    if (form === "url-list") vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@localhost,${encodeURIComponent(host)}/postgres?port=${port}`);
    else {
      vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql:///postgres?user=${ROLE}&password=${PASSWORD}&port=${port}`);
      vi.stubEnv("PGHOST", host);
    }
    const { findings, failure } = await runScan();
    expect(failure).toBeUndefined();
    expect(dialledForDatabase()).toEqual([]);
    expect(wire!.connections).toBe(0);
    expect(sentPassword()).toBe(false);
    const row = findings!.find((f) => f.id === "SB-SESSION-TLS-00")!;
    expect(row).toBeDefined();
    expect(row.evidence).toContain("HOST_NOT_CANONICAL_IPV4");
    // 371-S2-1: the host is named by position and reason, so no character of it (invisible, look-alike or control) is in the deliverable.
    expect(row.evidence).toContain(`host ${form === "url-list" ? "2 of 2" : "1 of 1"}: a `);
    for (const c of [...host].filter((ch) => ch.charCodeAt(0) > 0x7f || ch.charCodeAt(0) < 0x20)) expect(JSON.stringify(findings)).not.toContain(c);
    expect(JSON.stringify(findings)).not.toContain(PASSWORD);
  });


  // 371-S2-1, 371-R3-1: the driver cuts the host list at the FIRST `@` of the authority and the password at the LAST, so a password
  // with an unencoded `@` beside a host LIST puts a piece of itself in the list. Such a string is refused up front with a message
  // that quotes nothing from it; and no refusal names a host by its text. FAKE passwords only. Every substring of length 3 or
  // more of the password, typed and decoded, must be absent from the findings, the rendered report, stdout and stderr.
  // `refused`: which up-front refusal the string meets, if any. GitLab #2366: a slash is refused by the same check.
  const LEAKS: readonly (readonly [string, string, "list" | "delimiter" | false])[] = [
    ["an unencoded @", "Zq7vXk9@pwTail", "list"],
    ["an unencoded @ and a comma", "Zq7vX,k9@pwTail", "list"],
    ["a non-ASCII character after an @", "Zq7vXk9@swörd", "list"],
    ["a numeric-looking tail after an @ and a comma", "Zq7vXk9@0177,xTail", "list"],
    ["a space after an @", "Zq7vXk9@pw Tail", "list"],
    ["a colon", "Zq7vXk9:pwTail", false],
    ["a slash", "Zq7vXk9/pwTail", "delimiter"],
    ["a percent-encoded @", "Zq7vXk9%40pwTail", false],
    ["a non-ASCII character", "Zq7väXk9pwTail", false],
  ];
  it.each(LEAKS)("a password with %s leaves no part of itself in the findings, the report, stdout or stderr", async (_label, password, refused) => {
    const printed: string[] = [];
    vi.mocked(console.log).mockImplementation((...args: unknown[]) => { printed.push(args.join(" ")); });
    await start({ tls: fixtures.servers.private });
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${password}@localhost,db2/postgres?port=${wire!.port}`);
    const { findings, failure } = await runScan();
    expect(dialledForDatabase()).toEqual([]);
    expect(wire!.connections).toBe(0);
    if (refused) {
      expect(findings).toBeUndefined();
      expect(failure).toContain(refused === "list" ? "lists several hosts and holds more than one unencoded `@`" : "holds an unencoded `@` after a `/`, `?` or `#`");
      expect(failure).toContain(refused === "list" ? "%40" : "%2F");
    }
    const doc = findings ? ({ meta: RENDER_META, findings } as FindingsDocument) : undefined;
    const everything = [failure ?? "", JSON.stringify(findings ?? []), doc ? buildHtml(doc) : "", ...printed, ...lastErrors].join("\n").replaceAll(String(wire!.port), "<port>");
    let decoded = password;
    try { decoded = decodeURIComponent(password); } catch { /* typed form only */ }
    for (const form of new Set([password, decoded])) {
      for (let i = 0; i + 3 <= form.length; i++) for (let n = 3; i + n <= form.length; n++) {
        expect(everything.includes(form.slice(i, i + n)), `a ${n}-character part of the password, at ${i}, is in the output`).toBe(false);
      }
    }
  });

  // 371-R3-1: a single host with a raw `@` in the password reads as on main (the driver takes its one host after the LAST `@`),
  // so it is not refused: the scan goes on to dial `localhost`, never a piece of the password, and no part of the password is
  // in any output.
  const SINGLE: readonly (readonly [string, string])[] = [
    ["a raw @", "Zq7vXk9@pwTail"],
    ["a raw @ and a non-ASCII character", "Zq7vXk9@swörd"],
    ["a raw @ and a numeric-looking tail", "Zq7vXk9@0177Tail"],
    ["a raw @ and a space", "Zq7vXk9@pw Tail"],
    ["two raw @ and a numeric-looking tail", "Zq7vXk9@0177@pwTail"],
  ];
  it.each(SINGLE)("a single host with a password holding %s is not refused, dials only localhost, and leaves no part of the password in any output", async (_label, password) => {
    const printed: string[] = [];
    vi.mocked(console.log).mockImplementation((...args: unknown[]) => { printed.push(args.join(" ")); });
    await start({ tls: fixtures.servers.private });
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${password}@localhost:${wire!.port}/postgres`);
    const { findings, failure } = await runScan();
    // Not refused: no SB-SESSION-TLS-00 host row and no overlap error; the scan reached the (stubbed) dial of the one host.
    expect(findings?.some((f) => f.id === "SB-SESSION-TLS-00" && f.evidence.includes("HOST_NOT_CANONICAL_IPV4"))).not.toBe(true);
    expect(failure ?? "").not.toContain("unencoded `@`");
    expect(dialledForDatabase().length).toBeGreaterThan(0);
    for (const call of dialledForDatabase()) expect(call).toContain("localhost");
    const everything = [failure ?? "", JSON.stringify(findings ?? []), ...printed, ...lastErrors, ...dialled.map((call) => call.replace(/^\[\d+,/, "["))].join("\n").replaceAll(String(wire!.port), "<port>");
    for (let i = 0; i + 3 <= password.length; i++) for (let n = 3; i + n <= password.length; n++) {
      expect(everything.includes(password.slice(i, i + n)), `a ${n}-character part of the password, at ${i}, is in the output`).toBe(false);
    }
  });

  it("the validate-connected gate stops at the same place and says why, not that the TLS was the cause", async () => {
    await configure("url", "0177.0.0.1");
    const path = fileURLToPath(new URL("./validate-connected.ts", import.meta.url));
    process.argv = ["node", path, "--rest-url", "http://127.0.0.1:1/rest/v1"];
    const written: string[] = [];
    vi.mocked(console.log).mockImplementation((...args: unknown[]) => { written.push(args.join(" ")); });
    vi.mocked(console.error).mockImplementation((...args: unknown[]) => { written.push(args.join(" ")); });
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("fetch failed"); }));
    class Exit extends Error { constructor(readonly code: number | undefined) { super(`exit ${code}`); } }
    vi.mocked(process.exit).mockImplementation(((code?: number) => { throw new Exit(code); }) as never);
    let code: number | undefined;
    try { await import("./validate-connected.js"); } catch (e) { if (!(e instanceof Exit)) throw e; code = e.code; } finally { vi.unstubAllGlobals(); }
    const out = written.join("\n");
    expect(code).toBe(2);
    expect(dialledForDatabase()).toEqual([]);
    expect(out).toContain("names a host in a form the scan will not dial");
    expect(out).not.toContain("did not give the TLS");
    expect(out).not.toContain(PASSWORD);
  });

  it("detect-deeper's own session refuses it before any socket too", async () => {
    const { withReadOnlySession } = await import("./detect-deeper.js");
    await expect(withReadOnlySession(`postgresql://${ROLE}:${PASSWORD}@0177.0.0.1:5432/postgres`, async () => 1)).rejects.toThrow(/host 1 of 1: a numeric IPv4 address not written as four plain decimal numbers in the host list \(the connection string or PGHOST\)/);
    expect(dialled).toEqual([]);
  });
});

// GitLab #2366: the driver ends the authority at the first `/` or `?` (the URL parser at a `#` too), so a user name or
// password holding one of them put what came before it in the host and port: the scan looked the password's text up in
// DNS, dialled it, and showed it in the connection error. Such a string is refused before any host is read, by the check
// every session shares (passwordReadAsHost), with a message that quotes nothing from it. DNS lookups are recorded and
// failed and socket connects recorded, so nothing here leaves the loopback interface; FAKE passwords only. Every
// substring of length 3 or more of the password, typed and decoded, must be absent from the findings, the rendered
// report, stdout and stderr.
describe("a user name or password holding an unencoded /, ? or # is refused before any host is read (GitLab #2366)", () => {
  let lookups: string[];
  let dials: string[];
  beforeEach(() => {
    lookups = [];
    dials = [];
    // An IP literal (the listener's own `listen` passes one through dns.lookup) sends no resolver query, so it goes to
    // the real lookup unrecorded; every name is recorded and fails at once.
    const real = dns.lookup;
    vi.spyOn(dns, "lookup").mockImplementation(((host: string, options: unknown, callback?: unknown) => {
      if (isIP(host) !== 0) return (real as unknown as (...args: unknown[]) => void)(host, options, callback);
      lookups.push(host);
      const cb = (typeof options === "function" ? options : callback) as (e: Error | null) => void;
      process.nextTick(cb, Object.assign(new Error("getaddrinfo ENOTFOUND (no lookup leaves the #2366 test)"), { code: "ENOTFOUND" }));
    }) as never);
    const connect = NetSocket.prototype.connect;
    vi.spyOn(NetSocket.prototype, "connect").mockImplementation(function (this: NetSocket, ...args: unknown[]) {
      dials.push(JSON.stringify(args));
      return (connect as (...a: unknown[]) => NetSocket).apply(this, args);
    } as never);
  });
  // The REST probe's dial to 127.0.0.1:1 (the `--rest-url` every case gives) is not a database connection.
  const databaseDials = (): string[] => dials.filter((call) => !/"port":"?1"?[,}]/.test(call));

  const REFUSAL = "holds an unencoded `@` after a `/`, `?` or `#`";
  const PASSWORDS: readonly (readonly [string, string])[] = [
    ["a / after digits and a comma", "5433,fkzdb/xq"],
    ["a / before a comma-separated tail", "5433/Xk9,qwTlz"],
    ["a ? before a comma-separated tail", "5433?Xk9,qwTlz"],
    ["a # before a comma-separated tail", "5433#Xk9,qwTlz"],
    ["a / with no digits ahead of it", "Zq7v/Xk9,qwTlz"],
    ["an @ and then a # (the issue's note of 2026-11-28)", "fk7@pwfrg#xTlz"],
  ];
  const connection = (password: string): string => `postgresql://${ROLE}:${password}@localhost:${wire!.port}/postgres`;
  const expectNoPart = (password: string, everything: string): void => {
    let decoded = password;
    try { decoded = decodeURIComponent(password); } catch { /* typed form only */ }
    for (const form of new Set([password, decoded])) {
      for (let i = 0; i + 3 <= form.length; i++) for (let n = 3; i + n <= form.length; n++) {
        expect(everything.includes(form.slice(i, i + n)), `a ${n}-character part of the password, at ${i}, is in the output`).toBe(false);
      }
    }
  };

  it.each(PASSWORDS)("the scan, a password with %s: no lookup, no connection, and no part of the password in any output", async (_label, password) => {
    const printed: string[] = [];
    vi.mocked(console.log).mockImplementation((...args: unknown[]) => { printed.push(args.join(" ")); });
    await start();
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", connection(password));
    const { findings, failure } = await runScan();
    expect(lookups).toEqual([]);
    expect(databaseDials()).toEqual([]);
    expect(wire!.connections).toBe(0);
    expect(findings).toBeUndefined();
    expect(failure).toContain(REFUSAL);
    for (const encoding of ["%2F", "%3F", "%23"]) expect(failure).toContain(encoding);
    const doc = findings ? ({ meta: RENDER_META, findings } as FindingsDocument) : undefined;
    expectNoPart(password, [failure ?? "", JSON.stringify(findings ?? []), doc ? buildHtml(doc) : "", ...printed, ...lastErrors].join("\n").replaceAll(String(wire!.port), "<port>"));
  });

  it("control: the same password percent-encoded is not refused, and the scan looks its one host up", async () => {
    await start();
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", connection(encodeURIComponent("5433#Xk9,qwTlz")));
    const { failure } = await runScan();
    expect(failure ?? "").not.toContain(REFUSAL);
    expect(lookups).toEqual(["localhost"]);
  });

  it.each(PASSWORDS)("the validate-connected gate, a password with %s in SUPABASE_LOCAL_DB_URL: refused the same way", async (_label, password) => {
    await start();
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", connection(password));
    const path = fileURLToPath(new URL("./validate-connected.ts", import.meta.url));
    process.argv = ["node", path, "--rest-url", "http://127.0.0.1:1/rest/v1"];
    const written: string[] = [];
    vi.mocked(console.log).mockImplementation((...args: unknown[]) => { written.push(args.join(" ")); });
    vi.mocked(console.error).mockImplementation((...args: unknown[]) => { written.push(args.join(" ")); });
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("fetch failed"); }));
    class Exit extends Error { constructor(readonly code: number | undefined) { super(`exit ${code}`); } }
    vi.mocked(process.exit).mockImplementation(((code?: number) => { throw new Exit(code); }) as never);
    let code: number | undefined;
    try { await import("./validate-connected.js"); } catch (e) { if (!(e instanceof Exit)) throw e; code = e.code; } finally { vi.unstubAllGlobals(); }
    const out = written.join("\n");
    expect(code).toBe(2);
    expect(lookups).toEqual([]);
    expect(databaseDials()).toEqual([]);
    expect(wire!.connections).toBe(0);
    expect(out).toContain(REFUSAL);
    expect(out).toContain("stopped before any connection");
    expect(out).not.toContain("Bring the stack up");
    expectNoPart(password, out.replaceAll(String(wire!.port), "<port>"));
  });

  it.each(PASSWORDS)("detect-deeper's session, a password with %s: refused the same way", async (_label, password) => {
    await start();
    const { withReadOnlySession } = await import("./detect-deeper.js");
    const failure = await withReadOnlySession(connection(password), async () => 1).then(() => undefined, (e: unknown) => e as Error);
    expect(lookups).toEqual([]);
    expect(dials).toEqual([]);
    expect(wire!.connections).toBe(0);
    expect(failure?.message).toContain(REFUSAL);
    expectNoPart(password, (failure?.message ?? "").replaceAll(String(wire!.port), "<port>"));
  });
});
