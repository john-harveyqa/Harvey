// GitLab #2261 (operator ruling 2026-11-27): the scan's own database session honours PGSSLMODE, at least as strictly as
// the connection string, and refuses before the password is sent when the server does not give it that TLS.
//
// The scan CLI and the validate-connected gate run in-process, their real entry points, with the real database driver,
// against a local listener that stands in for a PostgreSQL server: by default one without TLS, which answers the SSL
// request with `N`, as such a server does, and asks any client that goes on to sign in in the clear for its password.
// The listener records every byte it receives, so the claim "no password was sent" is read from the wire, not from the
// scan's own report. Fake credentials only; nothing here leaves the loopback interface or a Unix socket under /tmp.
import { execFile, execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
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

interface Wire { received: Buffer[]; startupViaTls: boolean[]; server: Server; port: number }
interface Behaviour {
  // A Unix socket in a short directory under /tmp (the path limit is about 100 characters), not a TCP port.
  socketDir?: string;
  // A server with TLS: `S` to the SSL request, then a handshake with this throwaway key and certificate.
  tls?: { key: string; cert: string };
  // Answers the SSL request with a byte that is neither `S` nor `N`, then stays silent.
  garbage?: boolean;
  // Completes TLS, reads the startup message and the password, and then says nothing.
  stallAfterPassword?: boolean;
}
let wire: Wire | undefined;
let outDir: string;
let home: string;
const scratch: string[] = [];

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
        if (!behaviour.tls) { socket.write("N"); return; }
        socket.removeListener("data", onFirst);
        socket.write("S");
        const secure = new TLSSocket(socket, { isServer: true, key: behaviour.tls.key, cert: behaviour.tls.cert });
        secure.on("error", () => {});
        secure.on("data", serve(secure));
        return;
      }
      first = false;
      if (behaviour.garbage) { received.push(Buffer.from(chunk)); return; }
      serve(socket)(chunk);
    };
    socket.on("data", onFirst);
  });
  if (behaviour.socketDir) {
    await new Promise<void>((resolve) => server.listen(join(behaviour.socketDir!, ".s.PGSQL.54999"), resolve));
    return { received, startupViaTls, server, port: 54999 };
  }
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { received, startupViaTls, server, port: (server.address() as { port: number }).port };
}

// Starts the listener and points the scan at it; a socket server is named the way libpq names one, PGHOST and PGPORT.
async function start(behaviour: Behaviour = {}, query = ""): Promise<void> {
  wire = await listen(behaviour);
  if (behaviour.socketDir) {
    vi.stubEnv("PGHOST", behaviour.socketDir);
    vi.stubEnv("PGPORT", String(wire.port));
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", "postgresql:///postgres");
  } else {
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@127.0.0.1:${wire.port}/postgres${query}`);
  }
}

// Throwaway certificates for the TLS listeners, made once with the openssl on PATH: a private CA and a server certificate
// it signed, a second CA that signed nothing here, and a self-signed server certificate; both server certificates name
// 127.0.0.1. `match` is the root file that vouches for each server, `other` the one that does not.
interface Fixtures {
  dir: string;
  servers: Record<"private" | "self", { key: string; cert: string; match: string }>;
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
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "self.key", "-out", "self.pem", "-subj", "/CN=127.0.0.1", "-days", "1", "-addext", san);
  const read = (name: string): string => readFileSync(join(dir, name), "utf8");
  return {
    dir,
    servers: {
      private: { key: read("private.key"), cert: read("private.pem"), match: join(dir, "ca.pem") },
      self: { key: read("self.key"), cert: read("self.pem"), match: join(dir, "self.pem") },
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
async function runScan(): Promise<{ findings?: Finding[]; failure?: string }> {
  const path = fileURLToPath(new URL("./scan.ts", import.meta.url));
  const out = join(outDir, "findings.json");
  process.argv = ["node", path, "--supabase", "local", "--out", out, "--rest-url", "http://127.0.0.1:1"];
  const errors: string[] = [];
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

const execFileAsync = promisify(execFile);
const psqlOnPath = ((): string | undefined => { try { return execFileSync("sh", ["-c", "command -v psql"], { encoding: "utf8" }).trim() || undefined; } catch { return undefined; } })();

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
    process.argv = ["node", path, "--db", process.env.SUPABASE_LOCAL_DB_URL!, "--rest-url", "http://127.0.0.1:1/rest/v1"];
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
