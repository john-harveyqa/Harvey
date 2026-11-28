// GitLab #2261 (operator ruling 2026-11-27): the scan's own database session honours PGSSLMODE, at least as strictly as
// the connection string, and refuses before the password is sent when the server does not give it that TLS.
//
// The scan CLI and the validate-connected gate run in-process, their real entry points, with the real database driver,
// against a local listener that stands in for a PostgreSQL server: by default one without TLS, which answers the SSL
// request with `N`, as such a server does, and asks any client that goes on to sign in in the clear for its password.
// The listener records every byte it receives, so the claim "no password was sent" is read from the wire, not from the
// scan's own report. Fake credentials only; nothing here leaves the loopback interface or a Unix socket under /tmp.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TLSSocket } from "node:tls";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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

interface Wire { received: Buffer[]; server: Server; port: number }
interface Behaviour {
  // A Unix socket in a short directory under /tmp (the path limit is about 100 characters), not a TCP port.
  socketDir?: string;
  // A server with TLS: `S` to the SSL request, then a handshake with this throwaway key and certificate.
  tls?: { key: string; cert: string };
  // Answers the SSL request with a byte that is neither `S` nor `N`, then stays silent.
  garbage?: boolean;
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
  const server = createServer((socket: Socket) => {
    let first = true;
    let asked = false;
    socket.on("error", () => {});
    const serve = (stream: Socket | TLSSocket) => (chunk: Buffer): void => {
      received.push(Buffer.from(chunk));
      if (!asked && chunk.includes(Buffer.from(`user\0${ROLE}`))) {
        asked = true;
        stream.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 3]));
        return;
      }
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
    return { received, server, port: 54999 };
  }
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { received, server, port: (server.address() as { port: number }).port };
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

// A throwaway self-signed certificate for the TLS listener, made with the openssl on PATH.
function throwawayCertificate(): { key: string; cert: string } {
  const dir = mkdtempSync(join(tmpdir(), "harvey-2261-cert-"));
  scratch.push(dir);
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"), "-subj", "/CN=127.0.0.1", "-days", "1"], { stdio: "ignore" });
  return { key: readFileSync(join(dir, "k.pem"), "utf8"), cert: readFileSync(join(dir, "c.pem"), "utf8") };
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
    expect(html).toContain(esc("the stricter of the PGSSLMODE environment variable on the operator machine and the connection string"));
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

  // 365-S1-1: libpq reads an effective `require` as `verify-ca` when a root certificate file exists, and refuses a server
  // whose certificate does not chain to it. The session does the same: no startup message crosses an untrusted TLS session.
  describe("against a server with TLS and a certificate no root file vouches for", () => {
    it("control: PGSSLMODE=require with no root certificate file completes TLS without checking the certificate, as libpq does", async () => {
      await start({ tls: throwawayCertificate() });
      vi.stubEnv("PGSSLMODE", "require");
      await runScan();
      expect(sentStartup()).toBe(true);
    });

    it.each([
      ["~/.postgresql/root.crt", () => { mkdirSync(join(home, ".postgresql")); writeFileSync(join(home, ".postgresql", "root.crt"), "unrelated"); }],
      ["a PGSSLROOTCERT file", () => { writeFileSync(join(home, "ca.pem"), "unrelated"); vi.stubEnv("PGSSLROOTCERT", join(home, "ca.pem")); }],
    ] as const)("PGSSLMODE=require with %s: the certificate is refused and no startup message or password is sent", async (_label, place) => {
      await start({ tls: throwawayCertificate() });
      vi.stubEnv("PGSSLMODE", "require");
      place();
      const { findings, failure } = await runScan();
      expect(failure).toBeUndefined();
      expect(sentSslRequestFirst()).toBe(true);
      expect(sentStartup()).toBe(false);
      expect(sentPassword()).toBe(false);
      const row = findings!.find((f) => f.id === "SB-SESSION-TLS-00")!;
      expect(row.evidence).toContain("checking the server certificate against the root certificate file that libpq reads under sslmode require");
    });

    it("a connection string's own sslmode=require is held to the same root certificate file", async () => {
      await start({ tls: throwawayCertificate() }, "?sslmode=require");
      mkdirSync(join(home, ".postgresql"));
      writeFileSync(join(home, ".postgresql", "root.crt"), "unrelated");
      const { findings } = await runScan();
      expect(sentStartup()).toBe(false);
      expect(findings!.some((f) => f.id === "SB-SESSION-TLS-00")).toBe(true);
    });
  });

  // A server that answers the SSL request with a byte that is neither `S` nor `N` and says no more: the handshake the
  // driver starts on the plain socket never finishes. Its connect timer is read from PGCONNECT_TIMEOUT.
  it("a server that answers the SSL request with garbage and stays silent ends in the TLS row, not a plain error", async () => {
    await start({ garbage: true });
    vi.stubEnv("PGSSLMODE", "require");
    vi.stubEnv("PGCONNECT_TIMEOUT", "2");
    const { findings, failure } = await runScan();
    expect(failure).toBeUndefined();
    expect(sentStartup()).toBe(false);
    expect(findings!.find((f) => f.id === "SB-SESSION-TLS-00")!.evidence).toContain("TLS_HANDSHAKE_TIMEOUT");
  }, 30_000);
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
