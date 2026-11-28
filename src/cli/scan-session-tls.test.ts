// GitLab #2261 (operator ruling 2026-11-27): the scan's own database session honours PGSSLMODE, at least as strictly as
// the connection string, and refuses before the password is sent when the server does not give it that TLS.
//
// The scan CLI runs in-process, its real entry point, with the real database driver, against a local TCP listener that
// stands in for a PostgreSQL server without TLS: it answers the SSL request with `N`, as such a server does, and asks any
// client that goes on to sign in in the clear for its password. The listener records every byte it receives, so the
// claim "no password was sent" is read from the wire, not from the scan's own report. Fake credentials only; nothing
// here leaves the loopback interface.
import { createServer, type Server, type Socket } from "node:net";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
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
let wire: Wire;
let outDir: string;

// A server without TLS: `N` to the SSL request; to a plain startup message, a request for a cleartext password; every
// later byte is recorded and the connection ends, as a server ends one whose first message it does not understand.
async function listen(): Promise<Wire> {
  const received: Buffer[] = [];
  const server = createServer((socket: Socket) => {
    let first = true;
    let asked = false;
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      received.push(Buffer.from(chunk));
      if (first && chunk.equals(SSL_REQUEST)) { first = false; socket.write("N"); return; }
      first = false;
      if (!asked && chunk.includes(Buffer.from(`user\0${ROLE}`))) {
        asked = true;
        socket.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 3]));
        return;
      }
      // The password message (or anything else) is the last thing read: a FATAL 28P01, so the scan's sign-in fails at once.
      const body = Buffer.from("SFATAL\0C28P01\0Mpassword authentication failed\0\0");
      const fatal = Buffer.alloc(5 + body.length);
      fatal.write("E");
      fatal.writeUInt32BE(4 + body.length, 1);
      body.copy(fatal, 5);
      socket.end(fatal);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { received, server, port: (server.address() as { port: number }).port };
}

const argv = process.argv;

beforeEach(async () => {
  wire = await listen();
  outDir = mkdtempSync(join(tmpdir(), "harvey-session-tls-"));
  vi.resetModules();
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
  vi.stubEnv("PGSSLMODE", undefined);
  vi.stubEnv("PGSSLROOTCERT", undefined);
  vi.stubEnv("PGSSL", undefined);
  vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@127.0.0.1:${wire.port}/postgres`);
});

afterEach(async () => {
  process.argv = argv;
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  await new Promise<void>((resolve) => wire.server.close(() => resolve()));
  rmSync(outDir, { recursive: true, force: true });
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

const sentPassword = (): boolean => wire.received.some((chunk) => chunk[0] === 0x70 || chunk.includes(Buffer.from(PASSWORD)));
const sentStartup = (): boolean => wire.received.some((chunk) => chunk.includes(Buffer.from(`user\0${ROLE}`)));

describe("the scan's own session honours PGSSLMODE (GitLab #2261)", () => {
  it("control: with no TLS asked for anywhere, the same server is signed in to in the clear, password and all", async () => {
    await runScan();
    expect(sentStartup()).toBe(true);
    expect(sentPassword()).toBe(true);
  });

  it.each(["require", "verify-ca", "verify-full"])("PGSSLMODE=%s against a server without TLS: an SSL request and nothing else reaches the server, and the deliverable carries the reason", async (mode) => {
    vi.stubEnv("PGSSLMODE", mode);
    const { findings, failure } = await runScan();
    expect(failure).toBeUndefined();

    // On the wire: the SSL request first, then only the handshake the driver started over it; never a startup message
    // (which names the role) or a password message.
    expect(wire.received[0]!.equals(SSL_REQUEST)).toBe(true);
    expect(sentStartup()).toBe(false);
    expect(sentPassword()).toBe(false);

    const row = findings!.find((f) => f.id === "SB-SESSION-TLS-00")!;
    expect(row).toBeDefined();
    expect(row.category).toBe("Coverage");
    expect(row.evidence).toContain(`sslmode ${mode === "require" ? "require" : "verify-full"}`);
    expect(row.evidence).toContain("The scan stopped before it sent a password or any query");
    expect(JSON.stringify(findings)).not.toContain(PASSWORD);
    expect(findings!.some((f) => f.id === "SB-SPLINTER-FAIL-00")).toBe(false);

    // Followed to the assembled document the client reads.
    const doc = { meta: RENDER_META, findings } as FindingsDocument;
    const html = buildHtml(doc);
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    expect(html).toContain(esc("The local scan did not read your database."));
    expect(html).toContain(esc("the stricter of the PGSSLMODE environment variable on the operator machine and the connection string"));
  });

  it("a connection string that asks for TLS is held to it by a weaker PGSSLMODE: the stricter of the two wins", async () => {
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", `postgresql://${ROLE}:${PASSWORD}@127.0.0.1:${wire.port}/postgres?sslmode=require`);
    vi.stubEnv("PGSSLMODE", "allow");
    const { findings } = await runScan();
    expect(wire.received[0]!.equals(SSL_REQUEST)).toBe(true);
    expect(sentStartup()).toBe(false);
    expect(findings!.some((f) => f.id === "SB-SESSION-TLS-00")).toBe(true);
  });

  it.each(["disable", "allow"])("PGSSLMODE=%s asks for nothing a session without TLS lacks: the scan signs in as before", async (mode) => {
    vi.stubEnv("PGSSLMODE", mode);
    await runScan();
    expect(sentStartup()).toBe(true);
  });

  it("PGSSLMODE=prefer tries TLS first and, on a server without it, goes on in the clear, as libpq does", async () => {
    vi.stubEnv("PGSSLMODE", "prefer");
    await runScan();
    expect(wire.received[0]!.equals(SSL_REQUEST)).toBe(true);
    expect(sentStartup()).toBe(true);
  });

  it("a PGSSLMODE libpq would not accept ends the scan before any connection, without echoing the value", async () => {
    vi.stubEnv("PGSSLMODE", "dummy-2261-strict");
    const { findings, failure } = await runScan();
    expect(findings).toBeUndefined();
    expect(failure).toContain("the PGSSLMODE environment variable is not one of disable, allow, prefer, require, verify-ca or verify-full");
    expect(failure).not.toContain("dummy-2261-strict");
    expect(wire.received).toEqual([]);
  });
});
