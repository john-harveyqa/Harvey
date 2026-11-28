// GitLab #2261 — the TLS the scan's own postgres.js sessions are opened with: the local scan (openReadOnlySession) and the
// validate-connected gate's own read (readLocalExtensions) both come through openTlsSession, so a third copy does not drift.
//
// postgres.js reads PGSSL, not PGSSLMODE, so the operator's PGSSLMODE (and PGSSLROOTCERT) would otherwise reach the
// Splinter child alone. The rule for what the session requires and checks against is sessionTls
// (src/scan/supabase-splinter.ts), which follows libpq. A session that must use TLS is dialled here, not by postgres.js,
// so what happened on the socket is known: the SSL request, its one-byte answer and the handshake are ours, and a failure
// at any of them is a SessionTlsRefused that names its cause. Nothing the client sends, the startup message and the
// password included, leaves before the handshake completes; what stalls after it is postgres.js's own timeout, which is
// not a TLS refusal (365-R2-1).
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { connect, isIP, type Socket } from "node:net";
import { connect as tlsConnect, type ConnectionOptions } from "node:tls";
import { refusedHosts, shownHosts, type SessionTls, sessionTls } from "./supabase-splinter.js";

export type PgClient = ReturnType<typeof import("postgres")>;
type Postgres = typeof import("postgres");

// What the TLS of a session is, in the words the deliverable uses.
function trustWords(tls: SessionTls): string {
  switch (tls.trust) {
    case "none": return `sslmode ${tls.mode}, with no check of the server certificate`;
    case "public": return `sslmode ${tls.mode === "verify-ca" ? "verify-full" : tls.mode}, the server certificate required to chain to a public certificate authority in Node's built-in list`;
    case "system": return "sslmode verify-full because PGSSLROOTCERT is system, the server certificate required to chain to a public certificate authority in Node's built-in list, the nearest equivalent of the system trust store";
    case "file": return `sslmode ${tls.mode}, the server certificate chain checked against the root certificate file from ${tls.file!.source}${tls.mode === "verify-full" ? "" : ", without a host-name check"}`;
  }
}

// The session had to use TLS and did not get it, or could not load the root certificate file it was to check against:
// either way it stopped before any connection or before any credential left.
export class SessionTlsRefused extends Error {
  // `tls` is undefined only at the "host-spelling" stage, which is refused whether or not the session asks for TLS.
  constructor(readonly tls: SessionTls | undefined, readonly errorCode: string, readonly stage: "server" | "root-certificate" | "several-hosts" | "host-spelling" = "server", readonly detail = "") {
    super(stage === "host-spelling"
      ? `the scan's database connection names a host in a form it will not dial, a numeric IPv4 address not written as four plain decimal numbers or a host with a space, control or non-ASCII character (${detail}), which the database driver, its certificate check and the Advisor's PostgreSQL client can each read as a different address, so it made no connection`
      : stage === "server"
      ? `the scan's database session must use TLS (${trustWords(tls!)}) and the TLS connection to the server was not completed (${errorCode})`
      : stage === "root-certificate"
        ? `the scan's database session must check the server certificate against the root certificate file from ${tls!.file!.source}, and that file ${detail}`
        : `the scan's database session must check the server certificate (${trustWords(tls!)}) and the connection string lists several hosts, at least one of them an IP address, so it made no connection`);
  }
  get words(): string { return this.tls ? trustWords(this.tls) : ""; }
}
export const isSessionTlsRefusal = (e: unknown): boolean => e instanceof SessionTlsRefused;

// What the connection string alone gave the driver, as a session TLS.
function fromDriver(driverSsl: unknown): SessionTls | undefined {
  if (!driverSsl) return undefined;
  if (driverSsl === "prefer") return { mode: "prefer", trust: "none" };
  return driverSsl === "require" || driverSsl === "allow" ? { mode: "require", trust: "none" } : { mode: "verify-full", trust: "public" };
}

// The certificates of a root certificate file: refused, with the reason, when it is unreadable or holds none.
function readRootCertificates(tls: SessionTls): string {
  const file = tls.file!;
  let text: string;
  try {
    text = readFileSync(file.path, "utf8");
  } catch (e) {
    throw new SessionTlsRefused(tls, "ROOT_CERTIFICATE_UNREADABLE", "root-certificate", `could not be read (${(e as { code?: string }).code ?? "unreadable"}), so the scan stopped before any connection and sent no credential`);
  }
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length === 0) throw new SessionTlsRefused(tls, "ROOT_CERTIFICATE_EMPTY", "root-certificate", "holds no PEM certificate, so the scan stopped before any connection and sent no credential");
  try {
    for (const block of blocks) new X509Certificate(block);
  } catch {
    throw new SessionTlsRefused(tls, "ROOT_CERTIFICATE_UNPARSABLE", "root-certificate", "holds a certificate that could not be parsed, so the scan stopped before any connection and sent no credential");
  }
  return text;
}

// libpq's checks as Node's TLS options: `file` is a chain check against that file (host name only under verify-full).
function tlsOptions(tls: SessionTls): ConnectionOptions {
  if (tls.trust === "none") return { rejectUnauthorized: false };
  if (tls.trust !== "file") return { rejectUnauthorized: true };
  return { rejectUnauthorized: true, ca: readRootCertificates(tls), ...(tls.mode === "verify-full" ? {} : { checkServerIdentity: () => undefined }) };
}

interface DialOptions { host: string[]; port: number[]; connect_timeout?: number }
const SSL_REQUEST = Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]);

// postgres.js's `socket` option: dials the first host, asks for TLS and completes the handshake before handing the
// socket over, so the driver's own ssl negotiation is off and its first write is the startup message over TLS.
function dialTls(tls: SessionTls, options: ConnectionOptions): (dial: DialOptions) => Promise<Socket> {
  return (dial) => new Promise<Socket>((resolve, reject) => {
    const host = dial.host[0] || "localhost";
    const port = dial.port[0]!;
    const raw = connect({ host, port });
    // 365-R3-1: the TLS stage begins when the server's one-byte answer to the SSL request has been READ. Until then a
    // connect error, a reset, a close or the timer is an ordinary connection error, in the shapes postgres.js gives them
    // (the socket's own error; `CONNECT_TIMEOUT` and `CONNECTION_CLOSED` carrying the address), because nothing says the
    // cause is TLS: an overloaded pooler or a firewall looks exactly like this. After the answer, a refusal is TLS's.
    let stage: "answer" | "handshake" = "answer";
    const plain = (code: string): Error => Object.assign(new Error(`write ${code} ${host}:${port}`), { code, errno: code, address: host, port });
    const fail = (e: Error): void => { clearTimeout(timer); raw.destroy(); reject(e); };
    const refused = (code: string): Error => new SessionTlsRefused(tls, code);
    const timer = dial.connect_timeout
      ? setTimeout(() => fail(stage === "answer" ? plain("CONNECT_TIMEOUT") : refused("TLS_HANDSHAKE_TIMEOUT")), dial.connect_timeout * 1_000)
      : undefined;
    raw.once("error", (e) => fail(stage === "answer" ? e : refused((e as { code?: string }).code ?? "SOCKET_ERROR")));
    raw.once("connect", () => {
      raw.once("close", () => fail(plain("CONNECTION_CLOSED")));
      raw.once("data", (answer: Buffer) => {
        raw.removeAllListeners("close");
        // `N` (no TLS), `E` (an error response) or any other byte: the server was asked for TLS and did not give it.
        if (answer[0] !== 83) return fail(refused(answer[0] === 78 ? "SERVER_HAS_NO_TLS" : "SSL_ANSWER_UNEXPECTED"));
        stage = "handshake";
        // `host` names what the certificate is checked against under verify-full: Node reads it from the options, and
        // from the socket only when the socket carries it, which a socket dialled by IP address does not (MEASURED 2026-11-28:
        // the check ran against `localhost` and refused a certificate that names 127.0.0.1).
        const secure = tlsConnect({ socket: raw, host, ...(isIP(host) ? {} : { servername: host }), ...options });
        secure.once("error", (e) => fail(refused((e as { code?: string }).code ?? "TLS_ERROR")));
        secure.once("secureConnect", () => {
          clearTimeout(timer);
          secure.removeAllListeners("error");
          resolve(Object.assign(secure, { host, port }));
        });
      });
      raw.write(SSL_REQUEST);
    });
  });
}

// A failure of a session postgres.js dialled itself (several hosts): Node's TLS error codes, or the client socket closing
// before the handshake finished. A timeout is never read as TLS here: it is not told apart from one after the handshake.
const TLS_STAGE_ERROR = /^(ERR_SSL_|ERR_TLS_|CERT_|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_(VERIFY_LEAF_SIGNATURE|GET_ISSUER_CERT))/;
function tlsStageFailure(e: unknown): string | undefined {
  const { code, message } = e as { code?: unknown; message?: unknown };
  if (typeof code === "string" && TLS_STAGE_ERROR.test(code)) return code;
  if (typeof message === "string" && message.includes("before secure TLS connection was established")) return typeof code === "string" ? code : "TLS_CLOSED";
  return undefined;
}

const SESSION_OPTIONS = { max: 1, idle_timeout: 5, fetch_types: false };
const isSocket = (path: unknown): boolean => typeof path === "string" && path !== "";

// Opens a client for `connection` at least as strict as the operator's PGSSLMODE and PGSSLROOTCERT, before any connection
// is made (a refusal to load the root certificate file throws here). `driverSsl` is what the connection string alone gave
// the driver: the Splinter child decides its own TLS from that and the environment (splinterConnection), never from this.
// 365-R1-1: libpq ignores sslmode on a Unix socket, where a server never offers TLS, so a socket is left as it is.
export async function openTlsSession(postgres: Postgres, connection: string): Promise<{ sql: PgClient; driverSsl: unknown; tls?: SessionTls }> {
  const first = postgres(connection, SESSION_OPTIONS);
  const resolved = first.options as { ssl?: unknown; path?: unknown; host: string[] };
  const driverSsl = resolved.ssl;
  // GitLab #2359: before any socket, whatever the TLS asked for. The hosts are read as the driver resolved them, so a URL
  // host (single or in a list) and PGHOST are covered; a `host=` query parameter never reaches here, because
  // splinterConnection's earlier guard on the connection string's keywords refuses it. The Advisor child is built from
  // the same hosts after this.
  const misspelt = refusedHosts(resolved.host ?? []);
  if (misspelt.length > 0) {
    await first.end();
    throw new SessionTlsRefused(undefined, "HOST_NOT_CANONICAL_IPV4", "host-spelling", shownHosts(misspelt));
  }
  if (isSocket(resolved.path)) return { sql: first, driverSsl };
  const floor = sessionTls(driverSsl);
  const tls = floor ?? fromDriver(driverSsl);
  if (!tls) return { sql: first, driverSsl };
  if (tls.mode === "prefer") {
    if (!floor) return { sql: first, driverSsl, tls };
    await first.end();
    return { sql: postgres(connection, { ...SESSION_OPTIONS, ssl: "prefer" }), driverSsl, tls };
  }
  // The root certificate file is loaded, and refused if it is unusable, before the first client is let go and before any socket.
  const options = tlsOptions(tls);
  await first.end();
  if (resolved.host.length > 1) {
    // 365-S3-1, narrowed by 365-R4-1: postgres.js's own TLS leaves the server name unset for an IP-address host, so Node
    // checks the certificate against `localhost` and not the address dialled (MEASURED: it accepts a certificate that
    // names only localhost and refuses the one that names the address). For a host NAME it sets the server name, and the
    // check is right, as it was on main. So a host list is refused, before any connection, only where a certificate must
    // be checked and some host in it is an IP address; a list of names goes through postgres.js's own TLS, and plain
    // require (no check) still gets TLS. The hosts are read as the driver resolved them: a bracketed IPv6 literal never
    // reaches here (readOnlyLocalConnection refuses it), an unbracketed one in PGHOST reads as the empty host, which is
    // localhost, and a `hostaddr` keyword is refused by splinterConnection before any connection. Dialling each host in
    // turn was not taken: postgres.js drops the error of a `socket` dialler while another host is left in the list (read
    // from connection.js error() in 3.4.9, not run: the scan would wait), and its target_session_attrs retry rotates
    // hosts through its own state.
    if (tls.trust !== "none" && resolved.host.some((host) => isIP(host) !== 0)) throw new SessionTlsRefused(tls, "SEVERAL_HOSTS", "several-hosts");
    return { sql: postgres(connection, { ...SESSION_OPTIONS, ssl: options }), driverSsl, tls };
  }
  return { sql: postgres(connection, { ...SESSION_OPTIONS, ssl: false, socket: dialTls(tls, options) } as object), driverSsl, tls };
}

// The refusal a failed first query is, if it is the TLS stage of a session that must use TLS.
export function tlsRefusal(sql: PgClient, e: unknown, tls?: SessionTls): SessionTlsRefused | undefined {
  if (e instanceof SessionTlsRefused) return e;
  if (!tls || tls.mode === "prefer" || isSocket((sql.options as { path?: unknown }).path)) return undefined;
  const failure = tlsStageFailure(e);
  return failure ? new SessionTlsRefused(tls, failure) : undefined;
}
