// GitLab #2261 — the TLS the scan's own postgres.js sessions are opened with: the local scan (openReadOnlySession) and the
// validate-connected gate's own read (readLocalExtensions) both come through openTlsSession, so a third copy does not drift.
// GitLab #2344: so do detect-deeper (withReadOnlySession) and pii-classify's live run (tools/pii-classify.mjs); the capacity
// collector, which hands the driver explicit options rather than a connection string, dials through sessionDialer. Every
// file that loads postgres.js is held to this by src/database-connection-sites.test.ts.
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
import { refusedHosts, type SessionTls, sessionTls } from "./supabase-splinter.js";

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
      ? `the scan's database connection names a host in a form it will not dial (${detail}), which the database driver, its certificate check and the Advisor's PostgreSQL client can each read as a different address, so it made no connection`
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

const SSL_REQUEST = Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]);

// One socket to one host (or one Unix socket `path`), ready for the startup message: what every Harvey database session
// puts on the wire goes through here (GitLab #2344). `signal` lets a caller that gives up destroy a dial still in flight.
type HostDial = (target: { host: string; port: number } | { path: string }, connectTimeoutSeconds: number | undefined, signal?: AbortSignal) => Promise<Socket>;

const plainError = (code: string, where: string, address?: string, port?: number): Error => Object.assign(new Error(`write ${code} ${where}`), { code, errno: code, ...(address === undefined ? {} : { address, port }) });

// Connects and hands the socket over as it is: no TLS, or a Unix socket, where libpq ignores sslmode.
function dialPlain(target: Parameters<HostDial>[0], connectTimeoutSeconds: number | undefined, signal?: AbortSignal): Promise<Socket> {
  return new Promise<Socket>((resolve, reject) => {
    const where = "path" in target ? target.path : `${target.host}:${target.port}`;
    if (signal?.aborted) return reject(plainError("CONNECT_ABANDONED", where));
    const raw = "path" in target ? connect({ path: target.path }) : Object.assign(connect({ host: target.host, port: target.port }), target);
    const fail = (e: Error): void => { clearTimeout(timer); signal?.removeEventListener("abort", abandon); raw.destroy(); reject(e); };
    const abandon = (): void => fail(plainError("CONNECT_ABANDONED", where));
    signal?.addEventListener("abort", abandon);
    const timer = connectTimeoutSeconds ? setTimeout(() => fail(plainError("CONNECT_TIMEOUT", where)), connectTimeoutSeconds * 1_000) : undefined;
    raw.once("error", fail);
    raw.once("connect", () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abandon);
      raw.removeListener("error", fail);
      resolve(raw);
    });
  });
}

// Asks for TLS and completes the handshake before handing the socket over, so the driver's own ssl negotiation is off
// and its first write is the startup message over TLS. Under `prefer` a server's `N` hands over the plain socket, and
// a failure after the answer is an ordinary connection error, as postgres.js's own `prefer` had it.
function dialTls(tls: SessionTls, options: ConnectionOptions): HostDial {
  return (target, connectTimeoutSeconds, signal) => new Promise<Socket>((resolve, reject) => {
    if ("path" in target) return reject(plainError("TLS_OVER_UNIX_SOCKET", target.path));
    const { host, port } = target;
    if (signal?.aborted) return reject(plainError("CONNECT_ABANDONED", `${host}:${port}`, host, port));
    const raw = connect({ host, port });
    // 365-R3-1: the TLS stage begins when the server's one-byte answer to the SSL request has been READ. Until then a
    // connect error, a reset, a close or the timer is an ordinary connection error, in the shapes postgres.js gives them
    // (the socket's own error; `CONNECT_TIMEOUT` and `CONNECTION_CLOSED` carrying the address), because nothing says the
    // cause is TLS: an overloaded pooler or a firewall looks exactly like this. After the answer, a refusal is TLS's.
    let stage: "answer" | "handshake" = "answer";
    const plain = (code: string): Error => plainError(code, `${host}:${port}`, host, port);
    const fail = (e: Error): void => { clearTimeout(timer); signal?.removeEventListener("abort", abandon); raw.destroy(); reject(e); };
    const abandon = (): void => fail(plain("CONNECT_ABANDONED"));
    signal?.addEventListener("abort", abandon);
    const refused = (code: string): Error => (tls.mode === "prefer" ? plain(code) : new SessionTlsRefused(tls, code));
    const done = (socket: Socket): void => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abandon);
      resolve(Object.assign(socket, { host, port }));
    };
    const timer = connectTimeoutSeconds
      ? setTimeout(() => fail(stage === "answer" ? plain("CONNECT_TIMEOUT") : refused("TLS_HANDSHAKE_TIMEOUT")), connectTimeoutSeconds * 1_000)
      : undefined;
    raw.once("error", (e) => fail(stage === "answer" ? e : refused((e as { code?: string }).code ?? "SOCKET_ERROR")));
    raw.once("connect", () => {
      raw.once("close", () => fail(plain("CONNECTION_CLOSED")));
      raw.once("data", (answer: Buffer) => {
        raw.removeAllListeners("close");
        if (answer[0] === 78 && tls.mode === "prefer") return done(raw);
        // `N` (no TLS), `E` (an error response) or any other byte: the server was asked for TLS and did not give it.
        if (answer[0] !== 83) return fail(refused(answer[0] === 78 ? "SERVER_HAS_NO_TLS" : "SSL_ANSWER_UNEXPECTED"));
        stage = "handshake";
        // `host` names what the certificate is checked against under verify-full: Node reads it from the options, and
        // from the socket only when the socket carries it, which a socket dialled by IP address does not (MEASURED 2026-11-28:
        // the check ran against `localhost` and refused a certificate that names 127.0.0.1).
        const secure = tlsConnect({ socket: raw, host, ...(isIP(host) ? {} : { servername: host }), ...options });
        secure.once("error", (e) => fail(refused((e as { code?: string }).code ?? "TLS_ERROR")));
        secure.once("secureConnect", () => {
          secure.removeAllListeners("error");
          done(secure);
        });
      });
      raw.write(SSL_REQUEST);
    });
  });
}

// GitLab #2344: the TLS a session to a TCP host must use, from the one rule (sessionTls) or, when the operator's
// PGSSLMODE asks for nothing more, from what the connection string asked the driver for.
export function requiredSessionTls(driverSsl: unknown): SessionTls | undefined {
  return sessionTls(driverSsl) ?? fromDriver(driverSsl);
}

// GitLab #2344: the dial every session uses for `tls`. An unusable root certificate file is refused here,
// before any socket.
export function sessionDialer(tls: SessionTls | undefined): HostDial {
  return tls ? dialTls(tls, tlsOptions(tls)) : dialPlain;
}

// Calls `then` once the server has sent its first ReadyForQuery on `socket`, the message that ends a sign-in. Only the
// message framing is read (a type byte and a length); the driver reads the same bytes as before.
function onSignedIn(socket: Socket, then: () => void): void {
  let header = Buffer.alloc(0);
  let skip = 0;
  const read = (chunk: Buffer): void => {
    let at = 0;
    while (at < chunk.length) {
      if (skip > 0) {
        const n = Math.min(skip, chunk.length - at);
        skip -= n;
        at += n;
        continue;
      }
      const piece = chunk.subarray(at, at + 5 - header.length);
      header = Buffer.concat([header, piece]);
      at += piece.length;
      if (header.length < 5) return;
      if (header[0] === 0x5a) {
        socket.removeListener("data", read);
        then();
        return;
      }
      skip = header.readUInt32BE(1) - 4;
      header = Buffer.alloc(0);
    }
  };
  socket.on("data", read);
}

// GitLab #2344: a server that closes the connection before sign-in completes would otherwise be redialled by postgres.js
// with no delay and no limit (MEASURED on main: about 28,000 connections in 40 seconds), and so would a host list on
// which every host fails. This many sockets per host in a row that closed before a sign-in end the session.
const EARLY_CLOSES_PER_HOST = 3;

class SessionClosedBeforeSignIn extends Error {
  readonly code = "CONNECTION_CLOSED_BEFORE_SIGN_IN";
  constructor(readonly closes: number) {
    super(`the database server closed the connection before sign-in completed, ${closes} times in a row, so the session made no further connection (GitLab #2344)`);
  }
}

// 390-S1-1: an error from a host of a LIST names the host by its position, never by its text. A host's text can be a
// piece of the password (371-S2-1), and Node's own errors quote it (`getaddrinfo ENOTFOUND <host>`). A single host's
// errors are left as postgres.js gives them: the driver takes that host from the URL parser, after the last `@`.
const errorCode = (e: unknown): string => {
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === "string" && /^[A-Z0-9_]{1,40}$/.test(code) ? code : "ERROR";
};
function everyHostFailed(failures: { index: number; error: unknown }[], hosts: number): Error {
  const parts = failures.map(({ index, error }) => `host ${index + 1} of ${hosts}: ${errorCode(error)}`);
  return Object.assign(new Error(`the connection failed on every host of the list (${parts.join("; ")})`), { code: errorCode(failures[0]!.error) });
}

// postgres.js's `socket` option. Each call tries the hosts in turn, from the one after the host last handed over, and
// hands over the first socket it gets; when every host fails, the first TLS refusal (or else the first error) is the
// session's error. postgres.js asks again when a socket it was handed closes while its first query waits, and that ask
// is refused once the early closes reach the bound. Errors reach the waiting query only when the driver was given one
// host (a later host would make it drop the error and wait), so openTlsSession gives it the first host alone.
// `signedInNow` is told of each sign-in (sessionMatching reads it).
function boundedDial(targets: Parameters<HostDial>[0][], dial: HostDial, signedInNow?: () => void): (options: { connect_timeout?: number }) => Promise<Socket> {
  let earlyCloses = 0;
  let next = 0;
  const limit = EARLY_CLOSES_PER_HOST * targets.length;
  return async (options) => {
    if (earlyCloses >= limit) throw new SessionClosedBeforeSignIn(earlyCloses);
    const failures: { index: number; error: unknown }[] = [];
    for (let tried = 0; tried < targets.length; tried++) {
      const index = (next + tried) % targets.length;
      try {
        const socket = await dial(targets[index]!, options.connect_timeout);
        // As postgres.js's own host rotation: the next connection starts at the host after this one.
        next = (index + 1) % targets.length;
        let signedIn = false;
        onSignedIn(socket, () => { signedIn = true; earlyCloses = 0; signedInNow?.(); });
        socket.once("close", () => { if (!signedIn) earlyCloses++; });
        return socket;
      } catch (e) {
        failures.push({ index, error: e });
      }
    }
    const tlsRefused = failures.find(({ error }) => error instanceof SessionTlsRefused)?.error;
    if (tlsRefused) throw tlsRefused;
    throw targets.length > 1 ? everyHostFailed(failures, targets.length) : failures[0]!.error;
  };
}

// 390-R1-1: with target_session_attrs and a host list, postgres.js moves to the next host when a server does not match,
// but only while it holds the whole list; given one host (as boundedDial needs), it tears the session down on a
// mismatch. So such a session is opened one host at a time, in order, each signed in with a statement that names
// nothing. A host whose session is torn down (CONNECTION_DESTROYED) right after its sign-in did not match, and so does
// one that fails to connect: the next is tried, as postgres.js and libpq do. Each host keeps the early-close bound, and
// no matching host ends the session with a reason rather than redialling the list without end as postgres.js did.
const SIGN_IN_CHECK_SQL = "select 1";
async function sessionMatching(postgres: Postgres, connection: string, targets: { host: string; port: number }[], dial: HostDial, attrs: string): Promise<PgClient> {
  const failures: { index: number; error: unknown }[] = [];
  let mismatched = 0;
  for (const [index, target] of targets.entries()) {
    let signedIn = false;
    const sql = postgres(connection, { ...SESSION_OPTIONS, ssl: false, host: [target.host], port: [target.port], socket: boundedDial([target], dial, () => { signedIn = true; }) } as object);
    try {
      await sql.unsafe(SIGN_IN_CHECK_SQL);
      return sql;
    } catch (e) {
      await endSession(sql);
      if (signedIn && errorCode(e) === "CONNECTION_DESTROYED") mismatched++;
      else failures.push({ index, error: e });
    }
  }
  const tlsRefused = failures.find(({ error }) => error instanceof SessionTlsRefused)?.error;
  if (tlsRefused) throw tlsRefused;
  if (mismatched === targets.length) {
    throw Object.assign(new Error(`no host of the connection's list of ${targets.length} is a server that target_session_attrs=${attrs} accepts, so the session made no further connection (GitLab #2344)`), { code: "TARGET_SESSION_ATTRS_UNMATCHED" });
  }
  throw everyHostFailed(failures, targets.length);
}

// The connection strings the database driver would read part of the user name or password from as a host or a port,
// which it would then look up, dial and quote in an error. Each reason quotes nothing from the string.
//
// HOST_LIST_TAKES_PASSWORD, 371-S2-1, for every session (390-S1-1): postgres.js takes the host LIST from everything
// after the FIRST `@` of the authority, URI-decoded, and reads it as a list when that text holds a `,`; the password it
// takes from the URL parser, which ends the userinfo at the LAST `@`. With a list and two or more `@`, the part of the
// password after the first `@` is read as a host. Without a `,` the driver takes its one host from the URL parser, so a
// single-host URL with a raw `@` in the user or password reads as written. `%40` is not an `@` here; `%2C` is a `,`
// because the driver decodes before it looks.
//
// USERINFO_HOLDS_DELIMITER, GitLab #2366: the driver ends the authority at the first `/` or `?`, and the URL parser at
// the first `/`, `?` or `#`, so a user name or password holding one of them ends the authority inside itself: what comes
// before it is read as the host and port (MEASURED 2026-11-29 on postgres.js 3.4.9: `u:5433,fakedb/x@h` read the hosts
// `u` and `fakedb` on port 5433, `u:12?c@h` the host `u` on port 12, `u:fk7@pwfrag#xTail@h` the host `pwfrag` with the
// password `fk7`). An `@` after any of the three is how such a string reads, and a string whose `@` belongs to its
// database name or a query parameter reads the same, so it is refused too, with the encoding that makes it unambiguous.
//
// GitLab #2403: the authority is found as the driver finds it, after the first `://` (from the third character when
// there is none), whatever the scheme's spelling or case.
export const PASSWORD_READ_AS_HOST = {
  HOST_LIST_TAKES_PASSWORD: "the connection string lists several hosts and holds more than one unencoded `@` before its path, so the database driver would read part of the password as a host name; write each `@` in the password as %40 and each `,` as %2C",
  USERINFO_HOLDS_DELIMITER: "the connection string holds an unencoded `@` after a `/`, `?` or `#`, so the database driver would read the user name or password ahead of that `@` as a host and port; in the user name and password write each `/` as %2F, each `?` as %3F and each `#` as %23, and write an `@` in a query parameter as %40",
} as const;
export function passwordReadAsHost(connection: string): keyof typeof PASSWORD_READ_AS_HOST | undefined {
  if (connection === "") return undefined; // the driver reads no URL from an empty string
  const rest = connection.slice(connection.indexOf("://") + 3);
  const delimiter = rest.search(/[/?#]/);
  if (delimiter !== -1 && rest.includes("@", delimiter)) return "USERINFO_HOLDS_DELIMITER";
  const authorityEnd = rest.search(/[/?]/);
  const authorityText = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
  if ((authorityText.match(/@/g) ?? []).length < 2) return undefined;
  try {
    return decodeURIComponent(authorityText.slice(authorityText.indexOf("@") + 1)).includes(",") ? "HOST_LIST_TAKES_PASSWORD" : undefined;
  } catch {
    return undefined; // the driver refuses a malformed escape itself
  }
}

// A failure the driver reports from a TLS socket rather than one dialTls refused: Node's TLS error codes, or the client
// socket closing before the handshake finished. (Before GitLab #2344 a host list was dialled by postgres.js's own TLS and
// failed this way; every session is now dialled by dialTls.) A timeout is never read as TLS here: it is not told apart
// from one after the handshake.
const TLS_STAGE_ERROR = /^(ERR_SSL_|ERR_TLS_|CERT_|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_(VERIFY_LEAF_SIGNATURE|GET_ISSUER_CERT))/;
function tlsStageFailure(e: unknown): string | undefined {
  const { code, message } = e as { code?: unknown; message?: unknown };
  if (typeof code === "string" && TLS_STAGE_ERROR.test(code)) return code;
  if (typeof message === "string" && message.includes("before secure TLS connection was established")) return typeof code === "string" ? code : "TLS_CLOSED";
  return undefined;
}

const SESSION_OPTIONS = { max: 1, idle_timeout: 5, fetch_types: false };
const isSocket = (path: unknown): boolean => typeof path === "string" && path !== "";

// GitLab #2344: ends a session within five seconds. postgres.js 3.4.9's end() with no timeout never resolves once the
// server has dropped the connection under a statement (the failed statement stays current; MEASURED 2026-11-29: still
// pending after 3 s), so a bare end() in a `finally` held the run open with its error unreported.
export const endSession = (sql: PgClient): Promise<void> => sql.end({ timeout: 5 });

// Opens a client for `connection` at least as strict as the operator's PGSSLMODE and PGSSLROOTCERT, before any connection
// is made (a refusal to load the root certificate file throws here). `driverSsl` is what the connection string alone gave
// the driver: the Splinter child decides its own TLS from that and the environment (splinterConnection), never from this.
// 365-R1-1: libpq ignores sslmode on a Unix socket, where a server never offers TLS, so a socket is left as it is.
// GitLab #2344: every session is dialled by boundedDial, whatever its TLS, so a server that hangs up before sign-in ends
// the session with a reason. The driver is given the first host alone (see boundedDial), so `resolved`, what the driver
// read from the string before that, is what a caller reads the host list from.
export async function openTlsSession(postgres: Postgres, connection: string): Promise<{ sql: PgClient; driverSsl: unknown; tls?: SessionTls; resolved: Record<string, unknown> }> {
  const readAsHost = passwordReadAsHost(connection);
  if (readAsHost) throw new SessionTlsRefused(undefined, readAsHost, "host-spelling", PASSWORD_READ_AS_HOST[readAsHost]);
  const first = postgres(connection, SESSION_OPTIONS);
  const resolved = first.options as unknown as { ssl?: unknown; path?: unknown; host: string[]; port: number[] } & Record<string, unknown>;
  const driverSsl = resolved.ssl;
  // GitLab #2359: before any socket, whatever the TLS asked for. The hosts are read as the driver resolved them, so a URL
  // host (single or in a list) and PGHOST are covered; a `host=` query parameter never reaches here, because
  // splinterConnection's earlier guard on the connection string's keywords refuses it. The Advisor child is built from
  // the same hosts after this.
  const misspelt = refusedHosts(resolved.host ?? []);
  if (misspelt.length > 0) {
    await first.end();
    throw new SessionTlsRefused(undefined, "HOST_NOT_CANONICAL_IPV4", "host-spelling", misspelt.join("; "));
  }
  if (isSocket(resolved.path)) {
    await first.end();
    const sql = postgres(connection, { ...SESSION_OPTIONS, ssl: false, socket: boundedDial([{ path: resolved.path as string }], dialPlain) } as object);
    return { sql, driverSsl, resolved };
  }
  const tls = requiredSessionTls(driverSsl);
  // The root certificate file is loaded, and refused if it is unusable, before the first client is let go and before any socket.
  const dial = sessionDialer(tls);
  await first.end();
  // 365-S3-1, narrowed by 365-R4-1: a host list is refused, before any connection, where a certificate must be checked and
  // some host in it is an IP address. It was postgres.js's own TLS that checked such a host against `localhost` (MEASURED);
  // since GitLab #2344 each host is dialled by dialTls, which checks against the host dialled, and the refusal is kept as
  // it was reviewed. The hosts are read as the driver resolved them: a bracketed IPv6 literal never reaches here
  // (readOnlyLocalConnection refuses it), an unbracketed one in PGHOST reads as the empty host, which is localhost, and a
  // `hostaddr` keyword is refused by splinterConnection before any connection.
  if (tls && tls.trust !== "none" && resolved.host.length > 1 && resolved.host.some((host) => isIP(host) !== 0)) throw new SessionTlsRefused(tls, "SEVERAL_HOSTS", "several-hosts");
  const targets = resolved.host.map((host, i) => ({ host: host || "localhost", port: resolved.port[i] ?? resolved.port[0]! }));
  const attrs = resolved.target_session_attrs;
  if (typeof attrs === "string" && attrs !== "" && targets.length > 1) {
    return { sql: await sessionMatching(postgres, connection, targets, dial, attrs), driverSsl, ...(tls ? { tls } : {}), resolved };
  }
  const sql = postgres(connection, { ...SESSION_OPTIONS, ssl: false, host: [targets[0]!.host], port: [targets[0]!.port], socket: boundedDial(targets, dial) } as object);
  return { sql, driverSsl, ...(tls ? { tls } : {}), resolved };
}

// The refusal a failed first query is, if it is the TLS stage of a session that must use TLS.
export function tlsRefusal(sql: PgClient, e: unknown, tls?: SessionTls): SessionTlsRefused | undefined {
  if (e instanceof SessionTlsRefused) return e;
  if (!tls || tls.mode === "prefer" || isSocket((sql.options as { path?: unknown }).path)) return undefined;
  const failure = tlsStageFailure(e);
  return failure ? new SessionTlsRefused(tls, failure) : undefined;
}
