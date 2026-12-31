import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { environmentCredentialValues, hideQuotedValues, redactAdjacentHexTokens, redactSecretsWithoutQuotedValues } from "./secret-redact.js";
import { validateReadinessEnvironmentNames } from "./audit-readiness-authority.js";
import { printedTreeName } from "./client-path-text.js";

interface CapturedReadinessAuthorization {
  value?: unknown;
  parsed: boolean;
  namesValidated: boolean;
  redactionNames: string[];
  redactionValues: string[];
}

/** Read once; validate the whole name set before consulting any associated environment value. */
export function captureReadinessAuthorization(
  path: string | undefined,
  environment: Readonly<Record<string, string | undefined>>,
): CapturedReadinessAuthorization {
  if (!path) return { parsed: true, namesValidated: true, redactionNames: [], redactionValues: [] };
  let value: unknown;
  try { value = JSON.parse(readFileSync(path, "utf8")); }
  catch { return { parsed: false, namesValidated: false, redactionNames: [], redactionValues: [] }; }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { value, parsed: true, namesValidated: false, redactionNames: [], redactionValues: [] };
  }
  const candidate = (value as Record<string, unknown>).approvedEnvNames;
  if (!Array.isArray(candidate)) return { value, parsed: true, namesValidated: false, redactionNames: [], redactionValues: [] };
  let redactionNames: string[];
  try { redactionNames = validateReadinessEnvironmentNames(candidate); }
  catch { return { value, parsed: true, namesValidated: false, redactionNames: [], redactionValues: [] }; }
  const redactionValues = redactionNames.flatMap((name) => {
    const value = Object.hasOwn(environment, name) ? environment[name] : undefined;
    return typeof value === "string" && value !== "" && !value.includes("\0") ? [value] : [];
  });
  return { value, parsed: true, namesValidated: true, redactionNames, redactionValues: [...new Set(redactionValues)].sort((a, b) => b.length - a.length) };
}

function redactCliText(text: string, values: readonly string[]): string {
  let redacted = text;
  for (const value of values) if (value) redacted = redacted.split(value).join("[REDACTED]");
  return redacted;
}

// The boundary does not know which secret-named variables run-audit read, so any such value present in the
// process is redacted wherever it appears in an exception message. The readiness values are not hidden before
// redactSecrets reads the text: it hides them with the pattern rules' matches on the same text (GitLab #2411), and
// hidden first, one that is a credential's anchor (`password`, `Bearer `) let the secret after it print.
function boundaryRedact(text: string, redactionValues: readonly string[], environment: Readonly<Record<string, string | undefined>>): string {
  return redactAdjacentHexTokens(redactSecretsWithoutQuotedValues(text, [...redactionValues, ...environmentCredentialValues(environment)]));
}

// A field that ends inside a connection string's userinfo (`postgres://admin:pw`) is the first half of one.
const UNFINISHED_USERINFO = /([a-z][a-z0-9+.-]*:\/\/)[^\s/@]*$/i;
const FIELD_JOIN = "\u0001";

/**
 * GitLab #1711: the line an unexpected exception becomes at the CLI boundary. It names the error class,
 * its `code`, the phase that was running and the message. The message and code pass through the
 * readiness redaction values, the repository's pattern redactor (URL userinfo of any scheme, PEM keys,
 * JWTs, provider tokens) and the values of secret-bearing environment variables, because an exception
 * message can quote a connection string or a child's stderr. `cause` and the stack are never printed.
 */
export function describeBoundaryFailure(
  error: unknown,
  phase: string,
  redactionValues: readonly string[],
  environment: Readonly<Record<string, string | undefined>> = process.env,
): string {
  // GitLab #2495, 461-S2-1: the split at the join and the span check below are made on main's redaction (the quoted-value
  // pass off). With the pass on, a quoted value that opened in the code and closed in the message swallowed the join, the
  // check was skipped and the message printed a value main hid. The quoted values are hidden on top of each part, read
  // across the join (`quoted`).
  const redact = (text: string): string => boundaryRedact(text, redactionValues, environment);
  const name = error instanceof Error ? error.name : typeof error;
  const rawCode = (error as { code?: unknown } | null)?.code;
  const raw = error instanceof Error ? error.message : String(error);
  // Code and message are redacted as one string: a connection string split across them is still one.
  // If redaction consumed the join, the two pieces are no longer separable and the code is not shown.
  const rawCodeText = typeof rawCode === "string" ? rawCode : "";
  const joined = redact(`${rawCodeText}${FIELD_JOIN}${raw}`).split(FIELD_JOIN);
  let [codeText, messageText] = joined.length === 2 ? joined as [string, string] : ["", joined.join("")];
  // GitLab #2080: a token split across the two fields (`ghp_` in the code, the rest in the message) is whole in
  // neither, and every token pattern stops at the join. The run of non-space text that ends the code and the one that
  // starts the message are redacted as one string; if that hides anything the two runs apart do not, a credential
  // spans the join and both runs are hidden.
  const codeRun = /\S*$/.exec(rawCodeText)![0];
  const messageRun = /^\S*/.exec(raw)![0];
  if (joined.length === 2 && codeRun && messageRun && redact(`${codeRun}${messageRun}`) !== `${redact(codeRun)}${redact(messageRun)}`) {
    codeText = codeText.replace(/\S*$/, "[REDACTED]");
    messageText = messageText.replace(/^\S*/, "[REDACTED]");
  }
  // 461-S3-1: main's unfinished-userinfo rule and the message's cut are applied to main's redaction too; run after the
  // quoted values were hidden, the rule lost the `scheme://` a hidden value ran into and the userinfo after it printed,
  // and the cut, made on a message the hiding had shortened, showed text past main's cut. The cut keeps the message up
  // to where its collapsed form reaches 600 characters, with the dropped rest one marker, so the pieces still line up
  // with the raw text when the quoted values are hidden on top; the marker becomes the ellipsis.
  codeText = codeText.replace(UNFINISHED_USERINFO, "$1[REDACTED]");
  messageText = messageText.replace(UNFINISHED_USERINFO, "$1[REDACTED]");
  const collapse = (text: string): string => text.replace(/\s+/g, " ").trim();
  const cut = collapse(messageText).length > 600;
  if (cut) messageText = `${messageText.slice(0, collapsedCut(messageText, 600))}[REDACTED]`;
  const whole = `${rawCodeText}${FIELD_JOIN}${raw}`;
  if (joined.length === 2) {
    codeText = hideQuotedValues(codeText, rawCodeText, whole);
    messageText = hideQuotedValues(messageText, raw, whole, rawCodeText.length + FIELD_JOIN.length);
  } else {
    messageText = hideQuotedValues(messageText, whole);
  }
  const code = typeof rawCode === "string" && collapse(codeText) ? ` [${collapse(codeText)}]` : "";
  const shown = cut ? `${messageText.slice(0, -"[REDACTED]".length).replace(/\s+/g, " ").trimStart()}…` : collapse(messageText);
  return `AUDIT FAIL — ${hideQuotedValues(redact(name), name)}${code} during ${phase}${shown ? `: ${shown}` : ""}`;
}

// Where `text` ends when its collapsed form (whitespace runs one space, trimmed) is cut to `limit` characters: main's
// `message.slice(0, limit)`, as an index into the text before collapsing. A cut inside a `[REDACTED]` marker moves to its
// start, so the text kept is a redaction of the raw text the quoted values are read in.
function collapsedCut(text: string, limit: number): number {
  let count = 0;
  let end = text.length;
  for (let i = text.length - text.trimStart().length; i < text.length; i++) {
    if (/\s/.test(text[i]!) && /\s/.test(text[i - 1] ?? "")) continue;
    if (++count === limit) {
      end = i + 1;
      break;
    }
  }
  const marker = text.lastIndexOf("[REDACTED]", end - 1);
  return marker >= 0 && marker + "[REDACTED]".length > end ? marker : end;
}

/** The CLI is the public terminal boundary; downstream findings/artifacts remain byte-for-byte unchanged. */
export function installCliConsoleRedaction(values: readonly string[]): void {
  if (values.length === 0) return;
  for (const method of ["log", "info", "warn", "error"] as const) {
    const original = console[method].bind(console);
    console[method] = ((...args: unknown[]) => original(...args.map((arg) => {
      if (typeof arg === "string") return redactCliText(arg, values);
      if (arg instanceof Error) return redactCliText(arg.message, values);
      return arg;
    }))) as typeof console[typeof method];
  }
}

export interface RequestedArtifactDestination { flag: string; path: string }

function physicalPath(path: string): string {
  const absolute = resolve(path);
  if (existsSync(absolute)) return realpathSync.native(absolute);
  let parent = dirname(absolute);
  while (!existsSync(parent)) {
    const next = dirname(parent);
    if (next === parent) return absolute;
    parent = next;
  }
  return join(realpathSync.native(parent), relative(parent, absolute));
}

/** Reject lexical, symlink and existing hard-link aliases before any requested artifact is written. */
export function assertDistinctArtifactDestinations(destinations: readonly RequestedArtifactDestination[]): void {
  const identities = destinations.map((destination) => {
    const absolute = resolve(destination.path);
    const stat = existsSync(absolute) ? lstatSync(realpathSync.native(absolute)) : undefined;
    return {
      ...destination,
      absolute,
      physical: physicalPath(absolute),
      inode: stat ? `${stat.dev}:${stat.ino}` : undefined,
    };
  });
  for (let i = 0; i < identities.length; i += 1) for (let j = i + 1; j < identities.length; j += 1) {
    const left = identities[i]!;
    const right = identities[j]!;
    if (left.absolute === right.absolute || left.physical === right.physical || (left.inode !== undefined && left.inode === right.inode)) {
      throw new Error(`Requested artifact destinations alias: ${left.flag} and ${right.flag}.`);
    }
  }
}

interface CurrentArtifactWrite {
  bytes: number;
  sha256: string;
}

export function writeCurrentArtifact(
  path: string,
  contents: string | Buffer,
  writes: Map<string, CurrentArtifactWrite>,
): void {
  const expected = Buffer.isBuffer(contents) ? contents : Buffer.from(contents);
  writeFileSync(path, expected);
  const actual = readFileSync(path);
  const expectedSha256 = createHash("sha256").update(expected).digest("hex");
  const actualSha256 = createHash("sha256").update(actual).digest("hex");
  if (actual.length !== expected.length || actualSha256 !== expectedSha256) throw new Error("Requested artifact verification failed.");
  writes.set(resolve(path), { bytes: actual.length, sha256: actualSha256 });
}

export function isCurrentArtifact(
  path: string,
  writes: ReadonlyMap<string, CurrentArtifactWrite>,
): boolean {
  const receipt = writes.get(resolve(path));
  if (!receipt) return false;
  try {
    const bytes = readFileSync(path);
    return bytes.length === receipt.bytes && createHash("sha256").update(bytes).digest("hex") === receipt.sha256;
  } catch { return false; }
}

/** GitLab #4020: the console line for a run whose readiness inputs could not be set up. `specialEntry` is source-relative and the client's own name. */
export function readinessNotAssessedLine(specialEntry: string | null | undefined, held: readonly string[]): string {
  const cause = specialEntry === undefined
    ? "its execution configuration or source binding was invalid"
    : `${specialEntry === null ? "an entry outside the source, which its Git metadata leads to," : printedTreeName(specialEntry, held)} is not a regular file (a FIFO, socket or device), so the source could not be bound; replace or remove it and rerun`;
  return `\nREADINESS NOT ASSESSED — ${cause}; audit module collection completed independently.`;
}
