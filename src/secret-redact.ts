const CREDENTIAL_PREFIX = String.raw`(bearer|token|api[_-]?key|password|secret)(["'\s:=]+)`;
const CREDENTIAL_VALUE = String.raw`([A-Za-z0-9._\-/+]{8,})`;

const SECRET_PATTERNS: readonly RegExp[] = [
  /gh[pousr]_[A-Za-z0-9]{16,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /sk-[A-Za-z0-9]{16,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
];

function addSecretVariant(values: Set<string>, value: string): void {
  if (!value) return;
  values.add(value);
  values.add(encodeURIComponent(value));
  values.add(Buffer.from(value, "utf8").toString("base64"));
  values.add(Buffer.from(value, "utf8").toString("base64url"));
}

export function credentialSecretsFromHeaders(headers: Readonly<Record<string, string>>): string[] {
  const values = new Set<string>();
  for (const [name, value] of Object.entries(headers)) {
    if (!/(?:authorization|token|api[_-]?key|secret|password|cookie)/i.test(name)) continue;
    addSecretVariant(values, value);
    const scheme = value.match(/^(?:Basic|Bearer)\s+(.+)$/i);
    if (scheme?.[1]) addSecretVariant(values, scheme[1]);
    if (/^Basic\s+/i.test(value) && scheme?.[1]) {
      try {
        const decoded = Buffer.from(scheme[1], "base64").toString("utf8");
        addSecretVariant(values, decoded);
        const separator = decoded.indexOf(":");
        if (separator >= 0) addSecretVariant(values, decoded.slice(separator + 1));
      } catch {
        // A malformed Basic value is still covered by the exact header-value variants above.
      }
    }
  }
  return [...values].filter(Boolean).sort((a, b) => b.length - a.length);
}

// GitLab #1470/#1571: the credential-bearing parts of an operator-supplied URL (lighthouse-scan's
// --url, or a route carrying a token), as exact values for redactConfiguredSecrets and
// redactJsonStrings. Value-based on purpose: a raw Lighthouse result repeats the --url's userinfo
// on every resource URL it lists, and matching by value removes the credential wherever a tool
// copied it without rewriting unrelated query strings, which can be the evidence. Parsed from the
// raw text, not through a URL redactor, so it stays an independent layer.
//
// A component of 8+ characters is matched bare, plus its encoded forms (Chrome re-encodes a
// password holding a space as %20). A shorter one is matched only in its URL context (`user:pw@`,
// `name=value`), because a 2-character value matched bare would rewrite every string that holds it.
const MIN_BARE_SECRET = 8;

function addUrlComponent(values: Set<string>, value: string, anchored: string): void {
  if (!value) return;
  let decoded = value;
  try {
    decoded = decodeURIComponent(value);
  } catch {
    // Not valid percent-encoding: the raw form below is still matched.
  }
  if (value.length >= MIN_BARE_SECRET) {
    // Chrome rewrites a "\" in a special-scheme URL to "/" (`http://u:\pw@h` becomes
    // `http://u/pw@h`), so the slash form is matched too.
    for (const form of new Set([value, decoded, value.replaceAll("\\", "/")])) addSecretVariant(values, form);
  } else {
    values.add(anchored);
    values.add(anchored.replace(value, encodeURIComponent(decoded)));
  }
}

export function credentialSecretsFromUrl(url: string): string[] {
  const values = new Set<string>();
  const m = /^[a-z][a-z0-9+.-]*:\/\/(.*)$/is.exec(url.trim());
  if (!m) return [];
  const rest = m[1]!;
  // Userinfo as WHATWG reads it, and conservatively (everything to the last @ before the path, or
  // before ANY later @ when the text after the colon is not a port: `user:se/cret@host`).
  const userinfos = new Set<string>();
  try {
    const parsed = new URL(url.trim());
    if (parsed.username || parsed.password) userinfos.add(parsed.password ? `${parsed.username}:${parsed.password}` : parsed.username);
  } catch {
    // Unparseable: the conservative reading below still applies.
  }
  const head = rest.split("/")[0]!;
  if (head.includes("@")) userinfos.add(head.slice(0, head.lastIndexOf("@")));
  else if (/^[^:@[]+:(?!\d+$)/.test(head) && rest.includes("@")) userinfos.add(rest.slice(0, rest.lastIndexOf("@")));
  for (const userinfo of userinfos) {
    addUrlComponent(values, userinfo, `${userinfo}@`);
    const colon = userinfo.indexOf(":");
    if (colon >= 0 && userinfo.length - colon - 1 >= MIN_BARE_SECRET) addUrlComponent(values, userinfo.slice(colon + 1), "");
  }
  // Query and fragment after the authority: every name=value pair, and the whole string.
  const afterAuthority = rest.slice(head.includes("@") ? head.lastIndexOf("@") + 1 : 0);
  for (const [sep, part] of [["?", /\?([^#]*)/.exec(afterAuthority)?.[1]], ["#", /#(.*)$/s.exec(afterAuthority)?.[1]]] as const) {
    if (!part) continue;
    addUrlComponent(values, part, `${sep}${part}`);
    for (const pair of part.split("&")) {
      const eq = pair.indexOf("=");
      if (eq >= 0) addUrlComponent(values, pair.slice(eq + 1), pair);
      else addUrlComponent(values, pair, `${sep}${pair}`);
    }
  }
  return [...values].filter(Boolean).sort((a, b) => b.length - a.length);
}

// GitLab #1642: the operator's --url BASE only (a route's @ is not a credential). WHATWG reads
// some passwords as path, not userinfo: `http://u:12/S@h` is port 12 with path `/S@h`, and
// `http://:S/@h` is rejected outright, so credentialSecretsFromUrl finds no userinfo in either.
// The same reading as lighthouse-provenance's redactUrl: after WHATWG's preprocessing, an authority
// holding an @ or a colon marks everything after it up to the last @ as a spilled password, matched
// as typed and as Chrome serializes it. A rejected URL gives everything up to its last @.
export function spilledBaseSecrets(base: string): string[] {
  // eslint-disable-next-line no-control-regex
  const v = base.replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, "").replace(/[\t\n\r]/g, "");
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#\\]*)(.*)$/is.exec(v);
  if (!m || !/[@:]/.test(m[1]!)) return [];
  const values = new Set<string>();
  let tails = [m[2]!];
  try {
    const parsed = new URL(v);
    tails.push(`${parsed.pathname}${parsed.search}${parsed.hash}`);
  } catch {
    tails = [`/${m[1]!}${m[2]!}`];
  }
  for (const tail of tails) {
    const at = tail.lastIndexOf("@");
    if (at > 1) addUrlComponent(values, tail.slice(1, at), tail.slice(0, at + 1));
  }
  return [...values].filter(Boolean).sort((a, b) => b.length - a.length);
}

export function redactConfiguredSecrets(text: string, configuredSecrets: readonly string[]): string {
  let out = text;
  for (const secret of [...new Set(configuredSecrets)].filter(Boolean).sort((a, b) => b.length - a.length)) {
    out = out.split(secret).join("[REDACTED]");
  }
  return out;
}

export function redactSecrets(text: string, configuredSecrets: readonly string[] = []): string {
  let out = redactConfiguredSecrets(text, configuredSecrets)
    .replace(/(https?:\/\/)[^\s/@]+@/gi, "$1[REDACTED]@")
    .replace(/(https?:\/\/[^\s?#]+)[?#][^\s]*/gi, "$1?[REDACTED]");
  for (const pattern of SECRET_PATTERNS) out = out.replace(pattern, "[REDACTED]");
  return out.replace(new RegExp(CREDENTIAL_PREFIX + CREDENTIAL_VALUE, "gi"), "$1$2[REDACTED]");
}

// A target child's native diagnostic (test-runner stderr, failure messages) is written into
// persisted artifacts and the client-rendered report; client test output can carry credentials.
export function safeNativeDiagnostic(value: string): string {
  return redactSecrets(value).slice(0, 4_096);
}

export function redactJsonStrings(value: unknown, configuredSecrets: readonly string[]): unknown {
  if (typeof value === "string") return redactConfiguredSecrets(value, configuredSecrets);
  if (Array.isArray(value)) return value.map((entry) => redactJsonStrings(entry, configuredSecrets));
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, redactJsonStrings(entry, configuredSecrets)]));
}

interface BoundedLineRedactor {
  write(chunk: string): void;
  end(): void;
}

export function createBoundedLineRedactor(options: {
  write: (redacted: string) => void;
  maxLineChars?: number;
  onRedacted?: (redacted: string) => void;
}): BoundedLineRedactor {
  const maxLineChars = options.maxLineChars ?? 64 * 1024;
  if (!Number.isSafeInteger(maxLineChars) || maxLineChars < 1) throw new Error("maxLineChars must be a positive safe integer");
  let buffered = "";
  let discardingLongLine = false;
  let pendingSecretLabel = "";
  let pendingBlankLines = 0;
  let pendingContinuations = "";
  let suppressedBlankLines = false;

  const emit = (value: string): void => {
    options.write(value);
    options.onRedacted?.(value);
  };
  const suppressLongLine = (): void => {
    emit(`[diagnostic line exceeded ${maxLineChars} characters; content suppressed]\n`);
  };
  const pendingPrefix = (): string => pendingSecretLabel + pendingContinuations;
  const clearPending = (): void => {
    pendingSecretLabel = "";
    pendingBlankLines = 0;
    pendingContinuations = "";
    suppressedBlankLines = false;
  };
  const emitSuppressedBlankLines = (): void => {
    if (suppressedBlankLines) emit("[diagnostic blank continuation exceeded 8 lines; extra blank lines suppressed]\n");
  };
  const flushPending = (): void => {
    if (!pendingSecretLabel) return;
    emit(redactSecrets(pendingPrefix()));
    emitSuppressedBlankLines();
    clearPending();
  };
  const emitCompleteLine = (line: string): void => {
    if (pendingSecretLabel && /^["'\s:=]*$/.test(line)) {
      pendingBlankLines = Math.min(pendingBlankLines + 1, 9);
      if (pendingBlankLines <= 8 && pendingContinuations.length + line.length <= maxLineChars) {
        pendingContinuations += line;
      } else {
        suppressedBlankLines = true;
      }
      return;
    }
    // Use the same credential grammar as artifact redaction. Only its unfinished prefix
    // crosses line boundaries; the next line may contain ordinary diagnostic context.
    const safe = redactSecrets(pendingPrefix() + line);
    const suppressed = suppressedBlankLines;
    clearPending();
    const unfinished = new RegExp(CREDENTIAL_PREFIX + "$", "i").exec(safe);
    if (unfinished) {
      emit(safe.slice(0, unfinished.index));
      pendingSecretLabel = unfinished[0];
    } else {
      emit(safe);
    }
    if (suppressed) emit("[diagnostic blank continuation exceeded retained bounds; extra continuation lines suppressed]\n");
  };

  return {
    write(chunk: string): void {
      let offset = 0;
      while (offset < chunk.length) {
        const newline = chunk.indexOf("\n", offset);
        const end = newline === -1 ? chunk.length : newline;
        const segment = chunk.slice(offset, end);
        if (!discardingLongLine) {
          if (buffered.length + segment.length > maxLineChars) {
            buffered = "";
            discardingLongLine = true;
            flushPending();
            suppressLongLine();
          } else {
            buffered += segment;
          }
        }
        if (newline === -1) return;
        if (!discardingLongLine) emitCompleteLine(`${buffered}\n`);
        buffered = "";
        discardingLongLine = false;
        offset = newline + 1;
      }
    },
    end(): void {
      if (buffered) emitCompleteLine(buffered);
      flushPending();
      buffered = "";
      discardingLongLine = false;
    },
  };
}
